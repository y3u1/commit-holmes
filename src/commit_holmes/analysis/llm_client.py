"""OpenAI-compatible LLM client with retry, JSON extraction, token accounting & cache."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import random
import re
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import openai

_MAX_ATTEMPTS = 4
_ERROR_LIMIT = 500
_CONTENT_PREVIEW = 200
_MAX_BACKOFF = 8.0
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)


class ConfigError(ValueError):
    """Missing or invalid LLM configuration."""


@dataclass(frozen=True)
class LLMConfig:
    api_key: str = field(repr=False)
    base_url: str
    model: str
    workers: int = 8
    limit: int | None = None
    cache_dir: Path | None = None
    json_mode: bool = True
    timeout: float = 60.0


@dataclass
class ChatResult:
    data: dict[str, Any] | None
    error: str | None
    attempts: int
    raw: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0


def parse_json_content(content: str | None) -> tuple[dict[str, Any] | None, str | None]:
    """Extract a JSON object via direct parse -> code fence strip -> outer braces."""
    if content is None or not content.strip():
        return None, "empty content"
    text = content.strip()
    ok, value = _try_json(text)
    if not ok:
        match = _FENCE_RE.search(text)
        if match is not None:
            ok, value = _try_json(match.group(1))
    if not ok:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            ok, value = _try_json(text[start : end + 1])
    if not ok:
        return None, f"invalid JSON: {content[:_CONTENT_PREVIEW]}"
    if not isinstance(value, dict):
        return None, f"expected JSON object, got {type(value).__name__}"
    return value, None


def _try_json(text: str) -> tuple[bool, Any]:
    try:
        return True, json.loads(text)
    except ValueError:
        return False, None


def _extract_usage(response: Any) -> tuple[int, int, int]:
    usage = getattr(response, "usage", None)
    if usage is None:
        return 0, 0, 0
    p = max(0, int(getattr(usage, "prompt_tokens", 0) or 0))
    c = max(0, int(getattr(usage, "completion_tokens", 0) or 0))
    details = getattr(usage, "prompt_tokens_details", None)
    cached_raw = getattr(details, "cached_tokens", None) if details is not None else None
    if cached_raw is None:
        cached_raw = getattr(usage, "prompt_cache_hit_tokens", 0)
    return p, c, max(0, int(cached_raw or 0))


def _is_retryable(exc: Exception) -> bool:
    if isinstance(exc, (openai.APITimeoutError, openai.APIConnectionError)):
        return True
    status = getattr(exc, "status_code", None)
    return isinstance(status, int) and (status == 429 or 500 <= status < 600)


def _format_error(exc: Exception) -> str:
    status = getattr(exc, "status_code", None)
    msg = str(exc) or type(exc).__name__
    text = (
        f"{type(exc).__name__}({status}): {msg}"
        if isinstance(status, int)
        else f"{type(exc).__name__}: {msg}"
    )
    return text[:_ERROR_LIMIT]


class LLMClient:
    """Thread-safe OpenAI-compatible client with optional atomic disk cache."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self._sleep = sleep_fn
        self._http_client = httpx.Client(
            timeout=httpx.Timeout(
                timeout=config.timeout,
                connect=15.0,
                read=config.timeout,
                write=30.0,
                pool=30.0,
            ),
            limits=httpx.Limits(
                max_connections=max(16, config.workers * 2),
                max_keepalive_connections=max(8, config.workers),
            ),
        )
        self._client = openai.OpenAI(
            api_key=config.api_key,
            base_url=config.base_url,
            timeout=config.timeout,
            max_retries=0,
            http_client=self._http_client,
        )

    def close(self) -> None:
        self._client.close()
        with contextlib.suppress(Exception):
            self._http_client.close()

    def chat_json(
        self,
        messages: Sequence[dict[str, str]],
        *,
        validator: Callable[[dict[str, Any]], Any] | None = None,
    ) -> ChatResult:
        cached = self._read_cache(messages)
        if cached is not None:
            if validator is None:
                return ChatResult(data=cached, error=None, attempts=0)
            try:
                validator(cached)
            except Exception:
                # Cached entry failed schema validation; bypass and re-query.
                cached = None
            else:
                return ChatResult(data=cached, error=None, attempts=0)
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            try:
                content, pt, ct, cached_t = self._request_with_usage(messages)
            except Exception as exc:
                if attempt == _MAX_ATTEMPTS or not _is_retryable(exc):
                    return ChatResult(data=None, error=_format_error(exc), attempts=attempt)
                delay = min(_MAX_BACKOFF, 0.5 * 2 ** (attempt - 1)) + random.uniform(0, 0.25)
                self._sleep(delay)
                continue
            data, error = parse_json_content(content)
            if error is not None:
                return ChatResult(
                    data=None,
                    error=error,
                    attempts=attempt,
                    raw=content,
                    prompt_tokens=pt,
                    completion_tokens=ct,
                    cached_tokens=cached_t,
                )
            assert data is not None
            if validator is not None:
                try:
                    validator(data)
                except Exception as exc:
                    return ChatResult(
                        data=None,
                        error=f"schema error: {exc}",
                        attempts=attempt,
                        raw=content,
                        prompt_tokens=pt,
                        completion_tokens=ct,
                        cached_tokens=cached_t,
                    )
            self._write_cache(messages, data)
            return ChatResult(
                data=data,
                error=None,
                attempts=attempt,
                raw=content,
                prompt_tokens=pt,
                completion_tokens=ct,
                cached_tokens=cached_t,
            )
        raise AssertionError("unreachable")  # pragma: no cover

    def _request_with_usage(
        self, messages: Sequence[dict[str, str]]
    ) -> tuple[str | None, int, int, int]:
        extra: dict[str, Any] = {}
        if self.config.json_mode:
            extra["response_format"] = {"type": "json_object"}
        response = self._client.chat.completions.create(
            model=self.config.model,
            messages=list(messages),
            temperature=0,
            **extra,
        )
        content = response.choices[0].message.content
        pt, ct, cached_t = _extract_usage(response)
        return content, pt, ct, cached_t

    def _cache_path(self, messages: Sequence[dict[str, str]]) -> Path | None:
        if self.config.cache_dir is None:
            return None
        payload = {
            "model": self.config.model,
            "base_url": self.config.base_url,
            "messages": list(messages),
            "json_mode": self.config.json_mode,
        }
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        return Path(self.config.cache_dir) / digest[:2] / f"{digest}.json"

    def _read_cache(self, messages: Sequence[dict[str, str]]) -> dict[str, Any] | None:
        path = self._cache_path(messages)
        if path is None:
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))["data"]
            return data if isinstance(data, dict) else None
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _write_cache(self, messages: Sequence[dict[str, str]], data: dict[str, Any]) -> None:
        path = self._cache_path(messages)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"data": data}, handle, ensure_ascii=False)
            os.replace(tmp_name, path)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
