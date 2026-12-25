"""Deterministic input fingerprints for cache & verdict invalidation."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from commit_holmes.models import ChangeUnit, CodeSlice, CommitRecord, Evidence

if TYPE_CHECKING:
    from commit_holmes.config import FilterConfig

SLICE_VERSION = "2"


def filter_fingerprint(filter_cfg: FilterConfig | None) -> str:
    """Deterministic fingerprint of the active ``[filter]`` configuration."""
    if filter_cfg is None:
        return "default"
    return _digest(filter_cfg.model_dump(mode="json"))


def _digest(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()[:24]


def evidences_fingerprint(evidences: Sequence[Evidence]) -> str:
    """Order-independent hash over all evidence fields relevant to screening/verification."""
    items = sorted(
        (
            ev.source,
            ev.external_id,
            ev.title,
            ev.body,
            sorted(ev.labels),
            ev.url,
        )
        for ev in evidences
    )
    return _digest(items)


def code_slice_input_hash(
    *,
    canonical_repo_id: int,
    canonical_sha: str,
    paths: Sequence[str],
    ext: Sequence[str],
    max_file_bytes: int,
    max_diff_chars: int,
    max_func_chars: int,
    exclude_paths: Sequence[str] = (),
) -> str:
    """Fingerprint identifying the exact inputs that produce a CodeSlice."""
    return _digest(
        {
            "v": SLICE_VERSION,
            "repo_id": canonical_repo_id,
            "sha": canonical_sha,
            "paths": list(paths),
            "exclude_paths": list(exclude_paths),
            "ext": list(ext),
            "max_file_bytes": max_file_bytes,
            "max_diff_chars": max_diff_chars,
            "max_func_chars": max_func_chars,
        }
    )


def code_slice_content_hash(code_slice: CodeSlice | None) -> str:
    """Fingerprint over the materialized diff and AST function bodies."""
    if code_slice is None:
        return "none"
    return _digest(
        {
            "input_hash": code_slice.input_hash,
            "core_diff": code_slice.core_diff,
            "changed_functions": [f.model_dump() for f in code_slice.changed_functions],
        }
    )


def _commit_fingerprint(commit: CommitRecord | None) -> dict[str, Any] | None:
    if commit is None:
        return None
    return {
        "repo_id": commit.repo_id,
        "sha": commit.sha,
        "message": commit.message,
        "files": [f.display_path for f in commit.files],
        "trailers": commit.trailers.model_dump(),
    }


def rule_input_hash(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
    prompt_version: str,
    *,
    filter_cfg: FilterConfig | None = None,
) -> str:
    """Fingerprint for deterministic pre-screening rules."""
    return _digest(
        {
            "v": prompt_version,
            "filter": filter_fingerprint(filter_cfg),
            "kind": unit.kind,
            "is_seed": unit.is_seed,
            "seed_reason": unit.seed_reason,
            "commit": _commit_fingerprint(commit),
            "ev": evidences_fingerprint(evidences),
        }
    )


def screen_input_hash(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
) -> str:
    """Fingerprint for Stage A LLM screening."""
    return _digest(
        {
            "kind": unit.kind,
            "canonical_repo": unit.canonical_repo,
            "canonical_sha": unit.canonical_sha,
            "is_seed": unit.is_seed,
            "seed_reason": unit.seed_reason,
            "commit": _commit_fingerprint(commit),
            "ev": evidences_fingerprint(evidences),
        }
    )


def verify_input_hash(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
    code_slice: CodeSlice | None,
    repo_ctx: str,
) -> str:
    """Fingerprint for Stage B LLM verification."""
    return _digest(
        {
            "kind": unit.kind,
            "canonical_repo": unit.canonical_repo,
            "canonical_sha": unit.canonical_sha,
            "is_seed": unit.is_seed,
            "seed_reason": unit.seed_reason,
            "commit": _commit_fingerprint(commit),
            "ev": evidences_fingerprint(evidences),
            "slice": code_slice_content_hash(code_slice),
            "repo_ctx": hashlib.sha256(repo_ctx.encode("utf-8")).hexdigest()[:16],
        }
    )
