"""Unified bounded concurrent batch executor with circuit breaker & usage summary."""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Generic, TypeVar

ItemT = TypeVar("ItemT")
ResultT = TypeVar("ResultT")

FATAL_ERROR_STREAK = 5
_FATAL_MARKERS = ("(401)", "(402)", "(403)", "(404)")


def is_fatal_error(error: str) -> bool:
    head = error.split(": ", 1)[0]
    return any(m in head for m in _FATAL_MARKERS)


@dataclass
class TaskOutcome(Generic[ResultT]):
    """Returned by worker callbacks; never raises out of the pool."""

    value: ResultT | None = None
    error: str | None = None
    is_hit: bool = False
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0


@dataclass
class RunSummary:
    total: int = 0
    ok: int = 0
    hits: int = 0
    failed: int = 0
    elapsed: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached_tokens: int = 0
    aborted: bool = False
    interrupted: bool = False
    error_kinds: Counter[str] = field(default_factory=Counter)

    def format_line(self, label: str) -> str:
        done = self.ok + self.failed
        parts = [
            f"[{label}] done={done}/{self.total}",
            f"ok={self.ok}",
            f"hit={self.hits}",
            f"fail={self.failed}",
            f"elapsed={self.elapsed:.1f}s",
        ]
        if self.prompt_tokens or self.completion_tokens:
            tok = f"tokens=in:{self.prompt_tokens}/out:{self.completion_tokens}"
            if self.cached_tokens and self.prompt_tokens:
                pct = 100.0 * self.cached_tokens / self.prompt_tokens
                tok += f"/cached:{self.cached_tokens}({pct:.0f}%)"
            parts.append(tok)
        return " ".join(parts)


class BatchRunner(Generic[ItemT, ResultT]):
    """Bounded thread-pool runner where ``on_result`` executes strictly on the main thread."""

    def __init__(self, *, workers: int = 8, label: str = "batch") -> None:
        self.workers = max(1, workers)
        self.label = label

    def run(
        self,
        items: Sequence[ItemT],
        worker_fn: Callable[[ItemT], TaskOutcome[ResultT]],
        on_result: Callable[[ItemT, TaskOutcome[ResultT]], None],
        *,
        on_progress: Callable[[RunSummary], None] | None = None,
    ) -> RunSummary:
        started = time.monotonic()
        summary = RunSummary(total=len(items))
        if not items:
            return summary

        fatal_streak = 0
        executor = ThreadPoolExecutor(max_workers=self.workers)
        pending: dict[Future[TaskOutcome[ResultT]], ItemT] = {}

        def _consume(fut: Future[TaskOutcome[ResultT]]) -> None:
            nonlocal fatal_streak
            item = pending.pop(fut)
            try:
                outcome = fut.result()
            except Exception as exc:
                outcome = TaskOutcome(error=f"worker error: {type(exc).__name__}: {exc}")

            summary.prompt_tokens += max(0, outcome.prompt_tokens)
            summary.completion_tokens += max(0, outcome.completion_tokens)
            summary.cached_tokens += max(0, outcome.cached_tokens)

            if outcome.error is not None:
                summary.failed += 1
                kind = outcome.error.split(": ", 1)[0][:100]
                summary.error_kinds[kind] += 1
                if is_fatal_error(outcome.error):
                    fatal_streak += 1
                    if fatal_streak >= FATAL_ERROR_STREAK:
                        summary.aborted = True
                else:
                    fatal_streak = 0
            else:
                fatal_streak = 0
                summary.ok += 1
                if outcome.is_hit:
                    summary.hits += 1

            on_result(item, outcome)
            summary.elapsed = time.monotonic() - started
            if on_progress is not None:
                on_progress(summary)

        try:
            for item in items:
                if summary.aborted:
                    break
                if len(pending) >= 2 * self.workers:
                    done, _ = wait(pending, return_when=FIRST_COMPLETED)
                    for fut in [f for f in pending if f in done]:
                        _consume(fut)
                    if summary.aborted:
                        break
                pending[executor.submit(worker_fn, item)] = item

            if summary.aborted:
                for fut in list(pending):
                    if fut.cancel():
                        pending.pop(fut, None)
            for fut in list(pending):
                _consume(fut)
        except KeyboardInterrupt:
            summary.interrupted = True
            executor.shutdown(wait=True, cancel_futures=True)
        else:
            executor.shutdown(wait=True)

        summary.elapsed = time.monotonic() - started
        return summary
