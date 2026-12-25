"""Screening & verification pipeline (rules -> lazy AST slice -> LLM Stage A & B)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import ValidationError

from commit_holmes.analysis.ast_slice import build_code_slice
from commit_holmes.analysis.llm_client import LLMClient
from commit_holmes.analysis.prompts import (
    PROMPT_VERSION,
    screen_messages,
    screen_prompt_hash,
    verify_messages,
    verify_prompt_hash,
)
from commit_holmes.analysis.rules import evaluate_rules
from commit_holmes.analysis.runner import BatchRunner, RunSummary, TaskOutcome
from commit_holmes.config import HolmesConfig
from commit_holmes.git.context import build_repo_context
from commit_holmes.git.plumbing import (
    BlobReader,
    GitError,
    fetch_commit_diff_and_blobs,
    is_partial_repo,
    prefetch_blobs,
)
from commit_holmes.models import (
    ChangeUnit,
    CodeSlice,
    CommitRecord,
    Evidence,
    ScreenVerdict,
    VerifyVerdict,
)
from commit_holmes.store.repository import HolmesStore

_ZERO_SHA = "0" * 40


def run_rules(
    config: HolmesConfig,
    store: HolmesStore,
    *,
    repo_names: Sequence[str] | None = None,
) -> dict[str, int]:
    """Evaluate deterministic pre-screening rules on all matching units."""
    units = store.list_units(repo_names=repo_names)
    counts = {"fast_track": 0, "screen": 0, "drop": 0}
    for unit in units:
        commit = (
            store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if unit.kind == "commit"
            else None
        )
        evidences = store.get_evidences(unit.id)
        verdict = evaluate_rules(unit, commit, evidences)
        counts[verdict.action] += 1
        store.upsert_verdict(
            unit_id=unit.id,
            stage="rule",
            model="rules",
            prompt_hash=PROMPT_VERSION,
            status="ok",
            result=verdict.model_dump(),
        )
    return counts


def run_screen(
    config: HolmesConfig,
    store: HolmesStore,
    llm_client: LLMClient,
    *,
    repo_names: Sequence[str] | None = None,
    limit: int | None = None,
    on_progress: Callable[[RunSummary], None] | None = None,
) -> RunSummary:
    """Run Stage A LLM screening on units with rule action ``screen``."""
    model = llm_client.config.model
    phash = screen_prompt_hash()
    rule_map = store.get_verdicts_map("rule")
    done_map = store.get_verdicts_map("screen", model=model, prompt_hash=phash, status="ok")
    units = store.list_units(repo_names=repo_names)

    todo: list[tuple[ChangeUnit, CommitRecord | None, list[Evidence]]] = []
    for unit in units:
        if unit.id in done_map:
            continue
        rule_res = (rule_map.get(unit.id) or {}).get("result") or {}
        if rule_res.get("action") != "screen":
            continue
        commit = (
            store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if unit.kind == "commit"
            else None
        )
        evidences = store.get_evidences(unit.id)
        todo.append((unit, commit, evidences))
        if limit is not None and len(todo) >= limit:
            break

    def worker(
        item: tuple[ChangeUnit, CommitRecord | None, list[Evidence]],
    ) -> TaskOutcome[ScreenVerdict]:
        unit, commit, evidences = item
        res = llm_client.chat_json(screen_messages(unit, commit, evidences))
        if res.error is not None or res.data is None:
            return TaskOutcome(
                error=res.error or "empty response",
                prompt_tokens=res.prompt_tokens,
                completion_tokens=res.completion_tokens,
                cached_tokens=res.cached_tokens,
            )
        try:
            verdict = ScreenVerdict.model_validate(res.data)
        except ValidationError as exc:
            return TaskOutcome(
                error=f"schema error: {exc}",
                prompt_tokens=res.prompt_tokens,
                completion_tokens=res.completion_tokens,
                cached_tokens=res.cached_tokens,
            )
        return TaskOutcome(
            value=verdict,
            is_hit=verdict.is_relevant,
            prompt_tokens=res.prompt_tokens,
            completion_tokens=res.completion_tokens,
            cached_tokens=res.cached_tokens,
        )

    def on_result(
        item: tuple[ChangeUnit, CommitRecord | None, list[Evidence]],
        outcome: TaskOutcome[ScreenVerdict],
    ) -> None:
        unit = item[0]
        if outcome.error is not None or outcome.value is None:
            store.upsert_verdict(
                unit_id=unit.id,
                stage="screen",
                model=model,
                prompt_hash=phash,
                status="error",
                error=outcome.error or "unknown error",
                prompt_tokens=outcome.prompt_tokens,
                completion_tokens=outcome.completion_tokens,
                cached_tokens=outcome.cached_tokens,
            )
        else:
            store.upsert_verdict(
                unit_id=unit.id,
                stage="screen",
                model=model,
                prompt_hash=phash,
                status="ok",
                result=outcome.value.model_dump(),
                prompt_tokens=outcome.prompt_tokens,
                completion_tokens=outcome.completion_tokens,
                cached_tokens=outcome.cached_tokens,
            )

    runner = BatchRunner(workers=llm_client.config.workers, label="screen")
    return runner.run(todo, worker, on_result, on_progress=on_progress)


def materialize_code_slices(
    config: HolmesConfig,
    store: HolmesStore,
    units: Sequence[ChangeUnit],
) -> dict[int, CodeSlice]:
    """Lazily extract and cache trimmed diff + tree-sitter C function slices."""
    slices: dict[int, CodeSlice] = {}
    repo_cfg_by_name = {r.name: r for r in config.repos}
    repo_rows = {int(r["id"]): r for r in store.list_repos()}

    missing_by_repo: dict[int, list[tuple[ChangeUnit, CommitRecord]]] = {}
    for unit in units:
        if unit.kind != "commit":
            continue
        cached = store.get_code_slice(unit.id)
        if cached is not None:
            slices[unit.id] = cached
            continue
        commit = store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
        if commit is not None:
            missing_by_repo.setdefault(unit.canonical_repo_id, []).append((unit, commit))

    for repo_id, pairs in missing_by_repo.items():
        rrow = repo_rows.get(repo_id)
        if not rrow:
            continue
        repo_path = Path(str(rrow["local_path"]))
        if not repo_path.is_dir():
            continue
        rcfg = repo_cfg_by_name.get(str(rrow["name"]))
        paths = rcfg.paths if rcfg else []

        # Batch prefetch missing blobs once per partial-clone repo.
        if is_partial_repo(repo_path) is not None:
            needed_shas: list[str] = []
            for _u, c in pairs:
                for f in c.files:
                    if f.old_sha and f.old_sha != _ZERO_SHA:
                        needed_shas.append(f.old_sha)
                    if f.new_sha and f.new_sha != _ZERO_SHA:
                        needed_shas.append(f.new_sha)
            if needed_shas:
                try:
                    prefetch_blobs(repo_path, needed_shas)
                except GitError:
                    pass

        try:
            with BlobReader(repo_path) as reader:
                for unit, commit in pairs:
                    try:
                        files, blobs = fetch_commit_diff_and_blobs(
                            repo_path,
                            commit.sha,
                            commit.parents,
                            paths=paths,
                            max_file_bytes=config.max_file_bytes,
                            reader=reader,
                            load_blobs=True,
                        )
                    except GitError:
                        continue
                    code_slice = build_code_slice(
                        unit.id,
                        files,
                        blobs,
                        max_diff_chars=config.max_diff_chars,
                        max_func_chars=config.max_func_chars,
                    )
                    store.upsert_code_slice(code_slice)
                    slices[unit.id] = code_slice
        except GitError:
            continue

    return slices


def run_verify(
    config: HolmesConfig,
    store: HolmesStore,
    llm_client: LLMClient,
    *,
    repo_names: Sequence[str] | None = None,
    limit: int | None = None,
    min_conf: int | None = None,
    on_progress: Callable[[RunSummary], None] | None = None,
) -> RunSummary:
    """Materialize AST code slices and run Stage B LLM verification."""
    model = llm_client.config.model
    threshold = min_conf if min_conf is not None else config.min_conf
    rule_map = store.get_verdicts_map("rule")
    screen_map = store.get_verdicts_map("screen", model=model, status="ok")
    units = store.list_units(repo_names=repo_names)

    candidates: list[ChangeUnit] = []
    for unit in units:
        rule_action = ((rule_map.get(unit.id) or {}).get("result") or {}).get("action")
        if rule_action == "fast_track":
            candidates.append(unit)
            continue
        screen_res = (screen_map.get(unit.id) or {}).get("result") or {}
        if (
            screen_res.get("is_relevant") is True
            and int(screen_res.get("confidence", 0)) >= threshold
        ):
            candidates.append(unit)

    if limit is not None:
        candidates = candidates[:limit]

    # Build deterministic repo context per repo for prefix caching.
    repo_cfg_by_name = {r.name: r for r in config.repos}
    repo_rows = {int(r["id"]): r for r in store.list_repos()}
    repo_ctx_cache: dict[int, str] = {}
    prompt_hash_cache: dict[int, str] = {}
    for repo_id in {u.canonical_repo_id for u in candidates}:
        rrow = repo_rows.get(repo_id)
        if not rrow:
            repo_ctx_cache[repo_id] = ""
        else:
            rcfg = repo_cfg_by_name.get(str(rrow["name"]))
            paths = rcfg.paths if rcfg else []
            try:
                repo_ctx_cache[repo_id] = build_repo_context(
                    Path(str(rrow["local_path"])), paths=paths
                )
            except GitError:
                repo_ctx_cache[repo_id] = ""
        prompt_hash_cache[repo_id] = verify_prompt_hash(repo_ctx_cache[repo_id])

    # Filter out already verified units for the current model + prompt hash.
    existing_verdicts = {
        uid: v for uid, v in store.get_verdicts_map("verify", model=model, status="ok").items()
    }
    pending_units = [
        u
        for u in candidates
        if not (
            u.id in existing_verdicts
            and existing_verdicts[u.id]["prompt_hash"] == prompt_hash_cache[u.canonical_repo_id]
        )
    ]

    # Lazily extract diffs & tree-sitter function slices only for pending candidates.
    slices = materialize_code_slices(config, store, pending_units)

    todo: list[
        tuple[ChangeUnit, CommitRecord | None, list[Evidence], CodeSlice | None, str, str]
    ] = []
    for unit in pending_units:
        commit = (
            store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if unit.kind == "commit"
            else None
        )
        evidences = store.get_evidences(unit.id)
        repo_ctx = repo_ctx_cache[unit.canonical_repo_id]
        phash = prompt_hash_cache[unit.canonical_repo_id]
        todo.append((unit, commit, evidences, slices.get(unit.id), repo_ctx, phash))

    def worker(
        item: tuple[ChangeUnit, CommitRecord | None, list[Evidence], CodeSlice | None, str, str],
    ) -> TaskOutcome[VerifyVerdict]:
        unit, commit, evidences, code_slice, repo_ctx, _phash = item
        res = llm_client.chat_json(verify_messages(unit, commit, evidences, code_slice, repo_ctx))
        if res.error is not None or res.data is None:
            return TaskOutcome(
                error=res.error or "empty response",
                prompt_tokens=res.prompt_tokens,
                completion_tokens=res.completion_tokens,
                cached_tokens=res.cached_tokens,
            )
        try:
            verdict = VerifyVerdict.model_validate(res.data)
        except ValidationError as exc:
            return TaskOutcome(
                error=f"schema error: {exc}",
                prompt_tokens=res.prompt_tokens,
                completion_tokens=res.completion_tokens,
                cached_tokens=res.cached_tokens,
            )
        return TaskOutcome(
            value=verdict,
            is_hit=verdict.is_vuln_fix and verdict.is_target_related,
            prompt_tokens=res.prompt_tokens,
            completion_tokens=res.completion_tokens,
            cached_tokens=res.cached_tokens,
        )

    def on_result(
        item: tuple[ChangeUnit, CommitRecord | None, list[Evidence], CodeSlice | None, str, str],
        outcome: TaskOutcome[VerifyVerdict],
    ) -> None:
        unit, _c, _e, _s, _ctx, phash = item
        if outcome.error is not None or outcome.value is None:
            store.upsert_verdict(
                unit_id=unit.id,
                stage="verify",
                model=model,
                prompt_hash=phash,
                status="error",
                error=outcome.error or "unknown error",
                prompt_tokens=outcome.prompt_tokens,
                completion_tokens=outcome.completion_tokens,
                cached_tokens=outcome.cached_tokens,
            )
        else:
            store.upsert_verdict(
                unit_id=unit.id,
                stage="verify",
                model=model,
                prompt_hash=phash,
                status="ok",
                result=outcome.value.model_dump(),
                prompt_tokens=outcome.prompt_tokens,
                completion_tokens=outcome.completion_tokens,
                cached_tokens=outcome.cached_tokens,
            )

    runner = BatchRunner(workers=llm_client.config.workers, label="verify")
    return runner.run(todo, worker, on_result, on_progress=on_progress)
