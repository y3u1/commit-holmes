"""Screening & verification pipeline (rules -> batched lazy AST slice -> LLM Stage A & B)."""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from commit_holmes.analysis.ast_slice import build_code_slice
from commit_holmes.analysis.current import (
    evaluate_eligibility,
    expected_slice_hash,
    is_valid_verify_result,
)
from commit_holmes.analysis.fingerprints import (
    rule_input_hash,
    screen_input_hash,
    verify_input_hash,
)
from commit_holmes.analysis.llm_client import LLMClient
from commit_holmes.analysis.prompts import (
    PROMPT_VERSION,
    build_screen_system,
    build_verify_system,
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
    resolve_context_ref,
)
from commit_holmes.models import (
    ChangeUnit,
    CodeSlice,
    CommitRecord,
    Evidence,
    ScreenVerdict,
    VerifyVerdict,
    validate_verify_verdict,
)
from commit_holmes.store.repository import HolmesStore

_ZERO_SHA = "0" * 40
_VERIFY_BATCH_SIZE = 64


def resolve_repo_filters(
    config: HolmesConfig, store: HolmesStore
) -> dict[int, tuple[Path, list[str], tuple[str, ...], list[str]]]:
    """Return ``{repo_id: (local_path, paths, ext, refs)}`` with DB fallback for --db-only runs."""
    cfg_by_name = {r.name: r for r in config.repos}
    result: dict[int, tuple[Path, list[str], tuple[str, ...], list[str]]] = {}
    for row in store.list_repos():
        rid = int(row["id"])
        name = str(row["name"])
        rcfg = cfg_by_name.get(name)
        db_cfg: dict = {}
        try:
            db_cfg = json.loads(str(row.get("config_json") or "{}"))
        except ValueError:
            db_cfg = {}
        if rcfg is not None:
            local_path = rcfg.path
            paths = list(rcfg.paths)
            ext = tuple(rcfg.ext)
            refs = list(rcfg.refs)
        else:
            local_path = Path(str(row["local_path"]))
            try:
                paths = list(json.loads(str(row.get("paths_json") or "[]")))
            except ValueError:
                paths = []
            ext = tuple(str(x) for x in (db_cfg.get("ext") or ()))
            refs = [str(x) for x in (db_cfg.get("refs") or ())]
        result[rid] = (local_path, paths, ext, refs)
    return result


def run_rules(
    config: HolmesConfig,
    store: HolmesStore,
    *,
    repo_names: Sequence[str] | None = None,
) -> dict[str, int]:
    """Evaluate deterministic pre-screening rules incrementally in a single batch transaction."""
    units = store.list_units(repo_names=repo_names)
    existing = store.get_verdicts_map(
        "rule", model="rules", prompt_hash=PROMPT_VERSION, status="ok"
    )
    counts = {"fast_track": 0, "screen": 0, "drop": 0}
    pending_writes: list[dict] = []

    for unit in units:
        commit = (
            store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if unit.kind == "commit"
            else None
        )
        evidences = store.get_evidences(unit.id)
        r_hash = rule_input_hash(unit, commit, evidences, PROMPT_VERSION, filter_cfg=config.filter)
        prev = existing.get(unit.id)
        if prev is not None and prev.get("input_hash") == r_hash:
            action = str((prev.get("result") or {}).get("action") or "screen")
            if action in counts:
                counts[action] += 1
            continue
        verdict = evaluate_rules(unit, commit, evidences, filter_cfg=config.filter)
        counts[verdict.action] += 1
        pending_writes.append(
            {
                "unit_id": unit.id,
                "stage": "rule",
                "model": "rules",
                "prompt_hash": PROMPT_VERSION,
                "input_hash": r_hash,
                "status": "ok",
                "result": verdict.model_dump(),
            }
        )

    store.upsert_verdicts_batch(pending_writes)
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
    """Run Stage A LLM screening on units whose CURRENT rule action is ``screen``."""
    model = llm_client.config.model
    screen_sys = build_screen_system(config.prompt, domain=config.domain)
    phash = screen_prompt_hash(screen_sys)
    done_keys = store.get_verdict_keys("screen", model=model, status="ok")
    units = store.list_units(repo_names=repo_names)

    todo: list[tuple[ChangeUnit, CommitRecord | None, list[Evidence], str]] = []
    for unit in units:
        commit = (
            store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if unit.kind == "commit"
            else None
        )
        evidences = store.get_evidences(unit.id)
        r_hash = rule_input_hash(unit, commit, evidences, PROMPT_VERSION, filter_cfg=config.filter)
        rule_row = store.get_verdicts_map(
            "rule", model="rules", prompt_hash=PROMPT_VERSION, input_hash=r_hash, status="ok"
        ).get(unit.id)
        if rule_row is not None:
            action = str((rule_row.get("result") or {}).get("action") or "screen")
        else:
            action = evaluate_rules(unit, commit, evidences, filter_cfg=config.filter).action
        if action != "screen":
            continue
        sc_hash = screen_input_hash(unit, commit, evidences)
        if (unit.id, phash, sc_hash) in done_keys:
            continue
        todo.append((unit, commit, evidences, sc_hash))
        if limit is not None and len(todo) >= limit:
            break

    def worker(
        item: tuple[ChangeUnit, CommitRecord | None, list[Evidence], str],
    ) -> TaskOutcome[ScreenVerdict]:
        unit, commit, evidences, _sc_hash = item
        res = llm_client.chat_json(
            screen_messages(unit, commit, evidences, system_text=screen_sys),
            validator=ScreenVerdict.model_validate,
        )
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
        item: tuple[ChangeUnit, CommitRecord | None, list[Evidence], str],
        outcome: TaskOutcome[ScreenVerdict],
    ) -> None:
        unit, _c, _e, sc_hash = item
        if outcome.error is not None or outcome.value is None:
            store.upsert_verdict(
                unit_id=unit.id,
                stage="screen",
                model=model,
                prompt_hash=phash,
                input_hash=sc_hash,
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
                input_hash=sc_hash,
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
    *,
    readers: dict[int, BlobReader] | None = None,
) -> dict[int, CodeSlice]:
    """Lazily extract and cache input-fingerprinted trimmed diff + tree-sitter C slices.

    Groups missing units by repository so partial clones prefetch blobs in one batch
    and reuse a single ``BlobReader`` per repository.
    """
    slices: dict[int, CodeSlice] = {}
    repo_filters = resolve_repo_filters(config, store)

    missing_by_repo: dict[int, list[tuple[ChangeUnit, CommitRecord, str]]] = {}
    for unit in units:
        if unit.kind != "commit":
            continue
        rf = repo_filters.get(unit.canonical_repo_id)
        paths = rf[1] if rf else []
        ext = rf[2] if rf else ()
        s_hash = expected_slice_hash(config, unit, paths=paths, ext=ext)
        cached = store.get_code_slice(unit.id, expected_input_hash=s_hash)
        if cached is not None:
            slices[unit.id] = cached
            continue
        commit = store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
        if commit is not None:
            missing_by_repo.setdefault(unit.canonical_repo_id, []).append((unit, commit, s_hash))

    for repo_id, items in missing_by_repo.items():
        rf = repo_filters.get(repo_id)
        if rf is None:
            continue
        repo_path, paths, ext, _refs = rf
        if not repo_path.is_dir():
            continue

        # Batch prefetch missing blobs once per partial-clone repo.
        if is_partial_repo(repo_path) is not None:
            needed_shas: list[str] = []
            for _u, c, _sh in items:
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

        own_reader: BlobReader | None = None
        active_reader = readers.get(repo_id) if readers is not None else None
        try:
            if active_reader is None:
                own_reader = BlobReader(repo_path)
                active_reader = own_reader
            for unit, commit, s_hash in items:
                try:
                    files, blobs = fetch_commit_diff_and_blobs(
                        repo_path,
                        commit.sha,
                        commit.parents,
                        paths=paths,
                        max_file_bytes=config.max_file_bytes,
                        reader=active_reader,
                        load_blobs=True,
                    )
                except GitError:
                    continue
                if ext:
                    files = [f for f in files if f.display_path.endswith(ext)]
                    keep = {f.display_path for f in files}
                    blobs = {k: v for k, v in blobs.items() if k in keep}
                code_slice = build_code_slice(
                    unit.id,
                    files,
                    blobs,
                    max_diff_chars=config.max_diff_chars,
                    max_func_chars=config.max_func_chars,
                    input_hash=s_hash,
                    exclude_paths=config.filter.exclude_paths,
                )
                store.upsert_code_slice(code_slice)
                slices[unit.id] = code_slice
        except GitError:
            continue
        finally:
            if own_reader is not None:
                own_reader.close()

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
    """Materialize AST code slices in batches and run Stage B LLM verification."""
    model = llm_client.config.model
    threshold = min_conf if min_conf is not None else config.min_conf
    screen_sys = build_screen_system(config.prompt, domain=config.domain)
    screen_phash = screen_prompt_hash(screen_sys)
    allowed_layers = config.prompt.resolved_layers()
    allowed_fix_kinds = config.prompt.resolved_fix_kinds()

    units = store.list_units(repo_names=repo_names)

    # Strict eligibility check: drop blocks, fast_track passes, screen requires CURRENT ok hit.
    candidates: list[tuple[ChangeUnit, CommitRecord | None, list[Evidence]]] = []
    for unit in units:
        commit = (
            store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if unit.kind == "commit"
            else None
        )
        evidences = store.get_evidences(unit.id)
        eligible, _rule_res, _screen_res = evaluate_eligibility(
            config,
            store,
            unit,
            commit,
            evidences,
            model=model,
            screen_phash=screen_phash,
            min_conf=threshold,
        )
        if eligible:
            candidates.append((unit, commit, evidences))

    repo_filters = resolve_repo_filters(config, store)
    repo_cfg_by_name = {r.name: r for r in config.repos}
    repo_name_by_id = {int(r["id"]): str(r["name"]) for r in store.list_repos()}

    repo_ctx_cache: dict[int, str] = {}
    verify_sys_cache: dict[int, str] = {}
    prompt_hash_cache: dict[int, str] = {}
    for repo_id in {u.canonical_repo_id for u, _c, _e in candidates}:
        rf = repo_filters.get(repo_id)
        if rf is None:
            repo_ctx_cache[repo_id] = ""
        else:
            repo_path, paths, _ext, refs = rf
            try:
                ctx_ref = resolve_context_ref(repo_path, refs=refs)
                repo_ctx_cache[repo_id] = build_repo_context(repo_path, paths=paths, ref=ctx_ref)
            except GitError:
                repo_ctx_cache[repo_id] = ""
        rcfg = repo_cfg_by_name.get(repo_name_by_id.get(repo_id, ""))
        sys_text = build_verify_system(
            config.prompt,
            repo_ctx=repo_ctx_cache[repo_id],
            domain=config.domain,
            domain_hint=rcfg.domain_hint if rcfg else "",
        )
        verify_sys_cache[repo_id] = sys_text
        prompt_hash_cache[repo_id] = verify_prompt_hash(
            system_text=sys_text,
            layers=allowed_layers,
            fix_kinds=allowed_fix_kinds,
        )

    existing_ok: dict[tuple[int, str, str], dict[str, Any]] = {}
    for _uid, row in store.get_verdicts_map("verify", model=model, status="ok").items():
        # Fetch full key map directly below to include all historical input_hashes.
        _ = row
    with store._lock:
        vrows = store._conn.execute(
            "SELECT unit_id, prompt_hash, input_hash, result_json FROM verdicts "
            "WHERE stage = 'verify' AND model = ? AND status = 'ok'",
            (model,),
        ).fetchall()
    for vr in vrows:
        key = (int(vr["unit_id"]), str(vr["prompt_hash"]), str(vr["input_hash"] or ""))
        existing_ok[key] = json.loads(str(vr["result_json"] or "{}"))

    # Materialize code slices in batches (preserving partial-clone batch prefetch).
    batch_size = (
        max(16, min(_VERIFY_BATCH_SIZE, limit)) if limit is not None else _VERIFY_BATCH_SIZE
    )
    todo: list[
        tuple[ChangeUnit, CommitRecord | None, list[Evidence], CodeSlice | None, str, str, str]
    ] = []
    for start in range(0, len(candidates), batch_size):
        if limit is not None and len(todo) >= limit:
            break
        batch = candidates[start : start + batch_size]
        batch_units = [u for u, _c, _e in batch if u.kind == "commit"]
        slices = materialize_code_slices(config, store, batch_units) if batch_units else {}
        for unit, commit, evidences in batch:
            if limit is not None and len(todo) >= limit:
                break
            phash = prompt_hash_cache[unit.canonical_repo_id]
            code_slice = slices.get(unit.id)
            repo_ctx = repo_ctx_cache[unit.canonical_repo_id]
            v_hash = verify_input_hash(unit, commit, evidences, code_slice, repo_ctx)
            prev_res = existing_ok.get((unit.id, phash, v_hash))
            if prev_res is not None and is_valid_verify_result(
                prev_res, allowed_layers=allowed_layers, allowed_fix_kinds=allowed_fix_kinds
            ):
                continue
            todo.append((unit, commit, evidences, code_slice, repo_ctx, phash, v_hash))

    def _validate_verify(data: dict) -> VerifyVerdict:
        return validate_verify_verdict(
            data, allowed_layers=allowed_layers, allowed_fix_kinds=allowed_fix_kinds
        )

    def worker(
        item: tuple[
            ChangeUnit, CommitRecord | None, list[Evidence], CodeSlice | None, str, str, str
        ],
    ) -> TaskOutcome[VerifyVerdict]:
        unit, commit, evidences, code_slice, repo_ctx, _phash, _vh = item
        sys_text = verify_sys_cache[unit.canonical_repo_id]
        res = llm_client.chat_json(
            verify_messages(unit, commit, evidences, code_slice, repo_ctx, system_text=sys_text),
            validator=_validate_verify,
        )
        if res.error is not None or res.data is None:
            return TaskOutcome(
                error=res.error or "empty response",
                prompt_tokens=res.prompt_tokens,
                completion_tokens=res.completion_tokens,
                cached_tokens=res.cached_tokens,
            )
        try:
            verdict = _validate_verify(res.data)
        except (ValidationError, ValueError) as exc:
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
        item: tuple[
            ChangeUnit, CommitRecord | None, list[Evidence], CodeSlice | None, str, str, str
        ],
        outcome: TaskOutcome[VerifyVerdict],
    ) -> None:
        unit, _c, _e, _s, _ctx, phash, v_hash = item
        if outcome.error is not None or outcome.value is None:
            store.upsert_verdict(
                unit_id=unit.id,
                stage="verify",
                model=model,
                prompt_hash=phash,
                input_hash=v_hash,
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
                input_hash=v_hash,
                status="ok",
                result=outcome.value.model_dump(),
                prompt_tokens=outcome.prompt_tokens,
                completion_tokens=outcome.completion_tokens,
                cached_tokens=outcome.cached_tokens,
            )

    runner = BatchRunner(workers=llm_client.config.workers, label="verify")
    return runner.run(todo, worker, on_result, on_progress=on_progress)
