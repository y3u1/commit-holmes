"""Streaming dataset exporter (slim / standard / full + optional scoped lazy full source)."""

from __future__ import annotations

import contextlib
import csv
import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from commit_holmes.config import HolmesConfig
from commit_holmes.git.plumbing import BlobReader, GitError, fetch_commit_diff_and_blobs
from commit_holmes.pipeline.screen import materialize_code_slices, resolve_repo_filters
from commit_holmes.store.repository import HolmesStore


def _build_record(
    config: HolmesConfig,
    store: HolmesStore,
    unit_id: int,
    *,
    profile: str,
    with_full_source: bool,
    repo_filters: dict[int, tuple[Path, list[str], tuple[str, ...], list[str]]],
    readers: dict[int, BlobReader],
    selected_verdicts: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any] | None:
    dossier = store.get_unit_dossier(unit_id)
    if dossier is None:
        return None
    unit = dossier["unit"]
    commit = dossier["commit"]
    evidences = dossier["evidences"]
    code_slice = dossier["code_slice"]
    review = dossier["review"]

    verdicts: dict[str, Any] = {stage: v["result"] for stage, v in dossier["verdicts"].items()}
    if selected_verdicts:
        for stage, vdict in selected_verdicts.items():
            verdicts[stage] = vdict

    record: dict[str, Any] = {
        "unit_id": unit["id"],
        "kind": unit["kind"],
        "repo": unit["canonical_repo"],
        "sha": unit["canonical_sha"],
        "dedup_key": unit["dedup_key"],
        "is_seed": unit["is_seed"],
        "seed_reason": unit["seed_reason"],
        "duplicates": [
            {"repo": m["repo"], "sha": m["sha"]}
            for m in dossier["members"]
            if not m["is_canonical"]
        ],
        "date": commit["author_date"] if commit else "",
        "subject": commit["subject"] if commit else (evidences[0]["title"] if evidences else ""),
        "evidences": [
            {
                "source": ev["source"],
                "external_id": ev["external_id"],
                "title": ev["title"],
                "labels": ev["labels"],
                "url": ev["url"],
                **({"body": ev["body"]} if profile != "slim" else {}),
            }
            for ev in evidences
        ],
        "verdicts": verdicts,
        "review": review,
    }

    if commit is not None:
        record["author"] = f"{commit['author_name']} <{commit['author_email']}>"
        record["trailers"] = commit["trailers"]
        record["files"] = [
            {"status": f["status"], "path": f["new_path"] or f["old_path"]} for f in commit["files"]
        ]
        if profile != "slim":
            record["message"] = commit["message"]

    if profile in ("standard", "full") and code_slice is not None:
        record["core_diff"] = code_slice["core_diff"]
        record["changed_functions"] = code_slice["changed_functions"]

    if with_full_source and commit is not None:
        repo_id = int(unit["canonical_repo_id"])
        rf = repo_filters.get(repo_id)
        if rf is not None:
            repo_path, paths, ext, _refs = rf
            reader = readers.get(repo_id)
            if repo_path.is_dir() and reader is not None:
                try:
                    _files, blobs = fetch_commit_diff_and_blobs(
                        repo_path,
                        commit["sha"],
                        commit["parents"],
                        paths=paths,
                        max_file_bytes=config.max_file_bytes,
                        reader=reader,
                        load_blobs=True,
                    )
                    if ext:
                        blobs = {k: v for k, v in blobs.items() if k.endswith(ext)}
                    record["full_source"] = {
                        path: {"before": before, "after": after}
                        for path, (before, after) in blobs.items()
                    }
                except GitError:
                    record["full_source"] = {}

    return record


def run_export(
    config: HolmesConfig,
    store: HolmesStore,
    output_path: Path,
    *,
    fmt: str = "jsonl",
    profile: str = "standard",
    with_full_source: bool = False,
    repo_names: Sequence[str] | None = None,
    layers: Sequence[str] | None = None,
    fix_kinds: Sequence[str] | None = None,
    min_conf: int | None = None,
    since: str | None = None,
    seeds_only: bool = False,
    include_rollups: bool = False,
    include_all: bool = False,
) -> int:
    """Stream filtered change units atomically as JSONL or CSV."""
    units = store.list_units(repo_names=repo_names)
    verify_map = store.get_verdicts_map("verify", status="ok")
    screen_map = store.get_verdicts_map("screen", status="ok")
    rule_map = store.get_verdicts_map("rule", status="ok")
    layer_set = set(layers) if layers else None
    kind_set = set(fix_kinds) if fix_kinds else None
    repo_filters = resolve_repo_filters(config, store)

    selected: list[tuple[Any, dict[str, dict[str, Any]]]] = []
    for unit in units:
        if seeds_only and not unit.is_seed:
            continue
        if since and unit.kind == "commit":
            c = store.get_commit(unit.canonical_repo_id, unit.canonical_sha)
            if c and c.author_date and c.author_date < since:
                continue
        v_row = verify_map.get(unit.id)
        s_row = screen_map.get(unit.id)
        r_row = rule_map.get(unit.id)
        v = v_row.get("result") if v_row else None
        if not include_all:
            if not v:
                continue
            if not (
                v.get("is_code_change") and v.get("is_target_related") and v.get("is_vuln_fix")
            ):
                continue
            if layer_set and v.get("layer") not in layer_set:
                continue
            if kind_set and v.get("fix_kind") not in kind_set:
                continue
            if not include_rollups and v.get("is_rollup"):
                continue
        if min_conf is not None:
            s = s_row.get("result") if s_row else None
            if s and int(s.get("confidence", 0)) < min_conf:
                continue
        picked_verdicts: dict[str, dict[str, Any]] = {}
        if r_row and r_row.get("result"):
            picked_verdicts["rule"] = r_row["result"]
        if s_row and s_row.get("result"):
            picked_verdicts["screen"] = s_row["result"]
        if v:
            picked_verdicts["verify"] = v
        selected.append((unit, picked_verdicts))

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_path.with_name(output_path.name + ".tmp")
    written = 0

    try:
        with contextlib.ExitStack() as stack:
            readers: dict[int, BlobReader] = {}
            if with_full_source or profile in ("standard", "full"):
                for repo_id in {u.canonical_repo_id for u, _pv in selected}:
                    rf = repo_filters.get(repo_id)
                    if rf is not None and rf[0].is_dir():
                        try:
                            readers[repo_id] = stack.enter_context(BlobReader(rf[0]))
                        except GitError:
                            continue

            if fmt == "csv":
                fieldnames = [
                    "unit_id",
                    "kind",
                    "repo",
                    "sha",
                    "date",
                    "subject",
                    "is_seed",
                    "layer",
                    "fix_kind",
                    "is_vuln_fix",
                    "sources",
                    "review_verdict",
                ]
                handle = stack.enter_context(tmp.open("w", encoding="utf-8", newline=""))
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                for unit, picked_verdicts in selected:
                    if profile in ("standard", "full"):
                        materialize_code_slices(config, store, [unit], readers=readers)
                    rec = _build_record(
                        config,
                        store,
                        unit.id,
                        profile=profile,
                        with_full_source=with_full_source,
                        repo_filters=repo_filters,
                        readers=readers,
                        selected_verdicts=picked_verdicts,
                    )
                    if rec is None:
                        continue
                    v = rec["verdicts"].get("verify") or {}
                    writer.writerow(
                        {
                            "unit_id": rec["unit_id"],
                            "kind": rec["kind"],
                            "repo": rec["repo"],
                            "sha": rec["sha"],
                            "date": rec["date"],
                            "subject": rec["subject"],
                            "is_seed": rec["is_seed"],
                            "layer": v.get("layer", ""),
                            "fix_kind": v.get("fix_kind", ""),
                            "is_vuln_fix": v.get("is_vuln_fix", ""),
                            "sources": ",".join(sorted({e["source"] for e in rec["evidences"]})),
                            "review_verdict": rec["review"].get("verdict", "unreviewed"),
                        }
                    )
                    written += 1
            else:
                handle = stack.enter_context(tmp.open("w", encoding="utf-8"))
                for unit, picked_verdicts in selected:
                    if profile in ("standard", "full"):
                        materialize_code_slices(config, store, [unit], readers=readers)
                    rec = _build_record(
                        config,
                        store,
                        unit.id,
                        profile=profile,
                        with_full_source=with_full_source,
                        repo_filters=repo_filters,
                        readers=readers,
                        selected_verdicts=picked_verdicts,
                    )
                    if rec is None:
                        continue
                    handle.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    written += 1

        os.replace(tmp, output_path)
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)

    return written
