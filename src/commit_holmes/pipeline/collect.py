"""Incremental lightweight Git commit collection & pre-enrichment cross-repo dedup."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from commit_holmes.analysis.dedup import cluster_commits
from commit_holmes.config import HolmesConfig
from commit_holmes.git.plumbing import (
    GitError,
    check_repo,
    compute_blob_sig,
    fetch_commit_metas,
    fetch_patch_ids_batch,
    fetch_raw_files_batch,
    get_head_sha,
    get_remote_url,
    is_kernel_monorepo,
    is_partial_repo,
    list_commits,
)
from commit_holmes.git.trailers import parse_trailers
from commit_holmes.models import CommitRecord
from commit_holmes.store.repository import HolmesStore


@dataclass
class CollectResult:
    repos: list[dict[str, object]] = field(default_factory=list)
    new_commits: int = 0
    dedup_stats: dict[str, int] = field(default_factory=dict)
    errors: int = 0


def run_collect(
    config: HolmesConfig,
    store: HolmesStore,
    *,
    repo_names: Sequence[str] | None = None,
    since: str | None = None,
    limit: int | None = None,
) -> CollectResult:
    """Incrementally index commits (no full blobs) and reconcile cross-repo change units."""
    result = CollectResult()
    wanted = set(repo_names) if repo_names else None

    for rcfg in config.repos:
        if rcfg.skip or (wanted is not None and rcfg.name not in wanted):
            continue
        if not rcfg.remote_url and rcfg.path.is_dir():
            rcfg.remote_url = get_remote_url(rcfg.path)
        repo_id = store.upsert_repo(rcfg)

        problem = check_repo(rcfg.path, allow_partial=rcfg.allow_partial)
        if problem is not None:
            result.repos.append({"repo": rcfg.name, "status": "skipped", "detail": problem})
            result.errors += 1
            continue
        if not rcfg.paths and is_kernel_monorepo(rcfg.path):
            msg = "kernel monorepo requires explicit `paths` in holmes.toml"
            result.repos.append({"repo": rcfg.name, "status": "skipped", "detail": msg})
            result.errors += 1
            continue

        try:
            partial = is_partial_repo(rcfg.path) is not None
            all_shas = list_commits(
                rcfg.path,
                no_merges=rcfg.no_merges,
                all_refs=rcfg.all_refs,
                refs=rcfg.refs,
                paths=rcfg.paths,
                since=since,
                limit=limit,
            )
            known = store.get_known_shas(repo_id)
            new_shas = [s for s in all_shas if s not in known]

            if new_shas:
                metas = fetch_commit_metas(rcfg.path, new_shas)
                raw_files = fetch_raw_files_batch(
                    rcfg.path, new_shas, paths=rcfg.paths, no_lazy_fetch=True
                )
                patch_ids = (
                    {} if partial else fetch_patch_ids_batch(rcfg.path, new_shas, paths=rcfg.paths)
                )
                ext_tuple = tuple(rcfg.ext)
                records: list[CommitRecord] = []
                for meta in metas:
                    files = raw_files.get(meta.sha, [])
                    if ext_tuple:
                        files = [f for f in files if f.display_path.endswith(ext_tuple)]
                    trailers = parse_trailers(meta.message)
                    records.append(
                        CommitRecord(
                            repo_id=repo_id,
                            repo_name=rcfg.name,
                            sha=meta.sha,
                            parents=list(meta.parents),
                            is_merge=len(meta.parents) > 1,
                            author_name=meta.author_name,
                            author_email=meta.author_email,
                            author_date=meta.author_date,
                            subject=meta.subject,
                            message=meta.message,
                            files=files,
                            trailers=trailers,
                            patch_id=patch_ids.get(meta.sha),
                            blob_sig=compute_blob_sig(files),
                            change_id=trailers.change_ids[0] if trailers.change_ids else None,
                        )
                    )
                inserted = store.insert_commits(records)
                result.new_commits += inserted
            else:
                inserted = 0

            store.update_repo_sync(repo_id, get_head_sha(rcfg.path))
            result.repos.append(
                {
                    "repo": rcfg.name,
                    "status": "ok",
                    "seen": len(all_shas),
                    "new": inserted,
                    "partial": partial,
                }
            )
        except GitError as exc:
            result.repos.append({"repo": rcfg.name, "status": "error", "detail": str(exc)})
            result.errors += 1

    # Reconcile cross-repo change units (preserving existing unit IDs!).
    all_commits = store.iter_commits_for_dedup()
    forge_by_repo = {int(r["id"]): str(r["forge"]) for r in store.list_repos()}
    clusters = cluster_commits(all_commits, forge_by_repo=forge_by_repo)
    result.dedup_stats = store.reconcile_change_units(clusters)
    result.dedup_stats["total_commits"] = len(all_commits)
    result.dedup_stats["unique_units"] = len(clusters)
    return result
