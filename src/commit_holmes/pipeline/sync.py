"""Repository synchronization service."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from commit_holmes.config import HolmesConfig
from commit_holmes.git.plumbing import (
    GitError,
    check_repo,
    clone_repo,
    sync_repo,
    verify_repo_identity,
)
from commit_holmes.sources.vulns import sync_vulns_repo
from commit_holmes.store.repository import HolmesStore


@dataclass
class SyncResult:
    repos: list[dict[str, str]] = field(default_factory=list)
    vulns_status: str = "skipped"
    errors: int = 0


def run_sync(
    config: HolmesConfig,
    store: HolmesStore,
    *,
    repo_names: Sequence[str] | None = None,
    sync_vulns: bool = True,
) -> SyncResult:
    """Incrementally fetch configured Git repos (auto-cloning missing ones) and ``vulns.git``."""
    result = SyncResult()
    wanted = set(repo_names) if repo_names else None

    for rcfg in config.repos:
        if rcfg.skip or (wanted is not None and rcfg.name not in wanted):
            continue
        repo_id = store.upsert_repo(rcfg)
        if not rcfg.path.exists():
            if rcfg.remote_url and rcfg.auto_clone:
                try:
                    head_sha = clone_repo(
                        rcfg.remote_url,
                        rcfg.path,
                        allow_partial=rcfg.allow_partial,
                        refs=rcfg.refs,
                        all_refs=rcfg.all_refs,
                    )
                    store.update_repo_sync(repo_id, head_sha)
                    result.repos.append(
                        {"repo": rcfg.name, "status": "cloned", "detail": head_sha[:10]}
                    )
                except GitError as exc:
                    result.repos.append({"repo": rcfg.name, "status": "error", "detail": str(exc)})
                    result.errors += 1
                continue
        problem = check_repo(rcfg.path, allow_partial=rcfg.allow_partial)
        if problem is not None:
            result.repos.append({"repo": rcfg.name, "status": "error", "detail": problem})
            result.errors += 1
            continue
        if rcfg.remote_url:
            id_err = verify_repo_identity(rcfg.path, rcfg.remote_url)
            if id_err is not None:
                result.repos.append({"repo": rcfg.name, "status": "error", "detail": id_err})
                result.errors += 1
                continue
        try:
            old_head, new_head = sync_repo(rcfg.path, refs=rcfg.refs, all_refs=rcfg.all_refs)
            store.update_repo_sync(repo_id, new_head)
            status = "updated" if old_head != new_head else "up_to_date"
            detail = (
                f"{old_head[:10]} -> {new_head[:10]}" if old_head != new_head else new_head[:10]
            )
            result.repos.append({"repo": rcfg.name, "status": status, "detail": detail})
        except GitError as exc:
            result.repos.append({"repo": rcfg.name, "status": "error", "detail": str(exc)})
            result.errors += 1

    if sync_vulns and config.vulns.enabled:
        try:
            result.vulns_status = sync_vulns_repo(config.vulns)
        except Exception as exc:
            result.vulns_status = f"error: {exc}"
            result.errors += 1

    return result
