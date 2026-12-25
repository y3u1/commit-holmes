"""Git plumbing helpers for CommitHolmes."""

from __future__ import annotations

from commit_holmes.git.context import build_repo_context
from commit_holmes.git.plumbing import (
    Blob,
    BlobReader,
    CommitMeta,
    GitError,
    GitParseError,
    check_repo,
    compute_blob_sig,
    fetch_commit_diff_and_blobs,
    fetch_commit_metas,
    fetch_patch_ids_batch,
    fetch_raw_files_batch,
    get_head_sha,
    get_remote_url,
    git,
    is_kernel_monorepo,
    is_partial_repo,
    list_commits,
    prefetch_blobs,
    resolve_context_ref,
    resolve_target_refs,
    sanitize_remote_url,
    snapshot_refs_state,
    sync_repo,
)
from commit_holmes.git.trailers import parse_trailers

__all__ = [
    "Blob",
    "BlobReader",
    "CommitMeta",
    "GitError",
    "GitParseError",
    "build_repo_context",
    "check_repo",
    "compute_blob_sig",
    "fetch_commit_diff_and_blobs",
    "fetch_commit_metas",
    "fetch_patch_ids_batch",
    "fetch_raw_files_batch",
    "get_head_sha",
    "get_remote_url",
    "git",
    "is_kernel_monorepo",
    "is_partial_repo",
    "list_commits",
    "parse_trailers",
    "prefetch_blobs",
    "resolve_context_ref",
    "resolve_target_refs",
    "sanitize_remote_url",
    "snapshot_refs_state",
    "sync_repo",
]
