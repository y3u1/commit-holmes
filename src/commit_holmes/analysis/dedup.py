"""Cross-repository commit deduplication using Union-Find clustering."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from commit_holmes.models import CommitRecord

_PATCH_TAG_RE = re.compile(r"^(?:\[[^\]]*\]\s*)+")
_PR_SUFFIX_RE = re.compile(r"\s*\(#\d+\)\s*$")
_CODE_EXTS = frozenset(
    {
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".hh",
        ".hxx",
        ".rs",
        ".py",
        ".go",
        ".S",
        ".s",
        ".asm",
    }
)


def normalize_subject(message: str) -> str:
    """Normalize the first non-empty line for fuzzy cross-branch matching."""
    first = next((ln.strip() for ln in (message or "").splitlines() if ln.strip()), "")
    if not first:
        return ""
    cleaned = _PATCH_TAG_RE.sub("", first)
    cleaned = _PR_SUFFIX_RE.sub("", cleaned)
    return " ".join(cleaned.lower().split())


def _file_basenames(commit: CommitRecord) -> list[str]:
    names: set[str] = set()
    for f in commit.files:
        path = f.display_path
        if path:
            names.add(Path(path).name)
    return sorted(names)


def _touches_code(commit: CommitRecord) -> bool:
    return any(Path(f.display_path).suffix in _CODE_EXTS for f in commit.files if f.display_path)


def dedup_keys(commit: CommitRecord) -> list[str]:
    """Generate clustering keys for a commit (ordered from strongest to weakest)."""
    keys: list[str] = []
    if commit.patch_id:
        keys.append(f"patch:{commit.patch_id}")
    if commit.change_id:
        keys.append(f"change_id:{commit.change_id}")
    if commit.blob_sig and _touches_code(commit):
        keys.append(f"blob:{commit.blob_sig}")
    subj = normalize_subject(commit.message or commit.subject)
    basenames = _file_basenames(commit)
    if len(subj) >= 12 and basenames:
        keys.append(f"subject:{subj}|{','.join(basenames)}")
    return keys


@dataclass(frozen=True)
class DedupCluster:
    """One deduplicated cluster of commits with a canonical representative."""

    dedup_key: str
    canonical: CommitRecord
    members: tuple[CommitRecord, ...]


def _rep_score(commit: CommitRecord, forge_by_repo: dict[int, str], index: int) -> tuple:
    is_github = forge_by_repo.get(commit.repo_id, "") == "github"
    return (
        not commit.is_merge,
        commit.trailers.cherry_pick_of is None,
        not commit.trailers.is_rollup,
        is_github,
        commit.author_date,
        -index,
    )


def cluster_commits(
    commits: Sequence[CommitRecord],
    *,
    forge_by_repo: dict[int, str] | None = None,
) -> list[DedupCluster]:
    """Cluster commits across all repositories and pick a canonical representative."""
    items = list(commits)
    n = len(items)
    if n == 0:
        return []
    forges = forge_by_repo or {}

    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    key_owner: dict[str, int] = {}
    commit_keys: list[list[str]] = []
    for idx, commit in enumerate(items):
        keys = dedup_keys(commit)
        commit_keys.append(keys)
        for key in keys:
            owner = key_owner.get(key)
            if owner is None:
                key_owner[key] = idx
            else:
                union(owner, idx)

    groups: dict[int, list[int]] = {}
    for idx in range(n):
        groups.setdefault(find(idx), []).append(idx)

    clusters: list[DedupCluster] = []
    for member_indices in groups.values():
        rep_idx = max(member_indices, key=lambda i: _rep_score(items[i], forges, i))
        rep = items[rep_idx]
        keys = commit_keys[rep_idx]
        canonical_key = keys[0] if keys else f"commit:{rep.repo_id}:{rep.sha}"
        ordered_members = tuple(items[i] for i in member_indices)
        clusters.append(
            DedupCluster(
                dedup_key=canonical_key,
                canonical=rep,
                members=ordered_members,
            )
        )
    clusters.sort(key=lambda c: (c.canonical.author_date, c.canonical.sha), reverse=True)
    return clusters
