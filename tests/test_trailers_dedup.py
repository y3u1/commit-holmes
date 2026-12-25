"""Tests for trailer parsing and cross-repository deduplication."""

from __future__ import annotations

from commit_holmes.analysis.dedup import cluster_commits, normalize_subject
from commit_holmes.git.trailers import parse_trailers
from commit_holmes.models import CommitRecord, FileChange


def test_parse_trailers() -> None:
    msg = """fix: prevent UAF in queue teardown (#42)

Fixes: deadbeef1234 ("add queue teardown")
Bug: b/123456
CVE-2026-12345
Change-Id: I0123456789abcdef0123456789abcdef01234567
Link: https://lore.kernel.org/dri-devel/abc123@example.com/
Cc: stable@vger.kernel.org
(cherry picked from commit 1122334455667788)
"""
    tr = parse_trailers(msg)
    assert tr.fixes == ["deadbeef1234"]
    assert tr.cve_ids == ["CVE-2026-12345"]
    assert tr.change_ids == ["I0123456789abcdef0123456789abcdef01234567"]
    assert tr.lore_links == ["https://lore.kernel.org/dri-devel/abc123@example.com/"]
    assert tr.bugs == ["b/123456"]
    assert tr.cc_stable is True
    assert tr.pr_numbers == [42]
    assert tr.cherry_pick_of == "1122334455667788"


def test_normalize_subject() -> None:
    assert (
        normalize_subject("[PATCH v2] accel/amdxdna: Fix race (#99)") == "accel/amdxdna: fix race"
    )


def test_cross_repo_dedup_prefers_github_canonical() -> None:
    f = FileChange(status="M", old_path="drv.c", new_path="drv.c")
    c_kernel = CommitRecord(
        repo_id=1,
        repo_name="linux-stable",
        sha="a" * 40,
        author_date="2026-10-01T00:00:00Z",
        subject="accel/amdxdna: fix UAF in context close",
        message="accel/amdxdna: fix UAF in context close\n(cherry picked from commit bbbb1111)",
        files=[f],
        trailers=parse_trailers("(cherry picked from commit bbbb1111)"),
        patch_id="p" * 40,
    )
    c_gh = CommitRecord(
        repo_id=2,
        repo_name="xdna-driver",
        sha="b" * 40,
        author_date="2026-09-20T00:00:00Z",
        subject="accel/amdxdna: fix UAF in context close (#12)",
        message="accel/amdxdna: fix UAF in context close (#12)",
        files=[f],
        trailers=parse_trailers("accel/amdxdna: fix UAF in context close (#12)"),
        patch_id="p" * 40,
    )
    clusters = cluster_commits([c_kernel, c_gh], forge_by_repo={1: "kernel", 2: "github"})
    assert len(clusters) == 1
    assert clusters[0].canonical.repo_id == 2
    assert len(clusters[0].members) == 2
