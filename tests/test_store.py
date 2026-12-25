"""Tests for SQLite store and incremental dedup ID preservation."""

from __future__ import annotations

from pathlib import Path

from commit_holmes.analysis.dedup import cluster_commits
from commit_holmes.config import RepoConfig
from commit_holmes.models import CommitRecord, Evidence, FileChange, ReviewRecord
from commit_holmes.store import HolmesStore


def test_store_preserves_unit_id_across_reconcile(tmp_path: Path) -> None:
    db = tmp_path / "holmes.db"
    with HolmesStore(db) as store:
        r1 = store.upsert_repo(RepoConfig(name="r1", path=tmp_path / "r1", forge="github"))
        r2 = store.upsert_repo(RepoConfig(name="r2", path=tmp_path / "r2", forge="kernel"))

        c1 = CommitRecord(
            repo_id=r1,
            repo_name="r1",
            sha="1" * 40,
            author_date="2026-10-01T00:00:00Z",
            subject="fix null pointer dereference in submit",
            message="fix null pointer dereference in submit",
            files=[FileChange(status="M", old_path="sub.c", new_path="sub.c")],
            patch_id="f" * 40,
        )
        store.insert_commits([c1])
        clusters1 = cluster_commits(store.iter_commits_for_dedup(), forge_by_repo={r1: "github"})
        store.reconcile_change_units(clusters1)

        units = store.list_units()
        assert len(units) == 1
        uid = units[0].id
        store.upsert_evidences(
            [Evidence(unit_id=uid, source="github_pr", external_id="PR#1", title="Fix")]
        )
        store.upsert_review(ReviewRecord(unit_id=uid, verdict="valid", tags=["uaf"]))

        # Add a duplicate commit from another repo and reconcile again.
        c2 = CommitRecord(
            repo_id=r2,
            repo_name="r2",
            sha="2" * 40,
            author_date="2026-10-02T00:00:00Z",
            subject="fix null pointer dereference in submit",
            message="fix null pointer dereference in submit",
            files=[FileChange(status="M", old_path="sub.c", new_path="sub.c")],
            patch_id="f" * 40,
        )
        store.insert_commits([c2])
        clusters2 = cluster_commits(
            store.iter_commits_for_dedup(), forge_by_repo={r1: "github", r2: "kernel"}
        )
        store.reconcile_change_units(clusters2)

        units_after = store.list_units()
        assert len(units_after) == 1
        assert units_after[0].id == uid
        assert units_after[0].duplicate_count == 1
        assert len(store.get_evidences(uid)) == 1
        assert store.get_review(uid).verdict == "valid"

        summary = store.get_status_summary()
        assert summary["totals"]["commits"] == 2
        assert summary["totals"]["units"] == 1
        assert summary["totals"]["dedup_dropped"] == 1
