"""Tests for rule pre-screening, LLM JSON extraction, and BatchRunner circuit breaker."""

from __future__ import annotations

from commit_holmes.analysis.llm_client import parse_json_content
from commit_holmes.analysis.rules import evaluate_rules
from commit_holmes.analysis.runner import BatchRunner, TaskOutcome
from commit_holmes.models import ChangeUnit, CommitRecord, Evidence, FileChange, TrailerInfo


def test_rules_fast_track_screen_drop() -> None:
    u = ChangeUnit(id=1, canonical_repo_id=1, canonical_sha="a" * 40, dedup_key="k1")
    doc_commit = CommitRecord(
        repo_id=1,
        sha="a" * 40,
        subject="docs: update README",
        message="docs: update README",
        files=[FileChange(status="M", old_path="README.md", new_path="README.md")],
    )
    assert evaluate_rules(u, doc_commit, []).action == "drop"

    code_commit = CommitRecord(
        repo_id=1,
        sha="b" * 40,
        subject="accel/drv: adjust timeout value",
        message="accel/drv: adjust timeout value",
        files=[FileChange(status="M", old_path="drv.c", new_path="drv.c")],
    )
    assert evaluate_rules(u, code_commit, []).action == "screen"

    fixes_commit = code_commit.model_copy(update={"trailers": TrailerInfo(fixes=["1234567890ab"])})
    assert evaluate_rules(u, fixes_commit, []).action == "fast_track"

    seed_u = u.model_copy(update={"is_seed": True})
    ev = [Evidence(unit_id=1, source="vulns_git", external_id="CVE-2026-1")]
    assert evaluate_rules(seed_u, doc_commit, ev).action == "fast_track"


def test_parse_json_content_tolerates_fences() -> None:
    data, err = parse_json_content('```json\n{"is_relevant": true, "confidence": 4}\n```')
    assert err is None
    assert data == {"is_relevant": True, "confidence": 4}

    data2, err2 = parse_json_content('Sure! {"ok": true} done.')
    assert err2 is None
    assert data2 == {"ok": True}

    _, err3 = parse_json_content("not json at all")
    assert err3 is not None


def test_runner_circuit_breaker() -> None:
    runner = BatchRunner[int, int](workers=1, label="test")
    seen: list[int] = []

    def worker(x: int) -> TaskOutcome[int]:
        return TaskOutcome(error="AuthenticationError(401): bad key")

    def on_result(x: int, outcome: TaskOutcome[int]) -> None:
        seen.append(x)

    summary = runner.run(list(range(20)), worker, on_result)
    assert summary.aborted is True
    assert summary.failed == 5
    assert len(seen) == 5
