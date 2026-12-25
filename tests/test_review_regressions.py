"""Regression tests for all 16 Python audit findings plus incremental & pagination checks."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
from typer.testing import CliRunner

from commit_holmes.analysis.ast_slice import slice_changed_functions
from commit_holmes.analysis.dedup import cluster_commits
from commit_holmes.analysis.llm_client import LLMClient, LLMConfig
from commit_holmes.cli.app import app
from commit_holmes.config import HolmesConfig, RepoConfig, VulnsConfig
from commit_holmes.git.plumbing import (
    fetch_raw_files_batch,
    get_remote_url,
    sanitize_remote_url,
)
from commit_holmes.git.trailers import parse_trailers
from commit_holmes.models import (
    CodeSlice,
    CommitRecord,
    Evidence,
    FileChange,
    ReviewRecord,
    ScreenVerdict,
)
from commit_holmes.pipeline.collect import run_collect
from commit_holmes.pipeline.enrich import run_enrich
from commit_holmes.pipeline.export import run_export
from commit_holmes.pipeline.screen import materialize_code_slices, run_rules, run_screen, run_verify
from commit_holmes.pipeline.sync import run_sync
from commit_holmes.sources.base import EnrichContext
from commit_holmes.sources.github import GitHubEnricher
from commit_holmes.store import HolmesStore

cli_runner = CliRunner()


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def _init_basic_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.name", "Tester")
    _git(path, "config", "user.email", "t@example.com")


def test_p0_1_sync_then_collect_sees_upstream_commit(tmp_path: Path) -> None:
    origin = tmp_path / "origin.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(origin))

    work = tmp_path / "work"
    _init_basic_repo(work)
    (work / "drv.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    _git(work, "add", "drv.c")
    _git(work, "commit", "-m", "init: drv.c")
    _git(work, "remote", "add", "origin", str(origin))
    _git(work, "push", "-u", "origin", "main")

    clone = tmp_path / "clone"
    _git(tmp_path, "clone", str(origin), str(clone))

    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=False),
        repos=[RepoConfig(name="demo", path=clone, forge="other")],
    )
    with HolmesStore(cfg.db_path) as store:
        c1 = run_collect(cfg, store)
        assert c1.new_commits == 1

        # Push a new commit to upstream without moving clone's local HEAD.
        (work / "drv.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
        _git(work, "add", "drv.c")
        _git(work, "commit", "-m", "fix: return 1")
        _git(work, "push", "origin", "main")

        sres = run_sync(cfg, store, sync_vulns=False)
        assert sres.errors == 0
        assert sres.repos[0]["status"] == "updated"

        c2 = run_collect(cfg, store)
        assert c2.new_commits == 1
        assert store.count_commits_and_units() == (2, 2)


def test_p0_2_bridge_commit_merges_units_without_empty_unit(tmp_path: Path) -> None:
    with HolmesStore(tmp_path / "holmes.db") as store:
        r1 = store.upsert_repo(RepoConfig(name="r1", path=tmp_path / "r1", forge="kernel"))
        r2 = store.upsert_repo(RepoConfig(name="r2", path=tmp_path / "r2", forge="github"))
        r3 = store.upsert_repo(RepoConfig(name="r3", path=tmp_path / "r3", forge="other"))
        f = [FileChange(status="M", old_path="drv.c", new_path="drv.c")]

        a = CommitRecord(
            repo_id=r1,
            repo_name="r1",
            sha="a" * 40,
            author_date="2026-01-01T00:00:00Z",
            subject="fix A",
            message="fix A",
            files=f,
            patch_id="p" * 40,
        )
        b = CommitRecord(
            repo_id=r2,
            repo_name="r2",
            sha="b" * 40,
            author_date="2026-01-02T00:00:00Z",
            subject="fix B",
            message="fix B",
            files=f,
            change_id="I" + "1" * 40,
        )
        store.insert_commits([a, b])
        store.reconcile_change_units(
            cluster_commits([a, b], forge_by_repo={r1: "kernel", r2: "github"})
        )
        units_before = store.list_units()
        assert len(units_before) == 2
        u1, u2 = units_before[0].id, units_before[1].id
        store.upsert_evidences(
            [Evidence(unit_id=u1, source="trailers", external_id="e1", title="E1")]
        )
        store.upsert_evidences(
            [Evidence(unit_id=u2, source="github_pr", external_id="e2", title="E2")]
        )
        store.upsert_review(ReviewRecord(unit_id=u1, verdict="valid", tags=["t1"], note="note A"))
        store.upsert_review(
            ReviewRecord(unit_id=u2, verdict="false_positive", tags=["t2"], note="note B")
        )

        # Bridge commit C matches A by patch_id and B by change_id.
        c = CommitRecord(
            repo_id=r3,
            repo_name="r3",
            sha="c" * 40,
            author_date="2026-01-03T00:00:00Z",
            subject="fix C bridge",
            message="fix C bridge",
            files=f,
            patch_id="p" * 40,
            change_id="I" + "1" * 40,
        )
        store.insert_commits([c])
        affected = store.get_affected_commits_for_dedup([c])
        stats = store.reconcile_change_units(
            cluster_commits(affected, forge_by_repo={r1: "kernel", r2: "github", r3: "other"})
        )
        assert stats["merged_units"] == 1
        units_after = store.list_units()
        assert len(units_after) == 1
        survivor = units_after[0]
        assert survivor.duplicate_count == 2
        assert len(store.get_unit_member_commits(survivor.id)) == 3
        assert {e.external_id for e in store.get_evidences(survivor.id)} == {"e1", "e2"}
        rev = store.get_review(survivor.id)
        assert rev.verdict == "unsure"
        assert set(rev.tags) == {"t1", "t2"}
        assert "merge conflict" in rev.note


def test_p0_3_cache_invalidation_on_canonical_change_and_new_evidence(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_basic_repo(repo)
    (repo / "drv.c").write_text("int f(void) { return 1; }\n", encoding="utf-8")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-m", "commit one")
    sha1 = _git(repo, "rev-parse", "HEAD")

    (repo / "drv.c").write_text("int f(void) { return 2; }\n", encoding="utf-8")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-m", "commit two")
    sha2 = _git(repo, "rev-parse", "HEAD")

    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=False),
        repos=[RepoConfig(name="repo", path=repo, forge="github")],
    )
    with HolmesStore(cfg.db_path) as store:
        rid = store.upsert_repo(cfg.repos[0])
        c1 = CommitRecord(
            repo_id=rid,
            repo_name="repo",
            sha=sha1,
            parents=[],
            author_date="2026-01-01T00:00:00Z",
            subject="commit one",
            message="commit one",
            files=[FileChange(status="A", new_path="drv.c")],
        )
        c2 = CommitRecord(
            repo_id=rid,
            repo_name="repo",
            sha=sha2,
            parents=[sha1],
            author_date="2026-01-02T00:00:00Z",
            subject="commit two",
            message="commit two",
            files=[FileChange(status="M", old_path="drv.c", new_path="drv.c")],
        )
        store.insert_commits([c1, c2])
        store.reconcile_change_units(cluster_commits([c1]))
        unit = store.list_units()[0]

        s1 = materialize_code_slices(cfg, store, [unit])[unit.id]
        assert "return 1" in s1.core_diff

        # Simulate canonical SHA switching to sha2 on the same unit_id.
        store._conn.execute(
            "UPDATE change_units SET canonical_sha = ? WHERE id = ?", (sha2, unit.id)
        )
        store._conn.commit()
        unit_updated = store.get_unit(unit.id)
        assert unit_updated is not None
        s2 = materialize_code_slices(cfg, store, [unit_updated])[unit.id]
        assert "return 2" in s2.core_diff

        # Verify Stage A re-runs when new evidence is added.
        run_rules(cfg, store)
        calls = {"n": 0}

        class FakeLLM:
            config = LLMConfig(api_key="k", base_url="http://x", model="m1", workers=1)

            def chat_json(self, messages, *, validator=None):
                calls["n"] += 1
                data = {
                    "is_relevant": True,
                    "confidence": 4,
                    "root_cause": "rc",
                    "symptom": "sym",
                    "security_impact": "imp",
                    "reason": "ok",
                }
                if validator:
                    validator(data)
                return SimpleNamespace(
                    data=data, error=None, prompt_tokens=1, completion_tokens=1, cached_tokens=0
                )

        fake = FakeLLM()
        run_screen(cfg, store, fake)  # type: ignore[arg-type]
        assert calls["n"] == 1
        # Repeat with same evidence -> cache hit, no new LLM call.
        run_screen(cfg, store, fake)  # type: ignore[arg-type]
        assert calls["n"] == 1
        # Add new evidence -> Stage A MUST re-run.
        store.upsert_evidences(
            [Evidence(unit_id=unit.id, source="github_pr", external_id="PR#9", title="Fixes crash")]
        )
        run_screen(cfg, store, fake)  # type: ignore[arg-type]
        assert calls["n"] == 2


def test_p0_4_later_published_cve_is_discovered(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_basic_repo(repo)
    (repo / "drv.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-m", "fix: race condition")
    sha = _git(repo, "rev-parse", "HEAD")

    vulns = tmp_path / "vulns"
    _init_basic_repo(vulns)
    (vulns / "cve" / "published" / "2026").mkdir(parents=True)
    (vulns / "cve" / "published" / "2026" / "CVE-2026-0001.json").write_text(
        json.dumps({"cveMetadata": {"cveId": "CVE-2026-0001"}, "containers": {"cna": {}}}),
        encoding="utf-8",
    )
    _git(vulns, "add", ".")
    _git(vulns, "commit", "-m", "init vulns")

    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=True, path=vulns),
        repos=[RepoConfig(name="repo", path=repo, forge="kernel")],
    )
    with HolmesStore(cfg.db_path) as store:
        run_collect(cfg, store)
        st1 = run_enrich(cfg, store, sources=("vulns",))[0]
        assert st1.seeds_marked == 0

        # Upstream vulns.git later publishes CVE referencing our already-enriched SHA.
        (vulns / "cve" / "published" / "2026" / "CVE-2026-7777.json").write_text(
            json.dumps(
                {
                    "cveMetadata": {"cveId": "CVE-2026-7777"},
                    "containers": {
                        "cna": {
                            "title": "Late CVE",
                            "affected": [{"versions": [{"versionType": "git", "lessThan": sha}]}],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        _git(vulns, "add", ".")
        _git(vulns, "commit", "-m", "publish CVE-2026-7777")

        st2 = run_enrich(cfg, store, sources=("vulns",))[0]
        assert st2.seeds_marked == 1
        unit = store.list_units()[0]
        assert unit.is_seed is True
        assert any(e.external_id == "CVE-2026-7777" for e in store.get_evidences(unit.id))


def test_p0_5_export_with_full_source_respects_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_basic_repo(repo)
    (repo / "driver").mkdir()
    (repo / "other").mkdir()
    (repo / "driver" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")
    (repo / "other" / "b.c").write_text("int b(void) { return 2; }\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: touch both dirs")

    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=False),
        repos=[RepoConfig(name="repo", path=repo, paths=["driver"], forge="other")],
    )
    out = tmp_path / "out.jsonl"
    with HolmesStore(cfg.db_path) as store:
        run_collect(cfg, store)
        run_export(cfg, store, out, include_all=True, with_full_source=True, profile="full")

    row = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
    assert [f["path"] for f in row["files"]] == ["driver/a.c"]
    assert list(row["full_source"].keys()) == ["driver/a.c"]


def test_p1_1_verify_limit_advances_past_completed(tmp_path: Path) -> None:
    cfg = HolmesConfig(db_path=tmp_path / "holmes.db", vulns=VulnsConfig(enabled=False))
    with HolmesStore(cfg.db_path) as store:
        rid = store.upsert_repo(RepoConfig(name="r", path=tmp_path / "r", forge="other"))
        commits = [
            CommitRecord(
                repo_id=rid,
                repo_name="r",
                sha=f"{i}" * 40,
                author_date=f"2026-01-0{i}T00:00:00Z",
                subject=f"fix {i}",
                message=f"fix {i}\n\nFixes: deadbeef1234",
                files=[FileChange(status="M", old_path="drv.c", new_path="drv.c")],
                trailers=parse_trailers("Fixes: deadbeef1234"),
            )
            for i in (1, 2, 3)
        ]
        store.insert_commits(commits)
        store.reconcile_change_units(cluster_commits(commits))
        run_rules(cfg, store)

        class FakeVerifyLLM:
            config = LLMConfig(api_key="k", base_url="http://x", model="m1", workers=1)

            def chat_json(self, messages, *, validator=None):
                data = {
                    "is_code_change": True,
                    "is_target_related": True,
                    "is_vuln_fix": True,
                    "fix_kind": "vuln_fix",
                    "is_rollup": False,
                    "layer": "kernel_driver",
                    "core_files": ["drv.c"],
                    "reason": "ok",
                }
                if validator:
                    validator(data)
                return SimpleNamespace(
                    data=data, error=None, prompt_tokens=1, completion_tokens=1, cached_tokens=0
                )

        fake = FakeVerifyLLM()
        s1 = run_verify(cfg, store, fake, limit=1)  # type: ignore[arg-type]
        s2 = run_verify(cfg, store, fake, limit=1)  # type: ignore[arg-type]
        s3 = run_verify(cfg, store, fake, limit=1)  # type: ignore[arg-type]
        assert (s1.ok, s2.ok, s3.ok) == (1, 1, 1)
        assert len(store.get_verdicts_map("verify", model="m1", status="ok")) == 3


def test_p1_2_and_3_ast_pure_add_and_pure_delete_inside_function() -> None:
    before = "int f(int x) {\n    int y = x + 1;\n    return y;\n}\n"
    after_add = "int f(int x) {\n    int y = x + 1;\n    if (y < 0) return 0;\n    return y;\n}\n"
    diff_add = (
        "diff --git a/drv.c b/drv.c\n"
        "--- a/drv.c\n+++ b/drv.c\n"
        "@@ -1,4 +1,5 @@\n"
        " int f(int x) {\n"
        "     int y = x + 1;\n"
        "+    if (y < 0) return 0;\n"
        "     return y;\n"
        " }\n"
    )
    res_add = slice_changed_functions("drv.c", diff_add, before, after_add)
    assert len(res_add) == 1
    assert res_add[0].change_type == "modified"
    assert res_add[0].before_code is not None
    assert res_add[0].after_code is not None

    diff_del = (
        "diff --git a/drv.c b/drv.c\n"
        "--- a/drv.c\n+++ b/drv.c\n"
        "@@ -1,5 +1,4 @@\n"
        " int f(int x) {\n"
        "     int y = x + 1;\n"
        "-    if (y < 0) return 0;\n"
        "     return y;\n"
        " }\n"
    )
    res_del = slice_changed_functions("drv.c", diff_del, after_add, before)
    assert len(res_del) == 1
    assert res_del[0].change_type == "modified"
    assert res_del[0].before_code is not None
    assert res_del[0].after_code is not None


def test_p1_4_merge_commit_files_not_empty(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_basic_repo(repo)
    (repo / "drv.c").write_text("int a = 0;\n", encoding="utf-8")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-m", "base")

    _git(repo, "checkout", "-b", "feat")
    (repo / "drv.c").write_text("int a = 1;\n", encoding="utf-8")
    _git(repo, "add", "drv.c")
    _git(repo, "commit", "-m", "feat change")

    _git(repo, "checkout", "main")
    (repo / "other.txt").write_text("hi\n", encoding="utf-8")
    _git(repo, "add", "other.txt")
    _git(repo, "commit", "-m", "main change")

    _git(repo, "merge", "--no-ff", "feat", "-m", "Merge branch 'feat'")
    merge_sha = _git(repo, "rev-parse", "HEAD")

    raw_map = fetch_raw_files_batch(repo, [merge_sha])
    assert any(f.display_path == "drv.c" for f in raw_map[merge_sha])


def test_p1_5_llm_client_does_not_cache_invalid_schema(tmp_path: Path) -> None:
    cache_dir = tmp_path / "cache"
    cfg = LLMConfig(api_key="k", base_url="http://x", model="m", cache_dir=cache_dir)
    client = LLMClient(cfg)
    calls = {"n": 0}

    def fake_request(messages):
        calls["n"] += 1
        if calls["n"] == 1:
            return '{"is_relevant": true}', 1, 1, 0  # missing required fields
        return (
            '{"is_relevant": true, "confidence": 5, "root_cause": "", '
            '"symptom": "", "security_impact": "", "reason": "ok"}',
            1,
            1,
            0,
        )

    client._request_with_usage = fake_request  # type: ignore[method-assign]
    r1 = client.chat_json(
        [{"role": "user", "content": "hi"}], validator=ScreenVerdict.model_validate
    )
    assert r1.data is None and r1.error is not None
    r2 = client.chat_json(
        [{"role": "user", "content": "hi"}], validator=ScreenVerdict.model_validate
    )
    assert r2.data is not None and r2.data["confidence"] == 5
    assert calls["n"] == 2
    client.close()


def test_p1_6_and_7_github_partial_error_and_repo_filter(tmp_path: Path) -> None:
    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=False),
        repos=[
            RepoConfig(
                name="a",
                path=tmp_path / "a",
                remote_url="https://github.com/acme/a.git",
                forge="github",
                ingest_releases=True,
            ),
            RepoConfig(
                name="b",
                path=tmp_path / "b",
                remote_url="https://github.com/acme/b.git",
                forge="github",
                ingest_releases=True,
            ),
        ],
    )
    with HolmesStore(cfg.db_path) as store:
        ra = store.upsert_repo(cfg.repos[0])
        store.upsert_repo(cfg.repos[1])
        c = CommitRecord(
            repo_id=ra,
            repo_name="a",
            sha="a" * 40,
            author_date="2026-01-01T00:00:00Z",
            subject="fix",
            message="fix",
            files=[FileChange(status="M", old_path="d.c", new_path="d.c")],
        )
        store.insert_commits([c])
        store.reconcile_change_units(cluster_commits([c], forge_by_repo={ra: "github"}))
        units = store.list_units()

        seen_paths: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_paths.append(request.url.path)
            if request.url.path == "/graphql":
                return httpx.Response(
                    200,
                    json={
                        "data": {"repository": {"c0": None}},
                        "errors": [{"message": "timeout", "path": ["repository", "c0"]}],
                    },
                )
            return httpx.Response(200, json=[])

        client = httpx.Client(transport=httpx.MockTransport(handler))
        ctx = EnrichContext(
            store=store,
            config=cfg,
            http_client=client,
            github_token="tok",
            github_token_source="env",
            repo_names=frozenset({"a"}),
        )
        stats = GitHubEnricher().run(ctx, units)
        client.close()

        # Temporary GraphQL error must NOT mark unit as enriched/not_found.
        assert stats.errors == 1
        assert len(store.units_needing_enrichment("github")) == 1
        # Only repo "a" releases should be queried, never "b".
        assert "/repos/acme/a/releases" in seen_paths
        assert "/repos/acme/b/releases" not in seen_paths


def test_p1_8_cli_run_returns_nonzero_when_repo_missing(tmp_path: Path) -> None:
    cfg = tmp_path / "holmes.toml"
    cfg.write_text(
        f'db_path = "{(tmp_path / "h.db").as_posix()}"\n'
        "[vulns]\nenabled = false\n"
        '[[repos]]\nname = "missing"\npath = "/nonexistent/repo/path"\n',
        encoding="utf-8",
    )
    res = cli_runner.invoke(app, ["run", "-c", str(cfg), "--no-sync", "--no-enrich", "--no-llm"])
    assert res.exit_code != 0


def test_p1_9_export_keeps_selected_ok_verdict_after_newer_error(tmp_path: Path) -> None:
    cfg = HolmesConfig(db_path=tmp_path / "holmes.db", vulns=VulnsConfig(enabled=False))
    out = tmp_path / "out.jsonl"
    with HolmesStore(cfg.db_path) as store:
        rid = store.upsert_repo(RepoConfig(name="r", path=tmp_path / "r", forge="other"))
        c = CommitRecord(
            repo_id=rid,
            repo_name="r",
            sha="e" * 40,
            author_date="2026-01-01T00:00:00Z",
            subject="fix",
            message="fix",
            files=[FileChange(status="M", old_path="d.c", new_path="d.c")],
        )
        store.insert_commits([c])
        store.reconcile_change_units(cluster_commits([c]))
        uid = store.list_units()[0].id
        store.mark_seed(uid, "test:p1_9")
        store.upsert_verdict(
            unit_id=uid,
            stage="verify",
            model="m1",
            prompt_hash="p1",
            input_hash="i1",
            status="ok",
            result={
                "is_code_change": True,
                "is_target_related": True,
                "is_vuln_fix": True,
                "fix_kind": "vuln_fix",
                "is_rollup": False,
                "layer": "kernel_driver",
                "core_files": ["d.c"],
                "reason": "good",
            },
        )
        # Newer model fails with error status.
        store.upsert_verdict(
            unit_id=uid,
            stage="verify",
            model="m2",
            prompt_hash="p1",
            input_hash="i1",
            status="error",
            error="timeout",
        )
        count = run_export(cfg, store, out, profile="slim")
        assert count == 1
        rec = json.loads(out.read_text(encoding="utf-8").splitlines()[0])
        assert rec["verdicts"]["verify"]["fix_kind"] == "vuln_fix"


def test_p1_10_sanitize_remote_url_strips_credentials(tmp_path: Path) -> None:
    assert (
        sanitize_remote_url("https://alice:ghp_secret@github.com/acme/repo.git")
        == "https://github.com/acme/repo.git"
    )
    assert sanitize_remote_url("git@github.com:acme/repo.git") == "git@github.com:acme/repo.git"
    assert (
        sanitize_remote_url("ssh://user:pass@host:2222/repo.git") == "ssh://user@host:2222/repo.git"
    )

    repo = tmp_path / "r"
    _init_basic_repo(repo)
    _git(repo, "remote", "add", "origin", "https://alice:tok123@github.com/acme/repo.git")
    assert get_remote_url(repo) == "https://github.com/acme/repo.git"

    cfg = tmp_path / "holmes.toml"
    res = cli_runner.invoke(app, ["init", str(cfg), "--scan-dir", str(tmp_path)])
    assert res.exit_code == 0
    assert "tok123" not in cfg.read_text(encoding="utf-8")


def test_schema_v1_migration_and_sql_pagination(tmp_path: Path) -> None:
    db = tmp_path / "v1.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO schema_meta VALUES ('schema_version', '1');
        CREATE TABLE repos (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
            local_path TEXT NOT NULL, remote_url TEXT NOT NULL DEFAULT '',
            forge TEXT NOT NULL DEFAULT 'other', github_repo TEXT NOT NULL DEFAULT '',
            paths_json TEXT NOT NULL DEFAULT '[]', config_json TEXT NOT NULL DEFAULT '{}',
            last_head TEXT NOT NULL DEFAULT '', last_synced_at TEXT, updated_at TEXT NOT NULL
        );
        CREATE TABLE commits (
            id INTEGER PRIMARY KEY AUTOINCREMENT, repo_id INTEGER NOT NULL,
            sha TEXT NOT NULL, parents_json TEXT NOT NULL, is_merge INTEGER NOT NULL,
            author_name TEXT NOT NULL, author_email TEXT NOT NULL, author_date TEXT NOT NULL,
            subject TEXT NOT NULL, message TEXT NOT NULL, files_json TEXT NOT NULL,
            trailers_json TEXT NOT NULL, patch_id TEXT, blob_sig TEXT, change_id TEXT,
            collected_at TEXT NOT NULL, UNIQUE(repo_id, sha)
        );
        CREATE TABLE change_units (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL DEFAULT 'commit',
            canonical_repo_id INTEGER NOT NULL, canonical_sha TEXT NOT NULL,
            dedup_key TEXT UNIQUE NOT NULL, is_seed INTEGER NOT NULL DEFAULT 0,
            seed_reason TEXT NOT NULL DEFAULT '', duplicate_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE change_unit_members (
            unit_id INTEGER NOT NULL, repo_id INTEGER NOT NULL, sha TEXT NOT NULL,
            is_canonical INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (repo_id, sha)
        );
        CREATE TABLE evidences (
            id INTEGER PRIMARY KEY AUTOINCREMENT, unit_id INTEGER NOT NULL,
            source TEXT NOT NULL, external_id TEXT NOT NULL, title TEXT NOT NULL DEFAULT '',
            body TEXT NOT NULL DEFAULT '', labels_json TEXT NOT NULL DEFAULT '[]',
            url TEXT NOT NULL DEFAULT '', meta_json TEXT NOT NULL DEFAULT '{}',
            fetched_at TEXT NOT NULL, UNIQUE(unit_id, source, external_id)
        );
        CREATE TABLE enrich_markers (
            unit_id INTEGER NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL,
            fetched_at TEXT NOT NULL, PRIMARY KEY (unit_id, source)
        );
        CREATE TABLE code_slices (
            unit_id INTEGER PRIMARY KEY, core_diff TEXT NOT NULL,
            changed_functions_json TEXT NOT NULL, file_diffs_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE verdicts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, unit_id INTEGER NOT NULL,
            stage TEXT NOT NULL, model TEXT NOT NULL, prompt_hash TEXT NOT NULL,
            status TEXT NOT NULL, result_json TEXT NOT NULL DEFAULT '{}',
            error TEXT NOT NULL DEFAULT '', prompt_tokens INTEGER NOT NULL DEFAULT 0,
            completion_tokens INTEGER NOT NULL DEFAULT 0, cached_tokens INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL, UNIQUE(unit_id, stage, model, prompt_hash)
        );
        CREATE TABLE reviews (
            unit_id INTEGER PRIMARY KEY, verdict TEXT NOT NULL DEFAULT 'unreviewed',
            tags_json TEXT NOT NULL DEFAULT '[]', note TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()

    with HolmesStore(db) as store:
        assert store.get_meta("schema_version") == "3"
        rid = store.upsert_repo(RepoConfig(name="demo", path=tmp_path / "demo"))
        commits = [
            CommitRecord(
                repo_id=rid,
                repo_name="demo",
                sha=f"{i:040x}",
                author_date=f"2026-01-{i:02d}T00:00:00Z",
                subject=f"fix item {i}",
                message=f"fix item {i}",
                files=[FileChange(status="M", old_path="drv.c", new_path="drv.c")],
            )
            for i in range(1, 6)
        ]
        store.insert_commits(commits)
        store.reconcile_change_units(cluster_commits(commits))
        p1 = store.query_units_summary(limit=2, offset=0)
        p2 = store.query_units_summary(limit=2, offset=2)
        assert p1["total"] == 5
        assert len(p1["items"]) == 2
        assert len(p2["items"]) == 2
        assert {x["id"] for x in p1["items"]}.isdisjoint({x["id"] for x in p2["items"]})
        # Make sure CodeSlice input_hash check works.
        u = store.list_units()[0]
        store.upsert_code_slice(CodeSlice(unit_id=u.id, core_diff="old", input_hash="h1"))
        assert store.get_code_slice(u.id, expected_input_hash="h1") is not None
        assert store.get_code_slice(u.id, expected_input_hash="h2") is None
