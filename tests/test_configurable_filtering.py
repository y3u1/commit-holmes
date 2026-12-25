"""Tests for declarative [filter], [prompt], auto-clone sync, and `holmes add` CLI."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from commit_holmes.analysis.ast_slice import build_code_slice
from commit_holmes.analysis.fingerprints import rule_input_hash
from commit_holmes.analysis.prompts import (
    PROMPT_VERSION,
    build_screen_system,
    build_verify_system,
    screen_prompt_hash,
    verify_prompt_hash,
)
from commit_holmes.analysis.rules import evaluate_rules
from commit_holmes.cli.app import app
from commit_holmes.config import FilterConfig, HolmesConfig, PromptConfig, RepoConfig, VulnsConfig
from commit_holmes.models import (
    ChangeUnit,
    CommitRecord,
    Evidence,
    FileChange,
    TrailerInfo,
    validate_verify_verdict,
)
from commit_holmes.pipeline.collect import run_collect
from commit_holmes.pipeline.sync import run_sync
from commit_holmes.store import HolmesStore

cli_runner = CliRunner()


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def test_filter_keywords_paths_authors_and_seed_protection() -> None:
    u = ChangeUnit(id=1, canonical_repo_id=1, canonical_sha="a" * 40, dedup_key="k1")
    commit = CommitRecord(
        repo_id=1,
        sha="a" * 40,
        author_name="Alice Dev",
        author_email="alice@example.com",
        subject="accel: adjust DMA ring timeout",
        message="accel: adjust DMA ring timeout",
        files=[FileChange(status="M", old_path="drivers/npu/dma.c", new_path="drivers/npu/dma.c")],
    )

    # include_mode = require drops non-matching commit
    f_req = FilterConfig(include_keywords=["deadlock", "uaf"], include_mode="require")
    assert evaluate_rules(u, commit, [], filter_cfg=f_req).action == "drop"

    # include_mode = require passes matching commit
    f_hit = FilterConfig(include_keywords=["dma"], include_mode="require")
    assert evaluate_rules(u, commit, [], filter_cfg=f_hit).action == "screen"

    # fast_track_keywords promotes directly to fast_track
    f_ft = FilterConfig(fast_track_keywords=["ring timeout"])
    assert evaluate_rules(u, commit, [], filter_cfg=f_ft).action == "fast_track"

    # exclude_keywords drops normal commit but NOT protected seed
    f_ex = FilterConfig(exclude_keywords=["timeout"])
    assert evaluate_rules(u, commit, [], filter_cfg=f_ex).action == "drop"
    seed_u = u.model_copy(update={"is_seed": True})
    assert evaluate_rules(seed_u, commit, [], filter_cfg=f_ex).action == "fast_track"

    # exclude_paths / include_paths
    f_ex_path = FilterConfig(exclude_paths=["drivers/npu/"])
    assert evaluate_rules(u, commit, [], filter_cfg=f_ex_path).action == "drop"
    f_inc_path = FilterConfig(include_paths=["drivers/gpu/*"])
    assert evaluate_rules(u, commit, [], filter_cfg=f_inc_path).action == "drop"
    f_inc_ok = FilterConfig(include_paths=["drivers/npu/*.c"])
    assert evaluate_rules(u, commit, [], filter_cfg=f_inc_ok).action == "screen"

    # exclude_authors / include_authors
    assert (
        evaluate_rules(u, commit, [], filter_cfg=FilterConfig(exclude_authors=["alice"])).action
        == "drop"
    )
    assert (
        evaluate_rules(u, commit, [], filter_cfg=FilterConfig(include_authors=["bob"])).action
        == "drop"
    )

    # require_fixes_or_cve
    f_strict = FilterConfig(require_fixes_or_cve=True)
    assert evaluate_rules(u, commit, [], filter_cfg=f_strict).action == "drop"
    with_fixes = commit.model_copy(update={"trailers": TrailerInfo(fixes=["1234567890ab"])})
    assert evaluate_rules(u, with_fixes, [], filter_cfg=f_strict).action == "fast_track"

    # custom security_labels
    ev = [Evidence(unit_id=1, source="github_pr", external_id="PR#1", labels=["sec-critical"])]
    f_lbl = FilterConfig(security_labels=["sec-critical"])
    assert evaluate_rules(u, commit, ev, filter_cfg=f_lbl).action == "fast_track"

    # rule_input_hash changes when [filter] changes
    h1 = rule_input_hash(u, commit, [], PROMPT_VERSION, filter_cfg=FilterConfig())
    h2 = rule_input_hash(u, commit, [], PROMPT_VERSION, filter_cfg=f_req)
    assert h1 != h2


def test_code_slice_honors_exclude_paths() -> None:
    diff_a = "diff --git a/drv.c b/drv.c\n--- a/drv.c\n+++ b/drv.c\n@@ -1 +1 @@\n-a\n+b\n"
    diff_b = (
        "diff --git a/tests/t.c b/tests/t.c\n"
        "--- a/tests/t.c\n+++ b/tests/t.c\n@@ -1 +1 @@\n-x\n+y\n"
    )
    cs = build_code_slice(
        1,
        [
            FileChange(status="M", old_path="drv.c", new_path="drv.c", diff=diff_a),
            FileChange(status="M", old_path="tests/t.c", new_path="tests/t.c", diff=diff_b),
        ],
        {},
        exclude_paths=["tests/"],
    )
    assert "drv.c" in cs.core_diff
    assert "tests/t.c" not in cs.core_diff
    assert list(cs.file_diffs.keys()) == ["drv.c"]


def test_prompt_config_templates_and_custom_vocabulary(tmp_path: Path) -> None:
    p_default = PromptConfig()
    p_custom = PromptConfig(
        target="Performance regressions in scheduler",
        include_criteria=["latency spike", "queue starvation"],
        exclude_criteria=["docs only"],
        extra_instructions="Respond concisely.",
        layers=["scheduler", "driver", "other"],
        fix_kinds=["perf_fix", "bug_fix", "other"],
    )
    s_def = build_screen_system(p_default)
    s_cust = build_screen_system(p_custom)
    assert "Performance regressions in scheduler" in s_cust
    assert "latency spike" in s_cust
    assert screen_prompt_hash(s_def) != screen_prompt_hash(s_cust)

    v_cust = build_verify_system(p_custom, repo_ctx="tree", domain_hint="AMD XDNA driver")
    assert "scheduler" in v_cust
    assert "perf_fix" in v_cust
    assert "AMD XDNA driver" in v_cust
    assert verify_prompt_hash(system_text=v_cust) != verify_prompt_hash(repo_ctx="tree")

    # Custom template files
    sc_tmpl = tmp_path / "screen.txt"
    vr_tmpl = tmp_path / "verify.txt"
    sc_tmpl.write_text("CUSTOM SCREEN PROMPT", encoding="utf-8")
    vr_tmpl.write_text("CUSTOM VERIFY PROMPT", encoding="utf-8")
    p_tmpl = PromptConfig(screen_template=sc_tmpl, verify_template=vr_tmpl)
    assert build_screen_system(p_tmpl) == "CUSTOM SCREEN PROMPT"
    assert "CUSTOM VERIFY PROMPT" in build_verify_system(p_tmpl, repo_ctx="CTX")

    # Flexible VerifyVerdict validation
    v = validate_verify_verdict(
        {
            "is_code_change": True,
            "is_target_related": True,
            "is_vuln_fix": True,
            "fix_kind": "perf_fix",
            "is_rollup": False,
            "layer": "scheduler",
            "core_files": ["sched.c"],
            "reason": "fixes starvation",
        },
        allowed_layers=p_custom.resolved_layers(),
        allowed_fix_kinds=p_custom.resolved_fix_kinds(),
    )
    assert v.layer == "scheduler"
    assert v.fix_kind == "perf_fix"
    with pytest.raises(ValueError, match="invalid layer"):
        validate_verify_verdict(
            {
                "is_code_change": True,
                "is_target_related": True,
                "is_vuln_fix": True,
                "fix_kind": "perf_fix",
                "is_rollup": False,
                "layer": "unknown_layer",
            },
            allowed_layers=p_custom.resolved_layers(),
            allowed_fix_kinds=p_custom.resolved_fix_kinds(),
        )


def test_sync_auto_clone_and_holmes_add_cli(tmp_path: Path) -> None:
    origin = tmp_path / "origin.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(origin))
    work = tmp_path / "work"
    work.mkdir()
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.name", "Tester")
    _git(work, "config", "user.email", "t@example.com")
    (work / "drv.c").write_text("int a = 1;\n", encoding="utf-8")
    _git(work, "add", "drv.c")
    _git(work, "commit", "-m", "init: drv")
    _git(work, "remote", "add", "origin", str(origin))
    _git(work, "push", "-u", "origin", "main")

    # Test auto-clone via run_sync when local path does not exist yet.
    cloned_dest = tmp_path / "auto_cloned"
    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=False),
        repos=[
            RepoConfig(
                name="demo",
                path=cloned_dest,
                remote_url=str(origin),
                auto_clone=True,
                allow_partial=False,
            )
        ],
    )
    with HolmesStore(cfg.db_path) as store:
        sres = run_sync(cfg, store, sync_vulns=False)
        assert sres.errors == 0
        assert sres.repos[0]["status"] == "cloned"
        assert (cloned_dest / ".git").exists()
        cres = run_collect(cfg, store)
        assert cres.new_commits == 1

    # Test `holmes add` CLI for local repo and URL (with credential stripping + duplicate check).
    cfg_file = tmp_path / "holmes.toml"
    r1 = cli_runner.invoke(
        app,
        ["add", str(work), "-c", str(cfg_file), "--name", "local-demo", "--paths", "drv.c"],
    )
    assert r1.exit_code == 0, r1.output
    r_dup = cli_runner.invoke(app, ["add", str(work), "-c", str(cfg_file), "--name", "local-demo"])
    assert r_dup.exit_code == 2
    r_url = cli_runner.invoke(
        app,
        [
            "add",
            "https://alice:secret@github.com/acme/npu.git",
            "-c",
            str(cfg_file),
            "--ingest-prs",
            "--domain-hint",
            "NPU runtime",
        ],
    )
    assert r_url.exit_code == 0, r_url.output
    text = cfg_file.read_text(encoding="utf-8")
    assert "secret" not in text
    assert 'name = "npu"' in text
    assert "ingest_prs = true" in text
    assert 'domain_hint = "NPU runtime"' in text
