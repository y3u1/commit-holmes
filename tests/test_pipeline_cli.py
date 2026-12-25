"""Tests for CLI commands and end-to-end offline pipeline execution."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from typer.testing import CliRunner

from commit_holmes.cli.app import app

runner = CliRunner()


def _git(repo: Path, *args: str) -> None:
    subprocess.check_call(["git", "-C", str(repo), *args], stdout=subprocess.DEVNULL)


def test_cli_init_collect_enrich_status_export(tmp_path: Path) -> None:
    repos_dir = tmp_path / "repos"
    r1 = repos_dir / "drv"
    r1.mkdir(parents=True)
    _git(r1, "init", "-b", "main")
    _git(r1, "config", "user.name", "Tester")
    _git(r1, "config", "user.email", "t@example.com")
    (r1 / "drv.c").write_text("int f(int x) { return x; }\n", encoding="utf-8")
    _git(r1, "add", "drv.c")
    _git(r1, "commit", "-m", "feat: add f")
    (r1 / "drv.c").write_text("int f(int x) { return x < 0 ? 0 : x; }\n", encoding="utf-8")
    _git(r1, "add", "drv.c")
    _git(r1, "commit", "-m", "fix: clamp negative x\n\nFixes: deadbeef1234\nCVE-2026-0001")

    cfg_path = tmp_path / "holmes.toml"
    db_path = tmp_path / "holmes.db"
    out_jsonl = tmp_path / "export.jsonl"

    assert (
        runner.invoke(
            app, ["init", str(cfg_path), "--scan-dir", str(repos_dir), "--db", str(db_path)]
        ).exit_code
        == 0
    )
    res = runner.invoke(
        app, ["run", "-c", str(cfg_path), "--no-sync", "--no-llm", "-s", "trailers"]
    )
    assert res.exit_code == 0, res.output

    st = runner.invoke(app, ["status", "-c", str(cfg_path), "--json"])
    assert st.exit_code == 0
    payload = json.loads(st.output)
    assert payload["totals"]["commits"] == 2
    assert payload["totals"]["seeds"] == 1

    exp = runner.invoke(
        app,
        ["export", "-c", str(cfg_path), "-o", str(out_jsonl), "--all", "--profile", "standard"],
    )
    assert exp.exit_code == 0, exp.output
    lines = out_jsonl.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert any(json.loads(ln)["changed_functions"] for ln in lines)
