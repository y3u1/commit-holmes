"""Tests for read-only Git plumbing and context generation."""

from __future__ import annotations

import subprocess
from pathlib import Path

from commit_holmes.git import (
    BlobReader,
    build_repo_context,
    check_repo,
    compute_blob_sig,
    fetch_commit_diff_and_blobs,
    fetch_commit_metas,
    fetch_patch_ids_batch,
    fetch_raw_files_batch,
    list_commits,
)


def _git(repo: Path, *args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), *args],
        text=True,
    ).strip()


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "test@example.com")

    (repo / "README.md").write_text("# Demo Driver\n", encoding="utf-8")
    (repo / "driver.c").write_text("int foo(int x) {\n    return x + 1;\n}\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init: add driver")

    (repo / "driver.c").write_text(
        "int foo(int x) {\n    if (x < 0) return -1;\n    return x + 1;\n}\n",
        encoding="utf-8",
    )
    _git(repo, "add", "driver.c")
    _git(repo, "commit", "-m", 'fix: validate negative x\n\nFixes: 1234567890ab ("init")')
    return repo


def test_plumbing_end_to_end(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    assert check_repo(repo) is None

    shas = list_commits(repo)
    assert len(shas) == 2

    metas = fetch_commit_metas(repo, shas)
    assert len(metas) == 2
    assert "validate negative" in metas[0].subject

    raw_map = fetch_raw_files_batch(repo, shas)
    assert len(raw_map[shas[0]]) == 1
    assert raw_map[shas[0]][0].display_path == "driver.c"
    assert len(raw_map[shas[1]]) == 2
    assert compute_blob_sig(raw_map[shas[0]]) is not None

    patch_ids = fetch_patch_ids_batch(repo, shas)
    assert shas[0] in patch_ids
    assert shas[1] in patch_ids

    with BlobReader(repo) as reader:
        files, blobs = fetch_commit_diff_and_blobs(
            repo, shas[0], metas[0].parents, reader=reader, load_blobs=True
        )
    assert len(files) == 1
    assert "if (x < 0)" in files[0].diff
    before, after = blobs["driver.c"]
    assert before is not None and "if (x < 0)" not in before
    assert after is not None and "if (x < 0)" in after

    ctx = build_repo_context(repo)
    assert "driver.c" in ctx
    assert "Demo Driver" in ctx
