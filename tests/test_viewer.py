"""Tests for the SQLite-backed HTTP viewer server."""

from __future__ import annotations

import threading
from pathlib import Path

import httpx

from commit_holmes.analysis.dedup import cluster_commits
from commit_holmes.config import HolmesConfig, RepoConfig
from commit_holmes.models import CommitRecord, FileChange
from commit_holmes.store import HolmesStore
from commit_holmes.viewer import create_server


def test_viewer_api_roundtrip(tmp_path: Path) -> None:
    cfg = HolmesConfig(db_path=tmp_path / "holmes.db")
    store = HolmesStore(cfg.db_path)
    rid = store.upsert_repo(RepoConfig(name="demo", path=tmp_path / "demo", forge="github"))
    c = CommitRecord(
        repo_id=rid,
        repo_name="demo",
        sha="d" * 40,
        author_date="2026-12-01T00:00:00Z",
        subject="fix: null check in ioctl",
        message="fix: null check in ioctl",
        files=[FileChange(status="M", old_path="ioctl.c", new_path="ioctl.c")],
    )
    store.insert_commits([c])
    store.reconcile_change_units(cluster_commits([c]))
    uid = store.list_units()[0].id

    server = create_server(store, cfg, host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        assert httpx.get(f"{base}/").status_code == 200
        assert httpx.get(f"{base}/api/stats").json()["totals"]["units"] == 1
        items = httpx.get(f"{base}/api/units").json()["items"]
        assert len(items) == 1
        assert httpx.get(f"{base}/api/units/{uid}").json()["unit"]["id"] == uid
        put = httpx.put(
            f"{base}/api/units/{uid}/review",
            json={"verdict": "valid", "tags": ["null-deref"], "note": "confirmed"},
        )
        assert put.status_code == 200
        assert put.json()["verdict"] == "valid"
        assert store.get_review(uid).tags == ["null-deref"]
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_viewer_selection_race_js() -> None:
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        return
    script = Path(__file__).with_name("test_viewer_selection.cjs")
    proc = subprocess.run([node, str(script)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
