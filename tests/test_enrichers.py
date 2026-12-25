"""Offline tests for trailer, GitHub GraphQL, vulns.git, lore, and gerrit enrichers."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from commit_holmes.analysis.dedup import cluster_commits
from commit_holmes.config import HolmesConfig, RepoConfig, VulnsConfig
from commit_holmes.git.trailers import parse_trailers
from commit_holmes.models import CommitRecord, FileChange
from commit_holmes.sources.base import EnrichContext
from commit_holmes.sources.gerrit import GerritEnricher
from commit_holmes.sources.github import GitHubEnricher
from commit_holmes.sources.lore import LoreEnricher
from commit_holmes.sources.trailers import TrailerEnricher
from commit_holmes.sources.vulns import VulnsGitEnricher
from commit_holmes.store import HolmesStore


def _setup_store(tmp_path: Path, sha: str) -> tuple[HolmesStore, HolmesConfig]:
    cfg = HolmesConfig(
        db_path=tmp_path / "holmes.db",
        vulns=VulnsConfig(enabled=True, path=tmp_path / "vulns"),
        repos=[
            RepoConfig(
                name="demo",
                path=tmp_path / "demo",
                remote_url="https://github.com/acme/demo.git",
                forge="github",
                gerrit_url="https://review.example.com",
            )
        ],
    )
    store = HolmesStore(cfg.db_path)
    rid = store.upsert_repo(cfg.repos[0])
    msg = (
        "fix: prevent OOB read\n\n"
        "Fixes: 0123456789ab\n"
        "CVE-2026-99999\n"
        "Change-Id: Iabcdef0123456789abcdef0123456789\n"
        "Link: https://lore.kernel.org/linux-kernel/msg123/\n"
    )
    c = CommitRecord(
        repo_id=rid,
        repo_name="demo",
        sha=sha,
        author_date="2026-11-01T00:00:00Z",
        subject="fix: prevent OOB read",
        message=msg,
        files=[FileChange(status="M", old_path="drv.c", new_path="drv.c")],
        trailers=parse_trailers(msg),
    )
    store.insert_commits([c])
    store.reconcile_change_units(cluster_commits([c], forge_by_repo={rid: "github"}))
    return store, cfg


def test_all_enrichers_offline(tmp_path: Path) -> None:
    sha = "c" * 40
    store, cfg = _setup_store(tmp_path, sha)
    try:
        # Prepare mock vulns.git JSON v5 entry
        vdir = cfg.vulns.path / "cve" / "published" / "2026"
        vdir.mkdir(parents=True)
        (vdir / "CVE-2026-99999.json").write_text(
            json.dumps(
                {
                    "cveMetadata": {"cveId": "CVE-2026-99999"},
                    "containers": {
                        "cna": {
                            "title": "Demo OOB read",
                            "descriptions": [{"value": "Out-of-bounds read in drv.c"}],
                            "problemTypes": [{"descriptions": [{"cweId": "CWE-125"}]}],
                            "affected": [
                                {
                                    "programFiles": ["drv.c"],
                                    "versions": [{"versionType": "git", "lessThan": sha}],
                                }
                            ],
                        }
                    },
                }
            ),
            encoding="utf-8",
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "api.github.com" and request.url.path == "/graphql":
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "repository": {
                                "c0": {
                                    "oid": sha,
                                    "associatedPullRequests": {
                                        "nodes": [
                                            {
                                                "number": 7,
                                                "title": "Fix OOB read in parser",
                                                "body": "<!-- template -->Bounds check added.",
                                                "url": "https://github.com/acme/demo/pull/7",
                                                "state": "MERGED",
                                                "mergedAt": "2026-11-02T00:00:00Z",
                                                "labels": {"nodes": [{"name": "security"}]},
                                                "reviews": {"nodes": []},
                                                "closingIssuesReferences": {
                                                    "nodes": [
                                                        {
                                                            "number": 3,
                                                            "title": "Crash on short packet",
                                                            "body": "Repro details",
                                                            "url": "https://github.com/acme/demo/issues/3",
                                                            "labels": {"nodes": [{"name": "bug"}]},
                                                        }
                                                    ]
                                                },
                                            }
                                        ]
                                    },
                                }
                            }
                        }
                    },
                )
            if "lore.kernel.org" in str(request.url):
                return httpx.Response(
                    200,
                    text=(
                        "Subject: [PATCH] fix OOB\n\nThis fixes a real OOB.\n"
                        "---\ndiff --git a/drv.c\n"
                    ),
                )
            if "review.example.com" in str(request.url):
                return httpx.Response(
                    200,
                    text=(
                        ")]}'\n"
                        '[{"subject":"Gerrit OOB fix","status":"MERGED",'
                        '"messages":[{"message":"LGTM"}]}]'
                    ),
                )
            return httpx.Response(404)

        client = httpx.Client(transport=httpx.MockTransport(handler))
        ctx = EnrichContext(
            store=store,
            config=cfg,
            http_client=client,
            github_token="ghp_test",
            github_token_source="env",
        )
        units = store.list_units()
        assert TrailerEnricher().run(ctx, units).evidences_added >= 2
        assert VulnsGitEnricher().run(ctx, units).seeds_marked == 1
        assert GitHubEnricher().run(ctx, units).evidences_added == 2
        assert LoreEnricher().run(ctx, units).evidences_added == 1
        assert GerritEnricher().run(ctx, units).evidences_added == 1
        client.close()

        sources = {e.source for e in store.get_evidences(units[0].id)}
        assert {"trailers", "vulns_git", "github_pr", "github_issue", "lore", "gerrit"} <= sources
    finally:
        store.close()
