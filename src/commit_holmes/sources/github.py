"""GitHub multi-source enricher (GraphQL commit -> PR/Issue + release/PR ingest)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

import httpx

from commit_holmes.config import RepoConfig
from commit_holmes.models import ChangeUnit, Evidence
from commit_holmes.sources.base import BaseEnricher, EnrichContext, EnrichStats

_GRAPHQL_URL = "https://api.github.com/graphql"
_REST_BASE = "https://api.github.com"
_BATCH_SIZE = 20
_MAX_BODY_CHARS = 4000
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_SECURITY_LABEL_RE = re.compile(
    r"(?i)\b(security|vuln|vulnerability|cve|bug|crash|panic|uaf|race|regression|fix|critical)\b"
)


def _clean_body(text: str | None, limit: int = _MAX_BODY_CHARS) -> str:
    if not text:
        return ""
    cleaned = _HTML_COMMENT_RE.sub("", text).strip()
    if len(cleaned) > limit:
        return cleaned[:limit] + "\n...[truncated]..."
    return cleaned


def _build_graphql_query(owner: str, repo: str, shas: Sequence[str]) -> str:
    fields: list[str] = []
    for idx, sha in enumerate(shas):
        fields.append(
            f"""c{idx}: object(oid: "{sha}") {{
              ... on Commit {{
                oid
                associatedPullRequests(first: 5) {{
                  nodes {{
                    number
                    title
                    body
                    url
                    state
                    mergedAt
                    labels(first: 10) {{ nodes {{ name }} }}
                    reviews(first: 5) {{
                      nodes {{ body state author {{ login }} }}
                    }}
                    closingIssuesReferences(first: 5) {{
                      nodes {{
                        number
                        title
                        body
                        url
                        labels(first: 10) {{ nodes {{ name }} }}
                      }}
                    }}
                  }}
                }}
              }}
            }}"""
        )
    inner = "\n".join(fields)
    return f'query {{ repository(owner: "{owner}", name: "{repo}") {{\n{inner}\n}} }}'


def _headers(token: str | None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "commit-holmes/0.1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


class GitHubEnricher(BaseEnricher):
    """Enrich commits with GitHub PR/Issue/Review context and optional release-drop units."""

    name = "github"

    def __init__(self, *, graphql_url: str = _GRAPHQL_URL, rest_base: str = _REST_BASE) -> None:
        self.graphql_url = graphql_url
        self.rest_base = rest_base

    def run(
        self,
        ctx: EnrichContext,
        units: Sequence[ChangeUnit],
        *,
        force: bool = False,
    ) -> EnrichStats:
        stats = EnrichStats(source=self.name)
        repo_cfg_by_name = {r.name: r for r in ctx.config.repos}
        repo_rows = {r["name"]: r for r in ctx.store.list_repos()}

        # Group commit units by resolved owner/repo.
        by_gh_repo: dict[str, list[ChangeUnit]] = {}
        for unit in units:
            rcfg = repo_cfg_by_name.get(unit.canonical_repo)
            gh_repo: str | None = None
            if rcfg is not None:
                gh_repo = rcfg.resolved_github_repo()
            if not gh_repo:
                row = repo_rows.get(unit.canonical_repo)
                gh_repo = str(row["github_repo"]) if row and row["github_repo"] else None
            if not gh_repo or "/" not in gh_repo:
                stats.skipped += 1
                continue
            by_gh_repo.setdefault(gh_repo, []).append(unit)

        if by_gh_repo and not ctx.github_token:
            stats.notes.append(
                "No GITHUB_TOKEN detected (unauthenticated limit is 60 req/hr; "
                "GraphQL requires a token). Run `gh auth login` or set GITHUB_TOKEN."
            )
            stats.skipped += sum(len(v) for v in by_gh_repo.values())
            return stats

        rate_limited = False
        for gh_repo, group_units in by_gh_repo.items():
            if rate_limited:
                break
            owner, repo = gh_repo.split("/", 1)
            for start in range(0, len(group_units), _BATCH_SIZE):
                chunk = group_units[start : start + _BATCH_SIZE]
                ok, hit_limit = self._enrich_commit_batch(ctx, owner, repo, chunk, stats)
                if hit_limit:
                    rate_limited = True
                    stats.notes.append("GitHub rate limit reached; stopped early safely.")
                    break
                if not ok:
                    stats.errors += 1

        # Ingest standalone releases / merged PRs for release-drop repos.
        if not rate_limited and ctx.github_token:
            for rcfg in ctx.config.repos:
                if rcfg.skip or not (rcfg.ingest_prs or rcfg.ingest_releases):
                    continue
                if ctx.repo_names is not None and rcfg.name not in ctx.repo_names:
                    continue
                gh_repo = rcfg.resolved_github_repo()
                row = repo_rows.get(rcfg.name)
                if not gh_repo or "/" not in gh_repo or row is None:
                    continue
                owner, repo = gh_repo.split("/", 1)
                if rcfg.ingest_releases:
                    self._ingest_releases(ctx, rcfg, int(row["id"]), owner, repo, stats)
                if rcfg.ingest_prs:
                    self._ingest_merged_prs(ctx, rcfg, int(row["id"]), owner, repo, stats)

        return stats

    def _enrich_commit_batch(
        self,
        ctx: EnrichContext,
        owner: str,
        repo: str,
        chunk: Sequence[ChangeUnit],
        stats: EnrichStats,
    ) -> tuple[bool, bool]:
        query = _build_graphql_query(owner, repo, [u.canonical_sha for u in chunk])
        try:
            resp = ctx.http_client.post(
                self.graphql_url,
                headers=_headers(ctx.github_token),
                json={"query": query},
                timeout=30.0,
            )
        except httpx.HTTPError as exc:
            stats.notes.append(f"GitHub HTTP error for {owner}/{repo}: {exc}")
            return False, False

        if resp.status_code in (403, 429):
            remaining = resp.headers.get("x-ratelimit-remaining", "")
            if remaining == "0" or resp.status_code == 429 or "rate limit" in resp.text.lower():
                return False, True
            stats.notes.append(f"GitHub {resp.status_code} for {owner}/{repo}: {resp.text[:200]}")
            return False, False
        if resp.status_code >= 400:
            stats.notes.append(f"GitHub {resp.status_code} for {owner}/{repo}: {resp.text[:200]}")
            return False, False

        payload = resp.json()
        errors = payload.get("errors") or []
        errored_aliases: set[str] = set()
        whole_batch_error = False
        if errors:
            for err in errors:
                if not isinstance(err, dict):
                    whole_batch_error = True
                    continue
                msg = str(err.get("message", ""))
                if "rate limit" in msg.lower():
                    return False, True
                path = err.get("path")
                if (
                    isinstance(path, list)
                    and len(path) >= 2
                    and path[0] == "repository"
                    and isinstance(path[1], str)
                ):
                    errored_aliases.add(path[1])
                else:
                    whole_batch_error = True
            err_msg = str(errors[0].get("message", ""))[:200]
            stats.notes.append(f"GitHub GraphQL error for {owner}/{repo}: {err_msg}")

        data_obj = payload.get("data")
        repo_data = data_obj.get("repository") if isinstance(data_obj, dict) else None
        if whole_batch_error or not isinstance(repo_data, dict):
            return False, False

        for idx, unit in enumerate(chunk):
            alias = f"c{idx}"
            if alias in errored_aliases:
                stats.errors += 1
                continue
            stats.checked += 1
            node = repo_data.get(alias)
            if not isinstance(node, dict):
                ctx.store.mark_enriched(unit.id, self.name, "not_found")
                continue
            pr_nodes = ((node.get("associatedPullRequests") or {}).get("nodes")) or []
            evs: list[Evidence] = []
            for pr in pr_nodes:
                if not isinstance(pr, dict) or not pr.get("number"):
                    continue
                pr_num = int(pr["number"])
                labels = [
                    str(lb.get("name", ""))
                    for lb in ((pr.get("labels") or {}).get("nodes") or [])
                    if isinstance(lb, dict) and lb.get("name")
                ]
                review_notes: list[str] = []
                for rev in (pr.get("reviews") or {}).get("nodes") or []:
                    if not isinstance(rev, dict):
                        continue
                    body = (rev.get("body") or "").strip()
                    if body:
                        author = ((rev.get("author") or {}).get("login")) or "reviewer"
                        review_notes.append(f"[{author} {rev.get('state', '')}]: {body[:300]}")
                full_body = _clean_body(pr.get("body"))
                if review_notes:
                    full_body = (full_body + "\n\nReviews:\n" + "\n".join(review_notes[:5])).strip()
                evs.append(
                    Evidence(
                        unit_id=unit.id,
                        source="github_pr",
                        external_id=f"{owner}/{repo}#PR{pr_num}",
                        title=str(pr.get("title") or f"PR #{pr_num}"),
                        body=full_body,
                        labels=labels,
                        url=str(pr.get("url") or ""),
                        meta={
                            "number": pr_num,
                            "state": pr.get("state"),
                            "merged_at": pr.get("mergedAt"),
                            "repo": f"{owner}/{repo}",
                        },
                    )
                )
                for issue in (pr.get("closingIssuesReferences") or {}).get("nodes") or []:
                    if not isinstance(issue, dict) or not issue.get("number"):
                        continue
                    inum = int(issue["number"])
                    ilabels = [
                        str(lb.get("name", ""))
                        for lb in ((issue.get("labels") or {}).get("nodes") or [])
                        if isinstance(lb, dict) and lb.get("name")
                    ]
                    evs.append(
                        Evidence(
                            unit_id=unit.id,
                            source="github_issue",
                            external_id=f"{owner}/{repo}#ISSUE{inum}",
                            title=str(issue.get("title") or f"Issue #{inum}"),
                            body=_clean_body(issue.get("body"), 2500),
                            labels=ilabels,
                            url=str(issue.get("url") or ""),
                            meta={"number": inum, "linked_pr": pr_num, "repo": f"{owner}/{repo}"},
                        )
                    )
            if evs:
                stats.evidences_added += ctx.store.upsert_evidences(evs)
                stats.enriched += 1
            ctx.store.mark_enriched(unit.id, self.name, "ok")
        return True, False

    def _ingest_releases(
        self,
        ctx: EnrichContext,
        rcfg: RepoConfig,
        repo_id: int,
        owner: str,
        repo: str,
        stats: EnrichStats,
    ) -> None:
        url = f"{self.rest_base}/repos/{owner}/{repo}/releases?per_page=30"
        try:
            resp = ctx.http_client.get(url, headers=_headers(ctx.github_token), timeout=30.0)
            if resp.status_code >= 400:
                stats.errors += 1
                stats.notes.append(f"releases HTTP {resp.status_code} for {rcfg.name}")
                return
            releases: Any = resp.json()
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            stats.errors += 1
            stats.notes.append(f"releases fetch failed for {rcfg.name}: {exc}")
            return
        if not isinstance(releases, list):
            return
        for rel in releases:
            if not isinstance(rel, dict) or not rel.get("tag_name"):
                continue
            tag = str(rel["tag_name"])
            dedup_key = f"gh_release:{owner}/{repo}:{tag}"
            unit_id, created = ctx.store.upsert_external_unit(
                kind="release",
                repo_id=repo_id,
                external_sha=f"release:{tag}",
                dedup_key=dedup_key,
            )
            if created:
                stats.pr_units_added += 1
            body = _clean_body(rel.get("body"), 6000)
            ev = Evidence(
                unit_id=unit_id,
                source="github_release",
                external_id=dedup_key,
                title=str(rel.get("name") or tag),
                body=body,
                labels=["release"],
                url=str(rel.get("html_url") or ""),
                meta={
                    "tag": tag,
                    "published_at": rel.get("published_at"),
                    "repo": f"{owner}/{repo}",
                },
            )
            stats.evidences_added += ctx.store.upsert_evidences([ev])
            if _SECURITY_LABEL_RE.search(f"{ev.title}\n{body}"):
                ctx.store.mark_seed(unit_id, f"github_release:{tag}")
                stats.seeds_marked += 1

    def _ingest_merged_prs(
        self,
        ctx: EnrichContext,
        rcfg: RepoConfig,
        repo_id: int,
        owner: str,
        repo: str,
        stats: EnrichStats,
    ) -> None:
        url = (
            f"{self.rest_base}/repos/{owner}/{repo}/pulls"
            "?state=closed&sort=updated&direction=desc&per_page=50"
        )
        try:
            resp = ctx.http_client.get(url, headers=_headers(ctx.github_token), timeout=30.0)
            if resp.status_code >= 400:
                stats.errors += 1
                stats.notes.append(f"pulls HTTP {resp.status_code} for {rcfg.name}")
                return
            pulls: Any = resp.json()
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            stats.errors += 1
            stats.notes.append(f"pulls fetch failed for {rcfg.name}: {exc}")
            return
        if not isinstance(pulls, list):
            return
        for pr in pulls:
            if not isinstance(pr, dict) or not pr.get("merged_at") or not pr.get("number"):
                continue
            pr_num = int(pr["number"])
            labels = [
                str(lb.get("name", ""))
                for lb in (pr.get("labels") or [])
                if isinstance(lb, dict) and lb.get("name")
            ]
            title = str(pr.get("title") or f"PR #{pr_num}")
            body = _clean_body(pr.get("body"))
            dedup_key = f"gh_pr:{owner}/{repo}:{pr_num}"
            unit_id, created = ctx.store.upsert_external_unit(
                kind="pr",
                repo_id=repo_id,
                external_sha=str(pr.get("merge_commit_sha") or f"pr:{pr_num}"),
                dedup_key=dedup_key,
            )
            if created:
                stats.pr_units_added += 1
            ev = Evidence(
                unit_id=unit_id,
                source="github_pr",
                external_id=f"{owner}/{repo}#PR{pr_num}",
                title=title,
                body=body,
                labels=labels,
                url=str(pr.get("html_url") or ""),
                meta={
                    "number": pr_num,
                    "merged_at": pr.get("merged_at"),
                    "repo": f"{owner}/{repo}",
                },
            )
            stats.evidences_added += ctx.store.upsert_evidences([ev])
            if any(_SECURITY_LABEL_RE.search(lb) for lb in labels):
                ctx.store.mark_seed(unit_id, f"github_pr:#{pr_num}")
                stats.seeds_marked += 1
