"""Optional P1 enricher for Gerrit review metadata via Change-Id."""

from __future__ import annotations

import json
from collections.abc import Sequence

import httpx

from commit_holmes.models import ChangeUnit, Evidence
from commit_holmes.sources.base import BaseEnricher, EnrichContext, EnrichStats

_XSSI_PREFIX = ")]}'"


class GerritEnricher(BaseEnricher):
    """Query Gerrit REST API for reviewer context matching commit Change-Ids."""

    name = "gerrit"

    def run(
        self,
        ctx: EnrichContext,
        units: Sequence[ChangeUnit],
        *,
        force: bool = False,
    ) -> EnrichStats:
        stats = EnrichStats(source=self.name)
        repo_cfg_by_name = {r.name: r for r in ctx.config.repos}

        for unit in units:
            stats.checked += 1
            rcfg = repo_cfg_by_name.get(unit.canonical_repo)
            gerrit_url = (rcfg.gerrit_url if rcfg else "").rstrip("/")
            if not gerrit_url:
                stats.skipped += 1
                continue
            members = ctx.store.get_unit_member_commits(unit.id)
            change_ids = list(
                dict.fromkeys(cid for m in members for cid in m.trailers.change_ids if cid)
            )
            if not change_ids:
                ctx.store.mark_enriched(unit.id, self.name, "no_change_id")
                continue

            evs: list[Evidence] = []
            for cid in change_ids[:2]:
                url = f"{gerrit_url}/changes/?q=change:{cid}&o=MESSAGES"
                try:
                    resp = ctx.http_client.get(url, timeout=15.0, follow_redirects=True)
                    if resp.status_code != 200:
                        continue
                    text = resp.text
                    if text.startswith(_XSSI_PREFIX):
                        text = text.split("\n", 1)[1] if "\n" in text else "[]"
                    items = json.loads(text)
                except (httpx.HTTPError, json.JSONDecodeError):
                    stats.errors += 1
                    continue
                if not isinstance(items, list) or not items:
                    continue
                ch = items[0]
                if not isinstance(ch, dict):
                    continue
                msgs = [
                    str(m.get("message", "")).strip()[:250]
                    for m in (ch.get("messages") or [])
                    if isinstance(m, dict) and m.get("message")
                ]
                evs.append(
                    Evidence(
                        unit_id=unit.id,
                        source="gerrit",
                        external_id=cid,
                        title=str(ch.get("subject") or cid),
                        body="\n\n".join(msgs[-5:])[:3000],
                        labels=[str(ch.get("status") or "gerrit").lower()],
                        url=f"{gerrit_url}/q/{cid}",
                        meta={"topic": ch.get("topic"), "branch": ch.get("branch")},
                    )
                )
            if evs:
                stats.evidences_added += ctx.store.upsert_evidences(evs)
                stats.enriched += 1
            ctx.store.mark_enriched(unit.id, self.name, "ok")
        return stats
