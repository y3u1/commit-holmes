"""Optional P1 enricher for Linux kernel mailing list threads (lore.kernel.org)."""

from __future__ import annotations

import re
from collections.abc import Sequence

import httpx

from commit_holmes.models import ChangeUnit, Evidence
from commit_holmes.sources.base import BaseEnricher, EnrichContext, EnrichStats

_MAX_BODY_CHARS = 3500
_DIFF_START_RE = re.compile(r"(?m)^(diff --git |---$)")


def _strip_raw_email(raw: str) -> tuple[str, str]:
    """Return ``(subject, trimmed_body)`` from a raw RFC822 message."""
    header_part, _, body_part = raw.partition("\n\n")
    subject = ""
    for line in header_part.splitlines():
        if line.lower().startswith("subject:"):
            subject = line.split(":", 1)[1].strip()
            break
    cut = _DIFF_START_RE.search(body_part)
    if cut is not None:
        body_part = body_part[: cut.start()]
    body = body_part.strip()
    if len(body) > _MAX_BODY_CHARS:
        body = body[:_MAX_BODY_CHARS] + "\n...[truncated]..."
    return subject, body


class LoreEnricher(BaseEnricher):
    """Fetch discussion excerpts from lore.kernel.org links found in commit trailers."""

    name = "lore"

    def run(
        self,
        ctx: EnrichContext,
        units: Sequence[ChangeUnit],
        *,
        force: bool = False,
    ) -> EnrichStats:
        stats = EnrichStats(source=self.name)
        for unit in units:
            stats.checked += 1
            members = ctx.store.get_unit_member_commits(unit.id)
            links: list[str] = []
            for m in members:
                for url in m.trailers.lore_links:
                    if url not in links:
                        links.append(url)
            if not links:
                ctx.store.mark_enriched(unit.id, self.name, "no_link")
                continue

            evs: list[Evidence] = []
            for url in links[:2]:
                raw_url = url.rstrip("/") + "/raw"
                try:
                    resp = ctx.http_client.get(raw_url, timeout=15.0, follow_redirects=True)
                    if resp.status_code != 200:
                        continue
                except httpx.HTTPError:
                    stats.errors += 1
                    continue
                subject, body = _strip_raw_email(resp.text)
                if body:
                    evs.append(
                        Evidence(
                            unit_id=unit.id,
                            source="lore",
                            external_id=url[:160],
                            title=subject or "lore.kernel.org message",
                            body=body,
                            labels=["mailing-list"],
                            url=url,
                        )
                    )
            if evs:
                stats.evidences_added += ctx.store.upsert_evidences(evs)
                stats.enriched += 1
            ctx.store.mark_enriched(unit.id, self.name, "ok")
        return stats
