"""Local zero-network enricher extracting structured commit trailer evidences."""

from __future__ import annotations

from collections.abc import Sequence

from commit_holmes.models import ChangeUnit, Evidence
from commit_holmes.sources.base import BaseEnricher, EnrichContext, EnrichStats


class TrailerEnricher(BaseEnricher):
    """Convert structured Git trailers (Fixes, CVE, Bug, Link, Lore) into evidences."""

    name = "trailers"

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
            if not members:
                ctx.store.mark_enriched(unit.id, self.name, "empty")
                continue

            evs: list[Evidence] = []
            seen_ext: set[str] = set()
            cve_found: list[str] = []

            for commit in members:
                tr = commit.trailers
                for cve in tr.cve_ids:
                    ext_id = f"cve:{cve}"
                    if ext_id not in seen_ext:
                        seen_ext.add(ext_id)
                        cve_found.append(cve)
                        evs.append(
                            Evidence(
                                unit_id=unit.id,
                                source="trailers",
                                external_id=ext_id,
                                title=cve,
                                body=f"Referenced in commit {commit.sha[:12]} ({commit.repo_name})",
                                labels=["cve"],
                                meta={"sha": commit.sha, "repo": commit.repo_name},
                            )
                        )
                for fixed_sha in tr.fixes:
                    ext_id = f"fixes:{fixed_sha[:12]}"
                    if ext_id not in seen_ext:
                        seen_ext.add(ext_id)
                        evs.append(
                            Evidence(
                                unit_id=unit.id,
                                source="trailers",
                                external_id=ext_id,
                                title=f"Fixes {fixed_sha[:12]}",
                                body=f"Fixes trailer in commit {commit.sha[:12]}",
                                labels=["fixes"],
                                meta={"fixes_sha": fixed_sha, "sha": commit.sha},
                            )
                        )
                for bug in tr.bugs:
                    ext_id = f"bug:{bug[:80]}"
                    if ext_id not in seen_ext:
                        seen_ext.add(ext_id)
                        evs.append(
                            Evidence(
                                unit_id=unit.id,
                                source="trailers",
                                external_id=ext_id,
                                title=f"Bug: {bug}",
                                labels=["bug"],
                                meta={"sha": commit.sha},
                            )
                        )
                for url in tr.lore_links:
                    ext_id = f"lore_link:{url[:120]}"
                    if ext_id not in seen_ext:
                        seen_ext.add(ext_id)
                        evs.append(
                            Evidence(
                                unit_id=unit.id,
                                source="trailers",
                                external_id=ext_id,
                                title="Kernel mailing list thread",
                                url=url,
                                labels=["lore"],
                                meta={"sha": commit.sha},
                            )
                        )
                if tr.cc_stable:
                    ext_id = "cc:stable"
                    if ext_id not in seen_ext:
                        seen_ext.add(ext_id)
                        evs.append(
                            Evidence(
                                unit_id=unit.id,
                                source="trailers",
                                external_id=ext_id,
                                title="Cc: stable@vger.kernel.org",
                                labels=["stable"],
                                meta={"sha": commit.sha},
                            )
                        )

            if evs:
                added = ctx.store.upsert_evidences(evs)
                stats.evidences_added += added
                stats.enriched += 1
            for cve in cve_found:
                ctx.store.mark_seed(unit.id, f"trailer:{cve}")
                stats.seeds_marked += 1
            ctx.store.mark_enriched(unit.id, self.name, "ok")
        return stats
