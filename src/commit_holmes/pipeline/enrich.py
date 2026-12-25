"""Multi-source enrichment pipeline service."""

from __future__ import annotations

from collections.abc import Sequence

import httpx

from commit_holmes.config import HolmesConfig, resolve_github_token
from commit_holmes.sources import DEFAULT_SOURCES, ENRICHERS, EnrichContext, EnrichStats
from commit_holmes.store.repository import HolmesStore


def run_enrich(
    config: HolmesConfig,
    store: HolmesStore,
    *,
    sources: Sequence[str] = DEFAULT_SOURCES,
    repo_names: Sequence[str] | None = None,
    limit: int | None = None,
    force: bool = False,
    http_client: httpx.Client | None = None,
) -> list[EnrichStats]:
    """Run requested enrichers over units not yet checked for each source."""
    gh_token, gh_source = resolve_github_token()
    own_client = http_client is None
    client = http_client or httpx.Client(timeout=30.0, follow_redirects=True)
    ctx = EnrichContext(
        store=store,
        config=config,
        http_client=client,
        github_token=gh_token,
        github_token_source=gh_source,
        repo_names=frozenset(repo_names) if repo_names else None,
    )
    results: list[EnrichStats] = []
    try:
        for name in sources:
            cls = ENRICHERS.get(name)
            if cls is None:
                raise ValueError(
                    f"unknown enricher source: {name!r} (valid: {', '.join(ENRICHERS)})"
                )
            units = store.units_needing_enrichment(
                name, repo_names=repo_names, force=force, limit=limit
            )
            enricher = cls()
            stats = enricher.run(ctx, units, force=force)
            results.append(stats)
    finally:
        if own_client:
            client.close()
    return results
