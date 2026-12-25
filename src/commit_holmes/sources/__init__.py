"""Enricher registry."""

from __future__ import annotations

from commit_holmes.sources.base import BaseEnricher, EnrichContext, EnrichStats
from commit_holmes.sources.gerrit import GerritEnricher
from commit_holmes.sources.github import GitHubEnricher
from commit_holmes.sources.lore import LoreEnricher
from commit_holmes.sources.trailers import TrailerEnricher
from commit_holmes.sources.vulns import VulnsGitEnricher

ENRICHERS: dict[str, type[BaseEnricher]] = {
    "trailers": TrailerEnricher,
    "github": GitHubEnricher,
    "vulns": VulnsGitEnricher,
    "lore": LoreEnricher,
    "gerrit": GerritEnricher,
}

DEFAULT_SOURCES: tuple[str, ...] = ("trailers", "github", "vulns")

__all__ = ["BaseEnricher", "DEFAULT_SOURCES", "ENRICHERS", "EnrichContext", "EnrichStats"]
