"""Pluggable multi-source evidence enricher framework."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field

import httpx

from commit_holmes.config import HolmesConfig
from commit_holmes.models import ChangeUnit
from commit_holmes.store.repository import HolmesStore


@dataclass
class EnrichContext:
    """Shared dependencies passed to enrichers."""

    store: HolmesStore
    config: HolmesConfig
    http_client: httpx.Client
    github_token: str | None = None
    github_token_source: str = "none"
    repo_names: frozenset[str] | None = None


@dataclass
class EnrichStats:
    """Counters returned by a single enricher run."""

    source: str
    checked: int = 0
    enriched: int = 0
    evidences_added: int = 0
    seeds_marked: int = 0
    pr_units_added: int = 0
    errors: int = 0
    skipped: int = 0
    notes: list[str] = field(default_factory=list)


class BaseEnricher(ABC):
    """Base class for all CommitHolmes evidence enrichers."""

    name: str

    @abstractmethod
    def run(
        self,
        ctx: EnrichContext,
        units: Sequence[ChangeUnit],
        *,
        force: bool = False,
    ) -> EnrichStats:
        """Fetch and persist evidences for ``units``."""
