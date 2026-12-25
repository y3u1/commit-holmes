"""Pydantic v2 domain models for CommitHolmes."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

UnitKind = Literal["commit", "pr", "release"]
EvidenceSource = Literal[
    "trailers",
    "github_pr",
    "github_issue",
    "github_release",
    "vulns_git",
    "lore",
    "gerrit",
]
RuleAction = Literal["fast_track", "screen", "drop"]
FixKind = Literal["vuln_fix", "bug_fix", "hardening", "feature", "refactor", "other"]
Layer = Literal[
    "kernel_driver",
    "userspace_shim",
    "firmware_interface",
    "test_or_tool",
    "docs_or_build",
    "other",
]
ReviewVerdict = Literal["unreviewed", "valid", "false_positive", "unsure"]
FuncChangeType = Literal["modified", "added", "deleted"]


class FileChange(BaseModel):
    """Lightweight metadata (and optional lazy diff) for one changed file."""

    status: str
    old_path: str | None = None
    new_path: str | None = None
    old_mode: str = "000000"
    new_mode: str = "000000"
    old_sha: str = "0" * 40
    new_sha: str = "0" * 40
    is_binary: bool = False
    is_too_large: bool = False
    diff: str = ""

    @property
    def display_path(self) -> str:
        return self.new_path or self.old_path or ""


class TrailerInfo(BaseModel):
    """Structured trailers and signals parsed from a commit message."""

    fixes: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    change_ids: list[str] = Field(default_factory=list)
    links: list[str] = Field(default_factory=list)
    lore_links: list[str] = Field(default_factory=list)
    bugs: list[str] = Field(default_factory=list)
    closes: list[str] = Field(default_factory=list)
    reported_by: list[str] = Field(default_factory=list)
    cc_stable: bool = False
    pr_numbers: list[int] = Field(default_factory=list)
    cherry_pick_of: str | None = None
    is_rollup: bool = False


class CommitRecord(BaseModel):
    """A collected Git commit (without inline full file contents)."""

    repo_id: int
    repo_name: str = ""
    sha: str
    parents: list[str] = Field(default_factory=list)
    is_merge: bool = False
    author_name: str = ""
    author_email: str = ""
    author_date: str = ""
    subject: str = ""
    message: str = ""
    files: list[FileChange] = Field(default_factory=list)
    trailers: TrailerInfo = Field(default_factory=TrailerInfo)
    patch_id: str | None = None
    blob_sig: str | None = None
    change_id: str | None = None


class ChangeUnit(BaseModel):
    """A deduplicated canonical change unit (commit, PR, or release)."""

    id: int = 0
    kind: UnitKind = "commit"
    canonical_repo_id: int
    canonical_repo: str = ""
    canonical_sha: str
    dedup_key: str
    is_seed: bool = False
    seed_reason: str = ""
    duplicate_count: int = 0


class Evidence(BaseModel):
    """Normalized multi-source evidence attached to a change unit."""

    unit_id: int
    source: str
    external_id: str
    title: str = ""
    body: str = ""
    labels: list[str] = Field(default_factory=list)
    url: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class FunctionSlice(BaseModel):
    """AST-extracted before/after function slice touched by a diff hunk."""

    file_path: str
    name: str
    change_type: FuncChangeType
    before_start: int | None = None
    before_end: int | None = None
    after_start: int | None = None
    after_end: int | None = None
    before_code: str | None = None
    after_code: str | None = None


class CodeSlice(BaseModel):
    """Compact lazily materialized code context for a change unit."""

    unit_id: int
    core_diff: str = ""
    changed_functions: list[FunctionSlice] = Field(default_factory=list)
    file_diffs: dict[str, str] = Field(default_factory=dict)
    input_hash: str = ""


class RuleVerdict(BaseModel):
    """Deterministic pre-screening verdict."""

    action: RuleAction
    reasons: list[str] = Field(default_factory=list)
    score: int = 0


class ScreenVerdict(BaseModel):
    """Stage A LLM relevance screening verdict."""

    is_relevant: bool
    confidence: int = Field(ge=1, le=5)
    root_cause: str = ""
    symptom: str = ""
    security_impact: str = ""
    reason: str = ""


class VerifyVerdict(BaseModel):
    """Stage B LLM diff/function verification verdict."""

    is_code_change: bool
    is_target_related: bool
    is_vuln_fix: bool
    fix_kind: str
    is_rollup: bool = False
    layer: str
    core_files: list[str] = Field(default_factory=list)
    reason: str = ""


def validate_verify_verdict(
    data: dict[str, Any],
    *,
    allowed_layers: Sequence[str],
    allowed_fix_kinds: Sequence[str],
) -> VerifyVerdict:
    """Validate a Stage B LLM verdict against active layer/fix_kind vocabularies."""
    verdict = VerifyVerdict.model_validate(data)
    layer = verdict.layer.strip().lower()
    fix_kind = verdict.fix_kind.strip().lower()
    layer_set = {x.strip().lower() for x in allowed_layers}
    kind_set = {x.strip().lower() for x in allowed_fix_kinds}
    if layer_set and layer not in layer_set:
        raise ValueError(f"invalid layer {layer!r}; expected one of {sorted(layer_set)}")
    if kind_set and fix_kind not in kind_set:
        raise ValueError(f"invalid fix_kind {fix_kind!r}; expected one of {sorted(kind_set)}")
    return verdict.model_copy(update={"layer": layer, "fix_kind": fix_kind})


class ReviewRecord(BaseModel):
    """Human review verdict and tags saved by the web viewer."""

    unit_id: int
    verdict: ReviewVerdict = "unreviewed"
    tags: list[str] = Field(default_factory=list)
    note: str = ""
    updated_at: str = ""
