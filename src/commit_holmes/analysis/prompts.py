"""Versioned prompt templates fusing commit metadata, multi-source evidences & AST slices."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

from commit_holmes.models import ChangeUnit, CodeSlice, CommitRecord, Evidence

PROMPT_VERSION = "v2.0"
_MAX_FILES_SCREEN = 25
_MAX_EVIDENCE_CHARS = 3500
_MESSAGE_LIMIT = 8000

_SCREEN_SYSTEM = """\
You are a security analyst auditing software repositories (especially Linux kernel / NPU / \
accelerator drivers) for vulnerability and runtime bug fixes.

Determine whether the change unit is relevant to a security vulnerability or real runtime defect \
based on its commit message, structured trailers, changed file paths, and multi-source evidences \
(GitHub PR/Issue, CVE advisories, mailing list threads, Gerrit reviews).

Inclusion criteria (any one is sufficient):
1. Root cause: concurrency/race/locking/state errors, incomplete error-path unwinding, \
integer overflow/type/sign conversion bugs, missing input validation (ioctl/copy_from_user/TOCTOU).
2. Symptom: OOB read/write, buffer overflow, NULL deref, uninitialized memory, UAF, double free, \
memory/resource/refcount leak, deadlock, infinite loop, crash/Oops/Panic/DoS.
3. Security impact: info leak, data corruption, DoS, arbitrary read/write, \
privilege escalation, RCE.
4. Driver-specific: GEM/BO/Context/Queue refcount leaks, DMA/IOMMU lifecycle errors, \
mailbox/ring-buffer parsing bugs, timeout recovery failures.

Exclude: pure features, performance tuning, behavior-preserving refactors/cleanups, docs/comments, \
build-only or warning-only edits.

Return ONLY a JSON object with exact keys:
{"is_relevant": true/false, "confidence": 1-5, "root_cause": "", "symptom": "", \
"security_impact": "", "reason": ""}
"""

_VERIFY_SYSTEM_RULES = """\
You are a senior security analyst performing final verification of a candidate bug/vulnerability \
fix using multi-source evidence (commit + PR/Issue/CVE/trailers), a trimmed unified diff, and \
AST-extracted changed function bodies (before/after).

Independently verify based on actual code logic:
1. is_code_change (bool): True only if executable runtime logic changed \
(not docs/comments/CI/tests).
2. is_target_related (bool): True if the change touches the target driver / core component.
3. is_vuln_fix (bool): True if it genuinely fixes a security vulnerability or real runtime defect.
4. fix_kind: one of "vuln_fix", "bug_fix", "hardening", "feature", "refactor", "other".
5. is_rollup (bool): True for merge/Copybara/sync/release-drop commits bundling multiple changes.
6. layer: one of "kernel_driver", "firmware_interface", "userspace_shim", "test_or_tool", \
"docs_or_build", "other".
7. core_files: 1-5 most relevant source paths from the commit's file list.
8. reason: concise one-sentence justification grounded in the diff/functions.

Return ONLY a JSON object with exact keys:
{"is_code_change": true/false, "is_target_related": true/false, "is_vuln_fix": true/false, \
"fix_kind": "vuln_fix", "is_rollup": false, "layer": "kernel_driver", \
"core_files": ["path"], "reason": ""}

Repository context follows:
"""


def screen_prompt_hash() -> str:
    return hashlib.sha256(f"{PROMPT_VERSION}:screen:{_SCREEN_SYSTEM}".encode()).hexdigest()[:16]


def verify_prompt_hash(repo_ctx: str = "") -> str:
    raw = f"{PROMPT_VERSION}:verify:{_VERIFY_SYSTEM_RULES}{repo_ctx}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...[truncated]..."


def format_evidences(evidences: Sequence[Evidence], *, max_chars: int = _MAX_EVIDENCE_CHARS) -> str:
    if not evidences:
        return "(none)"
    parts: list[str] = []
    used = 0
    for ev in evidences:
        labels = f" labels=[{', '.join(ev.labels)}]" if ev.labels else ""
        header = f"[{ev.source}] {ev.external_id}{labels}: {ev.title}\n"
        body = ev.body.strip()
        block = header + (f"{body}\n" if body else "")
        remaining = max_chars - used
        if remaining <= 0:
            parts.append("...[more evidences truncated]...")
            break
        if len(block) > remaining:
            block = block[:remaining] + "...[truncated]..."
        parts.append(block)
        used += len(block)
    return "\n".join(parts)


def screen_messages(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
) -> list[dict[str, str]]:
    lines = [
        f"unit: #{unit.id} kind={unit.kind} repo={unit.canonical_repo} sha={unit.canonical_sha}",
    ]
    if unit.is_seed:
        lines.append(f"seed: true ({unit.seed_reason})")
    if commit is not None:
        lines.append("message:")
        lines.append(_truncate(commit.message, _MESSAGE_LIMIT))
        paths = [f.display_path for f in commit.files if f.display_path]
        lines.append("files:")
        for p in paths[:_MAX_FILES_SCREEN]:
            lines.append(f"- {p}")
        if len(paths) > _MAX_FILES_SCREEN:
            lines.append(f"... (+{len(paths) - _MAX_FILES_SCREEN} more)")
    lines.append("evidences:")
    lines.append(format_evidences(evidences))
    return [
        {"role": "system", "content": _SCREEN_SYSTEM},
        {"role": "user", "content": "\n".join(lines)},
    ]


def verify_messages(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
    code_slice: CodeSlice | None,
    repo_ctx: str,
) -> list[dict[str, str]]:
    lines = [
        f"unit: #{unit.id} kind={unit.kind} repo={unit.canonical_repo} sha={unit.canonical_sha}",
    ]
    if unit.is_seed:
        lines.append(f"seed: true ({unit.seed_reason})")
    if commit is not None:
        lines.append("message:")
        lines.append(_truncate(commit.message, _MESSAGE_LIMIT))
        lines.append("files:")
        for f in commit.files[:30]:
            lines.append(f"- {f.status[:1] or '?'} {f.display_path}")
    lines.append("evidences:")
    lines.append(format_evidences(evidences))

    if code_slice is not None and code_slice.changed_functions:
        lines.append("changed_functions (tree-sitter AST):")
        for fn in code_slice.changed_functions[:8]:
            lines.append(f"### {fn.file_path} :: {fn.name} ({fn.change_type})")
            if fn.before_code:
                lines.append("before:\n" + _truncate(fn.before_code, 2200))
            if fn.after_code:
                lines.append("after:\n" + _truncate(fn.after_code, 2200))

    lines.append("diff:")
    lines.append((code_slice.core_diff if code_slice else "") or "(no text diff available)")

    return [
        {"role": "system", "content": _VERIFY_SYSTEM_RULES + repo_ctx},
        {"role": "user", "content": "\n".join(lines)},
    ]
