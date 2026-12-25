"""Deterministic rule-based pre-screening before LLM calls."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from commit_holmes.models import ChangeUnit, CommitRecord, Evidence, RuleVerdict

CODE_EXTS: frozenset[str] = frozenset(
    {
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".hh",
        ".hxx",
        ".rs",
        ".py",
        ".go",
        ".S",
        ".s",
        ".asm",
    }
)

_TEST_DIR_PARTS = frozenset({"test", "tests", "unit_tests", "unittest", "selftests", "validation"})
_NOISE_FILENAMES = frozenset(
    {"Makefile", "Kconfig", "CMakeLists.txt", "MAINTAINERS", "LICENSE", "COPYING", ".gitignore"}
)
_NOISE_EXTS = frozenset({".md", ".rst", ".txt", ".dts", ".dtsi", ".cmake", ".yml", ".yaml"})
_SECURITY_LABELS = frozenset(
    {"security", "vulnerability", "vuln", "cve", "crash", "panic", "uaf", "race", "regression"}
)
_BUG_LABELS = frozenset({"bug", "fix", "bugfix", "critical", "high-priority"})
_PURE_NOISE_SUBJ_RE = re.compile(
    r"(?i)^(chore|docs?|style|ci|build|bump|version|release\s+v?\d|copyright|typo|whitespace)[:(\s]"
)
_STRONG_SEC_TEXT_RE = re.compile(
    r"(?i)\b(cve-\d{4}-\d+|use[- ]after[- ]free|uaf|double[- ]free|null[- ]ptr|null pointer|"
    r"out[- ]of[- ]bounds|oob|buffer overflow|heap overflow|stack overflow|race condition|"
    r"deadlock|memory leak|refcount|kref|uninitialized|integer overflow|info(?:rmation)? leak|"
    r"oops|panic|dos|denial of service|privilege escalation)\b"
)


def is_code_path(path: str) -> bool:
    p = Path(path)
    return p.suffix in CODE_EXTS


def is_test_path(path: str) -> bool:
    p = Path(path)
    if any(part.lower() in _TEST_DIR_PARTS for part in p.parts[:-1]):
        return True
    stem = p.stem.lower()
    return stem.startswith("test_") or stem.endswith("_test")


def is_noise_path(path: str) -> bool:
    p = Path(path)
    if p.name in _NOISE_FILENAMES or p.name.upper().startswith("CHANGELOG"):
        return True
    if p.suffix.lower() in _NOISE_EXTS:
        return True
    parts = {part.lower() for part in p.parts[:-1]}
    return bool(parts & {"documentation", "docs", ".github", "debian"})


def evaluate_rules(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
) -> RuleVerdict:
    """Classify a unit into ``fast_track``, ``screen``, or ``drop``."""
    reasons: list[str] = []
    score = 0

    all_labels = {lb.strip().lower() for ev in evidences for lb in ev.labels}
    has_vulns = any(ev.source == "vulns_git" for ev in evidences)
    ev_text = "\n".join(f"{ev.title}\n{ev.body}" for ev in evidences)

    # Standalone PR / release units have no local commit files.
    if unit.kind != "commit":
        if unit.is_seed or has_vulns or (all_labels & (_SECURITY_LABELS | _BUG_LABELS)):
            reasons.append("external_unit_security_signal")
            return RuleVerdict(action="fast_track", reasons=reasons, score=10)
        if _STRONG_SEC_TEXT_RE.search(ev_text):
            reasons.append("external_unit_security_keyword")
            return RuleVerdict(action="screen", reasons=reasons, score=5)
        return RuleVerdict(action="drop", reasons=["external_unit_no_signal"], score=0)

    if commit is None:
        return RuleVerdict(action="drop", reasons=["missing_commit"], score=0)

    paths = [f.display_path for f in commit.files if f.display_path]
    code_paths = [p for p in paths if is_code_path(p) and not is_noise_path(p)]
    non_test_code = [p for p in code_paths if not is_test_path(p)]

    if unit.is_seed or has_vulns:
        reasons.append("seed_or_vulns_git")
        score += 10
    if commit.trailers.cve_ids:
        reasons.append("cve_in_trailers")
        score += 10
    if commit.trailers.fixes and non_test_code:
        reasons.append("fixes_trailer_with_code")
        score += 6
    if (all_labels & _SECURITY_LABELS) and code_paths:
        reasons.append("security_label_with_code")
        score += 6
    elif (all_labels & _BUG_LABELS) and non_test_code:
        reasons.append("bug_label_with_code")
        score += 4

    if score >= 6:
        return RuleVerdict(action="fast_track", reasons=reasons, score=score)

    if not code_paths:
        return RuleVerdict(action="drop", reasons=["no_code_files"], score=0)

    combined_text = f"{commit.subject}\n{commit.message}\n{ev_text}"
    if _STRONG_SEC_TEXT_RE.search(combined_text):
        reasons.append("security_keyword")
        score += 3
    if commit.trailers.cc_stable:
        reasons.append("cc_stable")
        score += 2
    if commit.trailers.bugs:
        reasons.append("bug_trailer")
        score += 1

    if score == 0 and _PURE_NOISE_SUBJ_RE.search(commit.subject.strip()):
        return RuleVerdict(action="drop", reasons=["noise_subject_prefix"], score=0)

    return RuleVerdict(action="screen", reasons=reasons or ["default_code_change"], score=score)
