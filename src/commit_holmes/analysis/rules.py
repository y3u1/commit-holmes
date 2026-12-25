"""Configurable deterministic rule-based pre-screening before LLM calls."""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING

from commit_holmes.models import ChangeUnit, CommitRecord, Evidence, RuleVerdict

if TYPE_CHECKING:
    from commit_holmes.config import FilterConfig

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
_REL_BOUND_RE = re.compile(r"^(\d+)([dwm])$", re.IGNORECASE)
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def is_code_path(path: str) -> bool:
    return Path(path).suffix in CODE_EXTS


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


def matches_path_pattern(path: str, patterns: Sequence[str]) -> bool:
    """Return True if ``path`` matches any directory prefix or glob pattern."""
    norm = path.replace("\\", "/").lstrip("./")
    for raw in patterns:
        pat = raw.strip().replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if any(ch in pat for ch in "*?[]"):
            if fnmatch.fnmatch(norm, pat):
                return True
        else:
            prefix = pat.rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
    return False


def _matches_any_pattern(text: str, patterns: Sequence[str]) -> str | None:
    """Match ``text`` against case-insensitive regexes (falling back to literal substring)."""
    for raw in patterns:
        pat = raw.strip()
        if not pat:
            continue
        try:
            if re.search(pat, text, re.IGNORECASE):
                return pat
        except re.error:
            if pat.lower() in text.lower():
                return pat
    return None


def _matches_author(commit: CommitRecord, patterns: Sequence[str]) -> bool:
    haystack = f"{commit.author_name} <{commit.author_email}>".lower()
    return any(p.strip().lower() in haystack for p in patterns if p.strip())


def _parse_iso_dt(raw: str) -> datetime | None:
    text = (raw or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _parse_date_bound(raw: str | None, *, end_of_day: bool) -> datetime | None:
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None
    rel = _REL_BOUND_RE.match(text)
    if rel:
        num = int(rel.group(1))
        unit = rel.group(2).lower()
        days = num * (1 if unit == "d" else 7 if unit == "w" else 30)
        return datetime.now(UTC) - timedelta(days=days)
    if _DATE_ONLY_RE.match(text):
        suffix = "T23:59:59+00:00" if end_of_day else "T00:00:00+00:00"
        return _parse_iso_dt(text + suffix)
    return _parse_iso_dt(text)


def _is_outside_date_window(commit: CommitRecord, filter_cfg: FilterConfig | None) -> bool:
    if filter_cfg is None or (not filter_cfg.since and not filter_cfg.until):
        return False
    c_dt = _parse_iso_dt(commit.author_date)
    if c_dt is None:
        return False
    since_dt = _parse_date_bound(filter_cfg.since, end_of_day=False)
    if since_dt is not None and c_dt < since_dt:
        return True
    until_dt = _parse_date_bound(filter_cfg.until, end_of_day=True)
    if until_dt is not None and c_dt > until_dt:
        return True
    return False


def evaluate_rules(
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
    *,
    filter_cfg: FilterConfig | None = None,
) -> RuleVerdict:
    """Classify a unit into ``fast_track``, ``screen``, or ``drop``."""
    reasons: list[str] = []
    score = 0

    sec_labels = _SECURITY_LABELS | {
        lb.strip().lower()
        for lb in (filter_cfg.security_labels if filter_cfg else ())
        if lb.strip()
    }
    bug_labels = _BUG_LABELS | {
        lb.strip().lower() for lb in (filter_cfg.bug_labels if filter_cfg else ()) if lb.strip()
    }
    all_labels = {lb.strip().lower() for ev in evidences for lb in ev.labels}
    has_vulns = any(ev.source == "vulns_git" for ev in evidences)
    ev_text = "\n".join(f"{ev.title}\n{ev.body}" for ev in evidences)

    # Standalone PR / release units have no local commit files.
    if unit.kind != "commit":
        is_ext_seed = unit.is_seed or has_vulns
        if is_ext_seed or (all_labels & (sec_labels | bug_labels)):
            reasons.append("external_unit_security_signal")
            return RuleVerdict(action="fast_track", reasons=reasons, score=10)
        if (
            filter_cfg
            and filter_cfg.exclude_keywords
            and _matches_any_pattern(ev_text, filter_cfg.exclude_keywords)
        ):
            return RuleVerdict(action="drop", reasons=["excluded_keyword"], score=0)
        if (
            filter_cfg
            and filter_cfg.fast_track_keywords
            and _matches_any_pattern(ev_text, filter_cfg.fast_track_keywords)
        ):
            return RuleVerdict(action="fast_track", reasons=["fast_track_keyword"], score=8)
        if filter_cfg and filter_cfg.include_keywords:
            if _matches_any_pattern(ev_text, filter_cfg.include_keywords):
                return RuleVerdict(action="screen", reasons=["include_keyword"], score=5)
            if filter_cfg.include_mode == "require":
                return RuleVerdict(action="drop", reasons=["missing_include_keyword"], score=0)
        if _STRONG_SEC_TEXT_RE.search(ev_text):
            reasons.append("external_unit_security_keyword")
            return RuleVerdict(action="screen", reasons=reasons, score=5)
        return RuleVerdict(action="drop", reasons=["external_unit_no_signal"], score=0)

    if commit is None:
        return RuleVerdict(action="drop", reasons=["missing_commit"], score=0)

    # 1. Enforce configured date window consistently on historical & new commits (CH-11).
    if _is_outside_date_window(commit, filter_cfg):
        return RuleVerdict(action="drop", reasons=["outside_date_range"], score=0)

    # 2. Protect CVE / vulns.git / seed commits BEFORE author & keyword exclusions (CH-13).
    is_protected_seed = unit.is_seed or has_vulns or bool(commit.trailers.cve_ids)
    if is_protected_seed:
        if unit.is_seed or has_vulns:
            reasons.append("seed_or_vulns_git")
        if commit.trailers.cve_ids:
            reasons.append("cve_in_trailers")
        return RuleVerdict(action="fast_track", reasons=reasons, score=10)

    # 3. Configurable author filters.
    if filter_cfg:
        if filter_cfg.exclude_authors and _matches_author(commit, filter_cfg.exclude_authors):
            return RuleVerdict(action="drop", reasons=["excluded_author"], score=0)
        if filter_cfg.include_authors and not _matches_author(commit, filter_cfg.include_authors):
            return RuleVerdict(action="drop", reasons=["author_not_included"], score=0)

    # 4. Path filters.
    paths = [f.display_path for f in commit.files if f.display_path]
    if filter_cfg and filter_cfg.exclude_paths:
        paths = [p for p in paths if not matches_path_pattern(p, filter_cfg.exclude_paths)]
    if filter_cfg and filter_cfg.include_paths:
        paths = [p for p in paths if matches_path_pattern(p, filter_cfg.include_paths)]

    code_paths = [p for p in paths if is_code_path(p) and not is_noise_path(p)]
    non_test_code = [p for p in code_paths if not is_test_path(p)]
    combined_text = f"{commit.subject}\n{commit.message}\n{ev_text}"

    # 5. Keyword exclusions.
    if filter_cfg and filter_cfg.exclude_keywords:
        matched_ex = _matches_any_pattern(combined_text, filter_cfg.exclude_keywords)
        if matched_ex is not None:
            return RuleVerdict(action="drop", reasons=[f"excluded_keyword:{matched_ex}"], score=0)

    # 6. Mandatory keyword requirement BEFORE Fixes:/label fast_track (CH-12).
    if filter_cfg and filter_cfg.include_keywords and filter_cfg.include_mode == "require":
        matched_inc = _matches_any_pattern(combined_text, filter_cfg.include_keywords)
        if matched_inc is None:
            return RuleVerdict(action="drop", reasons=["missing_include_keyword"], score=0)
        reasons.append(f"include_keyword:{matched_inc}")
        score += 3

    # 7. Strong signals / fast_track.
    if commit.trailers.fixes and non_test_code:
        reasons.append("fixes_trailer_with_code")
        score += 6
    if (all_labels & sec_labels) and code_paths:
        reasons.append("security_label_with_code")
        score += 6
    elif (all_labels & bug_labels) and non_test_code:
        reasons.append("bug_label_with_code")
        score += 4

    has_strong_signal = bool(commit.trailers.fixes or (all_labels & sec_labels))
    if filter_cfg and filter_cfg.require_fixes_or_cve and not has_strong_signal:
        return RuleVerdict(action="drop", reasons=["missing_fixes_or_cve"], score=0)

    if filter_cfg and filter_cfg.fast_track_keywords and code_paths:
        matched_ft = _matches_any_pattern(combined_text, filter_cfg.fast_track_keywords)
        if matched_ft is not None:
            reasons.append(f"fast_track_keyword:{matched_ft}")
            score += 6

    if score >= 6:
        return RuleVerdict(action="fast_track", reasons=reasons, score=score)

    if not code_paths:
        return RuleVerdict(action="drop", reasons=["no_code_files"], score=0)

    # 8. Boost keywords (non-require mode) & security keywords.
    if filter_cfg and filter_cfg.include_keywords and filter_cfg.include_mode == "boost":
        matched_inc = _matches_any_pattern(combined_text, filter_cfg.include_keywords)
        if matched_inc is not None:
            reasons.append(f"include_keyword:{matched_inc}")
            score += 3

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
