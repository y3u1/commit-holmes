"""Structured parser for Git commit trailers and security/bug signals."""

from __future__ import annotations

import re

from commit_holmes.models import TrailerInfo

_FIXES_RE = re.compile(r"(?im)^Fixes:\s*([0-9a-f]{7,40})\b")
_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_CHANGE_ID_RE = re.compile(r"(?im)^Change-Id:\s*(I[0-9a-f]{10,})\b")
_LINK_RE = re.compile(r"(?im)^Link:\s*(https?://\S+)")
_BUG_RE = re.compile(r"(?im)^(?:Bug|Bugzilla):\s*(.+)$")
_CLOSES_RE = re.compile(r"(?im)^Closes:\s*(.+)$")
_REPORTED_BY_RE = re.compile(r"(?im)^Reported-by:\s*(.+)$")
_CC_STABLE_RE = re.compile(r"(?im)^Cc:\s*.*stable@vger\.kernel\.org\b")
_PR_NUM_RE = re.compile(r"\(#(\d+)\)")
_CHERRY_PICK_RE = re.compile(r"(?i)\(cherry[- ]picked from (?:commit )?([0-9a-f]{7,40})\)")

_ROLLUP_PATTERNS = (
    "merge branch ",
    "[copybara auto merge]",
    "sync critical fixes",
    "sync fixes from",
    "roll-up the following",
    "release unified",
)


def _dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def is_rollup_message(message: str) -> bool:
    """Return True if a commit message indicates a rollup/sync/release drop."""
    lowered = (message or "").lower()
    return any(pattern in lowered for pattern in _ROLLUP_PATTERNS)


def is_cherry_pick_message(message: str) -> bool:
    """Return True if a commit message indicates a cherry-picked commit."""
    return bool(_CHERRY_PICK_RE.search(message or ""))


def parse_trailers(message: str) -> TrailerInfo:
    """Extract structured trailers and heuristic flags from a commit message."""
    text = message or ""
    fixes = _dedup_preserve([m.group(1).lower() for m in _FIXES_RE.finditer(text)])
    cve_ids = _dedup_preserve([m.group(1).upper() for m in _CVE_RE.finditer(text)])
    change_ids = _dedup_preserve([m.group(1) for m in _CHANGE_ID_RE.finditer(text)])
    links = _dedup_preserve([m.group(1).rstrip(").,>") for m in _LINK_RE.finditer(text)])
    lore_links = [url for url in links if "lore.kernel.org" in url.lower()]
    bugs = _dedup_preserve([m.group(1).strip() for m in _BUG_RE.finditer(text)])
    closes = _dedup_preserve([m.group(1).strip() for m in _CLOSES_RE.finditer(text)])
    reported_by = _dedup_preserve([m.group(1).strip() for m in _REPORTED_BY_RE.finditer(text)])
    cc_stable = bool(_CC_STABLE_RE.search(text))

    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    pr_nums: list[int] = []
    for m in _PR_NUM_RE.finditer(first_line):
        num = int(m.group(1))
        if num not in pr_nums:
            pr_nums.append(num)

    cp_match = _CHERRY_PICK_RE.search(text)
    cherry_pick_of = cp_match.group(1).lower() if cp_match else None

    return TrailerInfo(
        fixes=fixes,
        cve_ids=cve_ids,
        change_ids=change_ids,
        links=links,
        lore_links=lore_links,
        bugs=bugs,
        closes=closes,
        reported_by=reported_by,
        cc_stable=cc_stable,
        pr_numbers=pr_nums,
        cherry_pick_of=cherry_pick_of,
        is_rollup=is_rollup_message(text),
    )
