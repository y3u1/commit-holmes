"""Linux kernel CNA ``vulns.git`` enricher backed by persistent SQLite CVE tables."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from commit_holmes.config import VulnsConfig
from commit_holmes.git.plumbing import GitError, get_head_sha, git
from commit_holmes.models import ChangeUnit
from commit_holmes.sources.base import BaseEnricher, EnrichContext, EnrichStats

_SHA_RE = re.compile(r"\b([0-9a-f]{40})\b", re.IGNORECASE)


@dataclass(frozen=True)
class VulnEntry:
    """Compact index record parsed from one CVE JSON v5 file."""

    cve_id: str
    title: str
    description: str
    url: str
    program_files: tuple[str, ...]
    cwes: tuple[str, ...]

    def to_db_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "url": self.url,
            "program_files": list(self.program_files),
            "cwes": list(self.cwes),
        }


def sync_vulns_repo(cfg: VulnsConfig) -> str:
    """Clone or update the local ``vulns.git`` repository. Returns status message."""
    if not cfg.enabled:
        return "disabled"
    path = Path(cfg.path)
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    if (path / ".git").exists():
        proc = subprocess.run(
            ["git", "--no-pager", "-C", str(path), "pull", "--ff-only"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"vulns.git pull failed: {err}")
        return f"updated {path}"
    path.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "clone", "--depth", "1", cfg.remote_url, str(path)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"vulns.git clone failed: {err}")
    return f"cloned {path}"


def _parse_vuln_file(json_file: Path) -> tuple[VulnEntry, set[str]] | None:
    try:
        data = json.loads(json_file.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    meta = data.get("cveMetadata") or {}
    cve_id = str(meta.get("cveId") or "").strip()
    if not cve_id:
        return None
    cna = (data.get("containers") or {}).get("cna") or {}
    title = str(cna.get("title") or cve_id)
    descriptions = cna.get("descriptions") or []
    desc = ""
    for d in descriptions:
        if isinstance(d, dict) and d.get("value"):
            desc = str(d["value"])[:2000]
            break

    cwes: list[str] = []
    for pt in cna.get("problemTypes") or []:
        if not isinstance(pt, dict):
            continue
        for ptd in pt.get("descriptions") or []:
            if isinstance(ptd, dict):
                cwe = ptd.get("cweId") or ptd.get("description")
                if cwe and str(cwe) not in cwes:
                    cwes.append(str(cwe))

    program_files: list[str] = []
    shas: set[str] = set()
    for aff in cna.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        for pf in aff.get("programFiles") or []:
            if isinstance(pf, str) and pf not in program_files:
                program_files.append(pf)
        for ver in aff.get("versions") or []:
            if not isinstance(ver, dict):
                continue
            if ver.get("versionType") == "git":
                lt = str(ver.get("lessThan") or "")
                if _SHA_RE.fullmatch(lt):
                    shas.add(lt.lower())
    for ref in cna.get("references") or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "")
        for match in _SHA_RE.finditer(url):
            shas.add(match.group(1).lower())

    if not shas:
        return None
    entry = VulnEntry(
        cve_id=cve_id,
        title=title,
        description=desc,
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        program_files=tuple(program_files[:10]),
        cwes=tuple(cwes[:5]),
    )
    return entry, shas


def compute_vulns_state(vulns_root: Path) -> str:
    """Return a version fingerprint for ``vulns.git`` (git HEAD or directory manifest hash)."""
    root = Path(vulns_root)
    if (root / ".git").exists():
        try:
            return f"git:{get_head_sha(root)}"
        except GitError:
            pass
    published = root / "cve" / "published"
    digest = hashlib.sha256()
    if published.is_dir():
        for p in sorted(published.rglob("*.json")):
            try:
                st = p.stat()
                rel = p.relative_to(published).as_posix()
                digest.update(f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\n".encode())
            except OSError:
                continue
    return f"dir:{digest.hexdigest()}"


def _scan_full_cves(vulns_root: Path) -> dict[str, tuple[dict[str, Any], set[str]]]:
    entries: dict[str, tuple[dict[str, Any], set[str]]] = {}
    published = Path(vulns_root) / "cve" / "published"
    if not published.is_dir():
        return entries
    for json_file in published.rglob("*.json"):
        parsed = _parse_vuln_file(json_file)
        if parsed is None:
            continue
        entry, shas = parsed
        entries[entry.cve_id] = (entry.to_db_dict(), shas)
    return entries


def _scan_delta_cves(
    vulns_root: Path, old_sha: str, new_sha: str
) -> tuple[dict[str, tuple[dict[str, Any], set[str]]], list[str]] | None:
    """Diff ``cve/published`` between two git commits, returning ``(upserted, deleted_ids)``."""
    root = Path(vulns_root)
    try:
        raw = git(root, "diff", "--name-status", "-z", old_sha, new_sha, "--", "cve/published")
    except GitError:
        return None
    tokens = [t.decode("utf-8", errors="replace") for t in raw.split(b"\x00") if t]
    upserted: dict[str, tuple[dict[str, Any], set[str]]] = {}
    deleted: list[str] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if idx >= len(tokens):
            break
        if status.startswith(("R", "C")):
            old_rel = tokens[idx]
            new_rel = tokens[idx + 1] if idx + 1 < len(tokens) else ""
            idx += 2
            if status.startswith("R") and old_rel.endswith(".json"):
                deleted.append(Path(old_rel).stem)
            if new_rel.endswith(".json"):
                parsed = _parse_vuln_file(root / new_rel)
                if parsed is not None:
                    entry, shas = parsed
                    upserted[entry.cve_id] = (entry.to_db_dict(), shas)
                else:
                    deleted.append(Path(new_rel).stem)
        else:
            rel = tokens[idx]
            idx += 1
            if not rel.endswith(".json"):
                continue
            if status.startswith("D"):
                deleted.append(Path(rel).stem)
            else:
                parsed = _parse_vuln_file(root / rel)
                if parsed is not None:
                    entry, shas = parsed
                    upserted[entry.cve_id] = (entry.to_db_dict(), shas)
                else:
                    # File became unmapped / rejected / invalid -> delete stale CVE mapping.
                    deleted.append(Path(rel).stem)
    return upserted, deleted


def build_vulns_index(vulns_root: Path) -> dict[str, list[VulnEntry]]:
    """Scan ``cve/published/**/*.json`` and index by fixing commit SHA."""
    index: dict[str, list[VulnEntry]] = {}
    published = Path(vulns_root) / "cve" / "published"
    if not published.is_dir():
        return index
    for json_file in published.rglob("*.json"):
        parsed = _parse_vuln_file(json_file)
        if parsed is None:
            continue
        entry, shas = parsed
        for sha in shas:
            index.setdefault(sha, []).append(entry)
    return index


class VulnsGitEnricher(BaseEnricher):
    """Cross-reference units against the persistent SQLite ``vulns.git`` CVE index.

    - Global CVE index state (``vulns_index_state``) is kept separate from per-repo
      reconciliation state (``vulns_repo_state:<repo>``) so enriching repo A never
      consumes repo B's CVE delta.
    - Reconciling a repo matches against the FULL persistent CVE index, so new units
      always receive both historical and newly published CVEs.
    - Corrected or withdrawn CVEs have stale ``vulns_git`` evidences and seed reasons
      removed without touching seed reasons from other sources.
    """

    name = "vulns"

    def run(
        self,
        ctx: EnrichContext,
        units: Sequence[ChangeUnit],
        *,
        force: bool = False,
    ) -> EnrichStats:
        stats = EnrichStats(source=self.name)
        vulns_path = ctx.config.vulns.path
        if not vulns_path.is_dir():
            stats.notes.append(f"vulns.git not found at {vulns_path}; run `holmes sync` first.")
            stats.skipped = len(units)
            return stats

        current_state = compute_vulns_state(vulns_path)
        prev_index_state = ctx.store.get_meta("vulns_index_state")

        # 1. Update global persistent CVE index in SQLite if vulns.git changed (or forced).
        if force or prev_index_state != current_state:
            delta: tuple[dict[str, tuple[dict[str, Any], set[str]]], list[str]] | None = None
            if (
                not force
                and prev_index_state
                and prev_index_state.startswith("git:")
                and current_state.startswith("git:")
            ):
                delta = _scan_delta_cves(
                    vulns_path,
                    prev_index_state.removeprefix("git:"),
                    current_state.removeprefix("git:"),
                )
            if delta is not None:
                upserted, deleted = delta
                ctx.store.apply_cve_delta(upserted, deleted)
            else:
                ctx.store.replace_all_cves(_scan_full_cves(vulns_path))
            ctx.store.set_meta("vulns_index_state", current_state)

        # 2. Reconcile ONLY target repos that are stale or have new unenriched units.
        all_repo_names = [str(r["name"]) for r in ctx.store.list_repos()]
        target_repos = (
            [r for r in all_repo_names if r in ctx.repo_names]
            if ctx.repo_names is not None
            else all_repo_names
        )
        repos_with_new_units = {u.canonical_repo for u in units if u.canonical_repo}
        stale_repos: list[str] = []
        for rname in target_repos:
            repo_state = ctx.store.get_meta(f"vulns_repo_state:{rname}")
            if force or repo_state != current_state or rname in repos_with_new_units:
                stale_repos.append(rname)

        if stale_repos:
            rec = ctx.store.reconcile_vulns_evidences(repo_names=stale_repos)
            stats.checked = rec["checked"]
            stats.enriched = rec["enriched"]
            stats.evidences_added = rec["evidences_added"]
            stats.seeds_marked = rec["seeds_marked"]
            for rname in stale_repos:
                ctx.store.set_meta(f"vulns_repo_state:{rname}", current_state)

        for unit in units:
            ctx.store.mark_enriched(unit.id, self.name, "ok")

        return stats
