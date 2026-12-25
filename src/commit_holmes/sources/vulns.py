"""Linux kernel CNA ``vulns.git`` enricher (CVE <-> fixing commit SHA index)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from commit_holmes.config import VulnsConfig
from commit_holmes.git.plumbing import GitError, get_head_sha, git
from commit_holmes.models import ChangeUnit, Evidence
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


def build_vulns_delta_index(
    vulns_root: Path, old_sha: str, new_sha: str
) -> dict[str, list[VulnEntry]] | None:
    """Index only CVE JSON files added/modified between ``old_sha`` and ``new_sha``."""
    root = Path(vulns_root)
    try:
        raw = git(
            root,
            "diff",
            "--name-only",
            "--diff-filter=AM",
            "-z",
            old_sha,
            new_sha,
            "--",
            "cve/published",
        )
    except GitError:
        return None
    index: dict[str, list[VulnEntry]] = {}
    for raw_path in raw.split(b"\x00"):
        if not raw_path:
            continue
        rel = raw_path.decode("utf-8", errors="replace")
        if not rel.endswith(".json"):
            continue
        parsed = _parse_vuln_file(root / rel)
        if parsed is None:
            continue
        entry, shas = parsed
        for sha in shas:
            index.setdefault(sha, []).append(entry)
    return index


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


def _apply_vuln_matches(
    ctx: EnrichContext,
    unit_id: int,
    matched: dict[str, VulnEntry],
    stats: EnrichStats,
) -> None:
    evs = [
        Evidence(
            unit_id=unit_id,
            source="vulns_git",
            external_id=entry.cve_id,
            title=entry.title,
            body=entry.description,
            labels=["cve", *entry.cwes],
            url=entry.url,
            meta={"program_files": list(entry.program_files), "cwes": list(entry.cwes)},
        )
        for entry in matched.values()
    ]
    stats.evidences_added += ctx.store.upsert_evidences(evs)
    for cve_id in matched:
        ctx.store.mark_seed(unit_id, f"vulns.git:{cve_id}")
        stats.seeds_marked += 1
    stats.enriched += 1


class VulnsGitEnricher(BaseEnricher):
    """Cross-reference units against local Linux kernel ``vulns.git`` CVE mappings."""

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
        prev_state = ctx.store.get_meta("vulns_last_state")
        vulns_changed = force or (prev_state != current_state)

        full_index: dict[str, list[VulnEntry]] | None = None
        already_matched_units: set[int] = set()

        # Reverse pass: when vulns.git changed, scan new/updated CVEs against existing units.
        if vulns_changed:
            delta_index: dict[str, list[VulnEntry]] | None = None
            if (
                not force
                and prev_state
                and prev_state.startswith("git:")
                and current_state.startswith("git:")
            ):
                delta_index = build_vulns_delta_index(
                    vulns_path, prev_state.removeprefix("git:"), current_state.removeprefix("git:")
                )
            if delta_index is None:
                full_index = build_vulns_index(vulns_path)
                delta_index = full_index

            if delta_index:
                repo_filter = list(ctx.repo_names) if ctx.repo_names else None
                sha_to_units = ctx.store.find_units_by_member_shas(
                    list(delta_index.keys()), repo_names=repo_filter
                )
                unit_matches: dict[int, dict[str, VulnEntry]] = {}
                for sha, unit_ids in sha_to_units.items():
                    for uid in unit_ids:
                        dest = unit_matches.setdefault(uid, {})
                        for entry in delta_index.get(sha, ()):
                            dest.setdefault(entry.cve_id, entry)
                for uid, matched in unit_matches.items():
                    stats.checked += 1
                    _apply_vuln_matches(ctx, uid, matched, stats)
                    ctx.store.mark_enriched(uid, self.name, "ok")
                    already_matched_units.add(uid)

        # Forward pass: check newly collected units (or forced units) against the full index.
        if units:
            if full_index is None:
                full_index = build_vulns_index(vulns_path)
            for unit in units:
                if unit.id in already_matched_units:
                    continue
                stats.checked += 1
                members = ctx.store.get_unit_member_commits(unit.id)
                candidate_shas = {unit.canonical_sha.lower()}
                for m in members:
                    candidate_shas.add(m.sha.lower())

                matched = {}
                for sha in candidate_shas:
                    for entry in full_index.get(sha, ()):
                        matched.setdefault(entry.cve_id, entry)

                if matched:
                    _apply_vuln_matches(ctx, unit.id, matched, stats)
                ctx.store.mark_enriched(unit.id, self.name, "ok")

        ctx.store.set_meta("vulns_last_state", current_state)
        return stats
