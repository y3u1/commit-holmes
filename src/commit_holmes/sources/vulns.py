"""Linux kernel CNA ``vulns.git`` enricher (CVE <-> fixing commit SHA index)."""

from __future__ import annotations

import json
import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from commit_holmes.config import VulnsConfig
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


def build_vulns_index(vulns_root: Path) -> dict[str, list[VulnEntry]]:
    """Scan ``cve/published/**/*.json`` and index by fixing commit SHA."""
    index: dict[str, list[VulnEntry]] = {}
    published = Path(vulns_root) / "cve" / "published"
    if not published.is_dir():
        return index

    for json_file in published.rglob("*.json"):
        try:
            data = json.loads(json_file.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        meta = data.get("cveMetadata") or {}
        cve_id = str(meta.get("cveId") or "").strip()
        if not cve_id:
            continue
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
            continue
        entry = VulnEntry(
            cve_id=cve_id,
            title=title,
            description=desc,
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            program_files=tuple(program_files[:10]),
            cwes=tuple(cwes[:5]),
        )
        for sha in shas:
            index.setdefault(sha, []).append(entry)
    return index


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

        index = build_vulns_index(vulns_path)
        for unit in units:
            stats.checked += 1
            members = ctx.store.get_unit_member_commits(unit.id)
            candidate_shas = {unit.canonical_sha.lower()}
            for m in members:
                candidate_shas.add(m.sha.lower())

            matched: dict[str, VulnEntry] = {}
            for sha in candidate_shas:
                for entry in index.get(sha, ()):
                    matched.setdefault(entry.cve_id, entry)

            if matched:
                evs = [
                    Evidence(
                        unit_id=unit.id,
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
                    ctx.store.mark_seed(unit.id, f"vulns.git:{cve_id}")
                    stats.seeds_marked += 1
                stats.enriched += 1
            ctx.store.mark_enriched(unit.id, self.name, "ok")
        return stats
