"""Reproducible stratified audit sampler."""

from __future__ import annotations

import contextlib
import json
import os
import random
from pathlib import Path

from commit_holmes.config import HolmesConfig
from commit_holmes.store.repository import HolmesStore


def run_sample(
    config: HolmesConfig,
    store: HolmesStore,
    output_path: Path,
    *,
    per_group: int = 30,
    seed: int = 0,
) -> dict[str, int]:
    """Export reproducible stratified samples across funnel stages."""
    units = store.list_units()
    rule_map = store.get_verdicts_map("rule", status="ok")
    screen_map = store.get_verdicts_map("screen", status="ok")
    verify_map = store.get_verdicts_map("verify", status="ok")

    groups: dict[str, list[int]] = {
        "rule_dropped": [],
        "screen_excluded": [],
        "verify_excluded": [],
        "selected": [],
    }
    for u in units:
        r = (rule_map.get(u.id) or {}).get("result") or {}
        s = (screen_map.get(u.id) or {}).get("result") or {}
        v = (verify_map.get(u.id) or {}).get("result") or {}
        if v:
            if v.get("is_code_change") and v.get("is_target_related") and v.get("is_vuln_fix"):
                groups["selected"].append(u.id)
            else:
                groups["verify_excluded"].append(u.id)
        elif s and s.get("is_relevant") is False:
            groups["screen_excluded"].append(u.id)
        elif r.get("action") == "drop":
            groups["rule_dropped"].append(u.id)

    rng = random.Random(seed)
    counts: dict[str, int] = {}
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = output_path.with_name(output_path.name + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8") as handle:
            for group_name, ids in groups.items():
                picked = rng.sample(sorted(ids), min(len(ids), per_group))
                counts[group_name] = len(picked)
                for uid in picked:
                    dossier = store.get_unit_dossier(uid)
                    if dossier is not None:
                        dossier["audit_group"] = group_name
                        handle.write(json.dumps(dossier, ensure_ascii=False) + "\n")
        os.replace(tmp, output_path)
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
    return counts
