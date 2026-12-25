"""Persistent SQLite CVE index & authoritative vulns.git evidence reconciliation."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def replace_all_cves(
    conn: sqlite3.Connection,
    entries_by_cve: dict[str, tuple[dict[str, Any], set[str]]],
) -> None:
    """Atomically replace the entire persistent CVE index."""
    now = _utc_now()
    entry_rows = [
        (
            cve_id,
            str(entry["title"]),
            str(entry["description"]),
            str(entry["url"]),
            json.dumps(list(entry["program_files"]), ensure_ascii=False),
            json.dumps(list(entry["cwes"]), ensure_ascii=False),
            now,
        )
        for cve_id, (entry, _shas) in entries_by_cve.items()
    ]
    map_rows = [
        (cve_id, sha.lower())
        for cve_id, (_entry, shas) in entries_by_cve.items()
        for sha in shas
        if sha
    ]
    conn.execute("DELETE FROM cve_commit_mappings")
    conn.execute("DELETE FROM cve_entries")
    if entry_rows:
        conn.executemany(
            """
            INSERT INTO cve_entries(
                cve_id, title, description, url, program_files_json, cwes_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            entry_rows,
        )
    if map_rows:
        conn.executemany(
            "INSERT OR IGNORE INTO cve_commit_mappings(cve_id, sha) VALUES (?, ?)",
            map_rows,
        )
    conn.commit()


def apply_cve_delta(
    conn: sqlite3.Connection,
    upserted: dict[str, tuple[dict[str, Any], set[str]]],
    deleted_cve_ids: Sequence[str],
) -> None:
    """Apply incremental CVE additions, modifications, and deletions."""
    now = _utc_now()
    for cve_id in deleted_cve_ids:
        conn.execute("DELETE FROM cve_entries WHERE cve_id = ?", (cve_id,))

    for cve_id, (entry, shas) in upserted.items():
        conn.execute(
            """
            INSERT INTO cve_entries(
                cve_id, title, description, url, program_files_json, cwes_json, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                title = excluded.title,
                description = excluded.description,
                url = excluded.url,
                program_files_json = excluded.program_files_json,
                cwes_json = excluded.cwes_json,
                updated_at = excluded.updated_at
            """,
            (
                cve_id,
                str(entry["title"]),
                str(entry["description"]),
                str(entry["url"]),
                json.dumps(list(entry["program_files"]), ensure_ascii=False),
                json.dumps(list(entry["cwes"]), ensure_ascii=False),
                now,
            ),
        )
        conn.execute("DELETE FROM cve_commit_mappings WHERE cve_id = ?", (cve_id,))
        if shas:
            conn.executemany(
                "INSERT OR IGNORE INTO cve_commit_mappings(cve_id, sha) VALUES (?, ?)",
                [(cve_id, sha.lower()) for sha in shas if sha],
            )
    conn.commit()


def reconcile_vulns_evidences(
    conn: sqlite3.Connection,
    *,
    repo_names: Sequence[str] | None = None,
) -> dict[str, int]:
    """Reconcile ``evidences(source='vulns_git')`` & seed reasons against ``cve_commit_mappings``.

    - Adds/updates all currently matching CVE evidences (both historical and newly published).
    - Removes stale ``vulns_git`` evidences when a CVE is corrected or withdrawn, clearing
      only the corresponding ``vulns.git:<CVE>`` seed reason while preserving other seeds.
    """
    now = _utc_now()
    repo_filter = ""
    repo_params: list[Any] = []
    if repo_names:
        ph = ",".join("?" for _ in repo_names)
        repo_filter = f" AND r.name IN ({ph})"
        repo_params.extend(repo_names)

    # All units in scope.
    unit_rows = conn.execute(
        f"""
        SELECT u.id, u.is_seed, u.seed_reason
        FROM change_units u
        JOIN repos r ON r.id = u.canonical_repo_id
        WHERE u.kind = 'commit'{repo_filter}
        """,
        repo_params,
    ).fetchall()
    unit_state: dict[int, tuple[bool, list[str]]] = {
        int(r["id"]): (
            bool(r["is_seed"]),
            [x for x in str(r["seed_reason"] or "").split("; ") if x],
        )
        for r in unit_rows
    }
    if not unit_state:
        return {"checked": 0, "enriched": 0, "evidences_added": 0, "seeds_marked": 0, "removed": 0}

    # Authoritative desired (unit_id, cve_id) matches via indexed SQL JOIN.
    desired_rows = conn.execute(
        f"""
        SELECT DISTINCT m.unit_id, e.cve_id, e.title, e.description, e.url,
               e.program_files_json, e.cwes_json
        FROM change_unit_members m
        JOIN change_units u ON u.id = m.unit_id
        JOIN repos r ON r.id = u.canonical_repo_id
        JOIN cve_commit_mappings cm ON cm.sha = LOWER(m.sha)
        JOIN cve_entries e ON e.cve_id = cm.cve_id
        WHERE u.kind = 'commit'{repo_filter}
        UNION
        SELECT DISTINCT u.id AS unit_id, e.cve_id, e.title, e.description, e.url,
               e.program_files_json, e.cwes_json
        FROM change_units u
        JOIN repos r ON r.id = u.canonical_repo_id
        JOIN cve_commit_mappings cm ON cm.sha = LOWER(u.canonical_sha)
        JOIN cve_entries e ON e.cve_id = cm.cve_id
        WHERE u.kind = 'commit'{repo_filter}
        """,
        [*repo_params, *repo_params],
    ).fetchall()

    desired_by_unit: dict[int, dict[str, sqlite3.Row]] = {}
    for dr in desired_rows:
        desired_by_unit.setdefault(int(dr["unit_id"]), {})[str(dr["cve_id"])] = dr

    # Existing vulns_git evidences for units in scope.
    existing_rows = conn.execute(
        f"""
        SELECT ev.unit_id, ev.external_id
        FROM evidences ev
        JOIN change_units u ON u.id = ev.unit_id
        JOIN repos r ON r.id = u.canonical_repo_id
        WHERE ev.source = 'vulns_git' AND u.kind = 'commit'{repo_filter}
        """,
        repo_params,
    ).fetchall()
    existing_by_unit: dict[int, set[str]] = {}
    for er in existing_rows:
        existing_by_unit.setdefault(int(er["unit_id"]), set()).add(str(er["external_id"]))

    evidences_added = 0
    seeds_marked = 0
    removed = 0
    enriched_units = 0

    for uid, cve_map in desired_by_unit.items():
        if uid not in unit_state:
            continue
        existing_cves = existing_by_unit.get(uid, set())
        upsert_rows = []
        for cve_id, dr in cve_map.items():
            cwes = json.loads(str(dr["cwes_json"] or "[]"))
            pfiles = json.loads(str(dr["program_files_json"] or "[]"))
            upsert_rows.append(
                (
                    uid,
                    "vulns_git",
                    cve_id,
                    str(dr["title"]),
                    str(dr["description"]),
                    json.dumps(["cve", *cwes], ensure_ascii=False),
                    str(dr["url"]),
                    json.dumps({"program_files": pfiles, "cwes": cwes}, ensure_ascii=False),
                    now,
                )
            )
            if cve_id not in existing_cves:
                evidences_added += 1
        if upsert_rows:
            conn.executemany(
                """
                INSERT INTO evidences(
                    unit_id, source, external_id, title, body,
                    labels_json, url, meta_json, fetched_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_id, source, external_id) DO UPDATE SET
                    title = excluded.title,
                    body = excluded.body,
                    labels_json = excluded.labels_json,
                    url = excluded.url,
                    meta_json = excluded.meta_json,
                    fetched_at = excluded.fetched_at
                """,
                upsert_rows,
            )
            enriched_units += 1

        _orig_seed, reasons = unit_state[uid]
        changed_seed = False
        for cve_id in cve_map:
            tag = f"vulns.git:{cve_id}"
            if tag not in reasons:
                reasons.append(tag)
                seeds_marked += 1
                changed_seed = True
        if changed_seed or not _orig_seed:
            conn.execute(
                "UPDATE change_units SET is_seed = 1, seed_reason = ?, updated_at = ? WHERE id = ?",
                ("; ".join(reasons), now, uid),
            )
            unit_state[uid] = (True, reasons)

    # Remove stale vulns_git evidences and corresponding seed_reason entries.
    all_affected_uids = set(existing_by_unit.keys()) | {
        uid
        for uid, (_s, reasons) in unit_state.items()
        if any(r.startswith("vulns.git:") for r in reasons)
    }
    for uid in all_affected_uids:
        desired_cves = set(desired_by_unit.get(uid, {}).keys())
        stale_cves = existing_by_unit.get(uid, set()) - desired_cves
        for cve_id in stale_cves:
            conn.execute(
                "DELETE FROM evidences WHERE unit_id = ? AND source = 'vulns_git' "
                "AND external_id = ?",
                (uid, cve_id),
            )
            removed += 1

        orig_seed, reasons = unit_state[uid]
        filtered = [
            r
            for r in reasons
            if not (r.startswith("vulns.git:") and r.removeprefix("vulns.git:") not in desired_cves)
        ]
        if filtered != reasons:
            new_is_seed = int(bool(filtered)) if not desired_cves else 1
            conn.execute(
                "UPDATE change_units SET is_seed = ?, seed_reason = ?, updated_at = ? WHERE id = ?",
                (new_is_seed, "; ".join(filtered), now, uid),
            )

    conn.commit()
    return {
        "checked": len(unit_state),
        "enriched": enriched_units,
        "evidences_added": evidences_added,
        "seeds_marked": seeds_marked,
        "removed": removed,
    }
