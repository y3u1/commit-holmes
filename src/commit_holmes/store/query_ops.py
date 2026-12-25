"""Fast 2-phase SQL pagination and accurate latest-per-unit status queries."""

from __future__ import annotations

import json
import sqlite3
from typing import Any


def query_units_summary_fast(
    conn: sqlite3.Connection,
    *,
    repo: str | None = None,
    layer: str | None = None,
    fix_kind: str | None = None,
    review_verdict: str | None = None,
    source: str | None = None,
    seed_only: bool = False,
    query: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    """Two-phase SQL pagination: count & page IDs first, then hydrate only the page."""
    clauses: list[str] = []
    params: list[Any] = []
    need_repo_join = False
    need_commit_join = False
    need_review_join = False

    if repo:
        need_repo_join = True
        clauses.append("r.name = ?")
        params.append(repo)
    if seed_only:
        clauses.append("u.is_seed = 1")
    if source:
        clauses.append(
            "EXISTS (SELECT 1 FROM evidences ev WHERE ev.unit_id = u.id AND ev.source = ?)"
        )
        params.append(source)
    if layer:
        clauses.append(
            "(SELECT json_extract(v.result_json, '$.layer') FROM verdicts v "
            "WHERE v.unit_id = u.id AND v.stage = 'verify' AND v.status = 'ok' "
            "ORDER BY v.created_at DESC, v.id DESC LIMIT 1) = ?"
        )
        params.append(layer)
    if fix_kind:
        clauses.append(
            "(SELECT json_extract(v.result_json, '$.fix_kind') FROM verdicts v "
            "WHERE v.unit_id = u.id AND v.stage = 'verify' AND v.status = 'ok' "
            "ORDER BY v.created_at DESC, v.id DESC LIMIT 1) = ?"
        )
        params.append(fix_kind)
    if review_verdict:
        need_review_join = True
        clauses.append("COALESCE(rev.verdict, 'unreviewed') = ?")
        params.append(review_verdict)
    q_clean = (query or "").strip()
    if q_clean:
        need_repo_join = True
        need_commit_join = True
        need_review_join = True
        like = f"%{q_clean}%"
        clauses.append(
            "(u.canonical_sha LIKE ? OR r.name LIKE ? OR "
            "COALESCE(c.subject, '') LIKE ? OR "
            "u.seed_reason LIKE ? OR COALESCE(rev.tags_json, '[]') LIKE ?)"
        )
        params.extend((like, like, like, like, like))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    # Phase 1a: lightweight COUNT(*) skipping unnecessary joins.
    count_from = ["FROM change_units u"]
    if need_repo_join:
        count_from.append("JOIN repos r ON r.id = u.canonical_repo_id")
    if need_commit_join:
        count_from.append(
            "LEFT JOIN commits c ON c.repo_id = u.canonical_repo_id AND c.sha = u.canonical_sha"
        )
    if need_review_join:
        count_from.append("LEFT JOIN reviews rev ON rev.unit_id = u.id")
    total = int(
        conn.execute(f"SELECT COUNT(*) {' '.join(count_from)} {where_sql}", params).fetchone()[0]
    )

    if total == 0:
        return {"total": 0, "offset": offset, "limit": limit, "items": []}

    # Phase 1b: fetch only the current page of units.
    page_sql = f"""
        SELECT
            u.id,
            u.kind,
            r.name AS repo,
            u.canonical_sha AS sha,
            u.is_seed,
            u.seed_reason,
            u.duplicate_count,
            COALESCE(c.subject, '') AS subject,
            COALESCE(c.author_date, '') AS author_date,
            COALESCE(rev.verdict, 'unreviewed') AS review_verdict,
            COALESCE(rev.tags_json, '[]') AS tags_json
        FROM change_units u
        JOIN repos r ON r.id = u.canonical_repo_id
        LEFT JOIN commits c ON c.repo_id = u.canonical_repo_id AND c.sha = u.canonical_sha
        LEFT JOIN reviews rev ON rev.unit_id = u.id
        {where_sql}
        ORDER BY author_date DESC, u.id DESC
        LIMIT ? OFFSET ?
    """
    rows = conn.execute(page_sql, [*params, limit, offset]).fetchall()
    if not rows:
        return {"total": total, "offset": offset, "limit": limit, "items": []}

    page_ids = [int(r["id"]) for r in rows]
    ph = ",".join("?" for _ in page_ids)

    # Phase 2: hydrate latest verdicts & evidence sources ONLY for this page.
    latest_verdicts: dict[tuple[int, str], dict[str, Any]] = {}
    vrows = conn.execute(
        f"""
        SELECT unit_id, stage, result_json
        FROM verdicts
        WHERE unit_id IN ({ph}) AND status = 'ok'
        ORDER BY created_at ASC, id ASC
        """,
        page_ids,
    ).fetchall()
    for vr in vrows:
        latest_verdicts[(int(vr["unit_id"]), str(vr["stage"]))] = json.loads(vr["result_json"])

    ev_sources_map: dict[int, list[str]] = {}
    for er in conn.execute(
        f"SELECT DISTINCT unit_id, source FROM evidences WHERE unit_id IN ({ph}) ORDER BY source",
        page_ids,
    ).fetchall():
        ev_sources_map.setdefault(int(er["unit_id"]), []).append(str(er["source"]))

    # Fetch title/date fallback only for non-commit units on this page.
    ext_ids = [int(r["id"]) for r in rows if str(r["kind"]) != "commit"]
    ext_meta: dict[int, tuple[str, str]] = {}
    if ext_ids:
        eph = ",".join("?" for _ in ext_ids)
        for er in conn.execute(
            f"SELECT unit_id, title, meta_json FROM evidences "
            f"WHERE unit_id IN ({eph}) ORDER BY source, external_id",
            ext_ids,
        ).fetchall():
            uid = int(er["unit_id"])
            if uid in ext_meta:
                continue
            meta = json.loads(str(er["meta_json"] or "{}"))
            dt = str(meta.get("merged_at") or meta.get("published_at") or "")
            ext_meta[uid] = (str(er["title"] or ""), dt)

    items: list[dict[str, Any]] = []
    for r in rows:
        uid = int(r["id"])
        sha = str(r["sha"])
        subject = str(r["subject"] or "")
        author_date = str(r["author_date"] or "")
        if uid in ext_meta:
            if not subject:
                subject = ext_meta[uid][0]
            if not author_date:
                author_date = ext_meta[uid][1]

        rule_res = latest_verdicts.get((uid, "rule")) or {}
        screen_res = latest_verdicts.get((uid, "screen")) or {}
        verify_res = latest_verdicts.get((uid, "verify")) or {}
        items.append(
            {
                "id": uid,
                "kind": str(r["kind"]),
                "repo": str(r["repo"]),
                "sha": sha,
                "short_sha": sha[:12],
                "subject": subject,
                "author_date": author_date,
                "is_seed": bool(r["is_seed"]),
                "seed_reason": str(r["seed_reason"] or ""),
                "duplicate_count": int(r["duplicate_count"]),
                "sources": ev_sources_map.get(uid, []),
                "rule_action": str(rule_res.get("action") or ""),
                "is_relevant": screen_res.get("is_relevant"),
                "confidence": screen_res.get("confidence"),
                "is_vuln_fix": verify_res.get("is_vuln_fix"),
                "fix_kind": str(verify_res.get("fix_kind") or ""),
                "layer": str(verify_res.get("layer") or ""),
                "review_verdict": str(r["review_verdict"] or "unreviewed"),
                "tags": json.loads(str(r["tags_json"] or "[]")),
            }
        )
    return {"total": total, "offset": offset, "limit": limit, "items": items}


def get_status_summary_data(conn: sqlite3.Connection, db_path: str) -> dict[str, Any]:
    """Compute repository, evidence, and latest-per-unit funnel summary counts."""
    repo_rows = conn.execute(
        """
        SELECT r.name, r.forge, r.github_repo, r.last_head, r.last_synced_at,
               COUNT(c.id) AS commits,
               MAX(c.author_date) AS latest_commit_date
        FROM repos r
        LEFT JOIN commits c ON c.repo_id = r.id
        GROUP BY r.id
        ORDER BY r.name
        """
    ).fetchall()
    total_commits = int(conn.execute("SELECT COUNT(*) FROM commits").fetchone()[0])
    total_units = int(conn.execute("SELECT COUNT(*) FROM change_units").fetchone()[0])
    commit_units = int(
        conn.execute("SELECT COUNT(*) FROM change_units WHERE kind = 'commit'").fetchone()[0]
    )
    pr_units = int(
        conn.execute("SELECT COUNT(*) FROM change_units WHERE kind = 'pr'").fetchone()[0]
    )
    release_units = int(
        conn.execute("SELECT COUNT(*) FROM change_units WHERE kind = 'release'").fetchone()[0]
    )
    seed_units = int(
        conn.execute("SELECT COUNT(*) FROM change_units WHERE is_seed = 1").fetchone()[0]
    )
    ev_rows = conn.execute(
        "SELECT source, COUNT(*) AS cnt, COUNT(DISTINCT unit_id) AS units "
        "FROM evidences GROUP BY source ORDER BY source"
    ).fetchall()
    slices_count = int(conn.execute("SELECT COUNT(*) FROM code_slices").fetchone()[0])

    # Count ONLY the latest ok verdict per unit for each stage.
    rule_rows = conn.execute(
        """
        SELECT json_extract(result_json, '$.action') AS action, COUNT(*) AS cnt
        FROM (
            SELECT result_json,
                   ROW_NUMBER() OVER (PARTITION BY unit_id ORDER BY created_at DESC, id DESC) AS rn
            FROM verdicts
            WHERE stage = 'rule' AND status = 'ok'
        )
        WHERE rn = 1
        GROUP BY action
        """
    ).fetchall()
    screen_row = conn.execute(
        """
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN json_extract(result_json, '$.is_relevant') = 1
                   THEN 1 ELSE 0 END) AS hits
        FROM (
            SELECT result_json,
                   ROW_NUMBER() OVER (PARTITION BY unit_id ORDER BY created_at DESC, id DESC) AS rn
            FROM verdicts
            WHERE stage = 'screen' AND status = 'ok'
        )
        WHERE rn = 1
        """
    ).fetchone()
    verify_row = conn.execute(
        """
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN json_extract(result_json, '$.is_vuln_fix') = 1
                   THEN 1 ELSE 0 END) AS vulns
        FROM (
            SELECT result_json,
                   ROW_NUMBER() OVER (PARTITION BY unit_id ORDER BY created_at DESC, id DESC) AS rn
            FROM verdicts
            WHERE stage = 'verify' AND status = 'ok'
        )
        WHERE rn = 1
        """
    ).fetchone()
    reviews_done = int(
        conn.execute("SELECT COUNT(*) FROM reviews WHERE verdict != 'unreviewed'").fetchone()[0]
    )

    return {
        "db_path": db_path,
        "repos": [dict(r) for r in repo_rows],
        "totals": {
            "commits": total_commits,
            "units": total_units,
            "commit_units": commit_units,
            "pr_units": pr_units,
            "release_units": release_units,
            "dedup_dropped": max(0, total_commits - commit_units),
            "seeds": seed_units,
            "code_slices": slices_count,
            "reviews_done": reviews_done,
        },
        "evidences": {
            str(r["source"]): {"count": int(r["cnt"]), "units": int(r["units"])} for r in ev_rows
        },
        "funnel": {
            "rules": {str(r["action"]): int(r["cnt"]) for r in rule_rows},
            "screen_total": int(screen_row["total"] or 0),
            "screen_hits": int(screen_row["hits"] or 0),
            "verify_total": int(verify_row["total"] or 0),
            "verify_vuln_fixes": int(verify_row["vulns"] or 0),
        },
    }
