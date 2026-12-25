"""Thread-safe SQLite repository for CommitHolmes."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from commit_holmes.analysis.dedup import DedupCluster, normalize_subject
from commit_holmes.config import RepoConfig
from commit_holmes.git.plumbing import sanitize_remote_url
from commit_holmes.models import (
    ChangeUnit,
    CodeSlice,
    CommitRecord,
    Evidence,
    FileChange,
    FunctionSlice,
    ReviewRecord,
    TrailerInfo,
)
from commit_holmes.store import cve_ops, query_ops
from commit_holmes.store.schema import init_schema


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)


class HolmesStore:
    """Single-file SQLite store managing repos, commits, units, evidences, slices, verdicts."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        init_schema(self._conn)

    def __enter__(self) -> HolmesStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------- meta

    def get_meta(self, key: str) -> str | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM schema_meta WHERE key = ?", (key,)
            ).fetchone()
        return str(row["value"]) if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES (?, ?)",
                (key, value),
            )
            self._conn.commit()

    # ------------------------------------------------------------------ repos

    def upsert_repo(self, cfg: RepoConfig) -> int:
        now = _utc_now()
        forge = cfg.resolved_forge()
        gh_repo = cfg.resolved_github_repo() or ""
        safe_remote = sanitize_remote_url(cfg.remote_url)
        cfg_dump = cfg.model_dump(mode="json")
        cfg_dump["remote_url"] = safe_remote
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO repos(
                    name, local_path, remote_url, forge, github_repo,
                    paths_json, config_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(name) DO UPDATE SET
                    local_path = excluded.local_path,
                    remote_url = CASE
                        WHEN excluded.remote_url != '' THEN excluded.remote_url
                        ELSE repos.remote_url END,
                    forge = excluded.forge,
                    github_repo = CASE
                        WHEN excluded.github_repo != '' THEN excluded.github_repo
                        ELSE repos.github_repo END,
                    paths_json = excluded.paths_json,
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (
                    cfg.name,
                    str(cfg.path),
                    safe_remote,
                    forge,
                    gh_repo,
                    _json_dumps(cfg.paths),
                    _json_dumps(cfg_dump),
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute("SELECT id FROM repos WHERE name = ?", (cfg.name,)).fetchone()
            assert row is not None
            return int(row["id"])

    def list_repos(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM repos ORDER BY name").fetchall()
        return [dict(r) for r in rows]

    def get_repo_by_name(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM repos WHERE name = ?", (name,)).fetchone()
        return dict(row) if row else None

    def get_repo_by_id(self, repo_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM repos WHERE id = ?", (repo_id,)).fetchone()
        return dict(row) if row else None

    def update_repo_sync(self, repo_id: int, head_sha: str) -> None:
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                "UPDATE repos SET last_head = ?, last_synced_at = ?, updated_at = ? WHERE id = ?",
                (head_sha, now, now, repo_id),
            )
            self._conn.commit()

    # ---------------------------------------------------------------- commits

    def get_known_shas(self, repo_id: int) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT sha FROM commits WHERE repo_id = ?", (repo_id,)
            ).fetchall()
        return {str(r["sha"]) for r in rows}

    def insert_commits(self, commits: Sequence[CommitRecord]) -> int:
        if not commits:
            return 0
        now = _utc_now()
        rows = [
            (
                c.repo_id,
                c.sha,
                _json_dumps(c.parents),
                int(c.is_merge),
                c.author_name,
                c.author_email,
                c.author_date,
                c.subject,
                normalize_subject(c.message or c.subject),
                c.message,
                _json_dumps([f.model_dump(exclude={"diff"}) for f in c.files]),
                _json_dumps(c.trailers.model_dump()),
                c.patch_id,
                c.blob_sig,
                c.change_id,
                now,
            )
            for c in commits
        ]
        with self._lock:
            cur = self._conn.executemany(
                """
                INSERT OR IGNORE INTO commits(
                    repo_id, sha, parents_json, is_merge, author_name, author_email,
                    author_date, subject, norm_subject, message, files_json, trailers_json,
                    patch_id, blob_sig, change_id, collected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
            return max(0, cur.rowcount)

    def _row_to_commit(self, row: sqlite3.Row) -> CommitRecord:
        return CommitRecord(
            repo_id=int(row["repo_id"]),
            repo_name=str(row["repo_name"]) if "repo_name" in row.keys() else "",
            sha=str(row["sha"]),
            parents=json.loads(row["parents_json"]),
            is_merge=bool(row["is_merge"]),
            author_name=str(row["author_name"]),
            author_email=str(row["author_email"]),
            author_date=str(row["author_date"]),
            subject=str(row["subject"]),
            message=str(row["message"]),
            files=[FileChange.model_validate(x) for x in json.loads(row["files_json"])],
            trailers=TrailerInfo.model_validate(json.loads(row["trailers_json"])),
            patch_id=row["patch_id"],
            blob_sig=row["blob_sig"],
            change_id=row["change_id"],
        )

    def iter_commits_for_dedup(self) -> list[CommitRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*, r.name AS repo_name
                FROM commits c
                JOIN repos r ON r.id = c.repo_id
                ORDER BY c.author_date DESC, c.sha ASC
                """
            ).fetchall()
        return [self._row_to_commit(r) for r in rows]

    def get_commit(self, repo_id: int, sha: str) -> CommitRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT c.*, r.name AS repo_name
                FROM commits c
                JOIN repos r ON r.id = c.repo_id
                WHERE c.repo_id = ? AND c.sha = ?
                """,
                (repo_id, sha),
            ).fetchone()
        return self._row_to_commit(row) if row else None

    def count_commits_and_units(self) -> tuple[int, int]:
        with self._lock:
            tc = int(self._conn.execute("SELECT COUNT(*) FROM commits").fetchone()[0])
            tu = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM change_units WHERE kind = 'commit'"
                ).fetchone()[0]
            )
        return tc, tu

    def has_unlinked_commits(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT 1
                FROM commits c
                LEFT JOIN change_unit_members m
                  ON m.repo_id = c.repo_id AND m.sha = c.sha
                WHERE m.unit_id IS NULL
                LIMIT 1
                """
            ).fetchone()
        return row is not None

    def get_affected_commits_for_dedup(
        self, seed_commits: Sequence[CommitRecord]
    ) -> list[CommitRecord]:
        """Expand seed + unlinked commits to full connected dedup components via indexes."""
        with self._lock:
            queue: list[tuple[int, str]] = [(c.repo_id, c.sha) for c in seed_commits]
            unlinked = self._conn.execute(
                """
                SELECT c.repo_id, c.sha
                FROM commits c
                LEFT JOIN change_unit_members m
                  ON m.repo_id = c.repo_id AND m.sha = c.sha
                WHERE m.unit_id IS NULL
                """
            ).fetchall()
            for r in unlinked:
                queue.append((int(r["repo_id"]), str(r["sha"])))

            seen: set[tuple[int, str]] = set()
            seen_units: set[int] = set()
            seen_patch: set[str] = set()
            seen_cid: set[str] = set()
            seen_blob: set[str] = set()
            seen_subj: set[str] = set()
            collected: dict[tuple[int, str], CommitRecord] = {}

            while queue:
                batch: list[tuple[int, str]] = []
                for pair in queue:
                    if pair not in seen:
                        seen.add(pair)
                        batch.append(pair)
                queue = []
                if not batch:
                    break

                for start in range(0, len(batch), 200):
                    chunk = batch[start : start + 200]
                    conds = " OR ".join("(c.repo_id = ? AND c.sha = ?)" for _ in chunk)
                    params: list[Any] = []
                    for rid, sha in chunk:
                        params.extend((rid, sha))
                    rows = self._conn.execute(
                        f"""
                        SELECT c.*, r.name AS repo_name
                        FROM commits c
                        JOIN repos r ON r.id = c.repo_id
                        WHERE {conds}
                        """,
                        params,
                    ).fetchall()
                    for row in rows:
                        rec = self._row_to_commit(row)
                        collected[(rec.repo_id, rec.sha)] = rec
                        if rec.patch_id and rec.patch_id not in seen_patch:
                            seen_patch.add(rec.patch_id)
                            for m in self._conn.execute(
                                "SELECT repo_id, sha FROM commits WHERE patch_id = ?",
                                (rec.patch_id,),
                            ).fetchall():
                                p = (int(m["repo_id"]), str(m["sha"]))
                                if p not in seen:
                                    queue.append(p)
                        if rec.change_id and rec.change_id not in seen_cid:
                            seen_cid.add(rec.change_id)
                            for m in self._conn.execute(
                                "SELECT repo_id, sha FROM commits WHERE change_id = ?",
                                (rec.change_id,),
                            ).fetchall():
                                p = (int(m["repo_id"]), str(m["sha"]))
                                if p not in seen:
                                    queue.append(p)
                        if rec.blob_sig and rec.blob_sig not in seen_blob:
                            seen_blob.add(rec.blob_sig)
                            for m in self._conn.execute(
                                "SELECT repo_id, sha FROM commits WHERE blob_sig = ?",
                                (rec.blob_sig,),
                            ).fetchall():
                                p = (int(m["repo_id"]), str(m["sha"]))
                                if p not in seen:
                                    queue.append(p)
                        ns = str(row["norm_subject"] or "")
                        if len(ns) >= 12 and ns not in seen_subj:
                            seen_subj.add(ns)
                            for m in self._conn.execute(
                                "SELECT repo_id, sha FROM commits WHERE norm_subject = ?",
                                (ns,),
                            ).fetchall():
                                p = (int(m["repo_id"]), str(m["sha"]))
                                if p not in seen:
                                    queue.append(p)

                    # Pull existing unit siblings so merges preserve all members.
                    mrow = self._conn.execute(
                        "SELECT DISTINCT unit_id FROM change_unit_members WHERE "
                        + " OR ".join("(repo_id = ? AND sha = ?)" for _ in chunk),
                        params,
                    ).fetchall()
                    for mr in mrow:
                        uid = int(mr["unit_id"])
                        if uid not in seen_units:
                            seen_units.add(uid)
                            for sib in self._conn.execute(
                                "SELECT repo_id, sha FROM change_unit_members WHERE unit_id = ?",
                                (uid,),
                            ).fetchall():
                                p = (int(sib["repo_id"]), str(sib["sha"]))
                                if p not in seen:
                                    queue.append(p)

        return sorted(
            collected.values(),
            key=lambda c: (c.author_date, c.sha),
            reverse=True,
        )

    def find_units_by_member_shas(
        self,
        shas: Sequence[str],
        *,
        repo_names: Sequence[str] | None = None,
    ) -> dict[str, list[int]]:
        """Reverse-map lowercase commit SHAs to matching commit change_unit IDs."""
        unique = list(dict.fromkeys(s.lower() for s in shas if s))
        if not unique:
            return {}
        out: dict[str, list[int]] = {}
        repo_filter = ""
        repo_params: list[Any] = []
        if repo_names:
            placeholders = ",".join("?" for _ in repo_names)
            repo_filter = f" AND r.name IN ({placeholders})"
            repo_params.extend(repo_names)

        with self._lock:
            for start in range(0, len(unique), 400):
                chunk = unique[start : start + 400]
                ph = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"""
                    SELECT LOWER(m.sha) AS sha, m.unit_id
                    FROM change_unit_members m
                    JOIN change_units u ON u.id = m.unit_id
                    JOIN repos r ON r.id = u.canonical_repo_id
                    WHERE LOWER(m.sha) IN ({ph}){repo_filter}
                    """,
                    [*chunk, *repo_params],
                ).fetchall()
                for r in rows:
                    s = str(r["sha"])
                    uid = int(r["unit_id"])
                    lst = out.setdefault(s, [])
                    if uid not in lst:
                        lst.append(uid)
                crows = self._conn.execute(
                    f"""
                    SELECT LOWER(u.canonical_sha) AS sha, u.id AS unit_id
                    FROM change_units u
                    JOIN repos r ON r.id = u.canonical_repo_id
                    WHERE u.kind = 'commit' AND LOWER(u.canonical_sha) IN ({ph}){repo_filter}
                    """,
                    [*chunk, *repo_params],
                ).fetchall()
                for r in crows:
                    s = str(r["sha"])
                    uid = int(r["unit_id"])
                    lst = out.setdefault(s, [])
                    if uid not in lst:
                        lst.append(uid)
        return out

    def get_unit(self, unit_id: int) -> ChangeUnit | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT u.*, r.name AS canonical_repo
                FROM change_units u
                JOIN repos r ON r.id = u.canonical_repo_id
                WHERE u.id = ?
                """,
                (unit_id,),
            ).fetchone()
        return self._row_to_unit(row) if row else None

    def get_unit_member_commits(self, unit_id: int) -> list[CommitRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*, r.name AS repo_name
                FROM change_unit_members m
                JOIN commits c ON c.repo_id = m.repo_id AND c.sha = m.sha
                JOIN repos r ON r.id = m.repo_id
                WHERE m.unit_id = ?
                ORDER BY m.is_canonical DESC, c.author_date DESC
                """,
                (unit_id,),
            ).fetchall()
        return [self._row_to_commit(r) for r in rows]

    # ----------------------------------------------------------- change units

    def reconcile_change_units(self, clusters: Sequence[DedupCluster]) -> dict[str, int]:
        """Upsert deduplicated clusters atomically while merging overlapping units.

        - Never leaves empty/orphan ``change_units`` behind when a bridge commit merges
          two previously separate clusters.
        - Preserves reviews (marking conflicting verdicts ``unsure`` with both notes),
          evidences, and seed flags on the surviving unit.
        - Invalidates stale local enricher markers when membership changes and GitHub
          marker when canonical SHA changes.
        """
        now = _utc_now()
        created = 0
        updated = 0
        merged_members = 0
        merged_units = 0
        with self._lock:
            existing_by_member: dict[tuple[int, str], int] = {
                (int(r["repo_id"]), str(r["sha"])): int(r["unit_id"])
                for r in self._conn.execute(
                    "SELECT unit_id, repo_id, sha FROM change_unit_members"
                ).fetchall()
            }
            existing_by_key: dict[str, int] = {
                str(r["dedup_key"]): int(r["id"])
                for r in self._conn.execute(
                    "SELECT id, dedup_key FROM change_units WHERE kind = 'commit'"
                ).fetchall()
            }

            for cluster in clusters:
                existing_ids: list[int] = []
                for m in cluster.members:
                    found = existing_by_member.get((m.repo_id, m.sha))
                    if found is not None and found not in existing_ids:
                        existing_ids.append(found)
                key_owner = existing_by_key.get(cluster.dedup_key)
                if key_owner is not None and key_owner not in existing_ids:
                    existing_ids.append(key_owner)

                dup_count = max(0, len(cluster.members) - 1)
                if not existing_ids:
                    cur = self._conn.execute(
                        """
                        INSERT INTO change_units(
                            kind, canonical_repo_id, canonical_sha, dedup_key,
                            is_seed, seed_reason, duplicate_count, created_at, updated_at
                        )
                        VALUES ('commit', ?, ?, ?, 0, '', ?, ?, ?)
                        """,
                        (
                            cluster.canonical.repo_id,
                            cluster.canonical.sha,
                            cluster.dedup_key,
                            dup_count,
                            now,
                            now,
                        ),
                    )
                    assert cur.lastrowid is not None
                    unit_id = int(cur.lastrowid)
                    existing_by_key[cluster.dedup_key] = unit_id
                    created += 1
                    for m in cluster.members:
                        is_canon = int(
                            m.repo_id == cluster.canonical.repo_id
                            and m.sha == cluster.canonical.sha
                        )
                        self._conn.execute(
                            """
                            INSERT INTO change_unit_members(unit_id, repo_id, sha, is_canonical)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT(repo_id, sha) DO UPDATE SET
                                unit_id = excluded.unit_id,
                                is_canonical = excluded.is_canonical
                            """,
                            (unit_id, m.repo_id, m.sha, is_canon),
                        )
                        existing_by_member[(m.repo_id, m.sha)] = unit_id
                        merged_members += 1
                    continue

                # Pick surviving unit: prefer one with a non-unreviewed human review, then min id.
                reviewed_ids: set[int] = set()
                if len(existing_ids) > 1:
                    ph = ",".join("?" for _ in existing_ids)
                    rrows = self._conn.execute(
                        f"SELECT unit_id FROM reviews "
                        f"WHERE unit_id IN ({ph}) AND verdict != 'unreviewed'",
                        existing_ids,
                    ).fetchall()
                    reviewed_ids = {int(r["unit_id"]) for r in rrows}

                survivor_id = min(
                    existing_ids,
                    key=lambda uid: (0 if uid in reviewed_ids else 1, uid),
                )
                absorbed_ids = [uid for uid in sorted(existing_ids) if uid != survivor_id]

                surv_row = self._conn.execute(
                    "SELECT canonical_repo_id, canonical_sha, dedup_key, is_seed, "
                    "seed_reason, duplicate_count FROM change_units WHERE id = ?",
                    (survivor_id,),
                ).fetchone()
                assert surv_row is not None
                prev_canon_repo_id = int(surv_row["canonical_repo_id"])
                prev_canon_sha = str(surv_row["canonical_sha"])
                prev_dedup_key = str(surv_row["dedup_key"])
                prev_is_seed = int(surv_row["is_seed"])
                prev_dup_count = int(surv_row["duplicate_count"])
                seed_reasons = [r for r in str(surv_row["seed_reason"] or "").split("; ") if r]
                is_seed = bool(prev_is_seed)

                # Merge data from all absorbed units into survivor, then delete absorbed units.
                if absorbed_ids:
                    for old_id in absorbed_ids:
                        old_urow = self._conn.execute(
                            "SELECT dedup_key, is_seed, seed_reason FROM change_units WHERE id = ?",
                            (old_id,),
                        ).fetchone()
                        if old_urow is not None:
                            if int(old_urow["is_seed"]):
                                is_seed = True
                            for reason in str(old_urow["seed_reason"] or "").split("; "):
                                if reason and reason not in seed_reasons:
                                    seed_reasons.append(reason)
                            old_key = str(old_urow["dedup_key"])
                            if existing_by_key.get(old_key) == old_id:
                                existing_by_key.pop(old_key, None)

                        # Merge evidences.
                        self._conn.execute(
                            """
                            INSERT INTO evidences(
                                unit_id, source, external_id, title, body,
                                labels_json, url, meta_json, fetched_at
                            )
                            SELECT
                                ?, source, external_id, title, body,
                                labels_json, url, meta_json, fetched_at
                            FROM evidences
                            WHERE unit_id = ?
                            ON CONFLICT(unit_id, source, external_id) DO UPDATE SET
                                title = CASE WHEN excluded.title != '' THEN excluded.title
                                             ELSE evidences.title END,
                                body = CASE WHEN excluded.body != '' THEN excluded.body
                                            ELSE evidences.body END,
                                url = CASE WHEN excluded.url != '' THEN excluded.url
                                           ELSE evidences.url END,
                                labels_json = CASE
                                    WHEN excluded.labels_json != '[]' THEN excluded.labels_json
                                    ELSE evidences.labels_json END
                            """,
                            (survivor_id, old_id),
                        )

                        # Merge review (handling conflicts explicitly).
                        old_rev = self._conn.execute(
                            "SELECT verdict, tags_json, note, updated_at "
                            "FROM reviews WHERE unit_id = ?",
                            (old_id,),
                        ).fetchone()
                        if old_rev is not None:
                            surv_rev = self._conn.execute(
                                "SELECT verdict, tags_json, note, updated_at "
                                "FROM reviews WHERE unit_id = ?",
                                (survivor_id,),
                            ).fetchone()
                            old_v = str(old_rev["verdict"])
                            old_tags = json.loads(old_rev["tags_json"])
                            old_note = str(old_rev["note"] or "").strip()
                            if surv_rev is None:
                                self._conn.execute(
                                    "INSERT INTO reviews(unit_id, verdict, tags_json, note, "
                                    "updated_at) VALUES (?, ?, ?, ?, ?)",
                                    (
                                        survivor_id,
                                        old_v,
                                        _json_dumps(old_tags),
                                        old_note,
                                        str(old_rev["updated_at"]),
                                    ),
                                )
                            else:
                                surv_v = str(surv_rev["verdict"])
                                surv_tags = json.loads(surv_rev["tags_json"])
                                surv_note = str(surv_rev["note"] or "").strip()
                                merged_tags = sorted(
                                    {str(t) for t in (*surv_tags, *old_tags) if str(t).strip()}
                                )
                                if surv_v == "unreviewed" and old_v != "unreviewed":
                                    new_v = old_v
                                    new_note = old_note or surv_note
                                elif old_v == "unreviewed" or surv_v == old_v:
                                    new_v = surv_v
                                    notes = [n for n in (surv_note, old_note) if n]
                                    new_note = "\n".join(dict.fromkeys(notes))
                                else:
                                    new_v = "unsure"
                                    conflict_hdr = (
                                        f"[merge conflict: {surv_v} (unit {survivor_id}) "
                                        f"vs {old_v} (unit {old_id})]"
                                    )
                                    parts = [conflict_hdr]
                                    if surv_note:
                                        parts.append(surv_note)
                                    if old_note and old_note != surv_note:
                                        parts.append(old_note)
                                    new_note = "\n".join(parts)
                                self._conn.execute(
                                    "UPDATE reviews SET verdict = ?, tags_json = ?, note = ?, "
                                    "updated_at = ? WHERE unit_id = ?",
                                    (new_v, _json_dumps(merged_tags), new_note, now, survivor_id),
                                )

                        # Re-point existing members from old unit to survivor.
                        old_members = self._conn.execute(
                            "SELECT repo_id, sha FROM change_unit_members WHERE unit_id = ?",
                            (old_id,),
                        ).fetchall()
                        self._conn.execute(
                            "UPDATE change_unit_members SET unit_id = ? WHERE unit_id = ?",
                            (survivor_id, old_id),
                        )
                        for om in old_members:
                            existing_by_member[(int(om["repo_id"]), str(om["sha"]))] = survivor_id

                        # Delete absorbed unit (frees dedup_key and cascades stale artifacts).
                        self._conn.execute("DELETE FROM change_units WHERE id = ?", (old_id,))
                        merged_units += 1

                # Recompute member count including any previously attached members.
                member_changed = bool(absorbed_ids)
                for m in cluster.members:
                    is_canon = int(
                        m.repo_id == cluster.canonical.repo_id and m.sha == cluster.canonical.sha
                    )
                    key = (m.repo_id, m.sha)
                    if existing_by_member.get(key) != survivor_id:
                        self._conn.execute(
                            """
                            INSERT INTO change_unit_members(unit_id, repo_id, sha, is_canonical)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT(repo_id, sha) DO UPDATE SET
                                unit_id = excluded.unit_id,
                                is_canonical = excluded.is_canonical
                            """,
                            (survivor_id, m.repo_id, m.sha, is_canon),
                        )
                        existing_by_member[key] = survivor_id
                        merged_members += 1
                        member_changed = True
                    else:
                        self._conn.execute(
                            """
                            UPDATE change_unit_members
                            SET is_canonical = ?
                            WHERE repo_id = ? AND sha = ? AND is_canonical != ?
                            """,
                            (is_canon, m.repo_id, m.sha, is_canon),
                        )

                actual_dup_count = max(
                    0,
                    int(
                        self._conn.execute(
                            "SELECT COUNT(*) FROM change_unit_members WHERE unit_id = ?",
                            (survivor_id,),
                        ).fetchone()[0]
                    )
                    - 1,
                )
                canon_changed = (
                    prev_canon_repo_id != cluster.canonical.repo_id
                    or prev_canon_sha != cluster.canonical.sha
                )
                merged_seed_reason = "; ".join(seed_reasons)
                owner = existing_by_key.get(cluster.dedup_key)
                new_key = (
                    cluster.dedup_key if (owner is None or owner == survivor_id) else prev_dedup_key
                )
                row_changed = (
                    canon_changed
                    or new_key != prev_dedup_key
                    or int(is_seed) != prev_is_seed
                    or actual_dup_count != prev_dup_count
                    or bool(absorbed_ids)
                )
                if row_changed:
                    self._conn.execute(
                        """
                        UPDATE change_units
                        SET canonical_repo_id = ?, canonical_sha = ?, dedup_key = ?,
                            is_seed = ?, seed_reason = ?, duplicate_count = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            cluster.canonical.repo_id,
                            cluster.canonical.sha,
                            new_key,
                            int(is_seed),
                            merged_seed_reason,
                            actual_dup_count,
                            now,
                            survivor_id,
                        ),
                    )
                    if (
                        new_key != prev_dedup_key
                        and existing_by_key.get(prev_dedup_key) == survivor_id
                    ):
                        existing_by_key.pop(prev_dedup_key, None)
                    existing_by_key[new_key] = survivor_id
                    updated += 1

                if member_changed:
                    self._conn.execute(
                        "DELETE FROM enrich_markers "
                        "WHERE unit_id = ? AND source IN ('trailers', 'vulns')",
                        (survivor_id,),
                    )
                if canon_changed:
                    self._conn.execute(
                        "DELETE FROM enrich_markers WHERE unit_id = ? AND source = 'github'",
                        (survivor_id,),
                    )

            self._conn.commit()
        return {
            "created": created,
            "updated": updated,
            "members_linked": merged_members,
            "merged_units": merged_units,
        }

    def upsert_external_unit(
        self,
        *,
        kind: str,
        repo_id: int,
        external_sha: str,
        dedup_key: str,
        is_seed: bool = False,
        seed_reason: str = "",
    ) -> tuple[int, bool]:
        """Insert a standalone PR or Release change unit if absent.

        Returns ``(unit_id, created)``.
        """
        now = _utc_now()
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM change_units WHERE dedup_key = ?", (dedup_key,)
            ).fetchone()
            if row is not None:
                return int(row["id"]), False
            cur = self._conn.execute(
                """
                INSERT INTO change_units(
                    kind, canonical_repo_id, canonical_sha, dedup_key,
                    is_seed, seed_reason, duplicate_count, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (kind, repo_id, external_sha, dedup_key, int(is_seed), seed_reason, now, now),
            )
            assert cur.lastrowid is not None
            return int(cur.lastrowid), True

    def mark_seed(self, unit_id: int, reason: str) -> None:
        now = _utc_now()
        with self._lock:
            row = self._conn.execute(
                "SELECT seed_reason FROM change_units WHERE id = ?", (unit_id,)
            ).fetchone()
            if row is None:
                return
            existing = str(row["seed_reason"] or "")
            reasons = [r for r in existing.split("; ") if r]
            if reason and reason not in reasons:
                reasons.append(reason)
            self._conn.execute(
                "UPDATE change_units SET is_seed = 1, seed_reason = ?, updated_at = ? WHERE id = ?",
                ("; ".join(reasons), now, unit_id),
            )
            self._conn.commit()

    def _row_to_unit(self, row: sqlite3.Row) -> ChangeUnit:
        return ChangeUnit(
            id=int(row["id"]),
            kind=row["kind"],
            canonical_repo_id=int(row["canonical_repo_id"]),
            canonical_repo=str(row["canonical_repo"]) if "canonical_repo" in row.keys() else "",
            canonical_sha=str(row["canonical_sha"]),
            dedup_key=str(row["dedup_key"]),
            is_seed=bool(row["is_seed"]),
            seed_reason=str(row["seed_reason"] or ""),
            duplicate_count=int(row["duplicate_count"]),
        )

    def list_units(
        self,
        *,
        repo_names: Sequence[str] | None = None,
        kind: str | None = None,
        limit: int | None = None,
    ) -> list[ChangeUnit]:
        clauses: list[str] = []
        params: list[Any] = []
        if repo_names:
            placeholders = ",".join("?" for _ in repo_names)
            clauses.append(f"r.name IN ({placeholders})")
            params.extend(repo_names)
        if kind:
            clauses.append("u.kind = ?")
            params.append(kind)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT u.*, r.name AS canonical_repo
            FROM change_units u
            JOIN repos r ON r.id = u.canonical_repo_id
            {where}
            ORDER BY u.id ASC
        """
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_unit(r) for r in rows]

    def units_needing_enrichment(
        self,
        source: str,
        *,
        repo_names: Sequence[str] | None = None,
        force: bool = False,
        limit: int | None = None,
    ) -> list[ChangeUnit]:
        clauses: list[str] = ["u.kind = 'commit'"]
        params: list[Any] = []
        if not force:
            clauses.append(
                "NOT EXISTS (SELECT 1 FROM enrich_markers em "
                "WHERE em.unit_id = u.id AND em.source = ?)"
            )
            params.append(source)
        if repo_names:
            placeholders = ",".join("?" for _ in repo_names)
            clauses.append(f"r.name IN ({placeholders})")
            params.extend(repo_names)
        where = "WHERE " + " AND ".join(clauses)
        sql = f"""
            SELECT u.*, r.name AS canonical_repo
            FROM change_units u
            JOIN repos r ON r.id = u.canonical_repo_id
            {where}
            ORDER BY u.id ASC
        """
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_unit(r) for r in rows]

    # -------------------------------------------------------------- evidences

    def upsert_evidences(self, evidences: Iterable[Evidence]) -> int:
        now = _utc_now()
        rows = [
            (
                ev.unit_id,
                ev.source,
                ev.external_id,
                ev.title,
                ev.body,
                _json_dumps(ev.labels),
                ev.url,
                _json_dumps(ev.meta),
                now,
            )
            for ev in evidences
        ]
        if not rows:
            return 0
        with self._lock:
            cur = self._conn.executemany(
                """
                INSERT INTO evidences(
                    unit_id, source, external_id, title, body,
                    labels_json, url, meta_json, fetched_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_id, source, external_id) DO UPDATE SET
                    title = excluded.title,
                    body = excluded.body,
                    labels_json = excluded.labels_json,
                    url = excluded.url,
                    meta_json = excluded.meta_json,
                    fetched_at = excluded.fetched_at
                """,
                rows,
            )
            self._conn.commit()
            return max(0, cur.rowcount)

    def mark_enriched(self, unit_id: int, source: str, status: str = "ok") -> None:
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO enrich_markers(unit_id, source, status, fetched_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(unit_id, source) DO UPDATE SET
                    status = excluded.status,
                    fetched_at = excluded.fetched_at
                """,
                (unit_id, source, status, now),
            )
            self._conn.commit()

    def get_evidences(self, unit_id: int) -> list[Evidence]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM evidences WHERE unit_id = ? ORDER BY source, external_id",
                (unit_id,),
            ).fetchall()
        return [
            Evidence(
                unit_id=int(r["unit_id"]),
                source=str(r["source"]),
                external_id=str(r["external_id"]),
                title=str(r["title"]),
                body=str(r["body"]),
                labels=json.loads(r["labels_json"]),
                url=str(r["url"]),
                meta=json.loads(r["meta_json"]),
            )
            for r in rows
        ]

    # ------------------------------------------------------------ code slices

    def upsert_code_slice(self, code_slice: CodeSlice) -> None:
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO code_slices(
                    unit_id, core_diff, changed_functions_json, file_diffs_json,
                    input_hash, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_id) DO UPDATE SET
                    core_diff = excluded.core_diff,
                    changed_functions_json = excluded.changed_functions_json,
                    file_diffs_json = excluded.file_diffs_json,
                    input_hash = excluded.input_hash,
                    updated_at = excluded.updated_at
                """,
                (
                    code_slice.unit_id,
                    code_slice.core_diff,
                    _json_dumps([f.model_dump() for f in code_slice.changed_functions]),
                    _json_dumps(code_slice.file_diffs),
                    code_slice.input_hash,
                    now,
                ),
            )
            self._conn.commit()

    def get_code_slice(
        self, unit_id: int, *, expected_input_hash: str | None = None
    ) -> CodeSlice | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM code_slices WHERE unit_id = ?", (unit_id,)
            ).fetchone()
        if row is None:
            return None
        stored_hash = str(row["input_hash"] or "")
        if expected_input_hash is not None and stored_hash != expected_input_hash:
            return None
        return CodeSlice(
            unit_id=int(row["unit_id"]),
            core_diff=str(row["core_diff"]),
            changed_functions=[
                FunctionSlice.model_validate(x) for x in json.loads(row["changed_functions_json"])
            ],
            file_diffs=json.loads(row["file_diffs_json"]),
            input_hash=stored_hash,
        )

    # --------------------------------------------------------------- verdicts

    def upsert_verdict(
        self,
        *,
        unit_id: int,
        stage: str,
        model: str,
        prompt_hash: str,
        status: str,
        input_hash: str = "",
        result: dict[str, Any] | None = None,
        error: str = "",
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cached_tokens: int = 0,
    ) -> None:
        now = _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO verdicts(
                    unit_id, stage, model, prompt_hash, input_hash, status, result_json, error,
                    prompt_tokens, completion_tokens, cached_tokens, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_id, stage, model, prompt_hash, input_hash) DO UPDATE SET
                    status = excluded.status,
                    result_json = excluded.result_json,
                    error = excluded.error,
                    prompt_tokens = excluded.prompt_tokens,
                    completion_tokens = excluded.completion_tokens,
                    cached_tokens = excluded.cached_tokens,
                    created_at = excluded.created_at
                """,
                (
                    unit_id,
                    stage,
                    model,
                    prompt_hash,
                    input_hash,
                    status,
                    _json_dumps(result or {}),
                    error,
                    prompt_tokens,
                    completion_tokens,
                    cached_tokens,
                    now,
                ),
            )
            self._conn.commit()

    def upsert_verdicts_batch(self, verdicts: Sequence[dict[str, Any]]) -> int:
        """Batch-upsert multiple verdict rows inside a single transaction."""
        if not verdicts:
            return 0
        now = _utc_now()
        rows = [
            (
                int(v["unit_id"]),
                str(v["stage"]),
                str(v["model"]),
                str(v["prompt_hash"]),
                str(v.get("input_hash", "")),
                str(v["status"]),
                _json_dumps(v.get("result") or {}),
                str(v.get("error", "")),
                int(v.get("prompt_tokens", 0)),
                int(v.get("completion_tokens", 0)),
                int(v.get("cached_tokens", 0)),
                now,
            )
            for v in verdicts
        ]
        with self._lock:
            self._conn.executemany(
                """
                INSERT INTO verdicts(
                    unit_id, stage, model, prompt_hash, input_hash, status, result_json, error,
                    prompt_tokens, completion_tokens, cached_tokens, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_id, stage, model, prompt_hash, input_hash) DO UPDATE SET
                    status = excluded.status,
                    result_json = excluded.result_json,
                    error = excluded.error,
                    prompt_tokens = excluded.prompt_tokens,
                    completion_tokens = excluded.completion_tokens,
                    cached_tokens = excluded.cached_tokens,
                    created_at = excluded.created_at
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def get_verdicts_map(
        self,
        stage: str,
        *,
        model: str | None = None,
        prompt_hash: str | None = None,
        input_hash: str | None = None,
        status: str | None = "ok",
    ) -> dict[int, dict[str, Any]]:
        clauses = ["stage = ?"]
        params: list[Any] = [stage]
        if model is not None:
            clauses.append("model = ?")
            params.append(model)
        if prompt_hash is not None:
            clauses.append("prompt_hash = ?")
            params.append(prompt_hash)
        if input_hash is not None:
            clauses.append("input_hash = ?")
            params.append(input_hash)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        sql = f"""
            SELECT * FROM verdicts
            WHERE {" AND ".join(clauses)}
            ORDER BY created_at ASC, id ASC
        """
        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        out: dict[int, dict[str, Any]] = {}
        for r in rows:
            out[int(r["unit_id"])] = {
                "stage": str(r["stage"]),
                "model": str(r["model"]),
                "prompt_hash": str(r["prompt_hash"]),
                "input_hash": str(r["input_hash"] or ""),
                "status": str(r["status"]),
                "result": json.loads(r["result_json"]),
                "error": str(r["error"]),
                "created_at": str(r["created_at"]),
            }
        return out

    def get_verdict_keys(
        self, stage: str, *, model: str, status: str = "ok"
    ) -> set[tuple[int, str, str]]:
        """Return set of ``(unit_id, prompt_hash, input_hash)`` for existing verdicts."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT unit_id, prompt_hash, input_hash FROM verdicts "
                "WHERE stage = ? AND model = ? AND status = ?",
                (stage, model, status),
            ).fetchall()
        return {
            (int(r["unit_id"]), str(r["prompt_hash"]), str(r["input_hash"] or "")) for r in rows
        }

    def get_unit_verdicts(self, unit_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM verdicts WHERE unit_id = ? ORDER BY created_at DESC, id DESC",
                (unit_id,),
            ).fetchall()
        return [
            {
                "stage": str(r["stage"]),
                "model": str(r["model"]),
                "prompt_hash": str(r["prompt_hash"]),
                "input_hash": str(r["input_hash"] or ""),
                "status": str(r["status"]),
                "result": json.loads(r["result_json"]),
                "error": str(r["error"]),
                "prompt_tokens": int(r["prompt_tokens"]),
                "completion_tokens": int(r["completion_tokens"]),
                "cached_tokens": int(r["cached_tokens"]),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    # -------------------------------------------------------------------- cve

    def replace_all_cves(self, entries_by_cve: dict[str, tuple[dict[str, Any], set[str]]]) -> None:
        with self._lock:
            cve_ops.replace_all_cves(self._conn, entries_by_cve)

    def apply_cve_delta(
        self,
        upserted: dict[str, tuple[dict[str, Any], set[str]]],
        deleted_cve_ids: Sequence[str],
    ) -> None:
        with self._lock:
            cve_ops.apply_cve_delta(self._conn, upserted, deleted_cve_ids)

    def reconcile_vulns_evidences(
        self, *, repo_names: Sequence[str] | None = None
    ) -> dict[str, int]:
        with self._lock:
            return cve_ops.reconcile_vulns_evidences(self._conn, repo_names=repo_names)

    # ---------------------------------------------------------------- reviews

    def upsert_review(self, review: ReviewRecord) -> ReviewRecord:
        now = review.updated_at or _utc_now()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO reviews(unit_id, verdict, tags_json, note, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(unit_id) DO UPDATE SET
                    verdict = excluded.verdict,
                    tags_json = excluded.tags_json,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                """,
                (review.unit_id, review.verdict, _json_dumps(review.tags), review.note, now),
            )
            self._conn.commit()
        return review.model_copy(update={"updated_at": now})

    def get_review(self, unit_id: int) -> ReviewRecord:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM reviews WHERE unit_id = ?", (unit_id,)
            ).fetchone()
        if row is None:
            return ReviewRecord(unit_id=unit_id)
        return ReviewRecord(
            unit_id=int(row["unit_id"]),
            verdict=row["verdict"],
            tags=json.loads(row["tags_json"]),
            note=str(row["note"]),
            updated_at=str(row["updated_at"]),
        )

    def list_tags(self) -> list[str]:
        tags: set[str] = set()
        with self._lock:
            rows = self._conn.execute("SELECT tags_json FROM reviews").fetchall()
        for r in rows:
            for t in json.loads(r["tags_json"]):
                if isinstance(t, str) and t.strip():
                    tags.add(t.strip())
        return sorted(tags)

    # ---------------------------------------------------------------- dossiers

    def resolve_unit_id(self, identifier: str) -> int | None:
        ref = identifier.strip()
        if not ref:
            return None
        with self._lock:
            if ref.isdigit():
                row = self._conn.execute(
                    "SELECT id FROM change_units WHERE id = ?", (int(ref),)
                ).fetchone()
                if row:
                    return int(row["id"])
            # Exact canonical SHA or member SHA match
            row = self._conn.execute(
                "SELECT id FROM change_units WHERE canonical_sha = ?", (ref,)
            ).fetchone()
            if row:
                return int(row["id"])
            row = self._conn.execute(
                "SELECT unit_id FROM change_unit_members WHERE sha = ? LIMIT 1", (ref,)
            ).fetchone()
            if row:
                return int(row["unit_id"])
            if len(ref) >= 6:
                pattern = f"{ref}%"
                row = self._conn.execute(
                    "SELECT id FROM change_units WHERE canonical_sha LIKE ? LIMIT 1", (pattern,)
                ).fetchone()
                if row:
                    return int(row["id"])
                row = self._conn.execute(
                    "SELECT unit_id FROM change_unit_members WHERE sha LIKE ? LIMIT 1", (pattern,)
                ).fetchone()
                if row:
                    return int(row["unit_id"])
        return None

    def get_unit_dossier(self, identifier: str | int) -> dict[str, Any] | None:
        unit_id = (
            int(identifier)
            if isinstance(identifier, int)
            else self.resolve_unit_id(str(identifier))
        )
        if unit_id is None:
            return None
        with self._lock:
            urow = self._conn.execute(
                """
                SELECT u.*, r.name AS canonical_repo
                FROM change_units u
                JOIN repos r ON r.id = u.canonical_repo_id
                WHERE u.id = ?
                """,
                (unit_id,),
            ).fetchone()
            if urow is None:
                return None
            unit = self._row_to_unit(urow)
            member_rows = self._conn.execute(
                """
                SELECT r.name AS repo, m.sha, m.is_canonical
                FROM change_unit_members m
                JOIN repos r ON r.id = m.repo_id
                WHERE m.unit_id = ?
                ORDER BY m.is_canonical DESC, r.name ASC
                """,
                (unit_id,),
            ).fetchall()

        commit = self.get_commit(unit.canonical_repo_id, unit.canonical_sha)
        evidences = self.get_evidences(unit_id)
        code_slice = self.get_code_slice(unit_id)
        verdicts = self.get_unit_verdicts(unit_id)
        review = self.get_review(unit_id)

        latest_by_stage: dict[str, dict[str, Any]] = {}
        latest_errors: dict[str, dict[str, Any]] = {}
        for v in verdicts:
            if v["status"] == "ok":
                latest_by_stage.setdefault(v["stage"], v)
            else:
                latest_errors.setdefault(v["stage"], v)

        return {
            "unit": unit.model_dump(),
            "commit": commit.model_dump() if commit else None,
            "members": [dict(r) for r in member_rows],
            "evidences": [e.model_dump() for e in evidences],
            "code_slice": code_slice.model_dump() if code_slice else None,
            "verdicts": latest_by_stage,
            "latest_errors": latest_errors,
            "verdict_history": verdicts,
            "review": review.model_dump(),
        }

    def query_units_summary(
        self,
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
        """Fast 2-phase SQL-paginated summary query for the web viewer and CLI."""
        with self._lock:
            return query_ops.query_units_summary_fast(
                self._conn,
                repo=repo,
                layer=layer,
                fix_kind=fix_kind,
                review_verdict=review_verdict,
                source=source,
                seed_only=seed_only,
                query=query,
                limit=limit,
                offset=offset,
            )

    def get_status_summary(self) -> dict[str, Any]:
        with self._lock:
            return query_ops.get_status_summary_data(self._conn, str(self.db_path))
