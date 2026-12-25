"""Thread-safe SQLite repository for CommitHolmes."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from commit_holmes.analysis.dedup import DedupCluster
from commit_holmes.config import RepoConfig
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

    # ------------------------------------------------------------------ repos

    def upsert_repo(self, cfg: RepoConfig) -> int:
        now = _utc_now()
        forge = cfg.resolved_forge()
        gh_repo = cfg.resolved_github_repo() or ""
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
                    cfg.remote_url,
                    forge,
                    gh_repo,
                    _json_dumps(cfg.paths),
                    _json_dumps(cfg.model_dump(mode="json")),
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
                    author_date, subject, message, files_json, trailers_json,
                    patch_id, blob_sig, change_id, collected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        """Upsert deduplicated clusters while preserving existing ``change_units.id``.

        Existing evidences, code_slices, verdicts, and reviews remain attached to their
        unit IDs across incremental ``collect`` runs.
        """
        now = _utc_now()
        created = 0
        updated = 0
        merged_members = 0
        with self._lock:
            existing_by_member: dict[tuple[int, str], int] = {
                (int(r["repo_id"]), str(r["sha"])): int(r["unit_id"])
                for r in self._conn.execute(
                    "SELECT unit_id, repo_id, sha FROM change_unit_members"
                ).fetchall()
            }
            existing_by_key: dict[str, int] = {
                str(r["dedup_key"]): int(r["id"])
                for r in self._conn.execute("SELECT id, dedup_key FROM change_units").fetchall()
            }

            for cluster in clusters:
                unit_id: int | None = None
                for m in cluster.members:
                    found = existing_by_member.get((m.repo_id, m.sha))
                    if found is not None:
                        unit_id = found
                        break
                if unit_id is None:
                    unit_id = existing_by_key.get(cluster.dedup_key)

                dup_count = max(0, len(cluster.members) - 1)
                if unit_id is None:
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
                else:
                    # Only update dedup_key if not colliding with another unit.
                    owner = existing_by_key.get(cluster.dedup_key)
                    new_key = cluster.dedup_key if (owner is None or owner == unit_id) else None
                    if new_key is not None:
                        self._conn.execute(
                            """
                            UPDATE change_units
                            SET canonical_repo_id = ?, canonical_sha = ?, dedup_key = ?,
                                duplicate_count = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (
                                cluster.canonical.repo_id,
                                cluster.canonical.sha,
                                new_key,
                                dup_count,
                                now,
                                unit_id,
                            ),
                        )
                        existing_by_key[new_key] = unit_id
                    else:
                        self._conn.execute(
                            """
                            UPDATE change_units
                            SET canonical_repo_id = ?, canonical_sha = ?,
                                duplicate_count = ?, updated_at = ?
                            WHERE id = ?
                            """,
                            (
                                cluster.canonical.repo_id,
                                cluster.canonical.sha,
                                dup_count,
                                now,
                                unit_id,
                            ),
                        )
                    updated += 1

                for m in cluster.members:
                    is_canon = int(
                        m.repo_id == cluster.canonical.repo_id and m.sha == cluster.canonical.sha
                    )
                    key = (m.repo_id, m.sha)
                    if existing_by_member.get(key) != unit_id:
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
                        existing_by_member[key] = unit_id
                        merged_members += 1
                    else:
                        self._conn.execute(
                            """
                            UPDATE change_unit_members
                            SET is_canonical = ?
                            WHERE repo_id = ? AND sha = ?
                            """,
                            (is_canon, m.repo_id, m.sha),
                        )

            self._conn.commit()
        return {"created": created, "updated": updated, "members_linked": merged_members}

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
                    unit_id, core_diff, changed_functions_json, file_diffs_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(unit_id) DO UPDATE SET
                    core_diff = excluded.core_diff,
                    changed_functions_json = excluded.changed_functions_json,
                    file_diffs_json = excluded.file_diffs_json,
                    updated_at = excluded.updated_at
                """,
                (
                    code_slice.unit_id,
                    code_slice.core_diff,
                    _json_dumps([f.model_dump() for f in code_slice.changed_functions]),
                    _json_dumps(code_slice.file_diffs),
                    now,
                ),
            )
            self._conn.commit()

    def get_code_slice(self, unit_id: int) -> CodeSlice | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM code_slices WHERE unit_id = ?", (unit_id,)
            ).fetchone()
        if row is None:
            return None
        return CodeSlice(
            unit_id=int(row["unit_id"]),
            core_diff=str(row["core_diff"]),
            changed_functions=[
                FunctionSlice.model_validate(x) for x in json.loads(row["changed_functions_json"])
            ],
            file_diffs=json.loads(row["file_diffs_json"]),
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
                    unit_id, stage, model, prompt_hash, status, result_json, error,
                    prompt_tokens, completion_tokens, cached_tokens, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(unit_id, stage, model, prompt_hash) DO UPDATE SET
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

    def get_verdicts_map(
        self,
        stage: str,
        *,
        model: str | None = None,
        prompt_hash: str | None = None,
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
                "status": str(r["status"]),
                "result": json.loads(r["result_json"]),
                "error": str(r["error"]),
                "created_at": str(r["created_at"]),
            }
        return out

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
        for v in verdicts:
            latest_by_stage.setdefault(v["stage"], v)

        return {
            "unit": unit.model_dump(),
            "commit": commit.model_dump() if commit else None,
            "members": [dict(r) for r in member_rows],
            "evidences": [e.model_dump() for e in evidences],
            "code_slice": code_slice.model_dump() if code_slice else None,
            "verdicts": latest_by_stage,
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
        """Paginated summary query for the web viewer and CLI."""
        units = self.list_units(repo_names=[repo] if repo else None)
        rule_map = self.get_verdicts_map("rule")
        screen_map = self.get_verdicts_map("screen")
        verify_map = self.get_verdicts_map("verify")

        with self._lock:
            ev_sources_map: dict[int, set[str]] = {}
            for r in self._conn.execute(
                "SELECT DISTINCT unit_id, source FROM evidences"
            ).fetchall():
                ev_sources_map.setdefault(int(r["unit_id"]), set()).add(str(r["source"]))
            review_map: dict[int, dict[str, Any]] = {
                int(r["unit_id"]): {
                    "verdict": str(r["verdict"]),
                    "tags": json.loads(r["tags_json"]),
                    "note": str(r["note"]),
                }
                for r in self._conn.execute("SELECT * FROM reviews").fetchall()
            }
            commit_meta_map: dict[tuple[int, str], dict[str, str]] = {
                (int(r["repo_id"]), str(r["sha"])): {
                    "subject": str(r["subject"]),
                    "author_date": str(r["author_date"]),
                    "author_name": str(r["author_name"]),
                }
                for r in self._conn.execute(
                    "SELECT repo_id, sha, subject, author_date, author_name FROM commits"
                ).fetchall()
            }

        q_lower = (query or "").strip().lower()
        items: list[dict[str, Any]] = []
        for u in units:
            if seed_only and not u.is_seed:
                continue
            sources = sorted(ev_sources_map.get(u.id, set()))
            if source and source not in sources:
                continue
            verify_res = (verify_map.get(u.id) or {}).get("result") or {}
            screen_res = (screen_map.get(u.id) or {}).get("result") or {}
            rule_res = (rule_map.get(u.id) or {}).get("result") or {}
            rev = review_map.get(u.id) or {"verdict": "unreviewed", "tags": [], "note": ""}

            u_layer = str(verify_res.get("layer") or "")
            u_fix_kind = str(verify_res.get("fix_kind") or "")
            if layer and u_layer != layer:
                continue
            if fix_kind and u_fix_kind != fix_kind:
                continue
            if review_verdict and rev["verdict"] != review_verdict:
                continue

            cmeta = commit_meta_map.get((u.canonical_repo_id, u.canonical_sha)) or {}
            subject = cmeta.get("subject", "")
            author_date = cmeta.get("author_date", "")
            if not subject and u.kind != "commit":
                evs = self.get_evidences(u.id)
                if evs:
                    subject = evs[0].title
                    author_date = str(
                        evs[0].meta.get("merged_at") or evs[0].meta.get("published_at") or ""
                    )

            if q_lower:
                haystack = " ".join(
                    [
                        u.canonical_sha,
                        u.canonical_repo,
                        subject,
                        u.seed_reason,
                        " ".join(rev["tags"]),
                    ]
                ).lower()
                if q_lower not in haystack:
                    continue

            items.append(
                {
                    "id": u.id,
                    "kind": u.kind,
                    "repo": u.canonical_repo,
                    "sha": u.canonical_sha,
                    "short_sha": u.canonical_sha[:12],
                    "subject": subject,
                    "author_date": author_date,
                    "is_seed": u.is_seed,
                    "seed_reason": u.seed_reason,
                    "duplicate_count": u.duplicate_count,
                    "sources": sources,
                    "rule_action": str(rule_res.get("action") or ""),
                    "is_relevant": screen_res.get("is_relevant"),
                    "confidence": screen_res.get("confidence"),
                    "is_vuln_fix": verify_res.get("is_vuln_fix"),
                    "fix_kind": u_fix_kind,
                    "layer": u_layer,
                    "review_verdict": rev["verdict"],
                    "tags": rev["tags"],
                }
            )

        items.sort(key=lambda x: (x["author_date"], x["id"]), reverse=True)
        total = len(items)
        page = items[offset : offset + limit]
        return {"total": total, "offset": offset, "limit": limit, "items": page}

    def get_status_summary(self) -> dict[str, Any]:
        with self._lock:
            repo_rows = self._conn.execute(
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
            total_commits = int(self._conn.execute("SELECT COUNT(*) FROM commits").fetchone()[0])
            total_units = int(self._conn.execute("SELECT COUNT(*) FROM change_units").fetchone()[0])
            commit_units = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM change_units WHERE kind = 'commit'"
                ).fetchone()[0]
            )
            pr_units = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM change_units WHERE kind = 'pr'"
                ).fetchone()[0]
            )
            release_units = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM change_units WHERE kind = 'release'"
                ).fetchone()[0]
            )
            seed_units = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM change_units WHERE is_seed = 1"
                ).fetchone()[0]
            )
            ev_rows = self._conn.execute(
                "SELECT source, COUNT(*) AS cnt, COUNT(DISTINCT unit_id) AS units "
                "FROM evidences GROUP BY source ORDER BY source"
            ).fetchall()
            slices_count = int(self._conn.execute("SELECT COUNT(*) FROM code_slices").fetchone()[0])
            rule_rows = self._conn.execute(
                "SELECT json_extract(result_json, '$.action') AS action, COUNT(*) AS cnt "
                "FROM verdicts WHERE stage = 'rule' AND status = 'ok' GROUP BY action"
            ).fetchall()
            screen_hits = int(
                self._conn.execute(
                    "SELECT COUNT(DISTINCT unit_id) FROM verdicts "
                    "WHERE stage = 'screen' AND status = 'ok' "
                    "AND json_extract(result_json, '$.is_relevant') = 1"
                ).fetchone()[0]
            )
            screen_total = int(
                self._conn.execute(
                    "SELECT COUNT(DISTINCT unit_id) FROM verdicts "
                    "WHERE stage = 'screen' AND status = 'ok'"
                ).fetchone()[0]
            )
            verify_total = int(
                self._conn.execute(
                    "SELECT COUNT(DISTINCT unit_id) FROM verdicts "
                    "WHERE stage = 'verify' AND status = 'ok'"
                ).fetchone()[0]
            )
            verify_vulns = int(
                self._conn.execute(
                    "SELECT COUNT(DISTINCT unit_id) FROM verdicts "
                    "WHERE stage = 'verify' AND status = 'ok' "
                    "AND json_extract(result_json, '$.is_vuln_fix') = 1"
                ).fetchone()[0]
            )
            reviews_done = int(
                self._conn.execute(
                    "SELECT COUNT(*) FROM reviews WHERE verdict != 'unreviewed'"
                ).fetchone()[0]
            )

        return {
            "db_path": str(self.db_path),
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
                str(r["source"]): {"count": int(r["cnt"]), "units": int(r["units"])}
                for r in ev_rows
            },
            "funnel": {
                "rules": {str(r["action"]): int(r["cnt"]) for r in rule_rows},
                "screen_total": screen_total,
                "screen_hits": screen_hits,
                "verify_total": verify_total,
                "verify_vuln_fixes": verify_vulns,
            },
        }
