"""SQLite schema definition, initialization, and migrations (WAL mode)."""

from __future__ import annotations

import sqlite3

from commit_holmes.analysis.dedup import normalize_subject

SCHEMA_VERSION = "3"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    local_path TEXT NOT NULL,
    remote_url TEXT NOT NULL DEFAULT '',
    forge TEXT NOT NULL DEFAULT 'other',
    github_repo TEXT NOT NULL DEFAULT '',
    paths_json TEXT NOT NULL DEFAULT '[]',
    config_json TEXT NOT NULL DEFAULT '{}',
    last_head TEXT NOT NULL DEFAULT '',
    last_synced_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS commits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    sha TEXT NOT NULL,
    parents_json TEXT NOT NULL,
    is_merge INTEGER NOT NULL,
    author_name TEXT NOT NULL,
    author_email TEXT NOT NULL,
    author_date TEXT NOT NULL,
    subject TEXT NOT NULL,
    norm_subject TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL,
    files_json TEXT NOT NULL,
    trailers_json TEXT NOT NULL,
    patch_id TEXT,
    blob_sig TEXT,
    change_id TEXT,
    collected_at TEXT NOT NULL,
    UNIQUE(repo_id, sha)
);

CREATE INDEX IF NOT EXISTS idx_commits_repo_date ON commits(repo_id, author_date DESC);
CREATE INDEX IF NOT EXISTS idx_commits_repo_sha_date
    ON commits(repo_id, sha, author_date, subject);
CREATE INDEX IF NOT EXISTS idx_commits_patch_id ON commits(patch_id);
CREATE INDEX IF NOT EXISTS idx_commits_change_id ON commits(change_id);
CREATE INDEX IF NOT EXISTS idx_commits_blob_sig ON commits(blob_sig);

CREATE TABLE IF NOT EXISTS change_units (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL DEFAULT 'commit',
    canonical_repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    canonical_sha TEXT NOT NULL,
    dedup_key TEXT UNIQUE NOT NULL,
    is_seed INTEGER NOT NULL DEFAULT 0,
    seed_reason TEXT NOT NULL DEFAULT '',
    duplicate_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_units_canonical ON change_units(canonical_repo_id, canonical_sha);
CREATE INDEX IF NOT EXISTS idx_units_kind ON change_units(kind);
CREATE INDEX IF NOT EXISTS idx_units_seed ON change_units(is_seed);

CREATE TABLE IF NOT EXISTS change_unit_members (
    unit_id INTEGER NOT NULL REFERENCES change_units(id) ON DELETE CASCADE,
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    sha TEXT NOT NULL,
    is_canonical INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repo_id, sha)
);

CREATE INDEX IF NOT EXISTS idx_members_unit ON change_unit_members(unit_id);
CREATE INDEX IF NOT EXISTS idx_members_sha ON change_unit_members(sha);

CREATE TABLE IF NOT EXISTS evidences (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id INTEGER NOT NULL REFERENCES change_units(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    labels_json TEXT NOT NULL DEFAULT '[]',
    url TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    fetched_at TEXT NOT NULL,
    UNIQUE(unit_id, source, external_id)
);

CREATE INDEX IF NOT EXISTS idx_evidences_unit_source ON evidences(unit_id, source);
CREATE INDEX IF NOT EXISTS idx_evidences_source ON evidences(source);

CREATE TABLE IF NOT EXISTS enrich_markers (
    unit_id INTEGER NOT NULL REFERENCES change_units(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    PRIMARY KEY (unit_id, source)
);

CREATE TABLE IF NOT EXISTS cve_entries (
    cve_id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    program_files_json TEXT NOT NULL DEFAULT '[]',
    cwes_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cve_commit_mappings (
    cve_id TEXT NOT NULL REFERENCES cve_entries(cve_id) ON DELETE CASCADE,
    sha TEXT NOT NULL,
    PRIMARY KEY (cve_id, sha)
);

CREATE INDEX IF NOT EXISTS idx_cve_map_sha ON cve_commit_mappings(sha);

CREATE TABLE IF NOT EXISTS code_slices (
    unit_id INTEGER PRIMARY KEY REFERENCES change_units(id) ON DELETE CASCADE,
    core_diff TEXT NOT NULL,
    changed_functions_json TEXT NOT NULL,
    file_diffs_json TEXT NOT NULL,
    input_hash TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id INTEGER NOT NULL REFERENCES change_units(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    input_hash TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    result_json TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(unit_id, stage, model, prompt_hash, input_hash)
);

CREATE INDEX IF NOT EXISTS idx_verdicts_lookup
    ON verdicts(stage, model, prompt_hash, status);
CREATE INDEX IF NOT EXISTS idx_verdicts_unit ON verdicts(unit_id, stage);
CREATE INDEX IF NOT EXISTS idx_verdicts_latest
    ON verdicts(unit_id, stage, status, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS reviews (
    unit_id INTEGER PRIMARY KEY REFERENCES change_units(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL DEFAULT 'unreviewed',
    tags_json TEXT NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
"""


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return {str(r[1]) for r in rows}


def _migrate_schema(conn: sqlite3.Connection) -> None:
    commit_cols = _table_columns(conn, "commits")
    if "norm_subject" not in commit_cols:
        conn.execute("ALTER TABLE commits ADD COLUMN norm_subject TEXT NOT NULL DEFAULT ''")
        rows = conn.execute("SELECT id, message, subject FROM commits").fetchall()
        conn.executemany(
            "UPDATE commits SET norm_subject = ? WHERE id = ?",
            [(normalize_subject(str(r[1] or r[2] or "")), int(r[0])) for r in rows],
        )

    slice_cols = _table_columns(conn, "code_slices")
    if "input_hash" not in slice_cols:
        conn.execute("ALTER TABLE code_slices ADD COLUMN input_hash TEXT NOT NULL DEFAULT ''")

    verdict_cols = _table_columns(conn, "verdicts")
    if "input_hash" not in verdict_cols:
        conn.execute(
            """
            CREATE TABLE verdicts_v2 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                unit_id INTEGER NOT NULL REFERENCES change_units(id) ON DELETE CASCADE,
                stage TEXT NOT NULL,
                model TEXT NOT NULL,
                prompt_hash TEXT NOT NULL,
                input_hash TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                result_json TEXT NOT NULL DEFAULT '{}',
                error TEXT NOT NULL DEFAULT '',
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                cached_tokens INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE(unit_id, stage, model, prompt_hash, input_hash)
            )
            """
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO verdicts_v2(
                id, unit_id, stage, model, prompt_hash, input_hash, status, result_json,
                error, prompt_tokens, completion_tokens, cached_tokens, created_at
            )
            SELECT
                id, unit_id, stage, model, prompt_hash, '', status, result_json,
                error, prompt_tokens, completion_tokens, cached_tokens, created_at
            FROM verdicts
            """
        )
        conn.execute("DROP TABLE verdicts")
        conn.execute("ALTER TABLE verdicts_v2 RENAME TO verdicts")

    conn.execute("CREATE INDEX IF NOT EXISTS idx_commits_norm_subject ON commits(norm_subject)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_commits_repo_sha_date "
        "ON commits(repo_id, sha, author_date, subject)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_members_sha ON change_unit_members(sha)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_cve_map_sha ON cve_commit_mappings(sha)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_verdicts_lookup "
        "ON verdicts(stage, model, prompt_hash, status)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_verdicts_unit ON verdicts(unit_id, stage)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_verdicts_latest "
        "ON verdicts(unit_id, stage, status, created_at DESC, id DESC)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_verdicts_input "
        "ON verdicts(unit_id, stage, model, prompt_hash, input_hash, status)"
    )


def init_schema(conn: sqlite3.Connection) -> None:
    """Apply WAL pragmas, create tables/indexes idempotently, and run migrations."""
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA_SQL)
    _migrate_schema(conn)
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
        (SCHEMA_VERSION,),
    )
    conn.commit()
