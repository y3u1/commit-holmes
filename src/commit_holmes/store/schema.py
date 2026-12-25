"""SQLite schema definition and initialization (WAL mode)."""

from __future__ import annotations

import sqlite3

SCHEMA_VERSION = "1"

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

CREATE TABLE IF NOT EXISTS code_slices (
    unit_id INTEGER PRIMARY KEY REFERENCES change_units(id) ON DELETE CASCADE,
    core_diff TEXT NOT NULL,
    changed_functions_json TEXT NOT NULL,
    file_diffs_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verdicts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    unit_id INTEGER NOT NULL REFERENCES change_units(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    model TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL DEFAULT '{}',
    error TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE(unit_id, stage, model, prompt_hash)
);

CREATE INDEX IF NOT EXISTS idx_verdicts_lookup ON verdicts(stage, model, prompt_hash, status);
CREATE INDEX IF NOT EXISTS idx_verdicts_unit ON verdicts(unit_id, stage);

CREATE TABLE IF NOT EXISTS reviews (
    unit_id INTEGER PRIMARY KEY REFERENCES change_units(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL DEFAULT 'unreviewed',
    tags_json TEXT NOT NULL DEFAULT '[]',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
"""


def init_schema(conn: sqlite3.Connection) -> None:
    """Apply WAL pragmas and create tables/indexes idempotently."""
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.executescript(SCHEMA_SQL)
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('schema_version', ?)",
        (SCHEMA_VERSION,),
    )
    conn.commit()
