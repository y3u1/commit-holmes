# CommitHolmes (`holmes`)

Incremental, multi-source vulnerability & bug-fix commit detective for Git repositories.

CommitHolmes replaces brittle JSONL-relay scripts with a clean **SQLite-backed** pipeline that:

1. **Stays fresh & incremental** — tracks `(repo, sha)` in SQLite so `holmes sync && holmes collect` only processes new commits without invalidating prior LLM verdicts or human reviews.
2. **Deduplicates *before* enrichment & LLM** — clusters cherry-picks and backports across repositories via `patch-id`, `Change-Id`, `blob_sig`, and normalized subject so each logical fix is enriched and judged once.
3. **Fuses multi-source evidence** — combines Git commit trailers (`Fixes:`, `CVE-`, `Cc: stable`, `Link:`, `Bug:`), **GitHub PR / Issue / Review / Release Notes** (GraphQL batched), **Linux CNA `vulns.git`**, and optional **lore.kernel.org** / **Gerrit** threads.
4. **Cuts redundancy with lazy AST slicing** — never stores full files inline by default; lazily extracts trimmed unified diffs + **`tree-sitter-c` before/after changed function bodies** only for verification candidates. Full source can still be attached on demand with `holmes export --with-full-source`.
5. **Provides a concise CLI (`holmes`) & SQLite-backed Web Viewer** — built with Typer, Rich, Pydantic v2, httpx, tree-sitter, and stdlib SQLite/HTTP.

## Architecture

```text
holmes sync        Fetch configured Git repos + Linux vulns.git
    │
    ▼
holmes collect     Zero-blob batched Git plumbing + cross-repo dedup -> change_units
    │
    ▼
holmes enrich      Pluggable enrichers: trailers | github (GraphQL) | vulns | lore | gerrit
    │
    ▼
holmes run         Rule filter -> Stage A screen -> lazy tree-sitter-c slice -> Stage B verify
    │
    ▼
holmes export      --profile slim|standard|full [--with-full-source] --format jsonl|csv
holmes view        Local web reviewer reading/writing SQLite directly
```

## Installation

Requires Python 3.11+, `git`, and [`uv`](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/y3u1/commit-holmes.git
cd commit-holmes
uv sync
```

## Quickstart

```bash
# 1. Generate holmes.toml (optionally auto-discovering local repos)
uv run holmes init --scan-dir /path/to/repos

# 2. Configure credentials (optional GITHUB_TOKEN falls back to `gh auth token`)
cp .env.example .env
uv run holmes check --ping

# 3. Sync repos + Linux vulns.git, collect incrementally, enrich multi-source evidences
uv run holmes sync
uv run holmes collect
uv run holmes enrich --source trailers --source github --source vulns

# 4. Run full funnel (rules + LLM screen + AST slice + LLM verify)
uv run holmes run --workers 8 --export out/vulns.jsonl

# 5. Inspect, audit, or review in browser
uv run holmes status
uv run holmes inspect <sha-or-unit-id> --funcs
uv run holmes sample -o out/audit_sample.jsonl --per-group 30
uv run holmes view
```

## CLI Reference

| Command | Purpose |
| --- | --- |
| `holmes init [PATH]` | Generate `holmes.toml` (supports `--scan-dir`) |
| `holmes add <TARGET>` | Add a local repo path or remote Git URL (auto-cloned on `sync`) |
| `holmes check [--ping]` | Validate config, GitHub token (`env` / `.env` / `gh`), and LLM endpoint |
| `holmes sync [--repo ...]` | Auto-clone missing repos, `git fetch` existing repos, and update `vulns.git` |
| `holmes collect [--since ...] [--until ...]` | Lightweight batched commit indexing + cross-repo dedup |
| `holmes enrich -s ...` | Run enrichers (`trailers`, `github`, `vulns`, `lore`, `gerrit`) |
| `holmes run [OPTIONS]` | End-to-end incremental pipeline |
| `holmes status [--json]` | Repo freshness, dedup savings, evidence coverage, funnel counts |
| `holmes inspect <REF>` | View full evidence dossier, verdicts, diff, and AST function slices |
| `holmes export -o <PATH>` | Export `jsonl` / `csv` with `--profile slim\|standard\|full` and `--with-full-source` |
| `holmes sample -o <PATH>` | Stratified random audit sample across funnel stages |
| `holmes view` | Launch SQLite-backed web review UI (`j`/`k`, `1`/`2`/`3`, `t`) |

## Customizing Repositories & Target Commits

Use `holmes.toml` (see [holmes.example.toml](holmes.example.toml)):

- **`[[repos]]`**: specify local `path` or `remote_url` (missing repos with `auto_clone = true` are cloned automatically by `holmes sync`), `paths`, `ext`, `refs`, `all_refs`, `no_merges`, `ingest_prs`, `ingest_releases`, and per-repo `domain_hint`.
- **`[filter]`**: deterministic pre-LLM rules — `include_keywords` (`boost` or `require` mode), `fast_track_keywords`, `exclude_keywords`, `include_paths` / `exclude_paths`, `include_authors` / `exclude_authors`, `security_labels`, `bug_labels`, `require_fixes_or_cve`, and `since` / `until`. Changing any `[filter]` option automatically invalidates cached rule verdicts.
- **`[prompt]`**: customize what the LLM looks for — `target`, `include_criteria`, `exclude_criteria`, `extra_instructions`, custom `layers` / `fix_kinds` vocabularies, or custom `screen_template` / `verify_template` files. Changing any `[prompt]` option automatically updates `prompt_hash` so cached verdicts never go stale.

## Configuration

See [holmes.example.toml](holmes.example.toml) for a complete template covering GitHub repositories, scoped Linux kernel monorepos (partial-clone safe), release-drop repositories (`ingest_prs = true`, `ingest_releases = true`), and Gerrit repositories.

## Development

```bash
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

## License

MIT © 2026 y3u1
