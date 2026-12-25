"""Concise Typer + Rich CLI for CommitHolmes (`holmes`)."""

from __future__ import annotations

import json
import os
import sys
import webbrowser
from pathlib import Path
from typing import Annotated

import httpx
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from commit_holmes import __version__
from commit_holmes.analysis.llm_client import LLMClient, LLMConfig
from commit_holmes.config import (
    DEFAULT_CONFIG_NAME,
    HolmesConfig,
    load_config,
    resolve_config_path,
    resolve_github_token,
)
from commit_holmes.git.plumbing import (
    check_repo,
    get_remote_url,
    is_kernel_monorepo,
    sanitize_remote_url,
    verify_repo_identity,
)
from commit_holmes.pipeline.collect import run_collect
from commit_holmes.pipeline.enrich import run_enrich
from commit_holmes.pipeline.export import run_export
from commit_holmes.pipeline.sample import run_sample
from commit_holmes.pipeline.screen import run_rules, run_screen, run_verify
from commit_holmes.pipeline.sync import run_sync
from commit_holmes.sources import DEFAULT_SOURCES
from commit_holmes.store.repository import HolmesStore
from commit_holmes.viewer.server import create_server

app = typer.Typer(
    name="holmes",
    no_args_is_help=True,
    add_completion=False,
    help="Incremental multi-source vulnerability & bug-fix commit detective.",
)
console = Console()
err_console = Console(stderr=True)

ConfigOpt = Annotated[
    Path | None,
    typer.Option("--config", "-c", help="Path to holmes.toml config file."),
]
DbOpt = Annotated[
    Path | None,
    typer.Option("--db", help="Override SQLite database path."),
]


def _load(config: Path | None, db: Path | None) -> HolmesConfig:
    try:
        return load_config(config, db_override=db)
    except (FileNotFoundError, ValueError) as exc:
        err_console.print(f"[red]Config error:[/red] {exc}")
        raise typer.Exit(code=2) from None


def _make_llm(cfg: HolmesConfig, *, workers: int | None = None) -> LLMClient:
    if not (cfg.llm.api_key and cfg.llm.base_url and cfg.llm.model):
        err_console.print(
            "[red]Missing LLM config.[/red] Set OPENAI_API_KEY, OPENAI_BASE_URL, and OPENAI_MODEL "
            "in environment or .env (see .env.example)."
        )
        raise typer.Exit(code=2)
    return LLMClient(
        LLMConfig(
            api_key=cfg.llm.api_key,
            base_url=cfg.llm.base_url,
            model=cfg.llm.model,
            workers=workers or cfg.llm.workers,
            cache_dir=cfg.llm.cache_dir,
            json_mode=cfg.llm.json_mode,
            timeout=cfg.llm.timeout,
        )
    )


def _discover_repos(scan_dir: Path) -> list[Path]:
    found: list[Path] = []
    if not scan_dir.is_dir():
        return found
    for dirpath, dirs, _files in os.walk(scan_dir, topdown=True):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        current = Path(dirpath)
        if current != scan_dir and (current / ".git").exists():
            found.append(current.resolve())
            dirs[:] = []
    return found


@app.callback(invoke_without_command=True)
def _root_callback(
    version: Annotated[
        bool, typer.Option("--version", "-V", help="Show version and exit.")
    ] = False,
) -> None:
    if version:
        console.print(f"commit-holmes {__version__}")
        raise typer.Exit(0)


@app.command()
def init(
    config_path: Annotated[
        Path, typer.Argument(help="Target TOML config file to generate.")
    ] = Path(DEFAULT_CONFIG_NAME),
    scan_dir: Annotated[
        Path | None, typer.Option("--scan-dir", help="Auto-discover Git repos in this directory.")
    ] = None,
    db: Annotated[Path, typer.Option("--db", help="SQLite DB path.")] = Path(".holmes/holmes.db"),
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing config.")] = False,
) -> None:
    """Create a declarative ``holmes.toml`` configuration file."""
    if config_path.exists() and not force:
        err_console.print(f"[red]Already exists:[/red] {config_path} (use --force to overwrite)")
        raise typer.Exit(2)

    lines = [
        f'db_path = "{db.as_posix()}"',
        'domain = "linux_npu_driver"',
        "max_file_bytes = 1048576",
        "max_diff_chars = 16000",
        "min_conf = 3",
        'default_layers = ["kernel_driver", "firmware_interface"]',
        'default_fix_kinds = ["vuln_fix", "bug_fix"]',
        "",
        "[vulns]",
        "enabled = true",
        'path = ".holmes/vulns.git"',
        'remote_url = "https://git.kernel.org/pub/scm/linux/security/vulns.git"',
        "",
        "[llm]",
        "workers = 8",
        "timeout = 60.0",
        "json_mode = true",
        'cache_dir = ".holmes/llm_cache"',
        "",
        "# Optional deterministic commit filtering rules:",
        "# [filter]",
        '# include_keywords = ["race", "uaf", "deadlock", "overflow", "leak"]',
        '# include_mode = "boost"  # or "require" to drop non-matching commits before LLM',
        '# fast_track_keywords = ["cve-", "use-after-free"]',
        '# exclude_keywords = ["typo", "formatting", "bump version"]',
        "# include_paths = []",
        '# exclude_paths = ["Documentation/", "tests/"]',
        '# exclude_authors = ["dependabot", "copybara"]',
        "# require_fixes_or_cve = false",
        '# since = "2024-01-01"',
        "",
        "# Optional custom LLM screening / verification criteria:",
        "# [prompt]",
        '# target = "Security vulnerabilities and real runtime bug fixes"',
        '# include_criteria = ["Memory safety (UAF/OOB/NULL)", "Concurrency / locking bugs"]',
        '# exclude_criteria = ["Pure features", "Performance tuning", "Refactors"]',
        '# extra_instructions = ""',
        '# layers = ["kernel_driver", "firmware_interface", "userspace_shim", "other"]',
        '# fix_kinds = ["vuln_fix", "bug_fix", "hardening", "feature", "refactor", "other"]',
        '# screen_template = "prompts/screen.txt"',
        '# verify_template = "prompts/verify.txt"',
        "",
    ]

    repos = _discover_repos(scan_dir.resolve()) if scan_dir else []
    if not repos:
        lines += [
            "# Add your repositories below:",
            "# [[repos]]",
            '# name = "my-driver"',
            '# path = "/path/to/my-driver"',
            '# forge = "auto"',
            "# paths = []",
            "",
        ]
    else:
        for repo in repos:
            remote = sanitize_remote_url(get_remote_url(repo))
            is_kernel = is_kernel_monorepo(repo)
            lines += [
                "[[repos]]",
                f'name = "{repo.name}"',
                f'path = "{repo.as_posix()}"',
                f'remote_url = "{remote}"',
                'forge = "auto"',
                "paths = []"
                if not is_kernel
                else 'paths = ["drivers/accel"]  # TODO: scope kernel monorepo',
                "allow_partial = true",
                "no_merges = true",
                "",
            ]

    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text("\n".join(lines), encoding="utf-8")
    console.print(f"[green]Wrote[/green] {config_path} ({len(repos)} repo(s) discovered)")


def _infer_repo_name(target: str) -> str:
    cleaned = target.rstrip("/").split("/")[-1].split(":")[-1]
    return cleaned[:-4] if cleaned.endswith(".git") else cleaned


def _toml_list(items: list[str]) -> str:
    return "[" + ", ".join(json.dumps(x) for x in items) + "]"


@app.command()
def add(
    target: Annotated[
        str,
        typer.Argument(help="Local repository path or remote Git URL (https/ssh/file)."),
    ],
    config_path: ConfigOpt = None,
    name: Annotated[str | None, typer.Option("--name", "-n", help="Repository name.")] = None,
    dest: Annotated[
        Path | None,
        typer.Option("--path", help="Local clone path (used when TARGET is a remote URL)."),
    ] = None,
    paths: Annotated[
        list[str] | None, typer.Option("--paths", help="Restrict scanning to subdir(s).")
    ] = None,
    ext: Annotated[
        list[str] | None, typer.Option("--ext", help="Restrict to file suffix(es), e.g. .c.")
    ] = None,
    ref: Annotated[list[str] | None, typer.Option("--ref", help="Explicit git ref(s).")] = None,
    all_refs: Annotated[bool, typer.Option("--all-refs", help="Scan all refs/branches.")] = False,
    include_merges: Annotated[
        bool, typer.Option("--include-merges", help="Include merge commits.")
    ] = False,
    ingest_prs: Annotated[
        bool, typer.Option("--ingest-prs", help="Ingest merged GitHub PRs directly.")
    ] = False,
    ingest_releases: Annotated[
        bool, typer.Option("--ingest-releases", help="Ingest GitHub releases directly.")
    ] = False,
    domain_hint: Annotated[
        str, typer.Option("--domain-hint", help="Per-repo domain context hint for Stage B LLM.")
    ] = "",
) -> None:
    """Add a local repository or remote Git URL to ``holmes.toml``."""
    cfg_file = resolve_config_path(config_path)
    if not cfg_file.exists():
        init(config_path=cfg_file)

    is_url = "://" in target or target.startswith("git@")
    if is_url:
        remote_url = sanitize_remote_url(target)
        repo_name = name or _infer_repo_name(remote_url)
        repo_path = dest if dest is not None else Path(".holmes/repos") / repo_name
        if repo_path.exists():
            if check_repo(repo_path, allow_partial=True) is None:
                id_err = verify_repo_identity(repo_path, remote_url)
                if id_err is not None:
                    err_console.print(f"[red]Identity mismatch:[/red] {id_err}")
                    raise typer.Exit(2)
            elif repo_path.is_dir() and any(repo_path.iterdir()):
                err_console.print(
                    f"[red]Destination exists and is not a matching Git repo:[/red] {repo_path}"
                )
                raise typer.Exit(2)
    else:
        local = Path(target).resolve()
        if not local.is_dir():
            err_console.print(f"[red]Directory not found:[/red] {local}")
            raise typer.Exit(2)
        repo_name = name or local.name
        repo_path = local
        remote_url = sanitize_remote_url(get_remote_url(local))

    existing_cfg = load_config(cfg_file)
    if any(r.name == repo_name for r in existing_cfg.repos):
        err_console.print(f"[red]Repo already configured:[/red] {repo_name} in {cfg_file}")
        raise typer.Exit(2)

    block = [
        "",
        "[[repos]]",
        f"name = {json.dumps(repo_name)}",
        f"path = {json.dumps(repo_path.as_posix())}",
        f"remote_url = {json.dumps(remote_url)}",
        'forge = "auto"',
        f"paths = {_toml_list(list(paths or []))}",
    ]
    if ext:
        block.append(f"ext = {_toml_list(list(ext))}")
    if ref:
        block.append(f"refs = {_toml_list(list(ref))}")
    if all_refs:
        block.append("all_refs = true")
    block.append(f"no_merges = {'false' if include_merges else 'true'}")
    block.append("allow_partial = true")
    block.append("auto_clone = true")
    if ingest_prs:
        block.append("ingest_prs = true")
    if ingest_releases:
        block.append("ingest_releases = true")
    if domain_hint:
        block.append(f"domain_hint = {json.dumps(domain_hint)}")
    block.append("")

    with cfg_file.open("a", encoding="utf-8") as handle:
        handle.write("\n".join(block))
    console.print(f"[green]Added[/green] repo [bold]{repo_name}[/bold] -> {cfg_file}")


@app.command()
def check(
    config: ConfigOpt = None,
    db: DbOpt = None,
    ping: Annotated[bool, typer.Option("--ping", help="Check GitHub API rate limit.")] = False,
) -> None:
    """Validate configuration, GitHub token, and LLM settings."""
    cfg = _load(config, db)
    gh_token, gh_source = resolve_github_token()

    table = Table(title="CommitHolmes Environment Check")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail")

    table.add_row("Database", "[green]ok[/green]", str(cfg.db_path))
    table.add_row("Repos", "[green]ok[/green]", f"{len(cfg.repos)} configured")
    table.add_row(
        "GitHub Token",
        "[green]ok[/green]" if gh_token else "[yellow]missing[/yellow]",
        f"source={gh_source}" if gh_token else "run `gh auth login` or set GITHUB_TOKEN",
    )
    llm_ok = bool(cfg.llm.api_key and cfg.llm.base_url and cfg.llm.model)
    table.add_row(
        "LLM Config",
        "[green]ok[/green]" if llm_ok else "[yellow]missing[/yellow]",
        f"{cfg.llm.model} @ {cfg.llm.base_url}" if llm_ok else "set OPENAI_* in .env",
    )
    table.add_row(
        "vulns.git",
        "[green]present[/green]" if cfg.vulns.path.is_dir() else "[yellow]not cloned[/yellow]",
        str(cfg.vulns.path),
    )

    if ping and gh_token:
        try:
            with httpx.Client(timeout=10.0) as client:
                r = client.get(
                    "https://api.github.com/rate_limit",
                    headers={"Authorization": f"Bearer {gh_token}"},
                )
            if r.status_code == 200:
                core = r.json()["resources"]["core"]
                gql = r.json()["resources"]["graphql"]
                table.add_row(
                    "GitHub API",
                    "[green]ok[/green]",
                    f"REST={core['remaining']}/{core['limit']} "
                    f"GraphQL={gql['remaining']}/{gql['limit']}",
                )
            else:
                table.add_row("GitHub API", "[red]fail[/red]", f"HTTP {r.status_code}")
        except httpx.HTTPError as exc:
            table.add_row("GitHub API", "[red]fail[/red]", str(exc))

    console.print(table)


@app.command()
def sync(
    config: ConfigOpt = None,
    db: DbOpt = None,
    repo: Annotated[
        list[str] | None, typer.Option("--repo", help="Limit to named repo(s).")
    ] = None,
    vulns: Annotated[bool, typer.Option("--vulns/--no-vulns", help="Sync vulns.git.")] = True,
) -> None:
    """Incrementally fetch configured Git repos and ``vulns.git``."""
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        res = run_sync(cfg, store, repo_names=repo, sync_vulns=vulns)
    table = Table(title="Sync Summary")
    table.add_column("Repo")
    table.add_column("Status")
    table.add_column("Detail")
    for row in res.repos:
        table.add_row(row["repo"], row["status"], row["detail"])
    table.add_row("vulns.git", res.vulns_status, str(cfg.vulns.path))
    console.print(table)
    if res.errors:
        raise typer.Exit(1)


@app.command()
def collect(
    config: ConfigOpt = None,
    db: DbOpt = None,
    repo: Annotated[
        list[str] | None, typer.Option("--repo", help="Limit to named repo(s).")
    ] = None,
    since: Annotated[
        str | None, typer.Option("--since", help="Git --since filter (e.g. 90d).")
    ] = None,
    until: Annotated[
        str | None, typer.Option("--until", help="Git --until filter (e.g. 2026-12-01).")
    ] = None,
    limit: Annotated[int | None, typer.Option("--limit", help="Max commits per repo.")] = None,
) -> None:
    """Incrementally index commits (no full blobs) and deduplicate across repos."""
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        res = run_collect(cfg, store, repo_names=repo, since=since, until=until, limit=limit)
    table = Table(title="Collect Summary")
    table.add_column("Repo")
    table.add_column("Status")
    table.add_column("Seen", justify="right")
    table.add_column("New", justify="right")
    table.add_column("Note")
    for r in res.repos:
        table.add_row(
            str(r.get("repo", "")),
            str(r.get("status", "")),
            str(r.get("seen", "-")),
            str(r.get("new", "-")),
            "partial" if r.get("partial") else str(r.get("detail", "")),
        )
    console.print(table)
    console.print(
        f"new_commits={res.new_commits} total_commits={res.dedup_stats.get('total_commits', 0)} "
        f"unique_units={res.dedup_stats.get('unique_units', 0)}"
    )
    if res.errors:
        raise typer.Exit(1)


@app.command()
def enrich(
    config: ConfigOpt = None,
    db: DbOpt = None,
    source: Annotated[
        list[str] | None,
        typer.Option("--source", "-s", help="Sources: trailers, github, vulns, lore, gerrit."),
    ] = None,
    repo: Annotated[
        list[str] | None, typer.Option("--repo", help="Limit to named repo(s).")
    ] = None,
    limit: Annotated[int | None, typer.Option("--limit", help="Max units per source.")] = None,
    force: Annotated[
        bool, typer.Option("--force", help="Re-check already enriched units.")
    ] = False,
) -> None:
    """Enrich deduplicated change units with PR/Issue/CVE/mailing-list evidence."""
    cfg = _load(config, db)
    sources = tuple(source) if source else DEFAULT_SOURCES
    try:
        with HolmesStore(cfg.db_path) as store:
            stats_list = run_enrich(
                cfg, store, sources=sources, repo_names=repo, limit=limit, force=force
            )
    except ValueError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(2) from None
    table = Table(title="Enrich Summary")
    table.add_column("Source")
    table.add_column("Checked", justify="right")
    table.add_column("Enriched", justify="right")
    table.add_column("Evidences", justify="right")
    table.add_column("Seeds", justify="right")
    table.add_column("Skipped", justify="right")
    table.add_column("Errors", justify="right")
    for st in stats_list:
        table.add_row(
            st.source,
            str(st.checked),
            str(st.enriched),
            str(st.evidences_added),
            str(st.seeds_marked),
            str(st.skipped),
            str(st.errors),
        )
        for note in st.notes:
            err_console.print(f"[yellow][{st.source}][/yellow] {note}")
    console.print(table)
    if any(st.errors > 0 for st in stats_list):
        raise typer.Exit(1)


@app.command()
def run(
    config: ConfigOpt = None,
    db: DbOpt = None,
    repo: Annotated[
        list[str] | None, typer.Option("--repo", help="Limit to named repo(s).")
    ] = None,
    source: Annotated[
        list[str] | None,
        typer.Option("--source", "-s", help="Enricher sources to run."),
    ] = None,
    do_sync: Annotated[bool, typer.Option("--sync/--no-sync", help="Run sync first.")] = False,
    do_enrich: Annotated[bool, typer.Option("--enrich/--no-enrich", help="Run enrichers.")] = True,
    do_llm: Annotated[bool, typer.Option("--llm/--no-llm", help="Run LLM screen & verify.")] = True,
    workers: Annotated[int | None, typer.Option("--workers", help="LLM concurrency.")] = None,
    limit: Annotated[int | None, typer.Option("--limit", help="Max items per stage.")] = None,
    min_conf: Annotated[
        int | None, typer.Option("--min-conf", help="Min Stage A confidence.")
    ] = None,
    export_path: Annotated[
        Path | None, typer.Option("--export", help="Optional JSONL export path.")
    ] = None,
) -> None:
    """Run incremental pipeline: (sync) -> collect -> (enrich) -> rules -> (LLM) -> (export)."""
    cfg = _load(config, db)
    sources = tuple(source) if source else DEFAULT_SOURCES
    had_errors = False
    with HolmesStore(cfg.db_path) as store:
        if do_sync:
            sres = run_sync(cfg, store, repo_names=repo)
            console.print(f"[cyan]sync:[/cyan] {len(sres.repos)} repos, vulns={sres.vulns_status}")
            if sres.errors:
                had_errors = True
                for row in sres.repos:
                    if row.get("status") == "error":
                        err_console.print(f"[red][sync:{row['repo']}][/red] {row['detail']}")

        cres = run_collect(cfg, store, repo_names=repo, limit=limit)
        console.print(
            f"[cyan]collect:[/cyan] new={cres.new_commits} "
            f"unique_units={cres.dedup_stats.get('unique_units', 0)}"
        )
        if cres.errors:
            had_errors = True
            for r in cres.repos:
                if r.get("status") in ("error", "skipped"):
                    err_console.print(f"[red][collect:{r['repo']}][/red] {r.get('detail', '')}")

        if do_enrich:
            estats = run_enrich(cfg, store, sources=sources, repo_names=repo, limit=limit)
            parts = [f"{s.source}={s.evidences_added}ev/{s.seeds_marked}seed" for s in estats]
            console.print("[cyan]enrich:[/cyan] " + ", ".join(parts))
            for st in estats:
                if st.errors:
                    had_errors = True
                for note in st.notes:
                    err_console.print(f"[yellow][enrich:{st.source}][/yellow] {note}")

        rule_counts = run_rules(cfg, store, repo_names=repo)
        console.print(
            f"[cyan]rules:[/cyan] fast_track={rule_counts['fast_track']} "
            f"screen={rule_counts['screen']} drop={rule_counts['drop']}"
        )

        if do_llm:
            client = _make_llm(cfg, workers=workers)
            try:
                s_sum = run_screen(cfg, store, client, repo_names=repo, limit=limit)
                console.print(s_sum.format_line("screen"))
                v_sum = run_verify(
                    cfg, store, client, repo_names=repo, limit=limit, min_conf=min_conf
                )
                console.print(v_sum.format_line("verify"))
                if s_sum.interrupted or v_sum.interrupted:
                    raise typer.Exit(130)
                if s_sum.aborted or v_sum.aborted:
                    raise typer.Exit(1)
                if (s_sum.total > 0 and s_sum.ok == 0 and s_sum.failed > 0) or (
                    v_sum.total > 0 and v_sum.ok == 0 and v_sum.failed > 0
                ):
                    had_errors = True
            finally:
                client.close()

        if export_path is not None:
            count = run_export(cfg, store, export_path, repo_names=repo, min_conf=min_conf)
            console.print(f"[green]exported[/green] {count} record(s) -> {export_path}")

    if had_errors:
        raise typer.Exit(1)


@app.command()
def status(
    config: ConfigOpt = None,
    db: DbOpt = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON output.")] = False,
) -> None:
    """Show repository freshness, dedup savings, evidence coverage, and funnel stats."""
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        summary = store.get_status_summary()
    if as_json:
        console.print_json(json.dumps(summary, ensure_ascii=False))
        return

    table = Table(title=f"CommitHolmes Status ({summary['db_path']})")
    table.add_column("Repo")
    table.add_column("Forge")
    table.add_column("Commits", justify="right")
    table.add_column("Latest Commit")
    table.add_column("Last Sync")
    for r in summary["repos"]:
        table.add_row(
            str(r["name"]),
            str(r["forge"]),
            str(r["commits"]),
            str(r["latest_commit_date"] or "-")[:10],
            str(r["last_synced_at"] or "-")[:19],
        )
    console.print(table)
    t = summary["totals"]
    f = summary["funnel"]
    evs = (
        ", ".join(f"{k}:{v['units']}u/{v['count']}" for k, v in summary["evidences"].items())
        or "none"
    )
    console.print(
        Panel(
            f"Commits: {t['commits']}  |  Unique Units: {t['units']} "
            f"(dedup dropped {t['dedup_dropped']})  |  Seeds: {t['seeds']}  |  "
            f"AST Slices: {t['code_slices']}  |  Reviewed: {t['reviews_done']}\n"
            f"Evidences: {evs}\n"
            f"Rules: {f['rules']}  |  Screen: {f['screen_hits']}/{f['screen_total']}  |  "
            f"Verify vulns: {f['verify_vuln_fixes']}/{f['verify_total']}",
            title="Funnel & Evidence",
        )
    )


@app.command()
def inspect(
    ref: Annotated[str, typer.Argument(help="Unit ID, full SHA, or short SHA prefix (>=6 chars).")],
    config: ConfigOpt = None,
    db: DbOpt = None,
    diff: Annotated[bool, typer.Option("--diff/--no-diff", help="Show trimmed diff.")] = True,
    funcs: Annotated[
        bool, typer.Option("--funcs/--no-funcs", help="Show changed functions.")
    ] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Print full JSON dossier.")] = False,
) -> None:
    """Inspect a single change unit with all multi-source evidences and verdicts."""
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        dossier = store.get_unit_dossier(ref)
    if dossier is None:
        err_console.print(f"[red]Not found:[/red] {ref}")
        raise typer.Exit(2)
    if as_json:
        console.print_json(json.dumps(dossier, ensure_ascii=False))
        return
    u = dossier["unit"]
    c = dossier["commit"]
    header = (
        f"[bold]{c['subject'] if c else u['canonical_sha']}[/bold]\n"
        f"unit=#{u['id']}  kind={u['kind']}  repo={u['canonical_repo']}  "
        f"sha={u['canonical_sha'][:12]}  dups={u['duplicate_count']}  "
        f"seed={u['is_seed']} ({u['seed_reason'] or '-'})"
    )
    console.print(Panel(header, title="Change Unit"))
    if dossier["evidences"]:
        etable = Table(title="Evidences")
        etable.add_column("Source")
        etable.add_column("ID")
        etable.add_column("Title")
        etable.add_column("Labels")
        for ev in dossier["evidences"]:
            etable.add_row(ev["source"], ev["external_id"], ev["title"], ", ".join(ev["labels"]))
        console.print(etable)
    if dossier["verdicts"]:
        console.print(
            Panel(json.dumps(dossier["verdicts"], indent=2, ensure_ascii=False), title="Verdicts")
        )
    cs = dossier["code_slice"]
    if funcs and cs and cs["changed_functions"]:
        for fn in cs["changed_functions"]:
            console.print(
                Panel(
                    f"[dim]before ({fn['before_start']}-{fn['before_end']}):[/dim]\n"
                    f"{fn['before_code'] or '-'}\n\n"
                    f"[dim]after ({fn['after_start']}-{fn['after_end']}):[/dim]\n"
                    f"{fn['after_code'] or '-'}",
                    title=f"{fn['file_path']} :: {fn['name']} ({fn['change_type']})",
                )
            )
    if diff and cs and cs["core_diff"]:
        console.print(Panel(cs["core_diff"][:4000], title="Core Diff"))


@app.command()
def export(
    output: Annotated[Path, typer.Option("-o", "--output", help="Output file path.")],
    config: ConfigOpt = None,
    db: DbOpt = None,
    fmt: Annotated[str, typer.Option("--format", help="Output format: jsonl or csv.")] = "jsonl",
    profile: Annotated[
        str, typer.Option("--profile", help="Profile: slim, standard, full.")
    ] = "standard",
    with_full_source: Annotated[
        bool, typer.Option("--with-full-source", help="Lazily attach full before/after files.")
    ] = False,
    repo: Annotated[
        list[str] | None, typer.Option("--repo", help="Filter by repo name(s).")
    ] = None,
    layer: Annotated[list[str] | None, typer.Option("--layer", help="Filter by layer(s).")] = None,
    fix_kind: Annotated[
        list[str] | None, typer.Option("--fix-kind", help="Filter by fix_kind(s).")
    ] = None,
    min_conf: Annotated[
        int | None, typer.Option("--min-conf", help="Min Stage A confidence.")
    ] = None,
    since: Annotated[str | None, typer.Option("--since", help="Min ISO author date.")] = None,
    seeds_only: Annotated[bool, typer.Option("--seeds-only", help="Only CVE/seed units.")] = False,
    include_rollups: Annotated[
        bool, typer.Option("--include-rollups", help="Include rollups.")
    ] = False,
    include_all: Annotated[
        bool, typer.Option("--all", help="Export all units regardless of verdict.")
    ] = False,
) -> None:
    """Export filtered results to JSONL or CSV."""
    if fmt not in ("jsonl", "csv"):
        err_console.print(f"[red]Invalid --format:[/red] {fmt} (use jsonl or csv)")
        raise typer.Exit(2)
    if profile not in ("slim", "standard", "full"):
        err_console.print(f"[red]Invalid --profile:[/red] {profile} (use slim, standard, full)")
        raise typer.Exit(2)
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        count = run_export(
            cfg,
            store,
            output,
            fmt=fmt,
            profile=profile,
            with_full_source=with_full_source,
            repo_names=repo,
            layers=layer,
            fix_kinds=fix_kind,
            min_conf=min_conf,
            since=since,
            seeds_only=seeds_only,
            include_rollups=include_rollups,
            include_all=include_all,
        )
    console.print(
        f"[green]Exported[/green] {count} record(s) -> {output} (profile={profile}, fmt={fmt})"
    )


@app.command()
def sample(
    output: Annotated[Path, typer.Option("-o", "--output", help="Audit sample JSONL path.")],
    config: ConfigOpt = None,
    db: DbOpt = None,
    per_group: Annotated[int, typer.Option("--per-group", help="Samples per funnel group.")] = 30,
    seed: Annotated[int, typer.Option("--seed", help="Random seed.")] = 0,
) -> None:
    """Export a reproducible stratified audit sample."""
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        counts = run_sample(cfg, store, output, per_group=per_group, seed=seed)
    console.print(f"[green]Sampled[/green] {counts} -> {output}")


@app.command()
def view(
    config: ConfigOpt = None,
    db: DbOpt = None,
    host: Annotated[str, typer.Option("--host", help="Bind host.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind port.")] = 8765,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Do not auto-open browser.")
    ] = False,
) -> None:
    """Start the SQLite-backed web review viewer."""
    cfg = _load(config, db)
    with HolmesStore(cfg.db_path) as store:
        server = create_server(store, cfg, host=host, port=port)
        url = f"http://{host}:{port}"
        console.print(f"[green]CommitHolmes Viewer[/green] listening at {url}")
        if not no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            console.print("\nStopping viewer…")
        finally:
            server.server_close()


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:
        sys.exit(130)
