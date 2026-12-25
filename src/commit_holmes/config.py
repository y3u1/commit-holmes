"""Declarative TOML configuration, .env loading, and token resolution."""

from __future__ import annotations

import os
import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

DEFAULT_CONFIG_NAME = "holmes.toml"
DEFAULT_DB_PATH = Path(".holmes/holmes.db")
DEFAULT_LAYERS = ["kernel_driver", "firmware_interface"]
DEFAULT_FIX_KINDS = ["vuln_fix", "bug_fix"]
BUILTIN_ALL_LAYERS: tuple[str, ...] = (
    "kernel_driver",
    "firmware_interface",
    "userspace_shim",
    "test_or_tool",
    "docs_or_build",
    "other",
)
BUILTIN_ALL_FIX_KINDS: tuple[str, ...] = (
    "vuln_fix",
    "bug_fix",
    "hardening",
    "feature",
    "refactor",
    "other",
)

_GITHUB_HTTPS_RE = re.compile(r"https?://(?:[^@/]+@)?github\.com/([^/\s]+)/([^/\s#?]+)")
_GITHUB_SSH_RE = re.compile(r"(?:ssh://(?:[^@/\s]+@)?)?github\.com[:/]([^/\s]+)/([^/\s#?]+)")


class RepoConfig(BaseModel):
    """Configuration for a single tracked Git repository."""

    name: str
    path: Path
    remote_url: str = ""
    forge: Literal["auto", "github", "gerrit", "kernel", "other"] = "auto"
    github_repo: str = ""
    gerrit_url: str = ""
    paths: list[str] = Field(default_factory=list)
    ext: list[str] = Field(default_factory=list)
    refs: list[str] = Field(default_factory=list)
    all_refs: bool = False
    no_merges: bool = True
    allow_partial: bool = True
    auto_clone: bool = True
    ingest_prs: bool = False
    ingest_releases: bool = False
    skip: bool = False
    domain_hint: str = ""

    @model_validator(mode="before")
    @classmethod
    def _default_clone_path(cls, data: Any) -> Any:
        if isinstance(data, dict):
            path_val = data.get("path")
            remote_val = str(data.get("remote_url") or "").strip()
            name_val = str(data.get("name") or "").strip()
            if (path_val is None or str(path_val).strip() == "") and remote_val and name_val:
                data = dict(data)
                data["path"] = Path(".holmes/repos") / name_val
        return data

    def resolved_forge(self) -> str:
        if self.forge != "auto":
            return self.forge
        if self.github_repo or infer_github_repo(self.remote_url):
            return "github"
        url = self.remote_url.lower()
        if "googlesource.com" in url or "codelinaro.org" in url or self.gerrit_url:
            return "gerrit"
        if "kernel.org" in url or "gregkh/linux" in url or "torvalds/linux" in url:
            return "kernel"
        return "other"

    def resolved_github_repo(self) -> str | None:
        if self.github_repo:
            return self.github_repo.strip("/")
        return infer_github_repo(self.remote_url)


class VulnsConfig(BaseModel):
    """Linux kernel CNA vulns.git repository configuration."""

    enabled: bool = True
    path: Path = Path(".holmes/vulns.git")
    remote_url: str = "https://git.kernel.org/pub/scm/linux/security/vulns.git"


class LLMSettings(BaseModel):
    """OpenAI-compatible LLM settings (resolved with env/.env precedence)."""

    api_key: str | None = Field(default=None, repr=False)
    base_url: str | None = None
    model: str | None = None
    workers: int = Field(default=8, ge=1)
    timeout: float = Field(default=60.0, gt=0)
    json_mode: bool = True
    cache_dir: Path | None = Path(".holmes/llm_cache")


class FilterConfig(BaseModel):
    """Declarative deterministic commit filtering rules (``[filter]``)."""

    include_keywords: list[str] = Field(default_factory=list)
    include_mode: Literal["boost", "require"] = "boost"
    fast_track_keywords: list[str] = Field(default_factory=list)
    exclude_keywords: list[str] = Field(default_factory=list)
    include_paths: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=list)
    include_authors: list[str] = Field(default_factory=list)
    exclude_authors: list[str] = Field(default_factory=list)
    security_labels: list[str] = Field(default_factory=list)
    bug_labels: list[str] = Field(default_factory=list)
    require_fixes_or_cve: bool = False
    since: str | None = None
    until: str | None = None


class PromptConfig(BaseModel):
    """Declarative LLM screening/verification criteria (``[prompt]``)."""

    target: str = ""
    include_criteria: list[str] = Field(default_factory=list)
    exclude_criteria: list[str] = Field(default_factory=list)
    extra_instructions: str = ""
    layers: list[str] = Field(default_factory=list)
    fix_kinds: list[str] = Field(default_factory=list)
    screen_template: Path | None = None
    verify_template: Path | None = None

    def resolved_layers(self) -> tuple[str, ...]:
        if self.layers:
            return tuple(dict.fromkeys(x.strip().lower() for x in self.layers if x.strip()))
        return BUILTIN_ALL_LAYERS

    def resolved_fix_kinds(self) -> tuple[str, ...]:
        if self.fix_kinds:
            return tuple(dict.fromkeys(x.strip().lower() for x in self.fix_kinds if x.strip()))
        return BUILTIN_ALL_FIX_KINDS


class HolmesConfig(BaseModel):
    """Top-level CommitHolmes configuration."""

    db_path: Path = DEFAULT_DB_PATH
    domain: str = "linux_npu_driver"
    max_file_bytes: int = Field(default=1_048_576, ge=1)
    max_diff_chars: int = Field(default=16_000, ge=500)
    max_func_chars: int = Field(default=6_000, ge=500)
    min_conf: int = Field(default=3, ge=1, le=5)
    default_layers: list[str] = Field(default_factory=lambda: list(DEFAULT_LAYERS))
    default_fix_kinds: list[str] = Field(default_factory=lambda: list(DEFAULT_FIX_KINDS))
    filter: FilterConfig = Field(default_factory=FilterConfig)
    prompt: PromptConfig = Field(default_factory=PromptConfig)
    vulns: VulnsConfig = Field(default_factory=VulnsConfig)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    repos: list[RepoConfig] = Field(default_factory=list)
    config_dir: Path = Field(default_factory=Path.cwd, exclude=True)


def infer_github_repo(remote_url: str) -> str | None:
    """Infer ``owner/repo`` from an HTTPS or SSH GitHub remote URL."""
    if not remote_url:
        return None
    for pattern in (_GITHUB_HTTPS_RE, _GITHUB_SSH_RE):
        match = pattern.search(remote_url.strip())
        if match:
            owner, repo = match.group(1), match.group(2)
            if repo.endswith(".git"):
                repo = repo[:-4]
            if owner and repo:
                return f"{owner}/{repo}"
    return None


def load_dotenv(path: Path | None = None) -> dict[str, str]:
    """Parse KEY=VALUE lines from ``.env``; return empty dict if absent."""
    target = Path.cwd() / ".env" if path is None else Path(path)
    values: dict[str, str] = {}
    try:
        text = target.read_text(encoding="utf-8")
    except OSError:
        return values
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


def _resolve_relative(path: Path, base_dir: Path) -> Path:
    return path if path.is_absolute() else (base_dir / path).resolve()


def resolve_config_path(
    config_path: Path | None = None,
    *,
    dotenv_path: Path | None = None,
) -> Path:
    """Resolve active config file path: explicit arg > env > .env > default ``holmes.toml``."""
    if config_path is not None:
        return Path(config_path)
    dotenv = load_dotenv(dotenv_path)
    env_cfg = os.environ.get("HOLMES_CONFIG") or dotenv.get("HOLMES_CONFIG")
    return Path(env_cfg) if env_cfg else Path(DEFAULT_CONFIG_NAME)


def load_config(
    config_path: Path | None = None,
    *,
    db_override: Path | None = None,
    dotenv_path: Path | None = None,
) -> HolmesConfig:
    """Load configuration from TOML + env/.env overrides."""
    dotenv = load_dotenv(dotenv_path)
    candidate = resolve_config_path(config_path, dotenv_path=dotenv_path)

    raw: dict = {}
    if candidate.is_file():
        with candidate.open("rb") as handle:
            raw = tomllib.load(handle)
        config_dir = candidate.resolve().parent
    elif config_path is not None:
        raise FileNotFoundError(f"config file not found: {candidate}")
    else:
        config_dir = Path.cwd().resolve()

    cfg = HolmesConfig.model_validate(raw)
    cfg.config_dir = config_dir

    env_db = os.environ.get("HOLMES_DB") or dotenv.get("HOLMES_DB")
    if db_override is not None:
        cfg.db_path = Path(db_override).resolve()
    elif env_db:
        cfg.db_path = _resolve_relative(Path(env_db), Path.cwd())
    else:
        cfg.db_path = _resolve_relative(cfg.db_path, config_dir)

    cfg.vulns.path = _resolve_relative(cfg.vulns.path, config_dir)
    if cfg.llm.cache_dir is not None:
        cfg.llm.cache_dir = _resolve_relative(cfg.llm.cache_dir, config_dir)
    if cfg.prompt.screen_template is not None:
        cfg.prompt.screen_template = _resolve_relative(cfg.prompt.screen_template, config_dir)
    if cfg.prompt.verify_template is not None:
        cfg.prompt.verify_template = _resolve_relative(cfg.prompt.verify_template, config_dir)

    for repo in cfg.repos:
        repo.path = _resolve_relative(repo.path, config_dir)

    # Resolve LLM credentials with precedence: env > .env > toml
    for field_name, env_key in (
        ("api_key", "OPENAI_API_KEY"),
        ("base_url", "OPENAI_BASE_URL"),
        ("model", "OPENAI_MODEL"),
    ):
        val = os.environ.get(env_key) or dotenv.get(env_key) or getattr(cfg.llm, field_name)
        setattr(cfg.llm, field_name, val or None)

    return cfg


def resolve_github_token(dotenv_path: Path | None = None) -> tuple[str | None, str]:
    """Resolve GitHub token from env -> .env -> ``gh auth token``.

    Returns ``(token, source)`` where source is one of ``env``, ``dotenv``, ``gh``, ``none``.
    """
    env_token = os.environ.get("GITHUB_TOKEN", "").strip()
    if env_token:
        return env_token, "env"
    dotenv = load_dotenv(dotenv_path)
    dotenv_token = dotenv.get("GITHUB_TOKEN", "").strip()
    if dotenv_token:
        return dotenv_token, "dotenv"
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None, "none"
    token = proc.stdout.strip()
    if proc.returncode == 0 and token:
        return token, "gh"
    return None, "none"
