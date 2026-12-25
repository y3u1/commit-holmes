"""Read-only, high-throughput Git plumbing for CommitHolmes.

Highlights:
- Isolated environment (never affected by user gitconfig/pager/color/ext-diff).
- Batched ``diff-tree --stdin --raw -z`` during ``collect`` with ``GIT_NO_LAZY_FETCH=1``
  so partial clones (``--filter=blob:none``) stay fast and offline during indexing.
- Batched ``git patch-id --stable`` for exact content deduplication on full clones.
- Persistent ``git cat-file --batch`` reader and batch blob prefetcher for lazy
  diff / AST function slicing during ``verify`` or ``export --with-full-source``.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlsplit, urlunsplit

from commit_holmes.models import FileChange

DEFAULT_MAX_FILE_BYTES = 1_048_576
BINARY_SNIFF_BYTES = 8192

_META_CHUNK_SIZE = 512
_BATCH_CHUNK_SIZE = 500
_PREFETCH_RETRIES = 3
_META_FIELD_SEP = "\x1f"
_META_FORMAT = "%H%x1f%P%x1f%aI%x1f%an%x1f%ae%x1f%B"
_RAW_HEADER_FIELDS = 5
_DISCARD_CHUNK_SIZE = 1 << 20
_CLOSE_TIMEOUT = 5.0
_MISSING_MODE = "000000"
_GITLINK_MODE = "160000"
_ZERO_SHA = "0" * 40
_KERNEL_MARKERS = frozenset({"MAINTAINERS", "drivers", "kernel"})

_DIFF_TREE_FLAGS = (
    "diff-tree",
    "--no-commit-id",
    "-r",
    "-M",
    "--raw",
    "-p",
    "-z",
    "--no-color",
    "--no-ext-diff",
    "--no-textconv",
)

_ISOLATED_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_PAGER": "cat",
    "GIT_TERMINAL_PROMPT": "0",
}


class GitError(RuntimeError):
    """Git subprocess failure or protocol error."""


class GitParseError(RuntimeError):
    """Unexpected Git output format."""


def _git_env(*, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(_ISOLATED_ENV)
    if extra:
        env.update(extra)
    return env


def _git_cmd(repo: Path) -> list[str]:
    return [
        "git",
        "--no-pager",
        "-C",
        str(repo),
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "color.ui=never",
    ]


def git(repo: Path, *args: str, extra_env: dict[str, str] | None = None) -> bytes:
    """Run a read-only Git command in ``repo`` and return raw stdout bytes."""
    try:
        proc = subprocess.run(
            [*_git_cmd(repo), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=_git_env(extra=extra_env),
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitError("git executable not found on PATH") from exc
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git {' '.join(args)} failed: {stderr or f'exit {proc.returncode}'}")
    return proc.stdout


def is_partial_repo(repo: Path) -> str | None:
    """Return reason string if ``repo`` is a partial clone, else None."""
    path = Path(repo)
    try:
        ext = git(path, "config", "--get", "extensions.partialClone").strip()
    except GitError:
        ext = b""
    if ext:
        return "partial clone (extensions.partialClone)"
    try:
        promisors = git(path, "config", "--get-regexp", r"^remote\..*\.promisor$")
    except GitError:
        return None
    for line in promisors.decode("utf-8", errors="replace").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[1].strip().lower() == "true":
            return f"partial clone ({parts[0]}=true)"
    return None


def check_repo(repo: Path, *, allow_partial: bool = True) -> str | None:
    """Validate that ``repo`` is a usable Git repository; return error text or None."""
    path = Path(repo)
    if not path.is_dir():
        return f"not a directory: {path}"
    try:
        shallow = git(path, "rev-parse", "--is-shallow-repository").strip()
    except GitError:
        return f"not a git repository: {path}"
    if shallow == b"true":
        return f"shallow clone: {path} (run 'git fetch --unshallow' first)"
    try:
        git(path, "rev-parse", "--verify", "HEAD^{commit}")
    except GitError:
        return f"repository has no commit at HEAD: {path}"
    if not allow_partial:
        return is_partial_repo(path)
    return None


def is_kernel_monorepo(repo: Path) -> bool:
    """Detect whether ``repo`` looks like a full Linux kernel monorepo."""
    try:
        raw = git(repo, "ls-tree", "--name-only", "HEAD").decode("utf-8", errors="replace")
        entries = set(raw.splitlines())
    except GitError:
        return False
    return _KERNEL_MARKERS <= entries


def sanitize_remote_url(url: str) -> str:
    """Strip embedded passwords/tokens while preserving necessary SSH usernames."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        # Preserve SCP-style SSH URLs such as git@github.com:org/repo.git
        return raw
    parts = urlsplit(raw)
    if parts.username is None and parts.password is None:
        return raw
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port is not None else ""
    scheme = parts.scheme.lower()
    if scheme == "ssh" and parts.username:
        netloc = f"{parts.username}@{host}{port}"
    else:
        netloc = f"{host}{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))


_GH_IDENT_RE = re.compile(
    r"(?:https?://(?:[^@/]+@)?|ssh://(?:[^@/]+@)?|git@)github\.com[:/]([^/\s]+)/([^/\s#?]+)",
    re.IGNORECASE,
)


def normalize_remote_identity(url: str) -> str:
    """Normalize a Git remote URL or local path for repository identity comparison."""
    raw = sanitize_remote_url(url)
    if not raw:
        return ""
    gh_match = _GH_IDENT_RE.search(raw)
    if gh_match:
        owner = gh_match.group(1).lower()
        repo = gh_match.group(2).lower().removesuffix(".git")
        return f"github.com/{owner}/{repo}"
    if raw.startswith("file://"):
        parsed = urlsplit(raw)
        path_str = parsed.path
        try:
            return Path(path_str).resolve().as_posix().rstrip("/").removesuffix(".git")
        except OSError:
            return path_str.rstrip("/").removesuffix(".git")
    if "://" not in raw and ":" not in raw.split("/")[0]:
        try:
            return Path(raw).resolve().as_posix().rstrip("/").removesuffix(".git")
        except OSError:
            return raw.rstrip("/").removesuffix(".git")
    if "://" in raw:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        port = f":{parts.port}" if parts.port is not None else ""
        path_norm = parts.path.rstrip("/").removesuffix(".git")
        return f"{host}{port}{path_norm}"
    return raw.lower().rstrip("/").removesuffix(".git")


def verify_repo_identity(repo: Path, expected_remote_url: str) -> str | None:
    """Verify that an existing local Git directory matches ``expected_remote_url``.

    Returns an error message string if mismatched, or ``None`` if valid/unconstrained.
    """
    expected = (expected_remote_url or "").strip()
    if not expected:
        return None
    repo_resolved = Path(repo).resolve()
    try:
        top_raw = (
            git(repo_resolved, "rev-parse", "--show-toplevel")
            .decode("utf-8", errors="replace")
            .strip()
        )
        if top_raw and Path(top_raw).resolve() != repo_resolved:
            return f"path {repo_resolved} is inside another repository ({top_raw})"
    except GitError:
        # Bare or no-checkout repos don't have a worktree top-level.
        pass

    actual = get_remote_url(repo_resolved, "origin")
    expected_id = normalize_remote_identity(expected)
    if actual:
        actual_id = normalize_remote_identity(actual)
        if actual_id != expected_id:
            actual_safe = sanitize_remote_url(actual)
            exp_safe = sanitize_remote_url(expected)
            return (
                f"repository identity mismatch at {repo_resolved}: "
                f"origin is {actual_safe} (expected {exp_safe})"
            )
        return None

    local_id = normalize_remote_identity(str(repo_resolved))
    if local_id != expected_id:
        return (
            f"existing repository at {repo_resolved} has no origin matching "
            f"{sanitize_remote_url(expected)}"
        )
    return None


def get_remote_url(repo: Path, remote: str = "origin") -> str:
    """Return sanitized remote fetch URL, or empty string if absent."""
    try:
        raw = git(repo, "remote", "get-url", remote).decode("utf-8", errors="replace").strip()
    except GitError:
        return ""
    return sanitize_remote_url(raw)


def get_head_sha(repo: Path) -> str:
    """Return current HEAD commit SHA."""
    return git(repo, "rev-parse", "HEAD").decode("ascii", errors="replace").strip()


def resolve_target_refs(
    repo: Path,
    *,
    refs: Sequence[str] = (),
    all_refs: bool = False,
) -> list[str]:
    """Resolve the git refs used by both ``sync`` and ``collect``."""
    if all_refs:
        return ["--all"]
    if refs:
        return list(refs)
    for candidate in ("@{upstream}", "refs/remotes/origin/HEAD"):
        try:
            resolved = (
                git(repo, "rev-parse", "--verify", "--symbolic-full-name", candidate)
                .decode("utf-8", errors="replace")
                .strip()
            )
            if resolved:
                return [resolved]
        except GitError:
            continue
    return ["HEAD"]


def resolve_context_ref(repo: Path, *, refs: Sequence[str] = ()) -> str:
    """Resolve a single ref for static repository context inspection."""
    if refs:
        return refs[0]
    target = resolve_target_refs(repo)
    return target[0] if target and target[0] != "--all" else "HEAD"


def snapshot_refs_state(
    repo: Path,
    *,
    refs: Sequence[str] = (),
    all_refs: bool = False,
) -> str:
    """Return a deterministic SHA/digest representing the current state of target refs."""
    if all_refs:
        raw = git(repo, "for-each-ref", "--format=%(refname) %(objectname)")
        lines = sorted(raw.decode("utf-8", errors="replace").splitlines())
        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    target = resolve_target_refs(repo, refs=refs, all_refs=False)
    resolved: list[str] = []
    for ref in target:
        try:
            sha = git(repo, "rev-parse", ref).decode("ascii", errors="replace").strip()
            resolved.append(sha)
        except GitError:
            resolved.append("")
    if len(resolved) == 1:
        return resolved[0]
    return hashlib.sha256("\n".join(resolved).encode("utf-8")).hexdigest()


def clone_repo(
    remote_url: str,
    dest: Path,
    *,
    allow_partial: bool = True,
    refs: Sequence[str] = (),
    all_refs: bool = False,
) -> str:
    """Clone ``remote_url`` to ``dest`` (no-checkout blobless for remote partial clones)."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    is_local = remote_url.startswith("file://") or Path(remote_url).exists()
    cmd = ["git", "clone"]
    if allow_partial and not is_local:
        cmd.extend(["--filter=blob:none", "--no-checkout"])
    cmd.extend([remote_url, str(dest)])
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        detail = stderr or f"exit {proc.returncode}"
        raise GitError(f"git clone {sanitize_remote_url(remote_url)} failed: {detail}")
    try:
        return snapshot_refs_state(dest, refs=refs, all_refs=all_refs)
    except GitError:
        return get_head_sha(dest)


def sync_repo(
    repo: Path,
    *,
    refs: Sequence[str] = (),
    all_refs: bool = False,
) -> tuple[str, str]:
    """Fetch updates for all remotes without touching working tree or index."""
    old_state = snapshot_refs_state(repo, refs=refs, all_refs=all_refs)
    # Preserve user proxy/SSH env while keeping terminal prompt off.
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")
    }
    env["GIT_TERMINAL_PROMPT"] = "0"
    proc = subprocess.run(
        ["git", "--no-pager", "-C", str(repo), "fetch", "--all", "--prune", "--no-tags"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git fetch failed in {repo}: {stderr or f'exit {proc.returncode}'}")
    new_state = snapshot_refs_state(repo, refs=refs, all_refs=all_refs)
    return old_state, new_state


def list_commits(
    repo: Path,
    *,
    no_merges: bool = True,
    all_refs: bool = False,
    refs: Sequence[str] = (),
    paths: Sequence[str] = (),
    since: str | None = None,
    until: str | None = None,
    limit: int | None = None,
) -> list[str]:
    """List commit SHAs (newest -> oldest) matching filters."""
    args = ["rev-list"]
    if no_merges:
        args.append("--no-merges")
    if since:
        args += ["--since", since]
    if until:
        args += ["--until", until]
    if limit is not None:
        args += ["-n", str(limit)]
    args.extend(resolve_target_refs(repo, refs=refs, all_refs=all_refs))
    if paths:
        args.append("--")
        args.extend(paths)
    return git(repo, *args).decode("ascii", errors="replace").split()


@dataclass(frozen=True)
class CommitMeta:
    """Metadata for a single Git commit."""

    sha: str
    parents: tuple[str, ...]
    author_date: str
    author_name: str
    author_email: str
    message: str

    @property
    def subject(self) -> str:
        for line in self.message.splitlines():
            stripped = line.strip()
            if stripped:
                return stripped
        return ""


def fetch_commit_metas(repo: Path, hashes: Sequence[str]) -> list[CommitMeta]:
    """Fetch metadata for ``hashes`` in order, chunked to avoid argv limits."""
    wanted = list(hashes)
    metas: list[CommitMeta] = []
    for start in range(0, len(wanted), _META_CHUNK_SIZE):
        chunk = wanted[start : start + _META_CHUNK_SIZE]
        out = git(
            repo,
            "log",
            "--no-walk=unsorted",
            "-z",
            f"--format={_META_FORMAT}",
            *chunk,
        )
        records = out.split(b"\x00")
        if records and records[-1] == b"":
            records.pop()
        chunk_metas: list[CommitMeta] = []
        for raw in records:
            parts = raw.decode("utf-8", errors="replace").split(_META_FIELD_SEP, 5)
            if len(parts) != 6:
                raise GitParseError(f"malformed git log record in chunk starting {chunk[0]}")
            sha, parents, date, author_name, author_email, message = parts
            chunk_metas.append(
                CommitMeta(
                    sha=sha,
                    parents=tuple(parents.split()),
                    author_date=date,
                    author_name=author_name,
                    author_email=author_email,
                    message=message.removesuffix("\n"),
                )
            )
        got = [m.sha for m in chunk_metas]
        if got != chunk:
            raise GitParseError(f"git log returned {len(got)} commits, expected {len(chunk)}")
        metas.extend(chunk_metas)
    return metas


def _parse_raw_entry_at(data: bytes, pos: int, *, context: str) -> tuple[FileChange, int]:
    """Parse one ``:old_mode new_mode old_sha new_sha status\\0path\\0`` record."""
    header_end = data.index(b"\x00", pos)
    header = data[pos + 1 : header_end].decode("ascii")
    fields = header.split(" ")
    if len(fields) != _RAW_HEADER_FIELDS:
        raise GitParseError(f"{context}: malformed raw diff header: {header!r}")
    old_mode, new_mode, old_sha, new_sha, status = fields
    if not status:
        raise GitParseError(f"{context}: empty raw diff status: {header!r}")
    pos = header_end + 1
    path_count = 2 if status[0] in ("R", "C") else 1
    paths: list[str] = []
    for _ in range(path_count):
        path_end = data.index(b"\x00", pos)
        raw_path = data[pos:path_end]
        if not raw_path:
            raise GitParseError(f"{context}: empty path in raw diff record")
        paths.append(raw_path.decode("utf-8", errors="replace"))
        pos = path_end + 1
    first = status[0]
    if first == "A":
        old_path, new_path = None, paths[0]
    elif first == "D":
        old_path, new_path = paths[0], None
    elif first in ("R", "C"):
        old_path, new_path = paths[0], paths[1]
    else:
        old_path = new_path = paths[0]
    return (
        FileChange(
            status=status,
            old_path=old_path,
            new_path=new_path,
            old_mode=old_mode,
            new_mode=new_mode,
            old_sha=old_sha,
            new_sha=new_sha,
        ),
        pos,
    )


def _parse_batch_raw_output(data: bytes) -> dict[str, list[FileChange]]:
    """Parse ``diff-tree -r --raw -z --format=%x1e%H%x1f --stdin`` byte stream."""
    result: dict[str, list[FileChange]] = {}
    pos = 0
    total = len(data)
    current_sha: str | None = None
    while pos < total:
        # Skip optional newlines between records.
        while pos < total and data[pos : pos + 1] == b"\n":
            pos += 1
        if pos >= total:
            break
        byte = data[pos : pos + 1]
        if byte == b"\x1e":
            sep = data.find(b"\x1f", pos + 1)
            if sep == -1:
                raise GitParseError(f"unterminated commit header at byte {pos}")
            current_sha = data[pos + 1 : sep].decode("ascii", errors="replace").strip()
            pos = sep + 1
            if data[pos : pos + 1] == b"\x00":
                pos += 1
            if data[pos : pos + 1] == b"\n":
                pos += 1
            result.setdefault(current_sha, [])
        elif byte == b":":
            if current_sha is None:
                raise GitParseError(f"raw file entry before commit header at byte {pos}")
            entry, pos = _parse_raw_entry_at(data, pos, context=current_sha)
            result[current_sha].append(entry)
        else:
            raise GitParseError(f"unexpected byte {byte!r} in raw batch stream at {pos}")
    return result


def fetch_raw_files_batch(
    repo: Path,
    hashes: Sequence[str],
    *,
    paths: Sequence[str] = (),
    no_lazy_fetch: bool = True,
) -> dict[str, list[FileChange]]:
    """Fetch changed file metadata (no blobs, no diffs) for many commits in batched calls."""
    if not hashes:
        return {}
    extra_env = {"GIT_NO_LAZY_FETCH": "1"} if no_lazy_fetch else None
    all_files: dict[str, list[FileChange]] = {h: [] for h in hashes}
    for start in range(0, len(hashes), _BATCH_CHUNK_SIZE):
        chunk = hashes[start : start + _BATCH_CHUNK_SIZE]
        cmd = [
            *_git_cmd(repo),
            "diff-tree",
            "-r",
            "--no-renames",
            "--raw",
            "-z",
            "--root",
            "--diff-merges=first-parent",
            "--format=%x1e%H%x1f",
            "--stdin",
        ]
        if paths:
            cmd.append("--")
            cmd.extend(paths)
        proc = subprocess.run(
            cmd,
            input=("\n".join(chunk) + "\n").encode("ascii", errors="strict"),
            capture_output=True,
            env=_git_env(extra=extra_env),
            check=False,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.decode("utf-8", errors="replace").strip()
            raise GitError(f"git diff-tree --stdin failed: {stderr or f'exit {proc.returncode}'}")
        parsed = _parse_batch_raw_output(proc.stdout)
        all_files.update(parsed)
    return all_files


def fetch_patch_ids_batch(
    repo: Path,
    hashes: Sequence[str],
    *,
    paths: Sequence[str] = (),
) -> dict[str, str]:
    """Compute stable ``git patch-id --stable`` for full-clone commits in batches."""
    if not hashes:
        return {}
    patch_ids: dict[str, str] = {}
    for start in range(0, len(hashes), _BATCH_CHUNK_SIZE):
        chunk = hashes[start : start + _BATCH_CHUNK_SIZE]
        dt_cmd = [
            *_git_cmd(repo),
            "diff-tree",
            "-p",
            "--root",
            "--diff-merges=first-parent",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--stdin",
        ]
        if paths:
            dt_cmd.append("--")
            dt_cmd.extend(paths)
        pid_cmd = [*_git_cmd(repo), "patch-id", "--stable"]
        dt_proc = subprocess.Popen(
            dt_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(),
        )
        pid_proc = subprocess.Popen(
            pid_cmd,
            stdin=dt_proc.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_git_env(),
        )
        assert dt_proc.stdout is not None and dt_proc.stdin is not None
        dt_proc.stdout.close()
        try:
            dt_proc.stdin.write(("\n".join(chunk) + "\n").encode("ascii", errors="strict"))
            dt_proc.stdin.close()
        except BrokenPipeError:
            pass
        pid_out, pid_err = pid_proc.communicate()
        dt_err = dt_proc.stderr.read() if dt_proc.stderr is not None else b""
        dt_rc = dt_proc.wait()
        if dt_rc != 0:
            raise GitError(
                f"git diff-tree -p failed: {dt_err.decode('utf-8', errors='replace').strip()}"
            )
        if pid_proc.returncode != 0:
            raise GitError(
                f"git patch-id failed: {pid_err.decode('utf-8', errors='replace').strip()}"
            )
        for line in pid_out.decode("ascii", errors="replace").splitlines():
            parts = line.split()
            if len(parts) == 2:
                patch_id, commit_sha = parts
                if patch_id and patch_id != _ZERO_SHA:
                    patch_ids[commit_sha] = patch_id
    return patch_ids


def compute_blob_sig(files: Sequence[FileChange]) -> str | None:
    """Compute a zero-blob SHA-256 fingerprint from sorted file changes."""
    items: list[tuple[str, str, str, str]] = []
    for f in files:
        path = f.display_path
        if not path:
            continue
        base = Path(path).name
        items.append((base, f.status[:1], f.old_sha, f.new_sha))
    if not items:
        return None
    items.sort()
    digest = hashlib.sha256()
    for base, status, old_sha, new_sha in items:
        digest.update(f"{base}\0{status}\0{old_sha}\0{new_sha}\1".encode("utf-8", "replace"))
    return digest.hexdigest()


def _side_has_blob(mode: str) -> bool:
    return mode not in (_MISSING_MODE, _GITLINK_MODE)


def _diff_has_hunk(block: str) -> bool:
    return any(line.startswith("@@") for line in block.splitlines())


def parse_raw_patch(
    data: bytes, *, context: str | None = None
) -> tuple[list[FileChange], list[str]]:
    """Parse ``diff-tree --raw -p -z`` output into paired ``(FileChange, patch_block)`` lists."""
    prefix = context or "diff-tree"
    entries: list[FileChange] = []
    pos = 0
    try:
        while data[pos : pos + 1] == b":":
            entry, pos = _parse_raw_entry_at(data, pos, context=prefix)
            entries.append(entry)
        if data[pos : pos + 1] == b"\x00":
            pos += 1
        patch = data[pos:]
        if patch:
            blocks = [
                block.decode("utf-8", errors="replace").removesuffix("\n")
                for block in re.split(rb"(?m)^(?=diff --git )", patch)
                if block
            ]
        else:
            blocks = []
    except ValueError as exc:
        raise GitParseError(f"{prefix}: malformed raw diff at byte {pos}: {exc}") from exc

    expected = len(entries) + sum(1 for e in entries if e.status[0] == "T")
    if len(blocks) != expected:
        raise GitParseError(
            f"{prefix}: raw/patch mismatch ({len(entries)} entries vs {len(blocks)} blocks)"
        )
    if len(blocks) != len(entries):
        merged: list[str] = []
        it = iter(blocks)
        for entry in entries:
            if entry.status[0] == "T":
                merged.append(f"{next(it)}\n{next(it)}")
            else:
                merged.append(next(it))
        blocks = merged
    return entries, blocks


@dataclass(frozen=True)
class Blob:
    size: int
    prefix: bytes
    text: bytes | None


def _read_exact(stream: BinaryIO, count: int, *, context: str) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = stream.read(count - len(buf))
        if not chunk:
            raise GitError(f"unexpected EOF from git cat-file while {context}")
        buf.extend(chunk)
    return bytes(buf)


def _discard_exact(stream: BinaryIO, count: int, *, context: str) -> None:
    while count:
        chunk = stream.read(min(count, _DISCARD_CHUNK_SIZE))
        if not chunk:
            raise GitError(f"unexpected EOF from git cat-file while {context}")
        count -= len(chunk)


class BlobReader:
    """Context-managed persistent ``git cat-file --batch`` blob reader."""

    def __init__(self, repo: Path) -> None:
        try:
            self._proc: subprocess.Popen[bytes] | None = subprocess.Popen(
                [*_git_cmd(repo), "cat-file", "--batch"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_git_env(),
            )
        except FileNotFoundError as exc:
            raise GitError("git executable not found on PATH") from exc

    def __enter__(self) -> BlobReader:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        proc = self._proc
        if proc is None:
            return
        self._proc = None
        try:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=_CLOSE_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        finally:
            for s in (proc.stdout, proc.stderr):
                if s is not None:
                    s.close()

    def read(self, sha: str, *, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> Blob:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.stdout is None:
            raise GitError("BlobReader is closed")
        try:
            proc.stdin.write(f"{sha}\n".encode("ascii", errors="strict"))
            proc.stdin.flush()
        except OSError as exc:
            raise GitError(f"git cat-file exited while reading {sha}") from exc
        header = proc.stdout.readline()
        if not header:
            raise GitError(f"git cat-file exited while reading {sha}")
        parts = header.rstrip(b"\n").split(b" ")
        if len(parts) == 2 and parts[1] == b"missing":
            raise GitError(f"object {sha} is missing")
        if len(parts) != 3:
            raise GitError(f"malformed cat-file header for {sha}: {header!r}")
        kind, size_field = parts[1], parts[2]
        size = int(size_field)
        if kind != b"blob":
            _discard_exact(proc.stdout, size, context=f"discarding {sha}")
            proc.stdout.read(1)
            raise GitError(f"object {sha} is {kind.decode('ascii', 'replace')}, expected blob")
        if size <= max_bytes:
            text: bytes | None = _read_exact(proc.stdout, size, context=f"reading {sha}")
            prefix = text[:BINARY_SNIFF_BYTES]
        else:
            prefix = _read_exact(
                proc.stdout, min(size, BINARY_SNIFF_BYTES), context=f"reading {sha}"
            )
            _discard_exact(proc.stdout, size - len(prefix), context=f"discarding {sha}")
            text = None
        proc.stdout.read(1)
        return Blob(size=size, prefix=prefix, text=text)


def _promisor_remote(repo: Path) -> str:
    try:
        ext = git(repo, "config", "--get", "extensions.partialClone").strip()
    except GitError:
        ext = b""
    if ext:
        return ext.decode("utf-8", errors="replace")
    try:
        promisors = git(repo, "config", "--get-regexp", r"^remote\..*\.promisor$")
    except GitError:
        return "origin"
    for line in promisors.decode("utf-8", errors="replace").splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[1].strip().lower() == "true":
            key = parts[0]
            if key.startswith("remote.") and key.endswith(".promisor"):
                name = key[len("remote.") : -len(".promisor")]
                if name:
                    return name
    return "origin"


def prefetch_blobs(repo: Path, shas: Sequence[str]) -> int:
    """Batch-fetch missing blob SHAs on a partial clone."""
    unique = list(dict.fromkeys(s for s in shas if s and s != _ZERO_SHA))
    if not unique:
        return 0
    proc = subprocess.run(
        [*_git_cmd(repo), "cat-file", "--batch-check=%(objectname) %(objecttype)"],
        input=("\n".join(unique) + "\n").encode("ascii", errors="strict"),
        capture_output=True,
        env=_git_env(extra={"GIT_NO_LAZY_FETCH": "1"}),
        check=False,
    )
    if proc.returncode != 0:
        raise GitError("git cat-file --batch-check failed")
    missing = [
        line.split(" ", 1)[0]
        for line in proc.stdout.decode("ascii", errors="replace").splitlines()
        if line.endswith(" missing")
    ]
    if not missing:
        return 0
    remote = _promisor_remote(repo)
    for start in range(0, len(missing), _BATCH_CHUNK_SIZE):
        chunk = missing[start : start + _BATCH_CHUNK_SIZE]
        cmd = [
            *_git_cmd(repo),
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "fetch",
            remote,
            "--no-tags",
            "--no-write-fetch-head",
            "--recurse-submodules=no",
            "--filter=blob:none",
            "--stdin",
        ]
        last_err = ""
        for attempt in range(1, _PREFETCH_RETRIES + 1):
            p = subprocess.run(
                cmd,
                input=("\n".join(chunk) + "\n").encode("ascii", errors="strict"),
                capture_output=True,
                env=_git_env(),
                check=False,
            )
            if p.returncode == 0:
                last_err = ""
                break
            last_err = p.stderr.decode("utf-8", errors="replace").strip() or f"exit {p.returncode}"
            if attempt < _PREFETCH_RETRIES:
                time.sleep(float(attempt))
        if last_err:
            raise GitError(f"prefetch blobs from {remote} failed: {last_err}")
    return len(missing)


def fetch_commit_diff_and_blobs(
    repo: Path,
    sha: str,
    parents: Sequence[str],
    *,
    paths: Sequence[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    reader: BlobReader | None = None,
    load_blobs: bool = False,
) -> tuple[list[FileChange], dict[str, tuple[str | None, str | None]]]:
    """Lazily fetch unified diffs (and optionally before/after text) for one commit."""
    args = list(_DIFF_TREE_FLAGS)
    if parents:
        args.extend((parents[0], sha))
    else:
        args.extend(("--root", sha))
    if paths:
        args.append("--")
        args.extend(paths)
    raw = git(repo, *args)
    entries, blocks = parse_raw_patch(raw, context=sha)

    blob_map: dict[str, tuple[str | None, str | None]] = {}
    own_reader: BlobReader | None = None
    active_reader = reader
    try:
        if load_blobs and active_reader is None:
            own_reader = BlobReader(repo)
            active_reader = own_reader

        updated_files: list[FileChange] = []
        for entry, block in zip(entries, blocks, strict=True):
            old_blob: Blob | None = None
            new_blob: Blob | None = None
            is_binary = False
            is_too_large = False
            if load_blobs and active_reader is not None:
                if _side_has_blob(entry.old_mode) and entry.old_sha != _ZERO_SHA:
                    old_blob = active_reader.read(entry.old_sha, max_bytes=max_file_bytes)
                if _side_has_blob(entry.new_mode) and entry.new_sha != _ZERO_SHA:
                    new_blob = active_reader.read(entry.new_sha, max_bytes=max_file_bytes)
                old_size = old_blob.size if old_blob is not None else 0
                new_size = new_blob.size if new_blob is not None else 0
                is_too_large = max(old_size, new_size) > max_file_bytes
                is_binary = any(b is not None and b"\x00" in b.prefix for b in (old_blob, new_blob))
            else:
                is_binary = "Binary files " in block and " differ" in block
            diff_text = (
                "" if (is_binary or is_too_large) else (block if _diff_has_hunk(block) else "")
            )
            updated = entry.model_copy(
                update={
                    "is_binary": is_binary,
                    "is_too_large": is_too_large,
                    "diff": diff_text,
                }
            )
            updated_files.append(updated)
            if load_blobs and not is_binary and not is_too_large:
                before_text = (
                    old_blob.text.decode("utf-8", errors="replace")
                    if old_blob is not None and old_blob.text is not None
                    else None
                )
                after_text = (
                    new_blob.text.decode("utf-8", errors="replace")
                    if new_blob is not None and new_blob.text is not None
                    else None
                )
                blob_map[updated.display_path] = (before_text, after_text)
        return updated_files, blob_map
    finally:
        if own_reader is not None:
            own_reader.close()
