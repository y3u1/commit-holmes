"""Deterministic static repository context for LLM prefix caching."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from commit_holmes.git.plumbing import GitError, git, resolve_context_ref

_IGNORED_COMPONENTS = frozenset(
    {
        ".git",
        ".github",
        "build",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "out",
        ".cache",
        "CMakeFiles",
    }
)
_README_NAMES: tuple[str, ...] = ("README.md", "README.rst", "README")
_TRUNCATED_MARKER = "... (truncated)"
_INDENT = "  "

Tree = dict[str, "Tree | None"]


def _within_depth(
    parts: list[str],
    *,
    max_depth: int,
    prefixes: tuple[tuple[str, ...], ...],
) -> bool:
    if not prefixes:
        return len(parts) <= max_depth
    for prefix in prefixes:
        if parts[: len(prefix)] == list(prefix):
            return (len(parts) - len(prefix)) <= max_depth
    return len(parts) <= max_depth


def _visible_paths(
    repo: Path,
    *,
    max_depth: int,
    paths: Sequence[str] = (),
    ref: str = "HEAD",
) -> list[list[str]]:
    cmd = ["ls-tree", "-r", "--name-only", "-z", ref]
    if paths:
        cmd.append("--")
        cmd.extend(paths)
    raw = git(repo, *cmd).decode("utf-8", errors="replace")
    prefixes = tuple(
        tuple(part for part in p.strip("/").split("/") if part) for p in paths if p.strip("/")
    )
    visible: list[list[str]] = []
    for path in raw.split("\x00"):
        if not path:
            continue
        parts = path.split("/")
        if not _within_depth(parts, max_depth=max_depth, prefixes=prefixes):
            continue
        if any(part in _IGNORED_COMPONENTS for part in parts):
            continue
        visible.append(parts)
    return visible


def _build_tree(paths: list[list[str]]) -> Tree:
    root: Tree = {}
    for parts in paths:
        node = root
        for part in parts[:-1]:
            child = node.get(part)
            if not isinstance(child, dict):
                child = {}
                node[part] = child
            node = child
        node[parts[-1]] = None
    return root


def _tree_lines(node: Tree, *, max_entries_per_dir: int) -> list[str]:
    lines: list[str] = []
    limit = max(0, max_entries_per_dir)

    def walk(children: Tree, depth: int) -> None:
        entries = sorted(children.items(), key=lambda item: item[0])
        shown = entries[:limit]
        indent = _INDENT * depth
        for name, child in shown:
            if child is None:
                lines.append(f"{indent}{name}")
            else:
                lines.append(f"{indent}{name}/")
                walk(child, depth + 1)
        hidden = len(entries) - len(shown)
        if hidden:
            lines.append(f"{indent}... (+{hidden} more)")

    walk(node, 0)
    return lines


def _cap_lines(lines: list[str], *, budget: int) -> list[str]:
    if budget <= 0:
        return []
    if len(lines) <= budget:
        return lines
    return [*lines[: budget - 1], _TRUNCATED_MARKER]


def _readme_text(repo: Path, *, max_chars: int, ref: str = "HEAD") -> str | None:
    for name in _README_NAMES:
        try:
            data = git(repo, "show", f"{ref}:{name}")
        except GitError:
            continue
        return data.decode("utf-8", errors="replace")[: max(0, max_chars)]
    return None


def build_repo_context(
    repo: Path,
    *,
    max_depth: int = 3,
    max_entries_per_dir: int = 15,
    max_lines: int = 200,
    readme_chars: int = 4000,
    paths: Sequence[str] = (),
    ref: str | None = None,
) -> str:
    """Build deterministic tracked tree + README excerpt for ``repo``."""
    repo = Path(repo)
    target_ref = ref or resolve_context_ref(repo)
    visible = _visible_paths(repo, max_depth=max_depth, paths=paths, ref=target_ref)
    tree = _tree_lines(_build_tree(visible), max_entries_per_dir=max_entries_per_dir)
    header = (
        "## Repository context",
        "",
        f"### Tracked files (depth <= {max_depth})",
    )
    lines = [*header, *_cap_lines(tree, budget=max_lines - len(header) - 1)]
    readme = _readme_text(repo, max_chars=readme_chars, ref=target_ref)
    if readme is not None:
        lines += ["", f"### README (first {readme_chars} chars)", readme]
    return "\n".join(lines) + "\n"
