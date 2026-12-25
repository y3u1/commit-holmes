"""Tree-sitter C function slicer and prioritized diff builder."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Language, Node, Parser
from tree_sitter_c import language as c_language

from commit_holmes.analysis.rules import is_code_path, is_noise_path, is_test_path
from commit_holmes.models import CodeSlice, FileChange, FunctionSlice

_C_EXTS = frozenset({".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"})
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DIFF_TRUNC_MARKER = "\n...[diff truncated]..."
_FUNC_TRUNC_MARKER = "\n/* ... function truncated ... */"

_C_LANGUAGE = Language(c_language())


@dataclass(frozen=True)
class ParsedFunction:
    """One C function definition parsed by tree-sitter."""

    name: str
    start_line: int  # 1-based inclusive
    end_line: int  # 1-based inclusive
    code: str


def _make_parser() -> Parser:
    return Parser(_C_LANGUAGE)


def _extract_declarator_name(node: Node | None) -> str | None:
    if node is None:
        return None
    if node.type in ("identifier", "field_identifier", "type_identifier"):
        return node.text.decode("utf-8", errors="replace") if node.text else None
    # Unwrap pointer_declarator, function_declarator, parenthesized_declarator, etc.
    inner = node.child_by_field_name("declarator")
    if inner is not None:
        return _extract_declarator_name(inner)
    for child in node.children:
        found = _extract_declarator_name(child)
        if found:
            return found
    return None


def extract_c_functions(source: str | None) -> list[ParsedFunction]:
    """Parse C source and return all top-level/nested ``function_definition`` nodes."""
    if not source:
        return []
    raw = source.encode("utf-8", errors="replace")
    parser = _make_parser()
    tree = parser.parse(raw)
    functions: list[ParsedFunction] = []

    stack: list[Node] = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "function_definition":
            decl = node.child_by_field_name("declarator")
            name = _extract_declarator_name(decl) or "<anonymous>"
            start_line = node.start_point.row + 1
            end_line = node.end_point.row + 1
            code = raw[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
            functions.append(
                ParsedFunction(name=name, start_line=start_line, end_line=end_line, code=code)
            )
            continue
        for child in reversed(node.children):
            stack.append(child)
    return functions


def parse_hunk_ranges(unified_diff: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Extract 1-based inclusive ``(old_ranges, new_ranges)`` of actually changed lines."""
    old_lines: list[int] = []
    new_lines: list[int] = []
    old_cur = 0
    new_cur = 0
    in_hunk = False

    for line in unified_diff.splitlines():
        m = _HUNK_RE.match(line)
        if m:
            old_cur = int(m.group(1))
            new_cur = int(m.group(3))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("diff --git "):
            in_hunk = False
            continue
        if line.startswith("-") and not line.startswith("---"):
            old_lines.append(old_cur)
            old_cur += 1
        elif line.startswith("+") and not line.startswith("+++"):
            new_lines.append(new_cur)
            new_cur += 1
        elif line.startswith(" "):
            old_cur += 1
            new_cur += 1

    return _coalesce(old_lines), _coalesce(new_lines)


def _coalesce(lines: list[int]) -> list[tuple[int, int]]:
    if not lines:
        return []
    ordered = sorted(set(lines))
    ranges: list[tuple[int, int]] = []
    start = prev = ordered[0]
    for ln in ordered[1:]:
        if ln == prev + 1:
            prev = ln
        else:
            ranges.append((start, prev))
            start = prev = ln
    ranges.append((start, prev))
    return ranges


def _overlaps(func: ParsedFunction, ranges: Sequence[tuple[int, int]]) -> bool:
    for lo, hi in ranges:
        if func.start_line <= hi and func.end_line >= lo:
            return True
    return False


def _truncate_code(code: str | None, max_chars: int) -> str | None:
    if code is None:
        return None
    if len(code) <= max_chars:
        return code
    keep = max(100, max_chars - len(_FUNC_TRUNC_MARKER))
    return code[:keep] + _FUNC_TRUNC_MARKER


def slice_changed_functions(
    file_path: str,
    diff: str,
    before: str | None,
    after: str | None,
    *,
    max_func_chars: int = 6000,
) -> list[FunctionSlice]:
    """Return AST-sliced before/after function bodies touched by ``diff``."""
    if not diff or Path(file_path).suffix not in _C_EXTS:
        return []
    old_ranges, new_ranges = parse_hunk_ranges(diff)
    if not old_ranges and not new_ranges:
        return []

    before_hits = (
        {f.name: f for f in extract_c_functions(before) if _overlaps(f, old_ranges)}
        if before and old_ranges
        else {}
    )
    after_hits = (
        {f.name: f for f in extract_c_functions(after) if _overlaps(f, new_ranges)}
        if after and new_ranges
        else {}
    )

    names = list(dict.fromkeys([*before_hits.keys(), *after_hits.keys()]))
    slices: list[FunctionSlice] = []
    for name in names:
        bf = before_hits.get(name)
        af = after_hits.get(name)
        if bf is not None and af is not None:
            change_type = "modified"
        elif af is not None:
            change_type = "added"
        else:
            change_type = "deleted"
        slices.append(
            FunctionSlice(
                file_path=file_path,
                name=name,
                change_type=change_type,  # type: ignore[arg-type]
                before_start=bf.start_line if bf else None,
                before_end=bf.end_line if bf else None,
                after_start=af.start_line if af else None,
                after_end=af.end_line if af else None,
                before_code=_truncate_code(bf.code, max_func_chars) if bf else None,
                after_code=_truncate_code(af.code, max_func_chars) if af else None,
            )
        )
    return slices


def _diff_priority(file: FileChange) -> int:
    path = file.display_path
    if not path or is_noise_path(path):
        return 3
    if is_code_path(path):
        return 1 if is_test_path(path) else 0
    return 2


def build_code_slice(
    unit_id: int,
    files: Sequence[FileChange],
    blobs: dict[str, tuple[str | None, str | None]],
    *,
    max_diff_chars: int = 16_000,
    max_func_chars: int = 6_000,
    max_functions: int = 12,
) -> CodeSlice:
    """Build a compact CodeSlice (prioritized trimmed diff + changed C functions)."""
    ordered = sorted(files, key=_diff_priority)
    parts: list[str] = []
    file_diffs: dict[str, str] = {}
    used = 0
    for f in ordered:
        if f.is_binary or f.is_too_large or not f.diff:
            continue
        path = f.display_path
        if is_noise_path(path):
            continue
        file_diffs[path] = f.diff
        if used >= max_diff_chars:
            continue
        header = f"--- diff: {path} ---\n"
        block = header + f.diff + "\n"
        remaining = max_diff_chars - used
        if len(block) <= remaining:
            parts.append(block)
            used += len(block)
        else:
            head = remaining - len(header) - len(_DIFF_TRUNC_MARKER)
            if head > 0:
                parts.append(header + f.diff[:head] + _DIFF_TRUNC_MARKER)
                used = max_diff_chars

    changed_functions: list[FunctionSlice] = []
    for f in ordered:
        if len(changed_functions) >= max_functions:
            break
        if f.is_binary or f.is_too_large or not f.diff:
            continue
        path = f.display_path
        if is_noise_path(path):
            continue
        before, after = blobs.get(path, (None, None))
        for fn in slice_changed_functions(
            path, f.diff, before, after, max_func_chars=max_func_chars
        ):
            changed_functions.append(fn)
            if len(changed_functions) >= max_functions:
                break

    return CodeSlice(
        unit_id=unit_id,
        core_diff="".join(parts),
        changed_functions=changed_functions,
        file_diffs=file_diffs,
    )
