"""Tree-sitter C function slicer and prioritized diff builder."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Language, Node, Parser
from tree_sitter_c import language as c_language

from commit_holmes.analysis.rules import (
    is_code_path,
    is_noise_path,
    is_test_path,
    matches_path_pattern,
)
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
    """Return AST-sliced before/after function bodies touched by ``diff``.

    Always parses both sides so pure additions/deletions inside an existing function
    are paired as ``modified`` with both ``before_code`` and ``after_code``.
    """
    if not diff or Path(file_path).suffix not in _C_EXTS:
        return []
    old_ranges, new_ranges = parse_hunk_ranges(diff)
    if not old_ranges and not new_ranges:
        return []

    before_funcs = extract_c_functions(before)
    after_funcs = extract_c_functions(after)

    touched_before = [
        i for i, fn in enumerate(before_funcs) if old_ranges and _overlaps(fn, old_ranges)
    ]
    touched_after = [
        i for i, fn in enumerate(after_funcs) if new_ranges and _overlaps(fn, new_ranges)
    ]

    before_by_name: dict[str, list[int]] = {}
    for i, fn in enumerate(before_funcs):
        before_by_name.setdefault(fn.name, []).append(i)
    after_by_name: dict[str, list[int]] = {}
    for i, fn in enumerate(after_funcs):
        after_by_name.setdefault(fn.name, []).append(i)

    def _closest_match(
        target_fn: ParsedFunction,
        candidates_idx: Sequence[int],
        all_funcs: Sequence[ParsedFunction],
        used: set[int],
    ) -> int | None:
        avail = [idx for idx in candidates_idx if idx not in used]
        if not avail:
            return None
        return min(avail, key=lambda idx: abs(all_funcs[idx].start_line - target_fn.start_line))

    used_before: set[int] = set()
    used_after: set[int] = set()
    pairs: list[tuple[ParsedFunction | None, ParsedFunction | None]] = []

    touched_after_set = set(touched_after)
    # 1. Pair functions touched on both sides (prefer closest line distance).
    for bi in touched_before:
        bf = before_funcs[bi]
        same_name_touched = [ai for ai in after_by_name.get(bf.name, ()) if ai in touched_after_set]
        ai = _closest_match(bf, same_name_touched, after_funcs, used_after)
        if ai is not None:
            used_before.add(bi)
            used_after.add(ai)
            pairs.append((bf, after_funcs[ai]))

    # 2. Remaining touched functions on after side (e.g. pure-add inside existing function).
    for ai in touched_after:
        if ai in used_after:
            continue
        af = after_funcs[ai]
        bi = _closest_match(af, before_by_name.get(af.name, ()), before_funcs, used_before)
        used_after.add(ai)
        if bi is not None:
            used_before.add(bi)
            pairs.append((before_funcs[bi], af))
        else:
            pairs.append((None, af))

    # 3. Remaining touched functions on before side (e.g. pure-delete inside existing function).
    for bi in touched_before:
        if bi in used_before:
            continue
        bf = before_funcs[bi]
        ai = _closest_match(bf, after_by_name.get(bf.name, ()), after_funcs, used_after)
        used_before.add(bi)
        if ai is not None:
            used_after.add(ai)
            pairs.append((bf, after_funcs[ai]))
        else:
            pairs.append((bf, None))

    pairs.sort(
        key=lambda p: (
            p[1].start_line if p[1] is not None else (p[0].start_line if p[0] is not None else 0),
            p[1].name if p[1] is not None else (p[0].name if p[0] is not None else ""),
        )
    )

    slices: list[FunctionSlice] = []
    for bf, af in pairs:
        if bf is not None and af is not None:
            change_type = "modified"
            name = af.name
        elif af is not None:
            change_type = "added"
            name = af.name
        else:
            assert bf is not None
            change_type = "deleted"
            name = bf.name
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
    input_hash: str = "",
    exclude_paths: Sequence[str] = (),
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
        if is_noise_path(path) or (exclude_paths and matches_path_pattern(path, exclude_paths)):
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
        if is_noise_path(path) or (exclude_paths and matches_path_pattern(path, exclude_paths)):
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
        input_hash=input_hash,
    )
