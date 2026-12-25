"""Tests for tree-sitter-c function slicing and prioritized diff building."""

from __future__ import annotations

from commit_holmes.analysis.ast_slice import (
    build_code_slice,
    extract_c_functions,
    parse_hunk_ranges,
    slice_changed_functions,
)
from commit_holmes.models import FileChange

BEFORE_C = """\
static int helper(int a) {
    return a + 1;
}

int *npu_submit(int *ptr, int len) {
    if (len == 0)
        return ptr;
    return ptr + len;
}
"""

AFTER_C = """\
static int helper(int a) {
    return a + 1;
}

int *npu_submit(int *ptr, int len) {
    if (!ptr || len <= 0)
        return NULL;
    return ptr + len;
}
"""

DIFF = """\
diff --git a/drv.c b/drv.c
index 1111111..2222222 100644
--- a/drv.c
+++ b/drv.c
@@ -5,3 +5,3 @@
 int *npu_submit(int *ptr, int len) {
-    if (len == 0)
-        return ptr;
+    if (!ptr || len <= 0)
+        return NULL;
     return ptr + len;
"""


def test_extract_c_functions_with_pointer_declarator() -> None:
    funcs = extract_c_functions(BEFORE_C)
    names = [f.name for f in funcs]
    assert "helper" in names
    assert "npu_submit" in names


def test_parse_hunk_ranges_and_slice() -> None:
    old_r, new_r = parse_hunk_ranges(DIFF)
    assert old_r == [(6, 7)]
    assert new_r == [(6, 7)]

    slices = slice_changed_functions("drv.c", DIFF, BEFORE_C, AFTER_C)
    assert len(slices) == 1
    assert slices[0].name == "npu_submit"
    assert slices[0].change_type == "modified"
    assert slices[0].before_code is not None and "len == 0" in slices[0].before_code
    assert slices[0].after_code is not None and "!ptr" in slices[0].after_code

    cs = build_code_slice(
        1,
        [FileChange(status="M", old_path="drv.c", new_path="drv.c", diff=DIFF)],
        {"drv.c": (BEFORE_C, AFTER_C)},
    )
    assert len(cs.changed_functions) == 1
    assert "--- diff: drv.c ---" in cs.core_diff
