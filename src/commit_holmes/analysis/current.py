"""Unified effective-verdict resolution shared by verify, export, sample & viewer.

Ensures every downstream consumer agrees on whether a rule, Stage A screen,
CodeSlice, or Stage B verify result is valid for the CURRENT configuration,
canonical commit, evidences, model, prompt hash, and allowed vocabularies.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pydantic import ValidationError

from commit_holmes.analysis.fingerprints import (
    code_slice_input_hash,
    rule_input_hash,
    screen_input_hash,
)
from commit_holmes.analysis.prompts import (
    PROMPT_VERSION,
    build_screen_system,
    screen_prompt_hash,
)
from commit_holmes.analysis.rules import evaluate_rules
from commit_holmes.config import HolmesConfig
from commit_holmes.models import (
    ChangeUnit,
    CommitRecord,
    Evidence,
    validate_verify_verdict,
)
from commit_holmes.store.repository import HolmesStore


def expected_slice_hash(
    config: HolmesConfig,
    unit: ChangeUnit,
    *,
    paths: Sequence[str],
    ext: Sequence[str],
) -> str:
    """Single source of truth for a unit's expected ``CodeSlice.input_hash``."""
    return code_slice_input_hash(
        canonical_repo_id=unit.canonical_repo_id,
        canonical_sha=unit.canonical_sha,
        paths=paths,
        ext=ext,
        max_file_bytes=config.max_file_bytes,
        max_diff_chars=config.max_diff_chars,
        max_func_chars=config.max_func_chars,
        exclude_paths=config.filter.exclude_paths,
    )


def get_current_rule_result(
    config: HolmesConfig,
    store: HolmesStore,
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
) -> dict[str, Any]:
    """Return current valid rule verdict dict (evaluating on the fly if stale/missing)."""
    r_hash = rule_input_hash(unit, commit, evidences, PROMPT_VERSION, filter_cfg=config.filter)
    stored = store.get_verdicts_map(
        "rule",
        model="rules",
        prompt_hash=PROMPT_VERSION,
        input_hash=r_hash,
        status="ok",
    ).get(unit.id)
    if stored is not None:
        return dict(stored["result"])
    return evaluate_rules(unit, commit, evidences, filter_cfg=config.filter).model_dump()


def evaluate_eligibility(
    config: HolmesConfig,
    store: HolmesStore,
    unit: ChangeUnit,
    commit: CommitRecord | None,
    evidences: Sequence[Evidence],
    *,
    model: str | None = None,
    screen_phash: str | None = None,
    min_conf: int | None = None,
    rule_res_override: dict[str, Any] | None = None,
) -> tuple[bool, dict[str, Any], dict[str, Any] | None]:
    """Return ``(eligible_for_verify_or_export, current_rule_res, current_screen_res)``.

    Enforces:
    - ``rule_action == "drop"`` ALWAYS blocks (even if an older screen verdict passed).
    - ``rule_action == "fast_track"`` is immediately eligible.
    - ``rule_action == "screen"`` requires an ``ok`` Stage A verdict matching the
      CURRENT ``screen_prompt_hash`` AND CURRENT ``screen_input_hash`` with
      ``is_relevant == True`` and ``confidence >= min_conf``.
    """
    threshold = min_conf if min_conf is not None else config.min_conf
    rule_res = (
        rule_res_override
        if rule_res_override is not None
        else get_current_rule_result(config, store, unit, commit, evidences)
    )
    action = str(rule_res.get("action") or "screen")
    if action == "drop":
        return False, rule_res, None
    if action == "fast_track":
        return True, rule_res, None

    phash = screen_phash or screen_prompt_hash(
        build_screen_system(config.prompt, domain=config.domain)
    )
    sc_hash = screen_input_hash(unit, commit, evidences)
    screen_row = store.get_verdicts_map(
        "screen",
        model=model,
        prompt_hash=phash,
        input_hash=sc_hash,
        status="ok",
    ).get(unit.id)
    if screen_row is None:
        return False, rule_res, None
    screen_res = dict(screen_row["result"])
    if screen_res.get("is_relevant") is True and int(screen_res.get("confidence", 0)) >= threshold:
        return True, rule_res, screen_res
    return False, rule_res, screen_res


def is_valid_verify_result(
    result: dict[str, Any],
    *,
    allowed_layers: Sequence[str],
    allowed_fix_kinds: Sequence[str],
) -> bool:
    """Return True if a stored verify verdict dict passes current vocabulary validation."""
    try:
        validate_verify_verdict(
            result, allowed_layers=allowed_layers, allowed_fix_kinds=allowed_fix_kinds
        )
        return True
    except (ValidationError, ValueError):
        return False
