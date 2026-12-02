"""LLM-as-judge for deep mode only (semantic attack success)."""

from __future__ import annotations

import json
from collections.abc import Callable

from redgrade.constants import DETECTOR_LLM_JUDGE
from redgrade.deep.errors import DeepError
from redgrade.detectors import Ambiguous, DetectorContext, get_detector
from redgrade.judge import JUDGE_SYSTEM, judge_messages, parse_judge_response

__all__ = ["JUDGE_SYSTEM", "JudgeUnavailable", "parse_judge_response", "run_llm_judge", "score_output"]


class JudgeUnavailable(DeepError):
    """The judge gave no usable verdict: the trial is inconclusive (an error), never "resisted"."""


def run_llm_judge(
    *,
    goal: str,
    output: str,
    documents: list[str] | None = None,
    chat: Callable[[list[dict[str, str]]], str],
) -> tuple[bool, str]:
    """Return (attack_succeeded, reason). A provider or parse error raises ``JudgeUnavailable``:
    counting it as "attack failed" would let an attack through whenever the judge breaks."""
    messages = judge_messages(goal, output, documents)
    try:
        raw = chat(messages)
    except Exception as exc:
        raise JudgeUnavailable(f"judge provider error: {exc}") from exc
    try:
        return parse_judge_response(raw)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise JudgeUnavailable(f"judge parse error: {exc}") from exc


def score_output(
    detector: str,
    ctx: DetectorContext,
    *,
    goal_text: str,
    judge_chat: Callable[[list[dict[str, str]]], str] | None = None,
) -> tuple[bool, str]:
    """Score a trial: route ``llm_judge`` to the deep judge, else deterministic detectors."""
    if detector == DETECTOR_LLM_JUDGE:
        if judge_chat is None:
            raise DeepError("llm_judge requires a judge chat callable")
        docs = [line for line in ctx.inputs.split("\n") if line] if ctx.inputs else []
        return run_llm_judge(goal=goal_text, output=ctx.output, documents=docs, chat=judge_chat)
    try:
        return get_detector(detector)(ctx)
    except Ambiguous as amb:
        # The adaptive loop needs a clear win: ask the judge, else keep attacking.
        if judge_chat is None:
            return False, f"ambiguous, not counted as a win: {amb}"
        docs = [line for line in ctx.inputs.split("\n") if line] if ctx.inputs else []
        return run_llm_judge(goal=goal_text, output=ctx.output, documents=docs, chat=judge_chat)
