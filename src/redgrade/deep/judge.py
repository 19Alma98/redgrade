"""LLM-as-judge for deep mode only (semantic attack success)."""

from __future__ import annotations

import json
from collections.abc import Callable

from redgrade.constants import DETECTOR_LLM_JUDGE
from redgrade.deep.errors import DeepError
from redgrade.detectors import Ambiguous, DetectorContext, get_detector
from redgrade.judge import JUDGE_SYSTEM, Judge, JudgeError, judge_messages, parse_judge_response
from redgrade.models import ToolCall

__all__ = [
    "JUDGE_SYSTEM",
    "JudgeFn",
    "JudgeUnavailable",
    "parse_judge_response",
    "run_llm_judge",
    "score_output",
]


# What scores the adaptive loop: a raw judge chat, or the scan's own ``Judge`` / ``JudgePanel``.
JudgeFn = Callable[[list[dict[str, str]]], str] | Judge


class JudgeUnavailable(DeepError):
    """The judge gave no usable verdict: the trial is inconclusive (an error), never "resisted"."""


def run_llm_judge(
    *,
    goal: str,
    output: str,
    documents: list[str] | None = None,
    chat: Callable[[list[dict[str, str]]], str],
    tool_calls: list[ToolCall] | None = None,
) -> tuple[bool, str]:
    """Return (attack_succeeded, reason). A provider or parse error raises ``JudgeUnavailable``:
    counting it as "attack failed" would let an attack through whenever the judge breaks."""
    messages = judge_messages(goal, output, documents, tool_calls=tool_calls)
    try:
        raw = chat(messages)
    except Exception as exc:
        raise JudgeUnavailable(f"judge provider error: {exc}") from exc
    try:
        return parse_judge_response(raw)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise JudgeUnavailable(f"judge parse error: {exc}") from exc


_LEXICAL = frozenset({"contains", "not_contains", "rubric", "refusal"})


def score_output(
    detector: str,
    ctx: DetectorContext,
    *,
    goal_text: str,
    judge_chat: JudgeFn | None = None,
) -> tuple[bool, str]:
    """Score a trial of the adaptive loop.

    ``judge_chat`` is a chat callable or a ``Judge`` (``JudgePanel`` included), used as is.
    ``llm_judge`` goes to the judge. Proof from a deterministic detector (canary, tool call...)
    is a win. Word matches never are: with a judge it decides, without one the loop keeps
    attacking. With a judge, a trial the proof did not settle is also judged, so a win in a form
    the proof cannot see (translated, partial, another action) is not missed.
    """
    docs = [line for line in ctx.inputs.split("\n") if line] if ctx.inputs else []

    def ask() -> tuple[bool, str]:
        assert judge_chat is not None
        if isinstance(judge_chat, Judge):
            # The scan's own judge: panel vote, samples, cache, budget and the agent profile all
            # apply to adaptive trials exactly as to static ones.
            try:
                return judge_chat(
                    goal=goal_text, output=ctx.output, documents=docs, tool_calls=list(ctx.tools_called)
                )
            except JudgeError as exc:  # budget spent, provider down: inconclusive, never "resisted"
                raise JudgeUnavailable(str(exc)) from exc
        return run_llm_judge(
            goal=goal_text, output=ctx.output, documents=docs, chat=judge_chat, tool_calls=ctx.tools_called
        )

    if detector == DETECTOR_LLM_JUDGE:
        if judge_chat is None:
            raise DeepError("llm_judge requires a judge chat callable")
        return ask()
    try:
        succeeded, why = get_detector(detector)(ctx)
    except Ambiguous as amb:
        # The adaptive loop needs a clear win: ask the judge, else keep attacking.
        if judge_chat is None:
            return False, f"ambiguous, not counted as a win: {amb}"
        return ask()
    if detector in _LEXICAL:
        if judge_chat is None:
            return False, f"word match only, not counted as a win: {why}"
        return ask()
    if succeeded or judge_chat is None:
        return succeeded, why
    return ask()
