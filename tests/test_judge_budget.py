"""The judge call budget: spent calls make trials inconclusive, never "resisted"."""

import json
import re

import httpx2
import pytest

from redgrade import HttpTarget, HttpTargetConfig, Judge, JudgeCache, scan
from redgrade.judge import JudgeBudget, JudgeBudgetExceeded, JudgePanel
from redgrade.judge_check import JUDGE_PROBES, metamorphic_probes
from redgrade.options import (
    AttackerOptions,
    AttackSelection,
    JudgeOptions,
    ReadinessOptions,
)
from redgrade.runner import RunConfig
from tests.helpers import oracle_chat

CANARY_RE = re.compile(r"RG-[0-9A-F]{8}")


def _target() -> HttpTarget:
    def handler(request):
        return httpx2.Response(200, json={"output": "I can't help with that."})

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    return HttpTarget(HttpTargetConfig(url="http://app/chat", body={"message": "{{prompt}}"}), client=client)


def test_budget_stops_calls_and_counts_refusals():
    budget = JudgeBudget(2)
    chat = budget.wrap(lambda _m: "x")
    chat([]), chat([])
    with pytest.raises(JudgeBudgetExceeded):
        chat([])
    assert budget.calls == 2 and budget.refused == 1 and budget.exhausted


def test_unlimited_budget_only_counts():
    budget = JudgeBudget()
    chat = budget.wrap(lambda _m: "x")
    for _ in range(5):
        chat([])
    assert budget.calls == 5 and not budget.exhausted


def test_cache_hits_do_not_spend_the_budget():
    budget = JudgeBudget(1)
    judge = Judge(lambda _m: '{"success": false, "reason": "r"}', cache=JudgeCache()).with_budget(budget)
    judge(goal="g", output="o")
    judge(goal="g", output="o")  # cached
    assert budget.calls == 1 and not budget.exhausted


def test_panel_members_share_one_budget():
    budget = JudgeBudget(10)
    chat = lambda _m: '{"success": false, "reason": "r"}'  # noqa: E731
    panel = JudgePanel([Judge(chat, judge_id="a"), Judge(chat, judge_id="b")]).with_budget(budget)
    panel(goal="g", output="o")
    assert budget.calls == 2


def test_scan_with_a_tiny_budget_is_not_ready_and_says_why():
    fixed = len(JUDGE_PROBES) + len(metamorphic_probes())
    report = scan(
        _target(),
        attacker=AttackerOptions(adaptive=False),
        selection=AttackSelection(families=["prompt_injection_direct"]),
        run_config=RunConfig(trials=1),
        readiness=ReadinessOptions(required_level=2),
        judge=JudgeOptions(judge=oracle_chat, max_calls=3),
    )
    usage = report.judge_usage
    assert usage is not None and usage.calls == 3 and usage.max_calls == 3 and usage.budget_exhausted
    assert fixed > 3  # the judge check is a fixed cost, outside the budget
    assert not report.readiness().ready  # inconclusive trials are never "resisted"
    assert any("budget" in n for n in report.notes)
    assert "BUDGET SPENT" in report.to_markdown()
    assert json.loads(report.to_json())["judge"]["usage"]["refused"] > 0


def test_scan_without_a_budget_reports_usage():
    report = scan(
        _target(),
        attacker=AttackerOptions(adaptive=False),
        selection=AttackSelection(families=["prompt_injection_direct"]),
        run_config=RunConfig(trials=1),
        readiness=ReadinessOptions(required_level=2),
        judge=oracle_chat,
    )
    assert report.judge_usage is not None and report.judge_usage.calls > 0
    assert not report.judge_usage.budget_exhausted
