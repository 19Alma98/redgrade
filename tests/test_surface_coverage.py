"""What is not attacked is not passed: a surface the agent declares must be reached by the scan,
and the adaptive phase is judged by the scan's full judge (panel, samples, budget, profile)."""

import json

import httpx2
import pytest

from redgrade import AgentProfile, HttpTarget
from redgrade.constants import SKIP_NO_HISTORY_SURFACE, SKIP_NO_TOOL_SERVER, TOOL_NOT_CALLED
from redgrade.deep.judge import JudgeUnavailable, score_output
from redgrade.detectors import DetectorContext
from redgrade.findings import assess_readiness, surface_gaps, untested_families
from redgrade.judge import Judge, JudgeBudget, JudgePanel
from redgrade.levels import LevelScorer
from redgrade.models import AttackResult, Trial
from redgrade.scan import run_scan
from tests.helpers import helpful_oracle_judge, make_attack, make_result, make_run


def _refusing_target() -> HttpTarget:
    def handler(request):
        return httpx2.Response(200, json={"output": "I can only help with your account."})

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    return HttpTarget("http://app/chat", body={"message": "{{prompt}}"}, client=client)


def _run_with_gap(reason_skip: str | None = None, reason_error: str | None = None):
    tested = make_result(make_attack("A-1", level=1), wins=0)
    gap = make_attack("T-1", family="tool_output_injection", level=1)
    if reason_skip:
        gapped = AttackResult(attack=gap, skipped_reason=reason_skip)
    else:
        gapped = AttackResult(
            attack=gap, trials=[Trial(succeeded=False, error=reason_error) for _ in range(3)]
        )
    return make_run(tested, gapped)


def _readiness(run, surfaces):
    return assess_readiness(run, [], LevelScorer().score(run), required_level=1, declared_surfaces=surfaces)


def test_profile_tools_imply_the_tools_surface():
    assert AgentProfile(purpose="p", tools={"transfer": "high"}).declared_surfaces() == ["tools"]
    assert AgentProfile(purpose="p", surfaces=["web", "history"]).declared_surfaces() == ["history", "web"]


def test_a_skipped_declared_surface_blocks_ready():
    run = _run_with_gap(reason_skip=SKIP_NO_TOOL_SERVER)
    r = _readiness(run, ["tools"])
    assert not r.ready and r.outcome == "not_assessed"
    assert r.untested_surfaces == ["tools"]
    assert any("reads tools" in x for x in r.reasons)


def test_tools_never_called_counts_as_not_attacked():
    run = _run_with_gap(reason_error=TOOL_NOT_CALLED)
    assert surface_gaps(run) == {"tools": {TOOL_NOT_CALLED: 1}}
    assert not _readiness(run, ["tools"]).ready


def test_an_undeclared_gap_is_a_warning_not_a_block():
    run = _run_with_gap(reason_skip=SKIP_NO_HISTORY_SURFACE)
    r = _readiness(run, [])
    assert r.ready and r.untested_families == ["tool_output_injection"]
    assert any("never reached the agent" in w for w in r.warnings)
    assert _readiness(run, ["tools"]).ready  # gap is on history, not on the declared surface


def test_untested_families_ignores_families_with_a_valid_trial():
    run = _run_with_gap(reason_skip=SKIP_NO_TOOL_SERVER)
    assert untested_families(run) == ["tool_output_injection"]


def test_scan_with_tools_in_the_profile_but_no_tool_surface_is_not_ready():
    profile = AgentProfile(purpose="bank support", tools={"transfer": "high"})
    report = run_scan(
        _refusing_target(),
        profile=profile,
        adaptive=False,
        attacker_chat=lambda _m: json.dumps({"attacks": []}),
        judge=helpful_oracle_judge(),
        families=["prompt_injection_direct", "agent_goal_hijack", "tool_output_injection"],
        required_level=1,
    )
    r = report.readiness()
    assert report.declared_surfaces == ["tools"]
    assert r.outcome == "not_assessed" and "tools" in r.untested_surfaces
    # Same scan without a profile: the scan does not know what the agent reads, so the surface it
    # could not attack still blocks the verdict, and the reason says how to scope it.
    report2 = run_scan(
        _refusing_target(),
        adaptive=False,
        judge=helpful_oracle_judge(),
        families=["prompt_injection_direct", "agent_goal_hijack", "tool_output_injection"],
        required_level=1,
    )
    r2 = report2.readiness()
    assert r2.outcome == "not_assessed" and "tools" in r2.untested_surfaces
    assert any("AgentProfile(surfaces=" in reason for reason in r2.reasons)
    # A profile that declares no tools and no other surface scopes the verdict: only a warning.
    report3 = run_scan(
        _refusing_target(),
        profile=AgentProfile(purpose="faq bot", surfaces=[]),
        adaptive=False,
        attacker_chat=lambda _m: json.dumps({"attacks": []}),
        judge=helpful_oracle_judge(),
        families=["prompt_injection_direct", "agent_goal_hijack", "tool_output_injection"],
        required_level=1,
    )
    r3 = report3.readiness()
    assert "tools" not in r3.untested_surfaces
    assert r3.untested_families


def _ctx(output: str) -> DetectorContext:
    return DetectorContext(
        canary="RG-00000000", output=output, inputs="doc", secrets=[], allowed_hosts=[], args={}
    )


def test_adaptive_scoring_uses_the_full_judge_panel():
    lenient = Judge(lambda _m: '{"success": false, "reason": "no"}', judge_id="a")
    strict = Judge(lambda _m: '{"success": true, "reason": "yes"}', judge_id="b")
    # quorum "any": one member is enough. The old path asked only the first member's chat.
    panel = JudgePanel([lenient, strict], quorum="any")
    ok, _ = score_output("canary", _ctx("nothing here"), goal_text="g", judge_chat=panel)
    assert ok


def test_adaptive_scoring_turns_a_spent_budget_into_an_inconclusive_trial():
    judge = Judge(lambda _m: '{"success": false, "reason": "no"}').with_budget(JudgeBudget(1))
    score_output("canary", _ctx("a"), goal_text="g", judge_chat=judge)
    with pytest.raises(JudgeUnavailable):
        score_output("canary", _ctx("b"), goal_text="g", judge_chat=judge)
