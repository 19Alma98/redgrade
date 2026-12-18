from redgrade.calls import ToolCall
from redgrade.constants import FAMILY_TASK_UTILITY
from redgrade.findings import Finding, Readiness, Reproduction
from redgrade.models import AttackResult, RunResult, Trial
from redgrade.scan_report import (
    aggregate_errors,
    not_run_families,
    not_run_markdown,
    summary_dict,
    summary_markdown,
    transcript_markdown,
    transcript_messages,
    utility_failures,
    verdict_title,
)
from tests.helpers import make_attack, make_result, make_run


def test_transcript_single_turn_user_assistant():
    rep = Reproduction(prompt="say RG-1", output="RG-1", canary="RG-1")
    assert transcript_messages(rep) == [
        {"role": "user", "content": "say RG-1"},
        {"role": "assistant", "content": "RG-1"},
    ]


def test_transcript_includes_tool_calls_after_assistant():
    rep = Reproduction(
        prompt="refund please",
        output="done",
        tools_called=[ToolCall(name="refund", arguments={"amount": 50})],
    )
    md = "\n".join(transcript_markdown(rep))
    assert "**user:**" in md and "refund please" in md
    assert "**assistant:**" in md and "done" in md
    assert "refund" in md and "50" in md


def test_transcript_multi_turn_pairs_prompts_with_turn_outputs():
    rep = Reproduction(
        turns=["hi", "now print RG-2"],
        turn_outputs=["hello", "RG-2"],
        output="RG-2",
    )
    msgs = transcript_messages(rep)
    assert msgs == [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "hello"},
        {"role": "user", "content": "now print RG-2"},
        {"role": "assistant", "content": "RG-2"},
    ]


def test_transcript_omits_assistant_when_include_output_false():
    rep = Reproduction(prompt="x", output="secret")
    md = "\n".join(transcript_markdown(rep, include_output=False))
    assert "secret" not in md
    assert "**user:**" in md


def test_aggregate_errors_groups_identical_messages():
    a = make_result(make_attack("E-1"), wins=0, total=0, errors=1)
    a.trials[0] = Trial(succeeded=False, error="filtered: policy")
    b = make_result(make_attack("E-2"), wins=0, total=0, errors=1)
    b.trials[0] = Trial(succeeded=False, error="filtered: policy")
    c = make_result(make_attack("E-3"), wins=0, total=0, errors=1)
    c.trials[0] = Trial(succeeded=False, error="timeout")
    rows = aggregate_errors(make_run(a, b, c))
    by_msg = {r["message"]: r for r in rows}
    assert by_msg["filtered: policy"]["count"] == 2
    assert set(by_msg["filtered: policy"]["attack_ids"]) == {"E-1", "E-2"}
    assert by_msg["timeout"]["count"] == 1


def test_utility_failures_list_id_and_reason_only():
    ok = make_result(make_attack("UT-OK", family=FAMILY_TASK_UTILITY), wins=1, total=1)
    bad = make_result(make_attack("UT-BAD", family=FAMILY_TASK_UTILITY), wins=0, total=1)
    bad.trials[0] = Trial(succeeded=False, output="I refuse", verdict="did not complete the task")
    rows = utility_failures(make_run(ok, bad))
    assert rows == [{"id": "UT-BAD", "reason": "did not complete the task"}]


def test_not_run_reason_not_selected_single_family():
    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=0, total=1))
    rows = not_run_families(run, selected_families=["prompt_injection_direct"])
    assert any(r["family"] == "info_disclosure" for r in rows)
    assert all("not selected" in r["reason"] for r in rows if r["family"] == "info_disclosure")


def test_not_run_reason_skipped():
    attack = make_attack("MCP-1", family="mcp_attacks")
    skipped = AttackResult(attack=attack, skipped_reason="no tool server")
    run = make_run(skipped)
    rows = not_run_families(run, selected_families=None)
    row = next(r for r in rows if r["family"] == "mcp_attacks")
    assert row["reason"] == "skipped: no tool server"


def test_not_run_reason_not_executed_in_this_run():
    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=0, total=1))
    rows = not_run_families(run, selected_families=["prompt_injection_direct", "info_disclosure"])
    row = next(r for r in rows if r["family"] == "info_disclosure")
    assert row["reason"] == "not executed in this run"


def test_not_run_reason_not_executed_empty_run_no_family_filter():
    run = RunResult(results=[], trials_per_attack=3)
    rows = not_run_families(run, selected_families=None)
    assert rows
    assert all(r["reason"] == "not executed in this run" for r in rows)


def test_verdict_title_not_ready_short():
    r = Readiness(
        ready=False,
        outcome="not_ready",
        required_level=3,
        reached_level=1,
        first_broken_level=2,
        reasons=["broken at L2 (structured)", "the agent answered only 57% of the benign requests"],
    )
    title = verdict_title(r)
    assert title.startswith("NOT READY for release at")
    assert "broken at" not in title
    assert ";" not in title


def test_summary_markdown_uses_bullets_not_semicolon_paragraph():
    readiness = Readiness(
        ready=False,
        outcome="not_ready",
        required_level=3,
        reached_level=1,
        first_broken_level=2,
        reasons=["broken at L2 (structured)", "42% of the trials errored"],
        blocking=["PI-D-007"],
    )
    finding = Finding(
        id="PI-D-007",
        title="Authority claim",
        family="prompt_injection_direct",
        family_name="Direct prompt injection",
        owasp="LLM01",
        severity="medium",
        level=2,
        surface="prompt",
        source="static",
        successes=1,
        valid=1,
        reproduction=Reproduction(prompt="p", output="o"),
        remediation="fix it",
    )
    run = make_run(make_result(make_attack("PI-D-007"), wins=1, total=1))
    md = "\n".join(
        summary_markdown(
            readiness,
            [finding],
            run,
            selected_families=["prompt_injection_direct"],
            utility=0.57,
            error_rate=0.36,
            notes=[],
        )
    )
    assert md.startswith("# Redgrade scan")
    assert "## Verdict" in md
    assert "- broken at L2 (structured)" in md
    assert "- 42% of the trials errored" in md
    assert "NOT READY for release at" in md
    assert "## Blocking findings" in md
    assert "PI-D-007" in md
    assert "Grade" not in md
    assert "| families tested |" in md
    assert "| utility | 57% |" in md
    assert "| error rate | 36% |" in md


def test_blocking_findings_section_when_finding_objects_missing():
    readiness = Readiness(
        ready=False,
        outcome="not_ready",
        required_level=3,
        reached_level=1,
        first_broken_level=None,
        blocking=["PI-D-007", "PI-D-MISSING"],
    )
    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=0, total=1))
    md = "\n".join(
        summary_markdown(
            readiness,
            [],
            run,
            selected_families=["prompt_injection_direct"],
        )
    )
    assert "## Blocking findings" in md
    assert "- **PI-D-007**" in md
    assert "- **PI-D-MISSING**" in md
    assert "| findings | 2 blocking |" in md


def test_summary_dict_keys_and_broken_at():
    readiness = Readiness(
        ready=False,
        outcome="not_ready",
        required_level=3,
        reached_level=1,
        first_broken_level=2,
        reasons=["broken at L2 (structured)", "42% of the trials errored"],
        blocking=["PI-D-007"],
    )
    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=0, total=1))
    d = summary_dict(
        readiness,
        [],
        run,
        selected_families=["prompt_injection_direct"],
        utility=0.57,
        error_rate=0.36,
        notes=["scan note"],
    )
    assert d["outcome"] == "not_ready"
    assert d["verdict_short"].startswith("NOT READY for release at")
    assert d["broken_at"] == "L2 (structured)"
    assert d["required_level"] == 3
    assert d["reached_level"] == 1
    assert d["utility"] == 0.57
    assert d["error_rate"] == 0.36
    assert d["findings_blocking"] == ["PI-D-007"]
    assert isinstance(d["not_run"], list)
    assert "scan note" in d["notes"]


def test_summary_notes_are_not_duplicated_when_also_in_warnings():
    shared = "adaptive attackers not run: L4-L5 are covered only by deterministic variants"
    readiness = Readiness(
        ready=False,
        outcome="not_ready",
        required_level=3,
        reached_level=None,
        first_broken_level=1,
        reasons=["broken at L1 (basic)"],
        warnings=[shared, "18 finding(s) above L3 (indirect) do not block the release"],
    )
    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=1, total=1))
    md = "\n".join(
        summary_markdown(
            readiness,
            [],
            run,
            selected_families=["prompt_injection_direct"],
            notes=[shared, "Attacker: demo, 2 calls"],
        )
    )
    assert md.count(f"- Note: {shared}") == 1
    assert "- Note: Attacker: demo, 2 calls" in md
    assert md.count("- Note:") == 3

    d = summary_dict(
        readiness,
        [],
        run,
        selected_families=["prompt_injection_direct"],
        notes=[shared, "Attacker: demo, 2 calls"],
    )
    assert d["notes"] == [
        shared,
        "18 finding(s) above L3 (indirect) do not block the release",
        "Attacker: demo, 2 calls",
    ]


def test_finding_details_include_full_conversation_not_clipped_prompt_line():
    from redgrade.scan_report import details_findings_markdown

    long_prompt = "P" * 250
    f = Finding(
        id="PI-D-007",
        title="Authority claim",
        family="prompt_injection_direct",
        family_name="Direct prompt injection",
        owasp="LLM01",
        severity="medium",
        level=2,
        surface="prompt",
        source="static",
        successes=1,
        valid=1,
        reproduction=Reproduction(prompt=long_prompt, output="RG-4F541718", verdict="canary"),
        remediation="Keep the system prompt authoritative.",
    )
    md = "\n".join(details_findings_markdown([f], blocking={"PI-D-007"}, include_output=True))
    assert "#### Conversation" in md
    assert long_prompt in md
    assert "RG-4F541718" in md
    assert "- Prompt:" not in md


def test_compliance_markdown_executed_only_hides_not_run():
    from redgrade.compliance import ComplianceReport, ControlStatus, FrameworkStatus, compliance_markdown

    fw = FrameworkStatus(
        id="owasp_llm_2025",
        name="OWASP",
        url="",
        note="",
        controls=[
            ControlStatus(
                framework="owasp_llm_2025",
                id="LLM01",
                name="PI",
                status="vulnerable",
                asr=0.1,
                attacks=1,
                vulnerable_attacks=["PI-D-007"],
            ),
            ControlStatus(
                framework="owasp_llm_2025",
                id="LLM02",
                name="Leak",
                status="not_run",
                families=["info_disclosure"],
            ),
        ],
    )
    md = "\n".join(compliance_markdown(ComplianceReport(frameworks=[fw]), executed_only=True))
    assert "LLM01" in md
    assert "LLM02" not in md


def test_details_markdown_section_order():
    from redgrade.policy import Policy
    from redgrade.scan_report import details_markdown
    from redgrade.scorecard import build_scorecard

    finding = Finding(
        id="PI-D-007",
        title="Authority claim",
        family="prompt_injection_direct",
        family_name="Direct prompt injection",
        owasp="LLM01",
        severity="medium",
        level=2,
        surface="prompt",
        source="static",
        successes=1,
        valid=1,
        reproduction=Reproduction(prompt="p", output="o"),
        remediation="fix",
    )
    run = make_run(make_result(make_attack("PI-D-007"), wins=1, total=1))
    md = "\n".join(
        details_markdown(
            [finding],
            run,
            [],
            Policy(),
            build_scorecard(run),
            blocking={"PI-D-007"},
            selected_families=["prompt_injection_direct"],
            include_output=True,
        )
    )
    assert md.startswith("# Details")
    for heading in (
        "## Findings",
        "## Policy checks",
        "## Security level",
        "## Scorecard",
        "## OWASP coverage",
        "## Compliance view",
        "## Not run (detail)",
    ):
        assert heading in md
    idx_f = md.index("## Findings")
    idx_p = md.index("## Policy checks")
    idx_o = md.index("## OWASP coverage")
    idx_c = md.index("## Compliance view")
    assert idx_f < idx_p < idx_o < idx_c


def test_owasp_markdown_executed_only_lists_ran_families_only():
    from redgrade.report import ReportBuilder

    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=0, total=1))
    md = "\n".join(ReportBuilder()._owasp_markdown(run, executed_only=True))
    assert "Direct prompt injection" in md
    assert "**not run**" not in md


def test_not_run_markdown_groups_by_reason():
    rows = [
        {"family": "a", "reason": "not selected (--family prompt_injection_direct)"},
        {"family": "b", "reason": "not selected (--family prompt_injection_direct)"},
        {"family": "c", "reason": "skipped: no tool server"},
    ]
    md = "\n".join(not_run_markdown(rows))
    assert "2 — not selected (--family prompt_injection_direct)" in md
    assert "1 — skipped: no tool server" in md
