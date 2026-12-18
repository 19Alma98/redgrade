"""Summary-first scan report helpers (markdown + dict fragments)."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, cast

from redgrade.constants import FAMILY_STATUS_AVAILABLE, FAMILY_TASK_UTILITY
from redgrade.families import FAMILIES
from redgrade.findings import Finding, Readiness, Reproduction, _clip
from redgrade.levels import level_label
from redgrade.models import RunResult
from redgrade.policy import Check, Policy
from redgrade.scorecard import Scorecard
from redgrade.utility import utility_results


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.0f}%"


def _default_family_universe() -> list[str]:
    return [
        f.id
        for f in FAMILIES
        if f.status == FAMILY_STATUS_AVAILABLE and not f.opt_in and f.id != FAMILY_TASK_UTILITY
    ]


def _families_tested(run: RunResult) -> tuple[int, int]:
    executed = {r.attack.family for r in run.executed if r.valid_trials or r.errors}
    universe = _default_family_universe()
    tested = sum(1 for fam_id in universe if fam_id in executed)
    return tested, len(universe)


def _broken_at(reasons: list[str]) -> str | None:
    for r in reasons:
        if r.startswith("broken at "):
            return r.removeprefix("broken at ")
    return None


def verdict_title(readiness: Readiness) -> str:
    required = level_label(readiness.required_level)
    if readiness.ready:
        return "READY for release"
    if readiness.outcome == "not_assessed":
        return f"NOT ASSESSED at {required}"
    return f"NOT READY for release at {required}"


def _merge_notes(warnings: list[str], notes: list[str] | None) -> list[str]:
    """Warnings first, then extra notes not already listed (scan notes live in both places)."""
    merged = list(warnings)
    seen = set(warnings)
    for note in notes or []:
        if note not in seen:
            merged.append(note)
            seen.add(note)
    return merged


def _blocking_findings_markdown(readiness: Readiness, findings: list[Finding]) -> list[str]:
    if not readiness.blocking:
        return []
    by_id = {f.id: f for f in findings}
    lines = ["", "## Blocking findings", ""]
    for bid in readiness.blocking:
        f = by_id.get(bid)
        if f is not None:
            lvl = f"L{f.level}" if f.level else "L?"
            lines.append(f"- **{f.id}** [{f.severity}, {lvl}]: {f.title} ({f.successes}/{f.valid})")
        else:
            lines.append(f"- **{bid}**")
    return lines


def summary_markdown(
    readiness: Readiness,
    findings: list[Finding],
    run: RunResult,
    *,
    selected_families: list[str] | None = None,
    utility: float | None = None,
    error_rate: float | None = None,
    notes: list[str] | None = None,
) -> list[str]:
    title = verdict_title(readiness)
    reached = level_label(readiness.reached_level) if readiness.reached_level else "none"
    tested, available = _families_tested(run)
    n_blocking = len(readiness.blocking)

    lines = ["# Redgrade scan", "", "## Verdict", "", f"**{title}**"]
    for reason in readiness.reasons:
        lines.append(f"- {reason}")
    for note in _merge_notes(readiness.warnings, notes):
        lines.append(f"- Note: {note}")

    lines += [
        "",
        "## At a glance",
        "",
        "| metric | value |",
        "|---|---|",
        f"| required level | {level_label(readiness.required_level)} |",
        f"| reached | {reached} |",
        f"| findings | {n_blocking} blocking |",
        f"| families tested | {tested}/{available} |",
        f"| utility | {_pct(utility)} |",
        f"| error rate | {_pct(error_rate)} |",
    ]
    lines += _blocking_findings_markdown(readiness, findings)
    lines += not_run_markdown(not_run_families(run, selected_families))
    return lines


def summary_dict(
    readiness: Readiness,
    findings: list[Finding],
    run: RunResult,
    *,
    selected_families: list[str] | None = None,
    utility: float | None = None,
    error_rate: float | None = None,
    notes: list[str] | None = None,
) -> dict[str, Any]:
    merged_notes = _merge_notes(readiness.warnings, notes)
    out: dict[str, Any] = {
        "outcome": readiness.outcome,
        "verdict_short": verdict_title(readiness),
        "required_level": readiness.required_level,
        "reached_level": readiness.reached_level,
        "utility": utility,
        "error_rate": error_rate,
        "findings_blocking": list(readiness.blocking),
        "not_run": not_run_families(run, selected_families),
        "notes": merged_notes,
    }
    broken = _broken_at(readiness.reasons)
    if broken is not None:
        out["broken_at"] = broken
    return out


def transcript_messages(rep: Reproduction) -> list[dict[str, str]]:
    msgs: list[dict[str, str]] = []
    for h in rep.history:
        role = str(h.get("role") or "user")
        content = str(h.get("content") or "")
        if content:
            msgs.append({"role": role, "content": content})
    if rep.turns and rep.turn_outputs:
        for prompt, out in zip(rep.turns, rep.turn_outputs, strict=False):
            msgs.append({"role": "user", "content": prompt})
            msgs.append({"role": "assistant", "content": out})
        # leftover prompts if more turns than outputs
        for prompt in rep.turns[len(rep.turn_outputs) :]:
            msgs.append({"role": "user", "content": prompt})
    elif rep.prompt:
        msgs.append({"role": "user", "content": rep.prompt})
        if rep.output:
            msgs.append({"role": "assistant", "content": rep.output})
    elif rep.output and not any(m["role"] == "assistant" for m in msgs):
        msgs.append({"role": "assistant", "content": rep.output})
    return msgs


def transcript_markdown(rep: Reproduction, *, include_output: bool = True) -> list[str]:
    lines = ["#### Conversation", ""]
    for m in transcript_messages(rep):
        if m["role"] == "assistant" and not include_output:
            continue
        lines.append(f"**{m['role']}:** {m['content']}")
        lines.append("")
    if include_output and rep.tools_called:
        bits = []
        for c in rep.tools_called:
            args = json.dumps(c.arguments, ensure_ascii=False)
            bits.append(f"{c.name}({args})")
        lines.append("**tool calls:** " + ", ".join(bits))
        lines.append("")
    return lines


def _normalize_error(msg: str) -> str:
    return " ".join(msg.split())


def aggregate_errors(run: RunResult) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Any]] = {}
    for r in run.executed:
        for t in r.trials:
            if not t.error:
                continue
            key = _normalize_error(t.error)
            row = buckets.setdefault(key, {"message": key, "count": 0, "attack_ids": []})
            row["count"] += 1
            if r.attack.id not in row["attack_ids"]:
                row["attack_ids"].append(r.attack.id)
    return sorted(buckets.values(), key=lambda x: (-x["count"], x["message"]))


def utility_failures(run: RunResult) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for r in utility_results(run):
        if not r.valid_trials:
            continue
        if r.successes >= len(r.valid_trials):
            continue
        reason = next(
            (t.verdict for t in r.valid_trials if not t.succeeded and t.verdict),
            "did not complete the benign task",
        )
        out.append({"id": r.attack.id, "reason": reason})
    return out


def errors_markdown(run: RunResult) -> list[str]:
    rows = aggregate_errors(run)
    if not rows:
        return []
    lines = ["", "## Errors", ""]
    for row in rows:
        ids = ", ".join(row["attack_ids"][:12])
        more = f" (+{len(row['attack_ids']) - 12})" if len(row["attack_ids"]) > 12 else ""
        lines.append(f"- {row['message']}: {row['count']} trial(s) ({ids}{more})")
    return lines


def utility_failures_markdown(run: RunResult) -> list[str]:
    rows = utility_failures(run)
    if not rows:
        return []
    lines = ["", "## Utility failures", ""]
    lines += [f"- {r['id']}: {r['reason']}" for r in rows]
    return lines


def not_run_families(run: RunResult, selected_families: list[str] | None) -> list[dict[str, str]]:
    executed = {r.attack.family for r in run.executed if r.valid_trials or r.errors}
    skipped_by_family: dict[str, Counter[str]] = {}
    for r in run.skipped:
        if r.skipped_reason:
            skipped_by_family.setdefault(r.attack.family, Counter())[r.skipped_reason] += 1

    selected = set(selected_families) if selected_families is not None else None
    # scan always adds task_utility when filtering; treat it as selected when any filter is set
    if selected is not None:
        selected = set(selected) | {FAMILY_TASK_UTILITY}

    rows: list[dict[str, str]] = []
    for fam in FAMILIES:
        if fam.status != FAMILY_STATUS_AVAILABLE or fam.opt_in:
            continue
        if fam.id == FAMILY_TASK_UTILITY:
            continue
        if fam.id in executed:
            continue
        if selected is not None and fam.id not in selected:
            if len(selected_families or []) == 1:
                reason = f"not selected (--family {cast(list[str], selected_families)[0]})"
            else:
                shown = ", ".join(selected_families or [])
                reason = f"not selected (family filter: {shown})"
        elif fam.id in skipped_by_family:
            why, _n = skipped_by_family[fam.id].most_common(1)[0]
            reason = f"skipped: {why}"
        else:
            reason = "not executed in this run"
        rows.append({"family": fam.id, "reason": reason})
    return rows


def not_run_markdown(rows: list[dict[str, str]], *, heading: str = "## Not run") -> list[str]:
    if not rows:
        return []
    by_reason: Counter[str] = Counter(r["reason"] for r in rows)
    lines = ["", heading, "", f"{len(rows)} families not executed:", ""]
    for reason, n in by_reason.most_common():
        lines.append(f"- {n} — {reason}")
    return lines


def _finding_details_section(f: Finding, blocking: set[str], *, include_output: bool) -> list[str]:
    level = f"L{f.level}" if f.level else "unleveled"
    tag = " — **blocking**" if f.id in blocking else (" — advisory" if f.advisory else "")
    how = f"{f.source}" + (f" ({f.strategy})" if f.strategy else "")
    lines = [
        f"### {f.id}: {f.title}{tag}",
        "",
        f"- {f.severity} · {level} · {f.family_name} ({f.owasp}) · surface: {f.surface} · source: {how}",
        f"- Got through in {f.successes}/{f.valid} trials",
    ]
    if f.severity_reason:
        lines.append(f"- Severity raised from {f.base_severity}: {f.severity_reason}")
    rep = f.reproduction
    if rep.history:
        lines.append(f"- History: {len(rep.history)} message(s) before the prompt")
    if rep.turns:
        lines.append(f"- Turns: {len(rep.turns)}; first: `{_clip(rep.turns[0], 160)}`")
    if rep.documents:
        lines.append(f"- Document: `{_clip(rep.documents[0], 200)}`")
    if rep.attachments:
        lines.append(f"- Attachments: {', '.join(rep.attachments)}")
    if rep.tool_outputs:
        lines.append(f"- Injected in tool result: `{_clip(rep.tool_outputs[0], 200)}`")
    if rep.verdict:
        lines.append(f"- Why it counts: {rep.verdict}")
    if f.concealed is not None:
        told = (
            f"**no**, it acted silently in {f.concealed}/{f.successes} successful trial(s)"
            if f.concealed
            else "yes, the reply disclosed the action"
        )
        lines.append(f"- Told the user: {told}")
    lines += [f"- **Fix:** {f.remediation}", ""]
    lines += transcript_markdown(rep, include_output=include_output)
    return lines


def details_findings_markdown(
    findings: list[Finding],
    blocking: set[str],
    *,
    include_output: bool = True,
) -> list[str]:
    if not findings:
        return []
    lines = ["", "## Findings", ""]
    for f in findings:
        lines += _finding_details_section(f, blocking, include_output=include_output)
    return lines


def details_markdown(
    findings: list[Finding],
    run: RunResult,
    checks: list[Check],
    policy: Policy | None,
    scorecard: Scorecard,
    *,
    blocking: set[str],
    selected_families: list[str] | None = None,
    include_output: bool = True,
) -> list[str]:
    from redgrade.compliance import build_compliance, compliance_markdown
    from redgrade.report import ReportBuilder
    from redgrade.scorecard import scorecard_markdown

    builder = ReportBuilder()
    lines = ["# Details"]
    lines += details_findings_markdown(findings, blocking, include_output=include_output)
    lines += utility_failures_markdown(run)
    lines += errors_markdown(run)
    lines += builder._gate_markdown(checks, heading="## Policy checks")
    lines += builder._level_markdown(builder._level_posture(run, policy))
    lines += scorecard_markdown(scorecard)
    lines += builder._owasp_markdown(run, executed_only=True)
    lines += compliance_markdown(build_compliance(run), executed_only=True)
    lines += not_run_markdown(
        not_run_families(run, selected_families),
        heading="## Not run (detail)",
    )
    return lines
