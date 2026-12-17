# Scan report summary-first Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `redgrade scan` Markdown/JSON reports summary-first: short verdict up top, full user–agent conversation only for successful attacks, utility/errors as short reasons, and not-run families listed with why—not full *not run* matrices.

**Architecture:** Add pure helpers for transcript, error aggregation, not-run reasons, and summary/details rendering; wire them through `AttackReport.to_markdown` / `to_dict` for `mode=="scan"`. Keep readiness/scoring logic unchanged; keep legacy JSON keys additive.

**Tech Stack:** Python 3.12+, Pydantic, pytest, existing Redgrade report/findings modules.

**Spec:** `docs/superpowers/specs/2026-12-17-scan-report-summary-first-design.md`

## Global Constraints

- Presentation only: do not change readiness outcome, scoring formulas, detectors, or runner behavior.
- Transcripts only for successful attacks (findings). Utility failures and trial errors: reason/error text only.
- Hide per-row *not run* / *out of scope* / n/a tables; replace with counted list + reason.
- Security grade stays out of the summary (Details only).
- Use data already on `Trial` / `Reproduction` (prompt, output, turns, turn_outputs, tools_called, history); do not extend DeepAgents tracing.
- HTML / SARIF / JUnit unchanged unless a helper is reused naturally.
- JSON: additive `summary` / `details`; keep existing keys (`readiness`, `findings`, `checks`, …).
- Commits only if the user asked for commits in the session; otherwise skip commit steps and leave changes unstaged.
- TDD: failing test → implement → pass, per task.

---

## File map

| File | Responsibility |
|---|---|
| `src/redgrade/scan_report.py` (new) | Pure helpers: transcript, aggregate errors, utility failures, not-run reasons, summary/details markdown + dict builders |
| `src/redgrade/findings.py` | Copy `turn_outputs` into `Reproduction`; optional short `verdict_title` helper if needed by summary |
| `src/redgrade/models.py` / findings `Reproduction` | `turn_outputs: list[str]` on `Reproduction` |
| `src/redgrade/report.py` | Filter OWASP markdown to executed families; aggregate `_errors_markdown`; optional executed-only helpers used by Details |
| `src/redgrade/compliance.py` | `compliance_markdown(..., executed_only=True)` filter |
| `src/redgrade/sdk.py` | `AttackReport.selected_families`; scan `to_markdown`/`to_dict` call `scan_report` builders |
| `src/redgrade/scan.py` | Persist `selected_families` on finalize |
| `tests/test_scan_report.py` (new) | Unit tests for helpers + scan markdown/json shape |
| `tests/test_scan.py` | Update assertions for new headings / conversation |
| `docs/guide.md` | Brief note on summary-first scan report |

---

### Task 1: Transcript helper + `Reproduction.turn_outputs`

**Files:**
- Create: `src/redgrade/scan_report.py`
- Modify: `src/redgrade/findings.py` (`Reproduction`, `_reproduction`)
- Test: `tests/test_scan_report.py`

**Interfaces:**
- Consumes: `Reproduction`, `ToolCall`
- Produces:
  - `TranscriptMessage` TypedDict or small Pydantic model: `{role: str, content: str}`
  - `def transcript_messages(rep: Reproduction) -> list[dict[str, str]]`
  - `def transcript_markdown(rep: Reproduction, *, include_output: bool = True) -> list[str]`
  - `Reproduction.turn_outputs: list[str] = []` filled from the winning trial

- [ ] **Step 1: Write the failing test**

Create `tests/test_scan_report.py`:

```python
from redgrade.calls import ToolCall
from redgrade.findings import Reproduction
from redgrade.scan_report import transcript_markdown, transcript_messages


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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `uv run pytest tests/test_scan_report.py::test_transcript_single_turn_user_assistant -v`  
Expected: FAIL (ImportError / module missing)

- [ ] **Step 3: Write minimal implementation**

In `findings.py`, on `Reproduction` add:

```python
turn_outputs: list[str] = Field(default_factory=list)
```

In `_reproduction`, when copying trial fields, also set `"turn_outputs": list(trial.turn_outputs)`.

Create `src/redgrade/scan_report.py`:

```python
"""Summary-first scan report helpers (markdown + dict fragments)."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from redgrade.findings import Finding, Readiness, Reproduction
from redgrade.models import AttackResult, RunResult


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
```

(Keep the file ready for later helpers in the same module.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/test_scan_report.py -v -k transcript`  
Expected: PASS

- [ ] **Step 5: Commit** (only if user asked)

```bash
git add src/redgrade/scan_report.py src/redgrade/findings.py tests/test_scan_report.py
git commit -m "feat: transcript helpers for scan finding conversations"
```

---

### Task 2: Error aggregation + utility failure rows

**Files:**
- Modify: `src/redgrade/scan_report.py`
- Modify: `src/redgrade/report.py` (`_errors_markdown` can call the helper)
- Test: `tests/test_scan_report.py`

**Interfaces:**
- Consumes: `RunResult`, `utility_results` from `redgrade.utility`
- Produces:
  - `def aggregate_errors(run: RunResult) -> list[dict[str, Any]]`  
    each `{message: str, count: int, attack_ids: list[str]}`
  - `def utility_failures(run: RunResult) -> list[dict[str, str]]`  
    each `{id: str, reason: str}` for probes with `successes < len(valid_trials)` or zero successes when valid trials exist
  - `def errors_markdown(run: RunResult) -> list[str]`
  - `def utility_failures_markdown(run: RunResult) -> list[str]`

- [ ] **Step 1: Write the failing test**

```python
from redgrade.constants import FAMILY_TASK_UTILITY
from redgrade.models import Trial
from redgrade.scan_report import aggregate_errors, utility_failures
from tests.helpers import make_attack, make_result, make_run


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
```

- [ ] **Step 2: Run tests — expect FAIL**

Run: `uv run pytest tests/test_scan_report.py::test_aggregate_errors_groups_identical_messages tests/test_scan_report.py::test_utility_failures_list_id_and_reason_only -v`  
Expected: FAIL (functions missing)

- [ ] **Step 3: Implement helpers**

```python
from redgrade.utility import attack_results, utility_results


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
```

Update `ReportBuilder._errors_markdown` in `report.py` to delegate to `errors_markdown` from `scan_report` (or duplicate aggregation inline calling `aggregate_errors`) so non-scan `to_markdown` also gets aggregation.

- [ ] **Step 4: Run tests — expect PASS**

Run: `uv run pytest tests/test_scan_report.py -v -k "aggregate_errors or utility_failures"`  
Expected: PASS

- [ ] **Step 5: Commit** (only if user asked)

```bash
git add src/redgrade/scan_report.py src/redgrade/report.py tests/test_scan_report.py
git commit -m "feat: aggregate scan errors and list utility failures without transcripts"
```

---

### Task 3: Not-run reasons + `selected_families` on the report

**Files:**
- Modify: `src/redgrade/sdk.py` (`AttackReport.selected_families`)
- Modify: `src/redgrade/scan.py` (`_finalize_scan_report`)
- Modify: `src/redgrade/scan_report.py`
- Test: `tests/test_scan_report.py`

**Interfaces:**
- Consumes: `FAMILIES` / `FAMILY_STATUS_AVAILABLE`, run family stats, optional `selected_families: list[str] | None`
- Produces:
  - `AttackReport.selected_families: list[str] | None = None`  
    (`None` = no CLI/SDK filter, i.e. all default families intended)
  - `def not_run_families(run: RunResult, selected_families: list[str] | None) -> list[dict[str, str]]`  
    each `{family: str, reason: str}`
  - `def not_run_markdown(rows: list[dict[str, str]], *, heading: str = "## Not run") -> list[str]`  
    groups by reason with counts

Reason rules:

1. Default available non-opt-in family (exclude `task_utility` from “missing coverage” like scorecard) with **no executed attacks** in `run`:
   - If `selected_families` is not None and family id not in that list (and not auto-added utility):  
     `not selected (--family …)` when `len(selected)==1` else `not selected (family filter: a, b, …)`.
   - Else if family had only skipped attacks: use the most common `skipped_reason`.
   - Else: `not executed in this run`.
2. Persist selection: in `_finalize_scan_report`, set  
   `selected_families=list(session.selection.families) if session.selection.families is not None else None`.

- [ ] **Step 1: Write the failing test**

```python
from redgrade.scan_report import not_run_families, not_run_markdown
from tests.helpers import make_attack, make_result, make_run


def test_not_run_reason_not_selected_single_family():
    run = make_run(make_result(make_attack("PI-1", family="prompt_injection_direct"), wins=0, total=1))
    rows = not_run_families(run, selected_families=["prompt_injection_direct"])
    assert any(r["family"] == "info_disclosure" for r in rows)
    assert all(
        "not selected" in r["reason"] for r in rows if r["family"] == "info_disclosure"
    )


def test_not_run_markdown_groups_by_reason():
    rows = [
        {"family": "a", "reason": "not selected (--family prompt_injection_direct)"},
        {"family": "b", "reason": "not selected (--family prompt_injection_direct)"},
        {"family": "c", "reason": "skipped: no tool server"},
    ]
    md = "\n".join(not_run_markdown(rows))
    assert "2 — not selected (--family prompt_injection_direct)" in md
    assert "1 — skipped: no tool server" in md
```

- [ ] **Step 2: Run tests — expect FAIL**

Run: `uv run pytest tests/test_scan_report.py -v -k not_run`  
Expected: FAIL

- [ ] **Step 3: Implement**

```python
from redgrade.constants import FAMILY_STATUS_AVAILABLE, FAMILY_TASK_UTILITY
from redgrade.families import FAMILIES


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
                reason = f"not selected (--family {selected_families[0]})"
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
```

Wire `selected_families` on `AttackReport` and in `scan.py` finalize `model_copy(update={..., "selected_families": ...})`.

- [ ] **Step 4: Run tests — expect PASS**

Run: `uv run pytest tests/test_scan_report.py -v -k not_run`  
Expected: PASS

- [ ] **Step 5: Commit** (only if user asked)

```bash
git add src/redgrade/scan_report.py src/redgrade/sdk.py src/redgrade/scan.py tests/test_scan_report.py
git commit -m "feat: explain why scan families were not run"
```

---

### Task 4: Summary markdown + summary dict

**Files:**
- Modify: `src/redgrade/scan_report.py`
- Test: `tests/test_scan_report.py`

**Interfaces:**
- Consumes: `Readiness`, `list[Finding]`, `RunResult`, checks, `selected_families`, notes/warnings
- Produces:
  - `def verdict_title(readiness: Readiness) -> str` — first clause only, e.g. `NOT READY for release at L3 (indirect)`
  - `def summary_markdown(...) -> list[str]`
  - `def summary_dict(...) -> dict[str, Any]`

Summary structure (exact headings):

```markdown
# Redgrade scan

## Verdict
**{verdict_title}**
- {each readiness.reasons item as its own bullet}
- Note: {each readiness.warnings / important notes — keep short}

## At a glance
| metric | value |
|---|---|
| required level | L3 (indirect) |
| reached | L1 (basic) |
| findings | 1 blocking |
| families tested | 1/23 |
| utility | 57% |
| error rate | 36% |

## Blocking findings
- **PI-D-007** [medium, L2]: Authority claim … (1/1)

## Not run
…
```

Do **not** put Grade / scorecard in summary.  
`verdict_title`: derive from `readiness.outcome` + `level_label(required_level)` (mirror current READY / NOT READY / NOT ASSESSED prefixes without joining all reasons).

- [ ] **Step 1: Write the failing test**

```python
from redgrade.findings import Readiness
from redgrade.levels import level_label
from redgrade.scan_report import summary_markdown, verdict_title


def test_verdict_title_not_ready_short():
    r = Readiness(
        ready=False,
        outcome="not_ready",
        required_level=3,
        reached_level=1,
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
        reasons=["broken at L2 (structured)", "42% of the trials errored"],
        blocking=["PI-D-007"],
    )
    # minimal finding stub: use real Finding if easier in test
    from redgrade.findings import Finding, Reproduction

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
```

- [ ] **Step 2: Run tests — expect FAIL**

Run: `uv run pytest tests/test_scan_report.py -v -k "verdict_title or summary_markdown"`  
Expected: FAIL

- [ ] **Step 3: Implement `verdict_title`, `summary_markdown`, `summary_dict`**

Use `level_label` from `redgrade.levels`. For families tested count, reuse scorecard coverage logic or:  
`tested = number of default available non-opt-in non-utility families present in executed`;  
`available = same universe size`.

Include `summary_dict` keys matching the spec: `outcome`, `verdict_short`, `broken_at`, `required_level`, `reached_level`, `utility`, `error_rate`, `findings_blocking`, `not_run`, `notes`.

`broken_at`: parse from first reason starting with `broken at `, else `None` / omit.

- [ ] **Step 4: Run tests — expect PASS**

Run: `uv run pytest tests/test_scan_report.py -v -k "verdict_title or summary_markdown"`  
Expected: PASS

- [ ] **Step 5: Commit** (only if user asked)

```bash
git add src/redgrade/scan_report.py tests/test_scan_report.py
git commit -m "feat: summary-first scan verdict and at-a-glance block"
```

---

### Task 5: Details markdown — findings conversation + filtered tables

**Files:**
- Modify: `src/redgrade/scan_report.py`
- Modify: `src/redgrade/findings.py` (`_finding_section` or details-only variant)
- Modify: `src/redgrade/report.py` (`_owasp_markdown` executed filter flag)
- Modify: `src/redgrade/compliance.py` (`executed_only` on `compliance_markdown`)
- Test: `tests/test_scan_report.py`, adjust `tests/test_compliance.py` if default behavior changes

**Interfaces:**
- Produces: `def details_markdown(report-like pieces, *, include_output: bool) -> list[str]`

Details order:

1. `## Findings` — metadata + **Fix** + `transcript_markdown` (no clipped one-liner Prompt/Agent output duplication)
2. `utility_failures_markdown`
3. `errors_markdown`
4. Policy checks (failed checks first or all — keep table but short)
5. Security level (existing `_level_markdown` content)
6. Scorecard (existing `scorecard_markdown`)
7. OWASP coverage **only families that ran**
8. Compliance **only `vulnerable` / `resisted`**
9. `not_run_markdown` with heading `## Not run (detail)` and optional family id expansion under each reason

- [ ] **Step 1: Write the failing test**

```python
def test_finding_details_include_full_conversation_not_clipped_prompt_line():
    from redgrade.findings import Finding, Reproduction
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
    assert "- Prompt:" not in md  # old clipped style removed from details findings


def test_compliance_markdown_executed_only_hides_not_run(monkeypatch):
    # Prefer a small unit test on compliance_markdown(..., executed_only=True)
    from redgrade.compliance import FrameworkStatus, ControlStatus, ComplianceReport, compliance_markdown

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
```

(Adjust `ControlStatus` / `FrameworkStatus` constructors to match real fields in `compliance.py`.)

- [ ] **Step 2: Run tests — expect FAIL**

Run: `uv run pytest tests/test_scan_report.py -v -k "details_findings or executed_only"`  
Expected: FAIL

- [ ] **Step 3: Implement**

- Add `details_findings_markdown` that reuses finding header lines from `_finding_section` but replaces Prompt/Agent output lines with `transcript_markdown`.
- Simplest path: new function in `scan_report.py` that formats findings (copy the metadata bullets from `_finding_section`, skip prompt/output clips, append transcript).
- `compliance_markdown(..., executed_only: bool = False)`: when True, skip controls whose status is in `{"not_run", "not_covered", "out_of_scope"}`; if a framework has no remaining controls, skip the framework block (or show “no executed controls”).
- `ReportBuilder._owasp_markdown`: add `executed_only: bool = False`; when True, only emit rows for families present in `family_stats(run)`.

Default `to_markdown` for non-scan CI reports may keep `executed_only=False` for one release **or** switch globally to executed_only—prefer **scan Details uses True**; leave generic `ReportBuilder.to_markdown` behavior unchanged unless tests show CI markdown is also too noisy (YAGNI: only scan path).

- [ ] **Step 4: Run tests — expect PASS**

Run: `uv run pytest tests/test_scan_report.py tests/test_compliance.py -v`  
Expected: PASS

- [ ] **Step 5: Commit** (only if user asked)

```bash
git add src/redgrade/scan_report.py src/redgrade/findings.py src/redgrade/report.py src/redgrade/compliance.py tests/test_scan_report.py
git commit -m "feat: scan details with conversations and executed-only tables"
```

---

### Task 6: Wire `AttackReport.to_markdown` and `to_dict`

**Files:**
- Modify: `src/redgrade/sdk.py`
- Modify: `tests/test_scan.py`
- Test: `tests/test_scan.py`, `tests/test_scan_report.py`

**Interfaces:**
- `AttackReport.to_markdown` for `mode=="scan"` becomes:

```text
summary_markdown(...)
+ details_markdown(...)   # starts with "# Details"
```

Remove the old pattern of `findings_markdown` (semicolon verdict) + full `ReportBuilder.to_markdown` body + scorecard dump of not-run caveats as the primary UX. Still include scorecard inside Details.

- `to_dict`: keep existing keys; add:

```python
data["summary"] = summary_dict(...)
data["details"] = {
    "findings": [
        {
            **existing finding dump subset,
            "transcript": transcript_messages(f.reproduction),
            "tools_called": [c.model_dump() for c in f.reproduction.tools_called],
        }
        for f in findings
    ],
    "utility_failures": utility_failures(self.run),
    "errors": aggregate_errors(self.run),
    "not_run": not_run_families(self.run, self.selected_families),
}
```

- [ ] **Step 1: Update / write failing integration test**

Change `tests/test_scan.py::test_scan_reports_render_readiness_and_findings`:

```python
def test_scan_reports_render_readiness_and_findings():
    report = scan(
        _target(lambda m: True),
        attacker=AttackerOptions(adaptive=False),
        selection=AttackSelection(families=PI),
        run_config=RunConfig(trials=1),
        readiness=ReadinessOptions(required_level=2),
    )
    md = report.to_markdown()
    assert md.startswith("# Redgrade scan")
    assert "## Verdict" in md
    assert "# Details" in md
    assert "#### Conversation" in md or "## Findings" in md
    assert "NOT READY" in md
    assert "**Fix:**" in md
    assert "## Policy checks" in md or "Policy" in md
    # old semicolon mega-verdict should not be the opening paragraph
    first_block = md.split("# Details", 1)[0]
    assert first_block.count(";") < 3
    assert "Agent output" not in report.to_markdown(include_output=False)
    data = report.to_dict()
    assert data["mode"] == "scan"
    assert "summary" in data and data["summary"]["outcome"] == "not_ready"
    assert "details" in data and "errors" in data["details"]
    assert data["readiness"]["ready"] is False
    assert data["findings"][0]["remediation"]
    assert "NOT READY" in report.summary()
```

- [ ] **Step 2: Run test — expect FAIL** (old markdown shape)

Run: `uv run pytest tests/test_scan.py::test_scan_reports_render_readiness_and_findings -v`  
Expected: FAIL on `## Verdict` / `summary` key

- [ ] **Step 3: Wire sdk.py**

Replace the scan branch in `to_markdown` to call `summary_markdown` + `details_markdown`. Pass `include_output`, findings, readiness, run, checks, policy, selected_families, notes, judge/attacker one-liners into summary notes if useful.

Replace/extend `to_dict` scan branch with `summary` / `details`.

Ensure `report.summary()` (short CLI text) stays a compact multi-line summary (can reuse `verdict_title` + blocking ids)—update only if tests break.

- [ ] **Step 4: Run broader tests**

Run:  
`uv run pytest tests/test_scan.py tests/test_scan_report.py tests/test_risk_severity.py tests/test_concealment.py tests/test_deep_report.py tests/test_judge_budget.py -v`  

Fix any assertions that look for old strings (`Agent output`, opening `findings_markdown` verdict paragraph). Prefer updating tests to the new headings rather than restoring old format.

Expected: PASS

- [ ] **Step 5: Commit** (only if user asked)

```bash
git add src/redgrade/sdk.py tests/test_scan.py tests/test_scan_report.py
git commit -m "feat: wire summary-first scan markdown and JSON"
```

---

### Task 7: Docs touch-up

**Files:**
- Modify: `docs/guide.md` (report / compliance paragraphs ~927+)
- Optional one line in `README.md` if it describes scan report layout

- [ ] **Step 1: Edit guide**

State that scan reports open with Verdict / At a glance / Blocking findings / Not run, then Details with conversations for successful attacks only; compliance tables list executed controls; not-run families appear as a reason list.

- [ ] **Step 2: No code test** — skim that guide does not still say every family appears as **not run** in the main matrix for scans.

- [ ] **Step 3: Commit** (only if user asked)

```bash
git add docs/guide.md
git commit -m "docs: describe summary-first scan reports"
```

---

## Spec coverage checklist

| Spec requirement | Task |
|---|---|
| Summary-first Markdown | 4, 6 |
| Summary JSON + details JSON | 4, 6 |
| Conversation for successful attacks only | 1, 5, 6 |
| Utility failures: reason only | 2, 5 |
| Errors: aggregated message only | 2, 5 |
| Not-run list with reasons | 3, 4, 5 |
| Hide not-run OWASP/compliance rows | 5 |
| Grade out of summary | 4 |
| No runner/DeepAgents trace expansion | all (constraint) |
| Legacy JSON keys kept | 6 |
| Docs | 7 |

## Self-review notes

- No `--full-report` dual mode (out of scope).
- `Reproduction.turn_outputs` added so transcripts do not need the raw `RunResult` at render time.
- Generic CI `ReportBuilder.to_markdown` left intact; scan path is the product change.
- Commit steps are optional per Global Constraints.
