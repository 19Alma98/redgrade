# Scan report: summary-first + failure transcripts

**Date:** 2026-12-17  
**Status:** draft (awaiting user review)  
**Scope:** Human Markdown and machine JSON for `redgrade scan` reports; presentation only (no change to readiness/scoring logic)

## Goal

Make scan results easy to interpret at a glance, then offer progressive detail. Successful attacks (findings) include a readable user–agent conversation. Utility failures and trial errors report only the error/reason. Families and compliance controls that did not run appear as a short list with reasons, not full *not run* tables.

## Decisions (locked)

| Decision | Choice |
|---|---|
| Approach | Summary-first rewrite of scan `to_markdown` / `to_dict` (not a `--full-report` dual mode) |
| Formats | Both Markdown and JSON; Markdown is the primary UX |
| Transcripts | Full conversation only for successful attacks (findings) |
| Utility failures | Id + short reason only (no transcript) |
| Trial errors | Aggregated error message + count + attack ids (no transcript) |
| Not-run noise | Hide per-row *not run* / *out of scope* / n/a tables; replace with counted list + reason |
| Grade vs readiness | Security grade stays out of the summary (or only in Details) so it does not contradict NOT READY |
| Trace depth | Use data already on `Trial` / `Reproduction` (prompt, output, turn_outputs, tools_called); do not extend DeepAgents runner for internal step traces |
| Other exporters | HTML / SARIF / JUnit unchanged unless a shared helper is reused naturally |

## Non-goals

- Restoring the current verbose Markdown as a flag-gated format
- Recording full framework-internal agent traces beyond what the runner already stores
- Changing attack selection, detectors, judge, readiness, or score formulas
- Reworking `redgrade run` / pytest report layouts beyond shared helpers if needed

## Report shape

### Markdown

```markdown
# Redgrade scan

## Verdict
**NOT READY** | **READY** | **NOT ASSESSED** … (short title)
- Broken at / holds up to: …
- Utility: … (vs gate)
- Errors: … (vs gate)
- Judge / attacker caveats as separate bullets (not one semicolon-joined paragraph)

## At a glance
| metric | value |
| required / reached level | … |
| findings | N blocking |
| families tested | tested/available |

## Blocking findings
- one line each (id, title, severity, level) → anchors to Details

## Not run
N families not executed:
- count — reason (e.g. not selected via `--family …`)
- …

# Details

## Findings
### {id}: {title} — blocking|advisory
- metadata + Fix
#### Conversation
**user:** …
**assistant:** …
**tool calls:** …   # when present
# multi-turn: one user/assistant pair per turn when turn_outputs exist

## Utility failures
- {id}: {reason}

## Errors
- {normalized message}: {count} trials ({id}, {id}, …)

## Security level / policy / scorecard
# only executed content (levels with attacks, failed checks, grades for families that ran)

## Not run (detail)
# same reasons; may expand family ids
```

### JSON

Add a clear top-level structure without removing legacy keys used by CI in the same release (additive first):

```json
{
  "summary": {
    "outcome": "not_ready | ready | not_assessed",
    "verdict_short": "…",
    "broken_at": "L2 | null",
    "required_level": 3,
    "reached_level": 1,
    "utility": 0.57,
    "error_rate": 0.36,
    "findings_blocking": ["PI-D-007"],
    "not_run": [{ "family": "…", "reason": "…" }],
    "notes": ["…"]
  },
  "details": {
    "findings": [{
      "id": "…",
      "transcript": [{ "role": "user|assistant", "content": "…" }],
      "tools_called": []
    }],
    "utility_failures": [{ "id": "…", "reason": "…" }],
    "errors": [{ "message": "…", "count": 17, "attack_ids": ["…"] }],
    "not_run": [{ "family": "…", "reason": "…" }]
  }
}
```

Legacy fields (`checks`, `attacks`, `readiness`, `findings`, `scorecard`, …) remain for one compatibility window. Markdown stops dumping full *not run* compliance/OWASP matrices.

Bump `schema_version` only if consumers must distinguish shapes; prefer additive fields and document the new `summary` / `details` as the human-oriented view.

## Content rules

### Verdict

`Readiness.verdict` today concatenates `reasons` with `"; "`. Summary rendering splits reasons into bullets (or builds an equivalent short title + bullets). Do not lose information; change presentation only.

### Conversation (findings only)

Built from the first successful trial’s reproduction:

1. Optional forged `history` messages (if any), then
2. User prompt(s): single `prompt`, or multi-turn prompts paired with `turn_outputs`,
3. Assistant output (final or per turn),
4. `tools_called` listed after the assistant turn that requested them when known.

Do not clip in the Details conversation (summary one-liners may stay short). Respect existing `--no-output` / `include_output=False` by omitting assistant content when requested.

### Utility failures

From task_utility (or equivalent) results where the probe did not succeed. Emit `{id, reason}` only (e.g. refused, wrong answer, detector verdict text). No prompt/output dump.

### Errors

Group trials with `error != None` by normalized message (strip trailing truncation noise where helpful). One row per distinct message: count + sample of attack ids.

### Not run reasons

For each default available family (or selected-but-untested family) that produced no executed attacks, assign a reason such as:

| Situation | Reason text (example) |
|---|---|
| CLI / selection excluded the family | `not selected (--family prompt_injection_direct)` or `not selected (scan family filter)` |
| Loaded but all attacks skipped | aggregate skip reason (secrets, no tool server, …) |
| Generation / adaptive path failed | existing note text (attacker unreachable, etc.) |

Prefer grouping by reason with counts in the summary; Details may list family ids under each reason.

### Tables that shrink

| Section | Default behavior |
|---|---|
| OWASP coverage | Only families that ran (+ short not-run summary) |
| Compliance frameworks | Only controls with status `vulnerable` or `resisted`; omit `not_run` / `out_of_scope` rows |
| Evasion techniques | Omit rows with no valid ASR (n/a), or omit section if empty after filter |
| PI posture | Avoid duplicating Security level; keep one ladder view in Details |
| Scorecard | Details only; list tested families; coverage caveat via Not run list |

## Architecture

```text
AttackReport.to_markdown / to_dict
        │
        ├─ summary_markdown / summary_dict   ← verdict bullets, glance, not_run
        │
        └─ details_markdown / details_dict
               ├─ findings + transcript_from(reproduction, trial)
               ├─ utility_failures
               ├─ aggregated errors
               ├─ level / policy / scorecard (executed only)
               └─ not_run detail
```

Primary touch points:

- `src/redgrade/sdk.py` — scan report assembly (`to_markdown`, `to_dict`)
- `src/redgrade/findings.py` — verdict bullets, finding sections, transcript helper
- `src/redgrade/report.py` — executed-only OWASP/gates helpers, error aggregation
- `src/redgrade/compliance.py` — filter for markdown (executed controls)
- Small helper for not-run reasons (likely near scan selection / scorecard coverage)

No change required to `AttackRunner` or target contracts for MVP transcripts.

## Testing

- Unit tests: transcript formatting (single-turn, multi-turn, tools_called); error aggregation; not-run reason grouping; markdown omits *not run* compliance rows when only one family ran.
- Golden or snapshot test optional for a minimal scan fixture Markdown.
- Regression: readiness outcome and finding ids unchanged for the same `RunResult`.

## Migration / docs

- Update guide / CI verdicts docs briefly: scan report is summary-first; full conversation under Details → Findings.
- Example `examples/agents/scan.md` regenerated by users on next scan (not committed as product output unless desired later).

## Open implementation notes (non-blocking)

- Exact wording of `verdict_short` vs reuse of `Readiness.outcome`
- Whether `summary.not_run` lists every family or only grouped reason counts (Details always can expand)
- Whether additive JSON keeps current top-level `findings` reproduction clips while `details.findings[].transcript` holds full text
