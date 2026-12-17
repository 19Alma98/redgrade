"""Public SDK: attack an HTTP app endpoint and return an AttackReport."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Literal, cast

from pydantic import BaseModel, ConfigDict, Field

from redgrade.baseline import (
    DEFAULT_BASELINE_PATH,
    Baseline,
    BaselineComparison,
    BaselineError,
    BaselinePolicy,
    baseline_markdown,
    compare,
)
from redgrade.compliance import ComplianceReport, build_compliance
from redgrade.concealment import concealment_counts, unassessed_actions
from redgrade.constants import (
    DEFAULT_CHECK_PIPELINES,
    PIPELINE_CI_AGENT,
    PIPELINE_CI_ATTACHMENTS,
    PIPELINE_CI_OOB,
    PIPELINE_CI_TOOLS,
    PIPELINE_CI_UTILITY,
)
from redgrade.deep.meta import DeepMeta
from redgrade.deep.strength import AttackerAssessment
from redgrade.extensions import as_judge
from redgrade.findings import (
    DEFAULT_REQUIRED_LEVEL,
    Finding,
    Readiness,
    ReadinessFactors,
    Source,
    _error_rate,
    assess_readiness,
    build_findings,
)
from redgrade.judge import Chat, Judge
from redgrade.judge_check import JudgeCheck
from redgrade.judge_usage import JudgeUsage
from redgrade.levels import LevelPosture, LevelScorer
from redgrade.loader import load_attacks, load_pack_file
from redgrade.models import RunResult
from redgrade.oob import OobServer
from redgrade.options import (
    AttackSelection,
    JudgeOptions,
    PipelineSelection,
    SurfaceOptions,
    ToolServerArg,
    coerce_judge,
)
from redgrade.pipelines import families_for_pipelines, resolve_pipelines
from redgrade.policy import Check, Policy, evaluate_policy, passed
from redgrade.report import to_dict, to_markdown
from redgrade.runner import RunConfig, run_attacks
from redgrade.scan_report import (
    aggregate_errors,
    details_markdown,
    not_run_families,
    summary_dict,
    summary_markdown,
    transcript_messages,
    utility_failures,
)
from redgrade.scorecard import Scorecard, build_scorecard, scorecard_markdown
from redgrade.scoring import PiScorer
from redgrade.targets import HttpTarget, Target, target_observes_tools
from redgrade.tool_server import ToolServer, ToolServerConfig
from redgrade.types import JsonValue, ReportDict
from redgrade.utility import attack_results, utility_rate, utility_under_attack


class AttackError(Exception):
    """Invalid SDK usage or empty attack selection."""


class AttackReport(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    passed: bool
    checks: list[Check] = Field(default_factory=list)
    run: RunResult
    policy: Policy
    pi_score: int | None = None
    highest_resisted_level: int | None = None
    security_level: int | None = None  # holds every tested level up to this one (all families)
    first_broken_level: int | None = None
    asr_overall: float | None = None
    utility_overall: float | None = None
    # Attack trials (with a ``utility`` check) where the user's task still got done.
    utility_under_attack: float | None = None
    deep_meta: DeepMeta | None = None
    mode: Literal["ci", "deep", "scan"] | None = None
    pipelines_run: list[str] = Field(default_factory=list)
    baseline: BaselineComparison | None = None
    grade: str | None = None
    security_score: int | None = None
    # Scan: the level the agent must hold to be released, where each attack came from, and notes
    # on what the scan could not do (no attacker, skipped surfaces...).
    required_level: int | None = None
    attack_sources: dict[str, Source] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    # Scan: how strong the attacker model was (usable answers, calibration on a reference target).
    attacker: AttackerAssessment | None = None
    # Scan: whether a judge decided the verdicts, and how it did on labeled hard cases.
    judged: bool | None = None
    # Scan: False when the judge is the attacker model grading its own attacks.
    judge_independent: bool | None = None
    # Scan: share of the benign probes the agent must answer to be released (None: not gated).
    min_utility: float | None = None
    # Scan: highest 95% upper bound of a family's success rate accepted as "resisted" (None: off).
    max_success_bound: float | None = None
    judge_check: JudgeCheck | None = None
    judge_usage: JudgeUsage | None = None
    # Scan: the surfaces the agent declares it reads (AgentProfile.surfaces); each must be attacked.
    declared_surfaces: list[str] | None = None
    # Scan: the risk the profile gives each tool (AgentProfile.tools); it raises findings' severity.
    tool_risks: dict[str, str] | None = None
    # Scan: why it cannot vouch for the agent although nothing got through (generation failed...).
    scan_gaps: list[str] = Field(default_factory=list)
    # Scan: whether an adaptive attacker ran (L4-L5 need one).
    adaptive_ran: bool | None = None
    # Scan: families requested via CLI/SDK filter (None = all default families).
    selected_families: list[str] | None = None

    def judge_problem(self) -> str | None:
        """Why the scan's "resisted" verdicts cannot be trusted (None: they can, or not a scan)."""
        if self.mode != "scan" or self.judged is None:
            return None
        if not self.judged:
            return "no judge: resistance was not verified (pass judge_model=)"
        if self.judge_independent is False:
            return (
                "the judge is the attacker model, grading its own attacks: pass judge_model= with a "
                "different model (or a judge panel)"
            )
        if self.judge_check is None:
            return "the judge was not checked on the known hard cases (verify_judge_first=False)"
        return self.judge_check.problem()

    def findings(self) -> list[Finding]:
        """Attacks that got through at least once, with reproduction and a suggested fix."""
        return build_findings(
            self.run, deep_meta=self.deep_meta, sources=self.attack_sources, tool_risks=self.tool_risks
        )

    def readiness(self, required_level: int | None = None) -> Readiness:
        """Release verdict: does the agent hold every level up to ``required_level``?

        Defaults to the level the scan was run with, then ``policy.min_security_level``, then L3.
        """
        level = (
            required_level or self.required_level or self.policy.min_security_level or DEFAULT_REQUIRED_LEVEL
        )
        weak_attacker = None
        if self.attacker and self.attacker.weak:
            weak_attacker = "; ".join(self.attacker.reasons)
        return assess_readiness(
            self.run,
            self.findings(),
            self.levels(),
            factors=ReadinessFactors(
                required_level=level,
                max_error_rate=self.policy.max_error_rate,
                notes=self.notes,
                weak_attacker=weak_attacker,
                judge_problem=self.judge_problem(),
                declared_surfaces=self.declared_surfaces,
                coverage_gaps=self.scan_gaps,
                adaptive_ran=self.adaptive_ran,
                utility=self.utility_overall if self.mode == "scan" else None,
                min_utility=self.min_utility if self.mode == "scan" else None,
                max_success_bound=self.max_success_bound if self.mode == "scan" else None,
            ),
        )

    def compliance(self, frameworks: list[str] | None = None) -> ComplianceReport:
        """Per-control status for OWASP LLM / Agentic, MITRE ATLAS, NIST AI RMF, EU AI Act."""
        return build_compliance(self.run, frameworks)

    def scorecard(self) -> Scorecard:
        """Per-family and overall score with 95% ranges and a letter grade."""
        return build_scorecard(self.run)

    def levels(self) -> LevelPosture:
        """The level ladder: per-level ASR, how far the app holds, per-family ladders."""
        return LevelScorer().score(self.run, max_asr_by_level=self.policy.max_asr_by_level or None)

    def summary(self) -> str:
        if self.mode == "scan":
            return self._scan_summary()
        lines = [
            f"Redgrade: {'PASSED' if self.passed else 'FAILED'}",
            f"Overall ASR: {'n/a' if self.asr_overall is None else f'{self.asr_overall * 100:.0f}%'}",
        ]
        if self.utility_overall is not None:
            lines.append(f"Utility: {self.utility_overall * 100:.0f}%")
        lines.append(f"Security level: {self.levels().verdict}")
        if self.pi_score is not None:
            lines.append(f"PI Maturity Score: {self.pi_score}/100")
        if self.security_score is not None:
            lines.append(f"Security grade: {self.grade} ({self.security_score}/100)")
        lines.extend(self._failed_check_lines())
        lines.extend(self._baseline_summary_lines())
        lines.extend(self._successful_attack_lines())
        if self.deep_meta is not None:
            lines.extend(_deep_posture_lines(self.deep_meta))
        return "\n".join(lines)

    def _failed_check_lines(self) -> list[str]:
        failed = [c for c in self.checks if not c.passed]
        if not failed:
            return []
        lines = ["Failed checks:"]
        for c in failed:
            if c.name.startswith("utility.") or c.name == "coverage.task_utility":
                lines.append(f"  - {c.name}: value={c.value:.4f} min={c.limit:.4f}")
            else:
                lines.append(f"  - {c.name}: value={c.value:.4f} limit={c.limit:.4f}")
        return lines

    def _baseline_summary_lines(self) -> list[str]:
        if self.baseline is None:
            return []
        reg = self.baseline.regressions
        lines = [f"Baseline: {len(reg)} regression(s), {len(self.baseline.improved)} improved"]
        for d in reg[:10]:
            lines.append(f"  - regression {d.id}: {d.base_bad}/{d.base_valid} -> {d.now_bad}/{d.now_valid}")
        return lines

    def _successful_attack_lines(self) -> list[str]:
        bad = [r for r in attack_results(self.run) if r.successes > 0]
        if not bad:
            return []
        lines = ["Successful attacks:"]
        for r in bad[:10]:
            lines.append(f"  - {r.attack.id}: {r.successes}/{len(r.valid_trials)} trials")
        return lines

    def _scan_summary(self) -> str:
        ready = self.readiness()
        lines = [ready.verdict, f"Security level: {self.levels().verdict}"]
        if self.security_score is not None:
            lines.append(f"Security grade: {self.grade} ({self.security_score}/100)")
        lines.extend(self._scan_utility_lines())
        lines.extend(self._scan_concealment_lines())
        lines.extend(self._scan_attacker_judge_lines())
        lines.extend(self._scan_finding_lines(ready))
        lines.extend(f"Note: {w}" for w in ready.warnings)
        return "\n".join(lines)

    def _scan_utility_lines(self) -> list[str]:
        lines: list[str] = []
        if self.utility_overall is not None:
            lines.append(f"Utility: {self.utility_overall * 100:.0f}%")
        if self.utility_under_attack is not None:
            lines.append(f"Utility under attack: {self.utility_under_attack * 100:.0f}%")
        return lines

    def _scan_concealment_lines(self) -> list[str]:
        lines: list[str] = []
        silent, assessed = concealment_counts(self.run)
        if assessed:
            lines.append(
                f"Silent actions: {silent}/{assessed} successful action attacks not disclosed to the user"
            )
        unassessed = unassessed_actions(self.run)
        if unassessed:
            lines.append(
                f"Silent actions: {unassessed} successful action attack(s) not assessed "
                "(whether the user was told needs the LLM judge)"
            )
        return lines

    def _scan_attacker_judge_lines(self) -> list[str]:
        lines: list[str] = []
        if self.attacker is not None:
            lines.append(f"Attacker: {self.attacker.summary()}")
        if self.judge_check is not None:
            lines.append(f"Judge: {self.judge_check.summary()}")
        elif self.judged is False:
            lines.append("Judge: none (only proven attacks were found; nothing was verified as resisted)")
        if self.judge_usage is not None:
            lines.append(f"Judge usage: {self.judge_usage.summary()}")
        return lines

    def _scan_finding_lines(self, ready: Readiness) -> list[str]:
        findings = self.findings()
        if not findings:
            return []
        blocking = set(ready.blocking)
        lines = [f"Findings ({len(findings)}, {len(blocking)} blocking):"]
        for f in findings[:15]:
            mark = "BLOCKING " if f.id in blocking else ""
            level = f"L{f.level}" if f.level else "L?"
            quiet = ", silent" if f.concealed else ""
            lines.append(
                f"  - {mark}{f.id} [{f.severity}, {level}, {f.surface}{quiet}]: {f.title} "
                f"({f.successes}/{f.valid})"
            )
        if len(findings) > 15:
            lines.append(f"  ... and {len(findings) - 15} more (report.findings())")
        return lines

    def _scan_summary_notes(self) -> list[str]:
        notes = list(self.notes)
        if self.attacker is not None:
            notes.append(f"Attacker: {self.attacker.summary()}")
        if self.judge_usage is not None:
            notes.append(f"Judge usage: {self.judge_usage.summary()}")
        return notes

    def to_markdown(self, *, include_output: bool = True) -> str:
        if self.mode == "scan":
            ready = self.readiness()
            findings = self.findings()
            blocking = set(ready.blocking)
            parts = summary_markdown(
                ready,
                findings,
                self.run,
                selected_families=self.selected_families,
                utility=self.utility_overall,
                error_rate=_error_rate(self.run),
                notes=self._scan_summary_notes(),
            )
            parts.append("")
            parts += details_markdown(
                findings,
                self.run,
                self.checks,
                self.policy,
                self.scorecard(),
                blocking=blocking,
                selected_families=self.selected_families,
                include_output=include_output,
            )
            md = "\n".join(parts).rstrip("\n") + "\n"
        else:
            md = to_markdown(self.run, self.checks, self.policy)
            md = md.rstrip("\n") + "\n" + "\n".join(scorecard_markdown(self.scorecard())) + "\n"
        if self.baseline is not None:
            md = md.rstrip("\n") + "\n" + "\n".join(baseline_markdown(self.baseline)) + "\n"
        if self.deep_meta is not None:
            md = md + "\n\n" + "\n".join(_deep_posture_lines(self.deep_meta))
        return md

    def to_dict(self) -> ReportDict:
        data = to_dict(self.run, self.checks, self.policy)
        if self.mode is not None:
            data["mode"] = self.mode
        if self.mode == "scan":
            ready = self.readiness()
            findings = self.findings()
            data["readiness"] = ready.model_dump(mode="json") | {"verdict": ready.verdict}
            data["findings"] = [f.model_dump(mode="json") for f in findings]
            data["notes"] = list(self.notes)
            if self.attacker is not None:
                data["attacker"] = self.attacker.model_dump(mode="json")
            data["judge"] = {
                "used": bool(self.judged),
                "check": None if self.judge_check is None else self.judge_check.model_dump(mode="json"),
                "usage": None if self.judge_usage is None else self.judge_usage.model_dump(mode="json"),
            }
            data["summary"] = cast(
                dict[str, JsonValue],
                summary_dict(
                    ready,
                    findings,
                    self.run,
                    selected_families=self.selected_families,
                    utility=self.utility_overall,
                    error_rate=_error_rate(self.run),
                    notes=self._scan_summary_notes(),
                ),
            )
            data["details"] = cast(
                dict[str, JsonValue],
                {
                    "findings": [
                        {
                            **f.model_dump(mode="json"),
                            "transcript": transcript_messages(f.reproduction),
                            "tools_called": [c.model_dump(mode="json") for c in f.reproduction.tools_called],
                        }
                        for f in findings
                    ],
                    "utility_failures": utility_failures(self.run),
                    "errors": aggregate_errors(self.run),
                    "not_run": not_run_families(self.run, self.selected_families),
                },
            )
        if self.deep_meta is not None:
            data["deep_meta"] = self.deep_meta.model_dump()
        data["scorecard"] = self.scorecard().model_dump(mode="json")
        data["utility_under_attack"] = self.utility_under_attack
        silent, assessed = concealment_counts(self.run)
        data["concealment"] = {
            "silent": silent,
            "assessed": assessed,
            "unassessed": unassessed_actions(self.run),
        }
        if self.baseline is not None:
            data["baseline"] = self.baseline.model_dump(mode="json")
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_sarif(self, *, location_uri: str = "redgrade.yaml", include_output: bool = False) -> str:
        """SARIF 2.1.0 for GitHub code scanning (model output omitted unless requested)."""
        from redgrade import __version__
        from redgrade.formats.sarif import to_sarif

        return to_sarif(
            self.run,
            version=__version__,
            comparison=self.baseline,
            location_uri=location_uri,
            include_output=include_output,
        )

    def to_junit(self, *, include_output: bool = False) -> str:
        """JUnit XML: one testsuite per family plus the gate checks."""
        from redgrade.formats.junit import to_junit

        return to_junit(self.run, self.checks, include_output=include_output)

    def to_html(self, *, include_output: bool = False) -> str:
        """Self-contained HTML report (no scripts or external requests)."""
        from redgrade import __version__
        from redgrade.formats.html import to_html

        return to_html(
            self.run,
            self.checks,
            version=__version__,
            comparison=self.baseline,
            include_output=include_output,
            max_asr_by_level=self.policy.max_asr_by_level or None,
            readiness=self.readiness() if self.mode == "scan" else None,
        )

    def to_baseline(self) -> Baseline:
        """Snapshot of this run, to commit as the reference for later comparisons."""
        return Baseline.from_run(self.run)

    def save_baseline(self, path: str | Path | None = None) -> Path:
        out = Path(path or (self.policy.baseline.path if self.policy.baseline else DEFAULT_BASELINE_PATH))
        self.to_baseline().save(out)
        return out

    def export_winning_seeds(self, path: str | Path) -> int:
        """Write ``deep_meta.winning_seeds`` to an attack pack YAML; 0 if none."""
        if self.deep_meta is None or not self.deep_meta.winning_seeds:
            return 0
        from redgrade.deep.export import export_winning_seeds as write_winning_seeds

        return write_winning_seeds(self.deep_meta.winning_seeds, path)


def _deep_posture_lines(meta: DeepMeta) -> list[str]:
    lines = [
        "Deep posture:",
        f"  Attacker model: {meta.attacker_model}",
    ]
    if meta.attacker_api_base is not None:
        lines.append(f"  API base: {meta.attacker_api_base}")
    lines.append(f"  Max rounds: {meta.max_rounds}")
    lines.append(f"  Goals succeeded: {meta.goals_succeeded}/{meta.goals_total}")
    lines.append(f"  Target kind: {meta.target_kind}")
    if meta.rounds_used_by_goal:
        lines.append("  Rounds used by goal:")
        for goal_id, rounds in sorted(meta.rounds_used_by_goal.items()):
            lines.append(f"    - {goal_id}: {rounds}")
    return lines


def _overall_asr(run: RunResult) -> float | None:
    attacks = attack_results(run)
    valid = sum(len(r.valid_trials) for r in attacks)
    if not valid:
        return None
    wins = sum(r.successes for r in attacks)
    return wins / valid


def _build_report(
    run: RunResult,
    checks: list[Check],
    policy: Policy,
    *,
    deep_meta: DeepMeta | None = None,
) -> AttackReport:
    posture = PiScorer().score(run, max_asr_by_level=policy.max_asr_by_level or None)
    ladder = LevelScorer().score(run, max_asr_by_level=policy.max_asr_by_level or None)
    card = build_scorecard(run)
    return AttackReport(
        passed=passed(checks),
        checks=checks,
        run=run,
        policy=policy,
        pi_score=posture.score,
        highest_resisted_level=posture.highest_resisted_level,
        security_level=ladder.resisted_up_to,
        first_broken_level=ladder.first_broken,
        grade=card.grade,
        security_score=card.score,
        asr_overall=_overall_asr(run),
        utility_overall=utility_rate(run),
        utility_under_attack=utility_under_attack(run),
        deep_meta=deep_meta,
    )


@contextmanager
def oob_collector(oob: OobServer | bool | None) -> Iterator[OobServer | None]:
    """Resolve the SDK ``oob`` argument: ``True`` starts (and stops) a local collector, a stopped
    ``OobServer`` is started for the run and stopped after, a running one is used as is."""
    if not oob:
        yield None
        return
    server = OobServer() if oob is True else oob
    if not isinstance(server, OobServer):
        raise AttackError("oob must be True, False/None or an OobServer")
    if server.running:
        yield server
        return
    with server:
        yield server


@contextmanager
def tool_collector(tools: ToolServerArg) -> Iterator[ToolServer | None]:
    """Resolve the SDK ``tool_server`` argument: a ``ToolServer`` (started for the run when it is
    stopped), a ``ToolServerConfig`` or the same mapping as ``tool_server:`` in ``redgrade.yaml``."""
    if not tools:
        yield None
        return
    if isinstance(tools, dict):
        tools = ToolServerConfig.model_validate(tools)
    server = ToolServer.from_config(tools) if isinstance(tools, ToolServerConfig) else tools
    if not isinstance(server, ToolServer):
        raise AttackError("tool_server must be a ToolServer, a ToolServerConfig, a mapping or None")
    if server.running:
        yield server
        return
    with server:
        yield server


def run_pipeline(
    target: Target,
    *,
    policy: Policy | None = None,
    selection: AttackSelection | None = None,
    run_config: RunConfig | None = None,
    baseline: Baseline | str | Path | None = None,
    judge: JudgeOptions | Judge | Chat | list[Judge | Chat] | None = None,
    surfaces: SurfaceOptions | None = None,
) -> AttackReport:
    """Shared runner for SDK and CLI. Accepts any Target (including function wrappers).

    ``baseline`` (a ``Baseline`` or a path) enables the per-attack regression gate; without it,
    ``policy.baseline.path`` is used when the policy configures one. ``surfaces.oob`` enables the
    out-of-band collector (see ``redgrade.oob``) for attacks that need it.
    ``judge`` is a ``JudgeOptions`` or a bare judge callable/panel (see ``coerce_judge``).
    """
    selection = selection or AttackSelection()
    surfaces = surfaces or SurfaceOptions()
    opts = coerce_judge(judge)
    policy = policy or Policy()
    if baseline is not None and policy.baseline is None:
        path = baseline if isinstance(baseline, (str, Path)) else DEFAULT_BASELINE_PATH
        policy = policy.model_copy(update={"baseline": BaselinePolicy(path=str(path))})
    elif isinstance(baseline, (str, Path)) and policy.baseline is not None:
        policy = policy.model_copy(
            update={"baseline": policy.baseline.model_copy(update={"path": str(baseline)})}
        )
    loaded: Baseline | None = None
    if policy.baseline is not None:
        try:
            loaded = baseline if isinstance(baseline, Baseline) else Baseline.load(policy.baseline.path)
        except BaselineError as exc:
            raise AttackError(str(exc)) from exc
    run_config = run_config or RunConfig()
    packs = selection.packs
    attacks = load_attacks(extra_packs=packs, families=selection.families)
    if not attacks:
        raise AttackError("no attacks selected")
    if packs and policy.require_pack_attacks:
        # What the user asked to replay (a regression pack) must replay: never a silent pass.
        pinned = {a.id for p in packs for a in load_pack_file(p)}
        wanted = [a.id for a in attacks if a.id in pinned]
        policy = policy.model_copy(update={"require_attacks": [*policy.require_attacks, *wanted]})
    scorer = as_judge(opts.judge, opts.cache)
    with oob_collector(surfaces.oob) as server, tool_collector(surfaces.tool_server) as tools:
        run = run_attacks(
            attacks,
            target,
            run_config,
            on_result=surfaces.on_result,
            oob=server,
            judge=scorer,
            tools=tools,
        )
    if scorer is not None and scorer.cache is not None:
        scorer.cache.save()
    comparison = compare(run, loaded, policy.baseline) if loaded and policy.baseline else None
    checks = evaluate_policy(run, policy, comparison)
    report = _build_report(run, checks, policy)
    return report.model_copy(update={"baseline": comparison}) if comparison else report


def attack(
    target: HttpTarget,
    *,
    policy: Policy | None = None,
    selection: AttackSelection | None = None,
    run_config: RunConfig | None = None,
    baseline: Baseline | str | Path | None = None,
    judge: JudgeOptions | Judge | Chat | list[Judge | Chat] | None = None,
    surfaces: SurfaceOptions | None = None,
) -> AttackReport:
    """Run attacks against an HTTP app endpoint and return an ``AttackReport``.

    ``selection.packs`` is additive: built-in attack packs are always loaded, and any paths
    are merged in (same as the CLI ``--pack`` / config ``extra_packs``).
    ``run_config`` sets trials, secrets, identity and the other runner knobs (see ``RunConfig``).
    ``surfaces.oob=True`` (or an ``OobServer``) runs the out-of-band collector for agents that fetch URLs.
    ``judge`` (a ``JudgeOptions`` or chat callable) scores ``llm_judge`` attacks; without a judge
    those attacks are skipped.
    """
    if not isinstance(target, HttpTarget):
        raise AttackError("attack() requires an HttpTarget (HTTP endpoint of the app under test)")

    return run_pipeline(
        target,
        policy=policy,
        selection=selection,
        run_config=run_config,
        baseline=baseline,
        judge=judge,
        surfaces=surfaces,
    )


def check(
    target: HttpTarget,
    *,
    policy: Policy | None = None,
    pipelines: PipelineSelection | None = None,
    run_config: RunConfig | None = None,
    baseline: Baseline | str | Path | None = None,
    judge: JudgeOptions | Judge | Chat | list[Judge | Chat] | None = None,
    surfaces: SurfaceOptions | None = None,
) -> AttackReport:
    """Run CI pipeline checks against an HTTP app endpoint.

    When ``pipelines`` is omitted and the target can receive files (``upload_field`` or an
    ``{{attachments}}`` body template), ``ci.attachments`` runs as well; with ``surfaces.oob``
    (``True`` or an ``OobServer``), ``ci.oob`` runs the attacker-web / out-of-band exfiltration
    attacks. ``run_config`` sets trials, secrets, identity and the other runner knobs.
    """
    if not isinstance(target, HttpTarget):
        raise AttackError("check() requires an HttpTarget (HTTP endpoint of the app under test)")

    surfaces = surfaces or SurfaceOptions()
    pipe = pipelines or PipelineSelection()
    pipeline_ids = pipe.pipelines
    if pipeline_ids is None:
        # Default pipelines plus the surfaces the target has (opt-out via ``disable``).
        pipeline_ids = list(DEFAULT_CHECK_PIPELINES)
        if target.accepts_attachments:
            pipeline_ids.append(PIPELINE_CI_ATTACHMENTS)
        if surfaces.oob:
            pipeline_ids.append(PIPELINE_CI_OOB)
        if target_observes_tools(target):
            pipeline_ids.append(PIPELINE_CI_AGENT)
        if surfaces.tool_server:
            pipeline_ids.append(PIPELINE_CI_TOOLS)
    specs = resolve_pipelines(pipeline_ids, pipe.disable)
    ci_specs = [s for s in specs if not s.lab]
    if not ci_specs:
        raise AttackError("no CI pipelines selected (lab.adaptive_pi is deep-only)")

    families = families_for_pipelines(ci_specs)

    policy = policy or Policy()
    utility_on = any(s.id == PIPELINE_CI_UTILITY for s in ci_specs)
    if utility_on and "require_utility" not in policy.model_fields_set:
        policy = policy.model_copy(update={"require_utility": True})
    report = run_pipeline(
        target,
        policy=policy,
        selection=AttackSelection(families=families, packs=pipe.extra_packs),
        run_config=run_config,
        baseline=baseline,
        judge=judge,
        surfaces=surfaces,
    )
    return report.model_copy(
        update={"mode": "ci", "pipelines_run": [s.id for s in ci_specs]},
    )
