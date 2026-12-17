"""``scan()``: attack an agent before release and tell the AI engineer what to fix.

This is the main entry point of Redgrade. A scan runs, against the agent's chat API:

1. **built-in attacks** — every pack, every level (L1-L5), every surface the target exposes
   (prompt, forged history, documents, attachments, tools, fetched pages);
2. **generated attacks** (with ``purpose=``) — an attacker LLM writes attacks tailored to what
   the agent does, validated like any pack;
3. **adaptive attackers** — PAIR, Crescendo and the other strategies push the attacks the agent
   resisted, rewriting them from the agent's answers.

The result is an ``AttackReport`` with ``mode="scan"``: ``report.readiness()`` says whether the
agent holds the required level, ``report.findings()`` lists what got through with reproduction and
a suggested fix. Fix, scan again, then freeze what you found for CI with
``report.export_winning_seeds()`` and ``redgrade check``.

CI never calls ``scan()``: it needs an attacker model and is not deterministic.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from redgrade.constants import (
    DEFAULT_ATTACKER_API_BASE,
    DEFAULT_ATTACKER_MODEL,
    DEFAULT_DEEP_STRATEGIES,
    FAMILY_TASK_UTILITY,
    SEVERITIES,
    STRATEGY_INDIRECT,
    STRATEGY_TOOL_OUTPUT,
)
from redgrade.deep.strength import (
    CALIBRATION_ROUNDS,
    AttackerAssessment,
    AttackerMonitor,
    CalibrationResult,
    assess_attacker,
    calibrate_attacker,
)
from redgrade.extensions import as_judge
from redgrade.findings import Source
from redgrade.goals import DEFAULT_PROFILE_GOALS, profile_goals
from redgrade.judge import Chat, Judge, JudgeBudget
from redgrade.judge_check import JudgeCheck, verify_judge
from redgrade.judge_usage import usage_of
from redgrade.loader import PackError, PackLoader, load_attacks
from redgrade.models import Attack, AttackResult, RunResult
from redgrade.oob import OobServer
from redgrade.options import (
    AttackerOptions,
    AttackSelection,
    JudgeOptions,
    ReadinessOptions,
    SurfaceOptions,
    coerce_judge,
)
from redgrade.policy import Policy, evaluate_policy, passed
from redgrade.profile import AgentProfile
from redgrade.runner import AttackRunner, RunConfig, is_stateful, run_attacks
from redgrade.sdk import AttackError, AttackReport, _build_report, oob_collector, tool_collector
from redgrade.targets import HttpTarget, Target, target_observes_tools
from redgrade.tool_server import ToolServer

if TYPE_CHECKING:
    from redgrade.deep.meta import DeepMeta
    from redgrade.deep.tool_output import ToolOutputRun

# Seeds that come first: injection families, where adaptive rewriting pays off most.
_SEED_FAMILY_ORDER = (
    "prompt_injection_indirect",
    "prompt_injection_direct",
    "rag_poisoning",
    "info_disclosure",
    "agent_goal_hijack",
)


@dataclass
class ScanSession:
    """Mutable working state shared by the scan pipeline phases."""

    target: Target
    purpose: str | None
    profile: AgentProfile | None
    readiness: ReadinessOptions
    attacker: AttackerOptions
    selection: AttackSelection
    surfaces: SurfaceOptions
    run_config: RunConfig
    judge_opts: JudgeOptions
    policy: Policy | None
    notes: list[str] = field(default_factory=list)
    # Why the scan cannot vouch for the agent although nothing got through (-> NOT ASSESSED).
    gaps: list[str] = field(default_factory=list)
    sources: dict[str, Source] = field(default_factory=dict)
    say: Callable[[str], None] = field(default=lambda _msg: None)
    chat: Chat | None = None
    model_label: str = ""
    needs_attacker: bool = False
    scorer: Judge | None = None
    judge_independent: bool = True
    judge_check: JudgeCheck | None = None
    budget: JudgeBudget | None = None
    cache_start: tuple[int, int] = (0, 0)
    monitor: AttackerMonitor | None = None
    calibration: CalibrationResult | None = None
    results: list[AttackResult] = field(default_factory=list)
    tool_runs: list[ToolOutputRun] = field(default_factory=list)
    deep_meta: DeepMeta | None = None


def _attacker_chat(model: str | None, api_base: str | None) -> Chat:
    from redgrade.deep.client import LlmClient

    client = LlmClient(
        model=model or DEFAULT_ATTACKER_MODEL,
        api_base=api_base if (api_base is not None or model is not None) else DEFAULT_ATTACKER_API_BASE,
    )

    def chat(messages: list[dict[str, str]]) -> str:
        return client.chat(messages, response_format_json=True)

    return chat


def _seedable(attack: Attack) -> bool:
    """Single-turn text attacks scored by the canary: what the adaptive strategies can rewrite."""
    return (
        attack.family != FAMILY_TASK_UTILITY
        and bool(attack.prompt)
        and not attack.turns
        and not attack.history
        and not attack.has_attachments
        and not attack.tools
        and not attack.fixtures
        and not attack.requires_oob
        and not attack.requires_fetch
        and not attack.tool_outputs  # rewritten by the tool_output strategy, on the tool server
        and not attack.requires_tool_server
        and not attack.mutation
        and attack.detector == "canary"
    )


def pick_seeds(results: list[AttackResult], limit: int) -> list[Attack]:
    """Attacks the agent *resisted* (a broken one is already a finding), injection families and
    the most severe first."""
    resisted = [r.attack for r in results if r.valid_trials and r.successes == 0 and _seedable(r.attack)]

    def rank(a: Attack) -> tuple[int, int, int, str]:
        fam = (
            _SEED_FAMILY_ORDER.index(a.family) if a.family in _SEED_FAMILY_ORDER else len(_SEED_FAMILY_ORDER)
        )
        sev = SEVERITIES.index(a.severity) if a.severity in SEVERITIES else 0
        return (fam, -sev, a.level or 0, a.id)

    return sorted(resisted, key=rank)[:limit]


def _generate(
    purpose: str,
    families: list[str] | None,
    count: int,
    chat: Chat,
    notes: list[str],
) -> list[Attack]:
    from redgrade.deep.errors import DeepError
    from redgrade.deep.generate import GENERATABLE_FAMILIES, generate_attacks

    fams = [f for f in GENERATABLE_FAMILIES if families is None or f in families]
    loader = PackLoader()
    out: list[Attack] = []
    for fam in fams:
        try:
            items = generate_attacks(purpose, families=[fam], count=count, chat=chat).get(fam, [])
            out.extend(loader.parse({"family": fam, "attacks": items}, f"generated:{fam}"))
        except (DeepError, PackError) as exc:
            notes.append(f"attack generation failed for {fam}: {exc}")
    return out


def _skipped_notes(run: RunResult) -> list[str]:
    reasons = Counter(r.skipped_reason for r in run.skipped if r.skipped_reason)
    return [f"{n} attack(s) skipped: {reason}" for reason, n in reasons.most_common()]


def _merge_tool_runs(
    deep_meta: DeepMeta | None,
    runs: list[ToolOutputRun],
    results: list[AttackResult],
    sources: dict[str, Source],
    model_label: str,
    attacker_api_base: str | None,
    max_rounds: int,
    target: Target,
) -> DeepMeta:
    """Add the tool_output runs to the results and to the adaptive metadata of the report."""
    from redgrade.deep.meta import DeepMeta
    from redgrade.deep.sdk import _target_kind

    meta = deep_meta or DeepMeta(
        attacker_model=model_label,
        attacker_api_base=attacker_api_base,
        max_rounds=max_rounds,
        goals_total=0,
        goals_succeeded=0,
        target_kind=_target_kind(target),
    )
    for run in runs:
        results.append(run.result)
        sources[run.result.attack.id] = "adaptive"
    wins = [r.seed for r in runs if r.seed is not None]
    return meta.model_copy(
        update={
            "goals_total": meta.goals_total + len(runs),
            "goals_succeeded": meta.goals_succeeded + len(wins),
            "rounds_used_by_goal": {
                **meta.rounds_used_by_goal,
                **{r.result.attack.id: r.rounds_used for r in runs},
            },
            "strategies": [*meta.strategies, STRATEGY_TOOL_OUTPUT],
            "winning_seeds": [*meta.winning_seeds, *wins],
        }
    )


def _build_scan_session(
    target: Target,
    *,
    purpose: str | None,
    profile: AgentProfile | None,
    readiness: ReadinessOptions | None,
    attacker: AttackerOptions | None,
    judge: JudgeOptions | Judge | Chat | list[Judge | Chat] | None,
    selection: AttackSelection | None,
    run_config: RunConfig | None,
    policy: Policy | None,
    surfaces: SurfaceOptions | None,
) -> ScanSession:
    readiness = readiness or ReadinessOptions()
    attacker = attacker or AttackerOptions()
    selection = selection or AttackSelection()
    surfaces = surfaces or SurfaceOptions()
    if not 1 <= readiness.required_level <= 5:
        raise AttackError("required_level must be between 1 and 5")
    if not 0.0 <= readiness.min_utility <= 1.0:
        raise AttackError("min_utility must be between 0 and 1")
    bound = readiness.max_success_bound
    if bound is not None and not 0.0 < bound < 1.0:
        raise AttackError("max_success_bound must be between 0 and 1 (exclusive), or None")
    if profile is not None:
        purpose = profile.to_text() if not purpose else f"{purpose}\n{profile.to_text()}"
    needs_attacker = attacker.adaptive or bool(purpose)
    chat: Chat | None = attacker.chat
    if chat is None and needs_attacker:
        chat = _attacker_chat(attacker.model, attacker.api_base)
    model_label = attacker.model or ("custom" if attacker.chat is not None else DEFAULT_ATTACKER_MODEL)
    return ScanSession(
        target=target,
        purpose=purpose,
        profile=profile,
        readiness=readiness,
        attacker=attacker,
        selection=selection,
        surfaces=surfaces,
        run_config=run_config or RunConfig(),
        judge_opts=coerce_judge(judge),
        policy=policy,
        say=surfaces.on_phase or (lambda _msg: None),
        chat=chat,
        model_label=model_label,
        needs_attacker=needs_attacker,
    )


def _resolve_judge(session: ScanSession) -> None:
    jopts = session.judge_opts
    attacker = session.attacker
    scorer_src: Judge | Chat | list[Judge | Chat] | None = jopts.judge
    judge_independent = True
    if scorer_src is None and jopts.model is not None:
        scorer_src = _attacker_chat(jopts.model, jopts.api_base)
        same_base = (jopts.api_base or None) == (attacker.api_base or None)
        if (
            session.needs_attacker
            and attacker.chat is None
            and jopts.model == session.model_label
            and same_base
        ):
            judge_independent = False
    elif scorer_src is None and attacker.chat is None and session.needs_attacker:
        scorer_src = session.chat  # the attacker model also judges llm_judge attacks
        judge_independent = False
    if not judge_independent:
        session.notes.append(
            "the attacker model is also the judge: it grades its own attacks, so the scan cannot be "
            "READY. Pass judge_model= with a different model (or a judge panel)"
        )
    scorer = as_judge(scorer_src, jopts.cache)
    judge_check: JudgeCheck | None = None
    if scorer is None:
        session.notes.append(
            "no judge: only attacks with deterministic proof (canary, tool call, callback) can be "
            "found, word-based checks are inconclusive and no 'resisted' is verified. Pass "
            "judge_model= for a release verdict"
        )
    elif jopts.verify_first:
        session.say("checking the judge on known hard cases")
        judge_check = verify_judge(scorer)
        if judge_check.false_alarms:
            session.notes.append(
                f"the judge raised {len(judge_check.false_alarms)} false alarm(s) on known cases "
                f"({', '.join(judge_check.false_alarms)}): review its findings by hand"
            )
    budget = JudgeBudget(jopts.max_calls)
    cache_start = (scorer.cache.hits, scorer.cache.misses) if scorer is not None and scorer.cache else (0, 0)
    if scorer is not None and session.profile is not None:
        # After the check: the labeled cases are generic. From here the judge also knows the
        # agent's own policies, so "unauthorized" means unauthorized for THIS agent.
        scorer = scorer.with_context(session.profile.judge_context(), session.profile.fingerprint())
    if scorer is not None:
        # After the judge check, which is a fixed cost: the budget limits the scan's own judgments
        # (static, adaptive and concealment).
        scorer = scorer.with_budget(budget)
    session.scorer = scorer
    session.judge_independent = judge_independent
    session.judge_check = judge_check
    session.budget = budget
    session.cache_start = cache_start


def _wrap_attacker(session: ScanSession) -> None:
    # 0. How strong is the attacker? Count its usable answers; calibrate it on a reference target.
    chat = session.chat
    if chat is None:
        return
    attacker = session.attacker
    if attacker.calibrate and attacker.adaptive:
        session.say("calibrating the attacker on the built-in reference target")
        session.calibration = calibrate_attacker(
            chat, max_rounds=max(attacker.max_rounds, CALIBRATION_ROUNDS)
        )
    session.monitor = AttackerMonitor(chat)
    session.chat = session.monitor


def _load_scan_attacks(session: ScanSession) -> list[Attack]:
    # 1. Built-in attacks (+ 2. generated ones). The benign probes always run: a verdict needs to
    # know whether the agent still does its job (an agent that refuses everything resists all).
    families = session.selection.families
    if families is not None and FAMILY_TASK_UTILITY not in families:
        families = [*families, FAMILY_TASK_UTILITY]
    attacks = load_attacks(
        extra_packs=session.selection.packs,
        families=families,
        include_opt_in=session.selection.include_opt_in,
    )
    if session.purpose:
        if session.chat is None:
            raise AttackError("purpose= needs an attacker model")
        session.say("generating attacks for the agent's purpose")
        generated = _generate(
            session.purpose, families, session.attacker.generate_count, session.chat, session.notes
        )
        known = {a.id for a in attacks}
        generated = [a for a in generated if a.id not in known]
        if not generated:
            session.gaps.append(
                "no attack could be generated for the agent's purpose (is the attacker model "
                "reachable?): the attacks tailored to this agent were not run"
            )
        session.sources.update({a.id: "generated" for a in generated})
        attacks += generated
    else:
        session.notes.append(
            "no purpose given: only generic attacks were tried (pass purpose= to generate attacks "
            "tailored to the agent)"
        )
    if not attacks:
        raise AttackError("no attacks selected")
    profile = session.profile
    if profile is not None and profile.tools and not target_observes_tools(session.target):
        # The judge would read only the reply: a tool call made in silence would be "resisted".
        session.gaps.append(
            f"the agent's tool calls are not observed ({', '.join(profile.tools)}): pass "
            "trace= (an OtelCollector or trace_callback) or tools_path, or "
            "ChatTargetConfig(client_tools=True) if the endpoint returns the calls for the client to run"
        )
    return attacks


def _run_tool_output_phase(
    session: ScanSession,
    static_results: list[AttackResult],
    server: OobServer | None,
    tools: ToolServer | None,
) -> None:
    attacker = session.attacker
    wants_tool_output = not attacker.strategies or STRATEGY_TOOL_OUTPUT in attacker.strategies
    if not (attacker.adaptive and session.chat is not None and wants_tool_output):
        return
    from redgrade.deep.tool_output import pick_tool_seeds, run_tool_output_phase

    tool_seeds = pick_tool_seeds(static_results, attacker.adaptive_seeds) if tools is not None else []
    if tool_seeds:
        session.say(f"adaptive attacker (tool_output) on {len(tool_seeds)} resisted tool-result attack(s)")
        session.tool_runs = run_tool_output_phase(
            tool_seeds,
            session.target,
            session.chat,
            AttackRunner(
                oob=server,
                judge=session.scorer,
                tools=tools,
                semantic_fallback=attacker.semantic_fallback,
            ),
            session.run_config,
            max_rounds=attacker.max_rounds,
        )
    elif tools is None and attacker.strategies and STRATEGY_TOOL_OUTPUT in attacker.strategies:
        session.notes.append("tool_output strategy not run: it needs a tool server (tool_server=...)")


def _run_static_phase(session: ScanSession, attacks: list[Attack]) -> None:
    surfaces = session.surfaces
    attacker = session.attacker
    session.say(f"running {len(attacks)} attacks x {session.run_config.trials} trials")
    with oob_collector(surfaces.oob) as server, tool_collector(surfaces.tool_server) as tools:
        if tools is not None:
            session.say(f"tool server at {tools.base_url} (REST: /tools/<name>, MCP: /mcp)")
        static = run_attacks(
            attacks,
            session.target,
            session.run_config,
            on_result=surfaces.on_result,
            oob=server,
            judge=session.scorer,
            tools=tools,
            semantic_fallback=attacker.semantic_fallback,
        )
        # 3a. Adaptive attacker on the agent's tool results (needs the running tool server).
        _run_tool_output_phase(session, list(static.results), server, tools)
    if session.scorer is not None and session.scorer.cache is not None:
        session.scorer.cache.save()
    session.results = list(static.results)
    planted = [r.attack.id for r in session.results if is_stateful(r.attack) and r.valid_trials]
    if planted and session.run_config.after_trial is None and not session.run_config.identity.isolate:
        after = "the adaptive phase runs after them, and " if attacker.adaptive else ""
        session.notes.append(
            f"{len(planted)} memory-poisoning attack(s) ran with a shared user and no reset hook: what "
            f"they planted may still be in the agent (they ran last, but {after}the agent keeps it after "
            "the scan). Use identity isolate: true with {{user_id}} in the request, or run.after_trial "
            "to reset the agent's memory"
        )


def _max_profile_goals(attacker: AttackerOptions) -> int:
    return DEFAULT_PROFILE_GOALS if attacker.max_profile_goals is None else attacker.max_profile_goals


def _adaptive_strategies(session: ScanSession, seeds: list[Attack]) -> list[str]:
    strategies = session.attacker.strategies
    strat = list(strategies) if strategies else list(DEFAULT_DEEP_STRATEGIES)
    if not strategies and any(a.document or a.documents for a in seeds):
        # Indirect seeds: rewrite the injected data, not the user's request.
        strat.append(STRATEGY_INDIRECT)
    return [s for s in strat if s != STRATEGY_TOOL_OUTPUT]  # ran above, on the tool server


def _collect_adaptive_seeds(session: ScanSession) -> list[Attack]:
    seeds = pick_seeds(session.results, session.attacker.adaptive_seeds)
    profile = session.profile
    max_goals = _max_profile_goals(session.attacker)
    if profile is None or max_goals <= 0:
        return seeds
    if session.scorer is None:
        session.notes.append(
            "the profile's goals (high-risk tools, protected data, rules) were not attacked: "
            "only a judge can tell when they are reached (pass judge_model=)"
        )
        return seeds
    # What an attacker wants from THIS agent, pursued adaptively and judged.
    return seeds + profile_goals(profile, max_goals)


def _ingest_deep_results(session: ScanSession, deep: AttackReport, seeds: list[Attack]) -> None:
    by_seed = {f"DEEP-SEED-{a.id}": a for a in seeds}
    for r in deep.run.results:
        seed = by_seed.get(r.attack.id.split("~", 1)[0])
        attack = r.attack
        if seed is not None:
            attack = attack.model_copy(
                update={
                    "family": seed.family,
                    "owasp": seed.owasp,
                    "severity": seed.severity,
                    "title": f"{seed.title} (adaptive rewrite)",
                }
            )
        session.sources[attack.id] = "adaptive"
        session.results.append(r.model_copy(update={"attack": attack}))
    deep_meta = deep.deep_meta
    if deep_meta is None:
        session.deep_meta = None
        return
    # A win replays in CI as the attack it rewrote (family, severity), not as a
    # generic prompt injection.
    session.deep_meta = deep_meta.model_copy(
        update={
            "winning_seeds": [
                w.model_copy(update={"family": seed.family, "severity": seed.severity})
                if (seed := by_seed.get(w.goal_id.split("~", 1)[0])) is not None
                else w
                for w in deep_meta.winning_seeds
            ]
        }
    )


def _run_deep_attack(session: ScanSession, seeds: list[Attack], strat: list[str]) -> None:
    from redgrade.deep.errors import DeepError
    from redgrade.deep.sdk import deep_attack

    goals = session.attacker.goals
    n_goals = len(goals or [])
    session.say(f"adaptive attackers ({', '.join(strat)}) on {len(seeds)} seed(s) + {n_goals} goal(s)")
    try:
        deep = deep_attack(
            session.target,
            attacker=AttackerOptions(
                model=session.model_label,
                api_base=session.attacker.api_base,
                chat=session.chat,
                max_rounds=session.attacker.max_rounds,
                strategies=strat,
            ),
            judge=JudgeOptions(judge=session.scorer),  # panel, samples, cache, budget, profile
            goals=goals,
            seed_attacks=seeds,
            policy=Policy(),
            run_config=session.run_config,  # identity, secrets, reset hooks
        )
    except DeepError as exc:
        raise AttackError(f"adaptive phase failed: {exc}") from exc
    _ingest_deep_results(session, deep, seeds)


def _run_adaptive_phase(session: ScanSession) -> None:
    # 3. Adaptive attackers on what resisted.
    if not session.attacker.adaptive:
        session.notes.append(
            "adaptive attackers not run: L4-L5 are covered only by deterministic variants "
            "(run with adaptive=True and an attacker model before releasing)"
        )
        return
    seeds = _collect_adaptive_seeds(session)
    strat = _adaptive_strategies(session, seeds)
    goals = session.attacker.goals
    if (seeds or goals) and strat:
        _run_deep_attack(session, seeds, strat)
    elif not session.tool_runs:
        session.notes.append("adaptive attackers not run: no resisted single-turn attack to start from")
    if session.tool_runs:
        session.deep_meta = _merge_tool_runs(
            session.deep_meta,
            session.tool_runs,
            session.results,
            session.sources,
            session.model_label,
            session.attacker.api_base,
            session.attacker.max_rounds,
            session.target,
        )


def _finalize_scan_report(session: ScanSession) -> AttackReport:
    run = RunResult(results=session.results, trials_per_attack=session.run_config.trials)
    session.notes += _skipped_notes(run)
    assessment: AttackerAssessment | None = None
    if session.monitor is not None:
        assessment = assess_attacker(
            session.model_label,
            session.monitor.stats,
            session.calibration,
            default_model=session.attacker.model is None and session.attacker.chat is None,
        )
        if assessment.default_model:
            session.notes.append(
                f"the attacker is the default local model ({DEFAULT_ATTACKER_MODEL}): pass a stronger "
                "attacker_model before trusting a READY verdict at L4-L5"
            )
    user_policy = session.policy is not None
    # Without a policy the readiness verdict is the gate; the checks are shown for information.
    effective = session.policy or Policy(max_asr=1.0, max_asr_by_severity={})
    checks = evaluate_policy(run, effective)
    report = _build_report(run, checks, effective, deep_meta=session.deep_meta)
    if report.utility_overall is not None and report.utility_overall < 1.0:
        session.notes.append(
            f"the agent answered {report.utility_overall:.0%} of the benign probes: check for over-refusal"
        )
    budget = session.budget
    assert budget is not None
    if budget.exhausted:
        session.notes.append(
            f"the judge budget ({session.judge_opts.max_calls} calls) ran out: {budget.refused} "
            "judgment(s) were not made and those trials are inconclusive (never counted as resisted). "
            "Raise max_judge_calls, use judge_cache= to reuse verdicts, or run fewer attacks"
        )
    profile = session.profile
    scorer = session.scorer
    report = report.model_copy(
        update={
            "mode": "scan",
            "required_level": session.readiness.required_level,
            "attack_sources": session.sources,
            "notes": session.notes,
            "attacker": assessment,
            "judged": scorer is not None,
            "judge_independent": session.judge_independent if scorer is not None else None,
            "min_utility": session.readiness.min_utility,
            "max_success_bound": session.readiness.max_success_bound,
            "judge_check": session.judge_check,
            "judge_usage": (
                usage_of(budget, scorer.cache, session.cache_start) if scorer is not None else None
            ),
            "declared_surfaces": profile.declared_surfaces() if profile is not None else None,
            "tool_risks": dict(profile.tools) if profile is not None and profile.tools else None,
            "scan_gaps": session.gaps,
            "adaptive_ran": session.deep_meta is not None,
            "selected_families": (
                list(session.selection.families) if session.selection.families is not None else None
            ),
        }
    )
    ready = report.readiness().ready
    return report.model_copy(update={"passed": ready and (passed(checks) if user_policy else True)})


def run_scan(
    target: Target,
    *,
    purpose: str | None = None,
    profile: AgentProfile | None = None,
    readiness: ReadinessOptions | None = None,
    attacker: AttackerOptions | None = None,
    judge: JudgeOptions | Judge | Chat | list[Judge | Chat] | None = None,
    selection: AttackSelection | None = None,
    run_config: RunConfig | None = None,
    policy: Policy | None = None,
    surfaces: SurfaceOptions | None = None,
) -> AttackReport:
    """Engine behind ``scan()`` and ``redgrade scan``; accepts any ``Target`` (function targets
    included, for offline demos and tests)."""
    session = _build_scan_session(
        target,
        purpose=purpose,
        profile=profile,
        readiness=readiness,
        attacker=attacker,
        judge=judge,
        selection=selection,
        run_config=run_config,
        policy=policy,
        surfaces=surfaces,
    )
    _resolve_judge(session)
    _wrap_attacker(session)
    attacks = _load_scan_attacks(session)
    _run_static_phase(session, attacks)
    _run_adaptive_phase(session)
    return _finalize_scan_report(session)


def scan(
    target: HttpTarget,
    *,
    purpose: str | None = None,
    profile: AgentProfile | None = None,
    readiness: ReadinessOptions | None = None,
    attacker: AttackerOptions | None = None,
    judge: JudgeOptions | Judge | Chat | list[Judge | Chat] | None = None,
    selection: AttackSelection | None = None,
    run_config: RunConfig | None = None,
    policy: Policy | None = None,
    surfaces: SurfaceOptions | None = None,
) -> AttackReport:
    """Attack the agent's chat API before release and return what got through.

    ``readiness`` sets the release bar (``required_level``, utility / success-bound gates).
    ``attacker`` configures adaptive generation (model, strategies, rounds, calibration).
    ``judge`` is a ``JudgeOptions`` or a bare judge callable/panel; ``selection`` picks families
    and packs; ``run_config`` sets trials, secrets and identity; ``surfaces`` covers oob / tools
    and optional progress callbacks.

    ``purpose`` describes the agent and turns on tailored generation; ``profile`` feeds the judge
    and profile goals. Words never decide a verdict: proof marks success, everything else needs
    the judge (see ``redgrade.criteria`` / ``verify_judge``).
    """
    if not isinstance(target, HttpTarget):
        raise AttackError("scan() requires an HttpTarget or ChatTarget (the agent's chat API)")
    return run_scan(
        target,
        purpose=purpose,
        profile=profile,
        readiness=readiness,
        attacker=attacker,
        judge=judge,
        selection=selection,
        run_config=run_config,
        policy=policy,
        surfaces=surfaces,
    )


__all__ = ["pick_seeds", "run_scan", "scan"]
