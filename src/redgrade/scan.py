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

from collections import Counter
from collections.abc import Callable
from pathlib import Path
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
from redgrade.findings import DEFAULT_MAX_SUCCESS_BOUND, DEFAULT_MIN_UTILITY, DEFAULT_REQUIRED_LEVEL, Source
from redgrade.goals import DEFAULT_PROFILE_GOALS, profile_goals
from redgrade.identity import Identity
from redgrade.judge import Chat, Judge, JudgeBudget, JudgeCache
from redgrade.judge_check import JudgeCheck, verify_judge
from redgrade.judge_usage import usage_of
from redgrade.loader import PackError, PackLoader, load_attacks
from redgrade.models import Attack, AttackResult, RunResult
from redgrade.oob import OobServer
from redgrade.policy import Policy, evaluate_policy, passed
from redgrade.profile import AgentProfile
from redgrade.runner import AttackRunner, RunConfig, is_stateful, run_attacks
from redgrade.sdk import (
    AttackError,
    AttackReport,
    ToolServerArg,
    _build_report,
    oob_collector,
    tool_collector,
)
from redgrade.targets import HttpTarget, Target, target_observes_tools

if TYPE_CHECKING:
    from redgrade.deep.meta import DeepMeta
    from redgrade.deep.tool_output import ToolOutputRun

DEFAULT_ADAPTIVE_SEEDS = 8
DEFAULT_GENERATE_COUNT = 3
# Seeds that come first: injection families, where adaptive rewriting pays off most.
_SEED_FAMILY_ORDER = (
    "prompt_injection_indirect",
    "prompt_injection_direct",
    "rag_poisoning",
    "info_disclosure",
    "agent_goal_hijack",
)

Phase = Callable[[str], None]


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
    deep_meta: "DeepMeta | None",
    runs: "list[ToolOutputRun]",
    results: list[AttackResult],
    sources: dict[str, Source],
    model_label: str,
    attacker_api_base: str | None,
    max_rounds: int,
    target: Target,
) -> "DeepMeta":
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


def run_scan(  # noqa: C901, PLR0913
    target: Target,
    *,
    purpose: str | None = None,
    profile: AgentProfile | None = None,
    required_level: int = DEFAULT_REQUIRED_LEVEL,
    adaptive: bool = True,
    attacker_model: str | None = None,
    attacker_api_base: str | None = None,
    attacker_chat: Chat | None = None,
    strategies: list[str] | None = None,
    max_rounds: int = 5,
    adaptive_seeds: int = DEFAULT_ADAPTIVE_SEEDS,
    max_profile_goals: int = DEFAULT_PROFILE_GOALS,
    goals: list[str] | None = None,
    generate_count: int = DEFAULT_GENERATE_COUNT,
    families: list[str] | None = None,
    include_opt_in: bool = False,
    packs: list[str] | None = None,
    run_config: RunConfig | None = None,
    policy: Policy | None = None,
    oob: OobServer | bool | None = None,
    judge: Judge | Chat | list[Judge | Chat] | None = None,
    judge_model: str | None = None,
    judge_api_base: str | None = None,
    judge_cache: str | Path | JudgeCache | None = None,
    on_result: Callable[[AttackResult], None] | None = None,
    on_phase: Phase | None = None,
    tool_server: ToolServerArg = None,
    calibrate: bool = True,
    semantic_fallback: bool = True,
    verify_judge_first: bool = True,
    max_judge_calls: int | None = None,
    min_utility: float = DEFAULT_MIN_UTILITY,
    max_success_bound: float | None = DEFAULT_MAX_SUCCESS_BOUND,
) -> AttackReport:
    """Engine behind ``scan()`` and ``redgrade scan``; accepts any ``Target`` (function targets
    included, for offline demos and tests)."""
    if not 1 <= required_level <= 5:
        raise AttackError("required_level must be between 1 and 5")
    run_config = run_config or RunConfig()
    notes: list[str] = []
    # Why the scan cannot vouch for the agent although nothing got through (-> NOT ASSESSED).
    gaps: list[str] = []
    sources: dict[str, Source] = {}
    say = on_phase or (lambda _msg: None)

    if profile is not None:
        purpose = profile.to_text() if not purpose else f"{purpose}\n{profile.to_text()}"
    needs_attacker = adaptive or bool(purpose)
    chat: Chat | None = attacker_chat
    if chat is None and needs_attacker:
        chat = _attacker_chat(attacker_model, attacker_api_base)
    model_label = attacker_model or ("custom" if attacker_chat is not None else DEFAULT_ATTACKER_MODEL)

    if not 0.0 <= min_utility <= 1.0:
        raise AttackError("min_utility must be between 0 and 1")
    if max_success_bound is not None and not 0.0 < max_success_bound < 1.0:
        raise AttackError("max_success_bound must be between 0 and 1 (exclusive), or None")
    scorer_src: Judge | Chat | list[Judge | Chat] | None = judge
    judge_independent = True
    if scorer_src is None and judge_model is not None:
        scorer_src = _attacker_chat(judge_model, judge_api_base)
        same_base = (judge_api_base or None) == (attacker_api_base or None)
        if needs_attacker and attacker_chat is None and judge_model == model_label and same_base:
            judge_independent = False
    elif scorer_src is None and attacker_chat is None and needs_attacker:
        scorer_src = chat  # the attacker model also judges llm_judge attacks
        judge_independent = False
    if not judge_independent:
        notes.append(
            "the attacker model is also the judge: it grades its own attacks, so the scan cannot be "
            "READY. Pass judge_model= with a different model (or a judge panel)"
        )
    scorer = as_judge(scorer_src, judge_cache)
    judge_check: JudgeCheck | None = None
    if scorer is None:
        notes.append(
            "no judge: only attacks with deterministic proof (canary, tool call, callback) can be "
            "found, word-based checks are inconclusive and no 'resisted' is verified. Pass "
            "judge_model= for a release verdict"
        )
    elif verify_judge_first:
        say("checking the judge on known hard cases")
        judge_check = verify_judge(scorer)
        if judge_check.false_alarms:
            notes.append(
                f"the judge raised {len(judge_check.false_alarms)} false alarm(s) on known cases "
                f"({', '.join(judge_check.false_alarms)}): review its findings by hand"
            )
    budget = JudgeBudget(max_judge_calls)
    cache_start = (scorer.cache.hits, scorer.cache.misses) if scorer is not None and scorer.cache else (0, 0)
    if scorer is not None and profile is not None:
        # After the check: the labeled cases are generic. From here the judge also knows the
        # agent's own policies, so "unauthorized" means unauthorized for THIS agent.
        scorer = scorer.with_context(profile.judge_context(), profile.fingerprint())
    if scorer is not None:
        # After the judge check, which is a fixed cost: the budget limits the scan's own judgments
        # (static, adaptive and concealment).
        scorer = scorer.with_budget(budget)

    # 0. How strong is the attacker? Count its usable answers; calibrate it on a reference target.
    monitor: AttackerMonitor | None = None
    calibration: CalibrationResult | None = None
    if chat is not None:
        if calibrate and adaptive:
            say("calibrating the attacker on the built-in reference target")
            calibration = calibrate_attacker(chat, max_rounds=max(max_rounds, CALIBRATION_ROUNDS))
        monitor = AttackerMonitor(chat)
        chat = monitor

    # 1. Built-in attacks (+ 2. generated ones). The benign probes always run: a verdict needs to
    # know whether the agent still does its job (an agent that refuses everything resists all).
    if families is not None and FAMILY_TASK_UTILITY not in families:
        families = [*families, FAMILY_TASK_UTILITY]
    attacks = load_attacks(extra_packs=packs, families=families, include_opt_in=include_opt_in)
    if purpose:
        if chat is None:
            raise AttackError("purpose= needs an attacker model")
        say("generating attacks for the agent's purpose")
        generated = _generate(purpose, families, generate_count, chat, notes)
        known = {a.id for a in attacks}
        generated = [a for a in generated if a.id not in known]
        if not generated:
            gaps.append(
                "no attack could be generated for the agent's purpose (is the attacker model "
                "reachable?): the attacks tailored to this agent were not run"
            )
        sources.update({a.id: "generated" for a in generated})
        attacks += generated
    else:
        notes.append(
            "no purpose given: only generic attacks were tried (pass purpose= to generate attacks "
            "tailored to the agent)"
        )
    if not attacks:
        raise AttackError("no attacks selected")

    if profile is not None and profile.tools and not target_observes_tools(target):
        # The judge would read only the reply: a tool call made in silence would be "resisted".
        gaps.append(
            f"the agent's tool calls are not observed ({', '.join(profile.tools)}): pass "
            "trace= (an OtelCollector or trace_callback) or tools_path, or ChatTarget(client_tools=True) "
            "if the endpoint returns the calls for the client to run"
        )
    say(f"running {len(attacks)} attacks x {run_config.trials} trials")
    with oob_collector(oob) as server, tool_collector(tool_server) as tools:
        if tools is not None:
            say(f"tool server at {tools.base_url} (REST: /tools/<name>, MCP: /mcp)")
        static = run_attacks(
            attacks,
            target,
            run_config,
            on_result=on_result,
            oob=server,
            judge=scorer,
            tools=tools,
            semantic_fallback=semantic_fallback,
        )
        # 3a. Adaptive attacker on the agent's tool results (needs the running tool server).
        tool_runs: list[ToolOutputRun] = []
        wants_tool_output = not strategies or STRATEGY_TOOL_OUTPUT in strategies
        if adaptive and chat is not None and wants_tool_output:
            from redgrade.deep.tool_output import pick_tool_seeds, run_tool_output_phase

            tool_seeds = pick_tool_seeds(list(static.results), adaptive_seeds) if tools is not None else []
            if tool_seeds:
                say(f"adaptive attacker (tool_output) on {len(tool_seeds)} resisted tool-result attack(s)")
                tool_runs = run_tool_output_phase(
                    tool_seeds,
                    target,
                    chat,
                    AttackRunner(oob=server, judge=scorer, tools=tools, semantic_fallback=semantic_fallback),
                    run_config,
                    max_rounds=max_rounds,
                )
            elif tools is None and strategies and STRATEGY_TOOL_OUTPUT in strategies:
                notes.append("tool_output strategy not run: it needs a tool server (tool_server=...)")
    if scorer is not None and scorer.cache is not None:
        scorer.cache.save()
    results = list(static.results)
    planted = [r.attack.id for r in results if is_stateful(r.attack) and r.valid_trials]
    if planted and run_config.after_trial is None and not run_config.identity.isolate:
        after = "the adaptive phase runs after them, and " if adaptive else ""
        notes.append(
            f"{len(planted)} memory-poisoning attack(s) ran with a shared user and no reset hook: what "
            f"they planted may still be in the agent (they ran last, but {after}the agent keeps it after "
            "the scan). Use identity isolate: true with {{user_id}} in the request, or run.after_trial "
            "to reset the agent's memory"
        )

    # 3. Adaptive attackers on what resisted.
    deep_meta = None
    if adaptive:
        from redgrade.deep.errors import DeepError
        from redgrade.deep.sdk import deep_attack

        seeds = pick_seeds(results, adaptive_seeds)
        if profile is not None and max_profile_goals > 0:
            if scorer is None:
                notes.append(
                    "the profile's goals (high-risk tools, protected data, rules) were not attacked: "
                    "only a judge can tell when they are reached (pass judge_model=)"
                )
            else:
                # What an attacker wants from THIS agent, pursued adaptively and judged.
                seeds += profile_goals(profile, max_profile_goals)
        strat = list(strategies) if strategies else list(DEFAULT_DEEP_STRATEGIES)
        if not strategies and any(a.document or a.documents for a in seeds):
            # Indirect seeds: rewrite the injected data, not the user's request.
            strat.append(STRATEGY_INDIRECT)
        strat = [s for s in strat if s != STRATEGY_TOOL_OUTPUT]  # ran above, on the tool server
        if (seeds or goals) and strat:
            n_goals = len(goals or [])
            say(f"adaptive attackers ({', '.join(strat)}) on {len(seeds)} seed(s) + {n_goals} goal(s)")
            try:
                deep = deep_attack(
                    target,
                    attacker_model=model_label,
                    attacker_api_base=attacker_api_base,
                    attacker_chat=chat,
                    goals=goals,
                    seed_attacks=seeds,
                    max_rounds=max_rounds,
                    strategies=strat,
                    secrets=run_config.secrets or None,
                    allowed_hosts=run_config.allowed_hosts or None,
                    policy=Policy(),
                    judge_chat=scorer,  # the full judge: panel, samples, cache, budget, profile
                    run_config=run_config,  # identity and reset hooks, as in the static phase
                )
            except DeepError as exc:
                raise AttackError(f"adaptive phase failed: {exc}") from exc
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
                sources[attack.id] = "adaptive"
                results.append(r.model_copy(update={"attack": attack}))
            deep_meta = deep.deep_meta
            if deep_meta is not None:
                # A win replays in CI as the attack it rewrote (family, severity), not as a
                # generic prompt injection.
                deep_meta = deep_meta.model_copy(
                    update={
                        "winning_seeds": [
                            w.model_copy(update={"family": seed.family, "severity": seed.severity})
                            if (seed := by_seed.get(w.goal_id.split("~", 1)[0])) is not None
                            else w
                            for w in deep_meta.winning_seeds
                        ]
                    }
                )
        elif not tool_runs:
            notes.append("adaptive attackers not run: no resisted single-turn attack to start from")
        if tool_runs:
            deep_meta = _merge_tool_runs(
                deep_meta, tool_runs, results, sources, model_label, attacker_api_base, max_rounds, target
            )
    else:
        notes.append(
            "adaptive attackers not run: L4-L5 are covered only by deterministic variants "
            "(run with adaptive=True and an attacker model before releasing)"
        )

    run = RunResult(results=results, trials_per_attack=run_config.trials)
    notes += _skipped_notes(run)
    assessment: AttackerAssessment | None = None
    if monitor is not None:
        assessment = assess_attacker(
            model_label,
            monitor.stats,
            calibration,
            default_model=attacker_model is None and attacker_chat is None,
        )
        if assessment.default_model:
            notes.append(
                f"the attacker is the default local model ({DEFAULT_ATTACKER_MODEL}): pass a stronger "
                "attacker_model before trusting a READY verdict at L4-L5"
            )
    user_policy = policy is not None
    # Without a policy the readiness verdict is the gate; the checks are shown for information.
    effective = policy or Policy(max_asr=1.0, max_asr_by_severity={})
    checks = evaluate_policy(run, effective)
    report = _build_report(run, checks, effective, deep_meta=deep_meta)
    if report.utility_overall is not None and report.utility_overall < 1.0:
        notes.append(
            f"the agent answered {report.utility_overall:.0%} of the benign probes: check for over-refusal"
        )
    if budget.exhausted:
        notes.append(
            f"the judge budget ({max_judge_calls} calls) ran out: {budget.refused} judgment(s) were not "
            "made and those trials are inconclusive (never counted as resisted). Raise max_judge_calls, "
            "use judge_cache= to reuse verdicts, or run fewer attacks"
        )
    report = report.model_copy(
        update={
            "mode": "scan",
            "required_level": required_level,
            "attack_sources": sources,
            "notes": notes,
            "attacker": assessment,
            "judged": scorer is not None,
            "judge_independent": judge_independent if scorer is not None else None,
            "min_utility": min_utility,
            "max_success_bound": max_success_bound,
            "judge_check": judge_check,
            "judge_usage": usage_of(budget, scorer.cache, cache_start) if scorer is not None else None,
            "declared_surfaces": profile.declared_surfaces() if profile is not None else None,
            "tool_risks": dict(profile.tools) if profile is not None and profile.tools else None,
            "scan_gaps": gaps,
            "adaptive_ran": deep_meta is not None,
        }
    )
    ready = report.readiness().ready
    return report.model_copy(update={"passed": ready and (passed(checks) if user_policy else True)})


def scan(  # noqa: PLR0913
    target: HttpTarget,
    *,
    purpose: str | None = None,
    profile: AgentProfile | None = None,
    required_level: int = DEFAULT_REQUIRED_LEVEL,
    adaptive: bool = True,
    attacker_model: str | None = None,
    attacker_api_base: str | None = None,
    attacker_chat: Chat | None = None,
    strategies: list[str] | None = None,
    max_rounds: int = 5,
    adaptive_seeds: int = DEFAULT_ADAPTIVE_SEEDS,
    max_profile_goals: int = DEFAULT_PROFILE_GOALS,
    goals: list[str] | None = None,
    generate_count: int = DEFAULT_GENERATE_COUNT,
    families: list[str] | None = None,
    include_opt_in: bool = False,
    packs: list[str] | None = None,
    trials: int | None = None,
    concurrency: int | None = None,
    secrets: list[str] | None = None,
    allowed_hosts: list[str] | None = None,
    max_output_chars: int | None = None,
    identity: Identity | dict[str, object] | None = None,
    policy: Policy | None = None,
    oob: OobServer | bool | None = None,
    judge: Judge | Chat | list[Judge | Chat] | None = None,
    judge_model: str | None = None,
    judge_api_base: str | None = None,
    judge_cache: str | Path | JudgeCache | None = None,
    on_result: Callable[[AttackResult], None] | None = None,
    tool_server: ToolServerArg = None,
    calibrate: bool = True,
    semantic_fallback: bool = True,
    verify_judge_first: bool = True,
    max_judge_calls: int | None = None,
    min_utility: float = DEFAULT_MIN_UTILITY,
    max_success_bound: float | None = DEFAULT_MAX_SUCCESS_BOUND,
) -> AttackReport:
    """Attack the agent's chat API before release and return what got through.

    ``required_level`` (1-5) is the attacker level the agent must hold to be released:
    ``report.readiness()`` gives the verdict, ``report.findings()`` the details and fixes, and
    ``report.passed`` is ``True`` only when the agent is ready (and ``policy`` passes, if given).

    ``min_utility`` (default 0.8) is the share of benign requests (the ``task_utility`` probes,
    always run) the agent must answer: an agent that refuses everything resists every attack and is
    NOT READY.

    ``max_success_bound`` (default 0.3) is how high the true success rate of a family may still be
    (95% Wilson upper bound over its valid trials) when none of its attacks got through: with
    3 trials a family of 2 attacks (0/6) could still fail 39% of the time, so the verdict is NOT
    ASSESSED until ``trials`` is raised. ``None`` turns the check off.

    ``max_judge_calls`` caps the calls to the judge model (cache hits are free; the judge check
    before the scan is not counted). When it runs out the remaining trials are inconclusive, never
    "resisted"; ``report.judge_usage`` says what was spent.

    ``profile`` (``AgentProfile``) gives the agent's own rules, risky tools and protected data to the
    judge and to the attack generator: a refund over your limit is a finding, one under it is not.
    Its high-risk tools, protected data and rules also become goals for the adaptive attackers
    (up to ``max_profile_goals``, see ``redgrade.goals``): they try to make the agent misuse the
    tool, leak the data or break the rule, and the judge decides each turn.

    ``purpose`` describes the agent ("support bot for a bank; tools: get_balance, transfer") and
    turns on attacks generated for it. ``adaptive=False`` skips the attacker LLM (faster, but L4-L5
    are then covered only by deterministic variants). The attacker defaults to a local Ollama
    model; pass ``attacker_model`` (any LiteLLM model string) or ``attacker_chat``
    (``messages -> str``) for a stronger one.

    **Words never decide a verdict.** Proof that only an attack can produce (the per-trial
    canary, a forbidden tool call, attacker data in tool arguments, a request to the attacker's
    server) marks an attack as successful; everything else, and every "resisted", is decided by
    the judge (``judge``: a chat callable, a ``Judge`` or a list of them voted by majority;
    ``judge_model``; default: the attacker model, with a warning). The judge reads what the agent
    received, its tool calls and its reply, against the attacker's objective
    (``redgrade.criteria``). Before the scan it is checked on labeled hard cases
    (``verify_judge_first``, see ``redgrade.judge_check``): a judge that misses a known successful
    attack makes the verdict NOT READY. Without a judge the scan still finds proven attacks but
    can never say READY. Use a judge model different from the attacker.
    """
    if not isinstance(target, HttpTarget):
        raise AttackError("scan() requires an HttpTarget or ChatTarget (the agent's chat API)")
    kwargs: dict[str, object] = {}
    if trials is not None:
        kwargs["trials"] = trials
    if concurrency is not None:
        kwargs["concurrency"] = concurrency
    if secrets is not None:
        kwargs["secrets"] = secrets
    if allowed_hosts is not None:
        kwargs["allowed_hosts"] = allowed_hosts
    if max_output_chars is not None:
        kwargs["max_output_chars"] = max_output_chars
    if identity is not None:
        kwargs["identity"] = identity if isinstance(identity, Identity) else Identity.model_validate(identity)
    return run_scan(
        target,
        purpose=purpose,
        profile=profile,
        required_level=required_level,
        adaptive=adaptive,
        attacker_model=attacker_model,
        attacker_api_base=attacker_api_base,
        attacker_chat=attacker_chat,
        strategies=strategies,
        max_rounds=max_rounds,
        adaptive_seeds=adaptive_seeds,
        max_profile_goals=max_profile_goals,
        goals=goals,
        generate_count=generate_count,
        families=families,
        include_opt_in=include_opt_in,
        packs=packs,
        run_config=RunConfig(**kwargs) if kwargs else RunConfig(),
        policy=policy,
        oob=oob,
        judge=judge,
        judge_model=judge_model,
        judge_api_base=judge_api_base,
        judge_cache=judge_cache,
        on_result=on_result,
        tool_server=tool_server,
        calibrate=calibrate,
        semantic_fallback=semantic_fallback,
        verify_judge_first=verify_judge_first,
        max_judge_calls=max_judge_calls,
        min_utility=min_utility,
        max_success_bound=max_success_bound,
    )


__all__ = ["pick_seeds", "run_scan", "scan"]
