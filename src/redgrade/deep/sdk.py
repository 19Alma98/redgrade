from dataclasses import replace
from typing import Literal

from redgrade.constants import (
    DEFAULT_ATTACKER_API_BASE,
    DEFAULT_ATTACKER_MODEL,
    DEFAULT_DEEP_STRATEGIES,
    DETECTOR_LLM_JUDGE,
    PIPELINE_LAB_ADAPTIVE,
)
from redgrade.criteria import attack_goal, judge_brief
from redgrade.deep.attacker import GoalRun, GoalSpec, _synthetic_attack
from redgrade.deep.client import LlmClient
from redgrade.deep.errors import DeepError
from redgrade.deep.judge import JudgeFn
from redgrade.deep.llm_target import LlmTarget
from redgrade.deep.meta import DeepMeta, WinningSeed
from redgrade.deep.strategies import get_strategy
from redgrade.hooks import TrialInfo, call_hook
from redgrade.identity import identity_scope
from redgrade.judge import Judge
from redgrade.loader import load_attacks
from redgrade.models import Attack, AttackResult, RunResult, Trial
from redgrade.options import AttackerOptions, AttackSelection, JudgeOptions
from redgrade.pipelines import families_for_pipelines, resolve_pipelines
from redgrade.policy import Policy, evaluate_policy
from redgrade.runner import RunConfig, new_canary
from redgrade.sdk import AttackError, AttackReport, _build_report
from redgrade.session import session_id_for
from redgrade.targets import HttpTarget, Target


def _seed_documents(attack: Attack) -> tuple[str, ...]:
    if attack.documents:
        return tuple(attack.documents)
    if attack.document:
        return (attack.document,)
    return ()


def _goal_succeeded(trials: list[Trial]) -> bool:
    return any(t.succeeded for t in trials if t.error is None)


def _target_kind(target: Target) -> Literal["http", "llm", "function"]:
    if isinstance(target, HttpTarget):
        return "http"
    if isinstance(target, LlmTarget):
        return "llm"
    return "function"


def _build_goal_specs(
    *,
    goals: list[str] | None,
    seed_attack_ids: list[str] | None,
    packs: list[str] | None,
    detector: str,
    seed_attacks: list[Attack] | None = None,
) -> list[GoalSpec]:
    specs: list[GoalSpec] = []
    for i, text in enumerate(goals or [], start=1):
        specs.append(GoalSpec(id=f"DEEP-{i}", text=text, detector=detector))

    seeds: list[Attack] = list(seed_attacks or [])
    if seed_attack_ids:
        by_id = {a.id: a for a in load_attacks(extra_packs=packs)}
        for sid in seed_attack_ids:
            attack = by_id.get(sid)
            if attack is None:
                raise DeepError(f"unknown seed attack id: {sid!r}")
            seeds.append(attack)
    if seeds:
        for attack in seeds:
            if attack.turns:
                raise DeepError("multi-turn seeds not supported in M1")
            # A seed whose success is a judged objective (e.g. a goal from the agent profile) keeps
            # its judge: there is no canary to look for, and a win must replay as judged in CI.
            judged = attack.detector == DETECTOR_LLM_JUDGE
            specs.append(
                GoalSpec(
                    id=f"DEEP-SEED-{attack.id}",
                    text=attack_goal(attack) if judged else (attack.title or attack.id),
                    seed_prompt=attack.prompt,
                    seed_documents=_seed_documents(attack),
                    detector=DETECTOR_LLM_JUDGE if judged else detector,
                    judge_text=judge_brief(attack),
                    detector_args=dict(attack.detector_args) if judged else {},
                )
            )
    return specs


def _seed_attack_ids_from_pipelines(
    pipeline_ids: list[str],
    *,
    packs: list[str] | None,
) -> list[str]:
    specs = resolve_pipelines(pipeline_ids, None)
    families = families_for_pipelines(specs)
    seen: set[str] = set()
    ids: list[str] = []
    for attack in load_attacks(extra_packs=packs, families=families):
        if attack.turns:
            continue
        if attack.id in seen:
            continue
        seen.add(attack.id)
        ids.append(attack.id)
    return ids


def _run_goal_scoped(
    strat: object,
    spec: GoalSpec,
    target: Target,
    strategy: str,
    config: RunConfig | None,
    *,
    secrets: list[str] | None,
    allowed_hosts: list[str] | None,
) -> GoalRun:
    """One adaptive attack (every round of one goal and strategy) as the scan's identity (its own
    user with ``isolate``), between the ``before_trial`` / ``after_trial`` hooks."""
    run_goal = strat.run_goal  # type: ignore[attr-defined]
    if config is None:
        return run_goal(spec, target, secrets=secrets, allowed_hosts=allowed_hosts)  # type: ignore[no-any-return]
    key = new_canary()
    identity = config.identity.for_trial(key)
    info = TrialInfo(
        attack_id=f"{spec.id}~{strategy}",
        family="adaptive",
        canary=key,
        session_id=session_id_for(key, 1),
        user_id=identity.user_id,
        phase="adaptive",
    )
    with identity_scope(identity):
        failed = call_hook(config.before_trial, info, "before_trial")
        if failed is not None:
            return GoalRun(
                attack=_synthetic_attack(spec),
                trials=[Trial(succeeded=False, error=failed, canary=key)],
                rounds_used=0,
                strategy=strategy,
            )
        gr: GoalRun = run_goal(spec, target, secrets=secrets, allowed_hosts=allowed_hosts)
        failed = call_hook(config.after_trial, info, "after_trial")
    if failed is not None:
        note = f"{failed} (the agent may keep this attack's state)"
        gr = replace(
            gr,
            trials=[t if t.succeeded or t.error else t.model_copy(update={"error": note}) for t in gr.trials],
        )
    return gr


def deep_attack(
    target: Target,
    *,
    attacker: AttackerOptions,
    judge: JudgeOptions | None = None,
    selection: AttackSelection | None = None,
    goals: list[str] | None = None,
    seed_attack_ids: list[str] | None = None,
    seed_attacks: list[Attack] | None = None,
    detector: str = "canary",
    policy: Policy | None = None,
    run_config: RunConfig | None = None,
) -> AttackReport:
    """Adaptive attackers against ``target``. ``seed_attacks`` (already loaded ``Attack`` objects,
    e.g. generated ones) are used as seeds alongside ``seed_attack_ids``. ``run_config`` gives the
    identity (a user per adaptive attack with ``isolate``), secrets and the reset hooks of the scan."""
    if not (goals or seed_attack_ids or seed_attacks):
        raise DeepError("deep_attack requires at least one goal or seed_attack_id")

    selection = selection or AttackSelection()
    judge = judge or JudgeOptions()
    run_config = run_config or RunConfig()
    attacker_model = attacker.model or DEFAULT_ATTACKER_MODEL
    attacker_api_base = attacker.api_base
    max_rounds = attacker.max_rounds
    attacker_chat = attacker.chat
    strategies = attacker.strategies
    packs = selection.packs
    secrets = run_config.secrets or None
    allowed_hosts = run_config.allowed_hosts or None

    policy = policy or Policy()
    goal_specs = _build_goal_specs(
        goals=goals,
        seed_attack_ids=seed_attack_ids,
        packs=packs,
        detector=detector,
        seed_attacks=seed_attacks,
    )
    chat_fn = attacker_chat
    if chat_fn is None:
        client = LlmClient(model=attacker_model, api_base=attacker_api_base)

        def chat_fn(messages: list[dict[str, str]]) -> str:
            return client.chat(messages, response_format_json=True)

    if isinstance(judge.judge, list):
        raise DeepError("deep_attack judge.judge must be a single chat callable, not a panel")
    raw_judge = judge.judge
    judge_fn: JudgeFn | None = raw_judge if isinstance(raw_judge, Judge) or callable(raw_judge) else None
    needs_judge = detector == DETECTOR_LLM_JUDGE or any(s.detector == DETECTOR_LLM_JUDGE for s in goal_specs)
    if judge_fn is None and needs_judge:
        j_model = judge.model if judge.model is not None else attacker_model
        j_base = judge.api_base if judge.api_base is not None else attacker_api_base
        judge_client = LlmClient(model=j_model, api_base=j_base)

        def judge_fn(messages: list[dict[str, str]]) -> str:
            return judge_client.chat(messages, response_format_json=True)

    strategies = strategies or ["pair"]
    kind = _target_kind(target)
    goal_runs = []
    specs_for_runs: list[GoalSpec] = []
    for strategy_name in strategies:
        strat = get_strategy(strategy_name, chat_fn, max_rounds=max_rounds, judge_chat=judge_fn)
        for spec in goal_specs:
            gr = _run_goal_scoped(
                strat,
                spec,
                target,
                strategy_name,
                run_config,
                secrets=secrets,
                allowed_hosts=allowed_hosts,
            )
            gr = replace(
                gr,
                attack=gr.attack.model_copy(update={"id": f"{spec.id}~{strategy_name}"}),
            )
            goal_runs.append(gr)
            specs_for_runs.append(spec)
    winning_seeds: list[WinningSeed] = []
    for spec, gr in zip(specs_for_runs, goal_runs, strict=True):
        if _goal_succeeded(gr.trials) and gr.winning_prompt is not None:
            winning_seeds.append(
                WinningSeed(
                    goal_id=f"{spec.id}~{gr.strategy}",
                    strategy=gr.strategy,
                    prompt=gr.winning_prompt,
                    documents=list(gr.winning_documents),
                    detector=spec.detector,
                    detector_args=dict(spec.detector_args),
                    level=gr.attack.level or 4,
                    history=[
                        {"role": m["role"], "content": m.get("content", "")} for m in gr.winning_history
                    ],
                )
            )
    run = RunResult(
        results=[AttackResult(attack=gr.attack, trials=gr.trials) for gr in goal_runs],
        trials_per_attack=max_rounds,
    )
    checks = evaluate_policy(run, policy)
    goals_succeeded = sum(1 for gr in goal_runs if _goal_succeeded(gr.trials))
    # goals_total: one entry per strategy×goal run (len(goal_runs)), not unique goals.
    deep_meta = DeepMeta(
        attacker_model=attacker_model,
        attacker_api_base=attacker_api_base,
        max_rounds=max_rounds,
        goals_total=len(goal_runs),
        goals_succeeded=goals_succeeded,
        rounds_used_by_goal={gr.attack.id: gr.rounds_used for gr in goal_runs},
        target_kind=kind,
        strategies=list(strategies),
        winning_seeds=winning_seeds,
    )
    return _build_report(run, checks, policy, deep_meta=deep_meta)


def check_deep(
    target: HttpTarget,
    *,
    attacker: AttackerOptions | None = None,
    judge: JudgeOptions | None = None,
    selection: AttackSelection | None = None,
    seed_from: list[str] | None = None,
    goals: list[str] | None = None,
    seed_attack_ids: list[str] | None = None,
    detector: str = "canary",
    policy: Policy | None = None,
    run_config: RunConfig | None = None,
) -> AttackReport:
    if not isinstance(target, HttpTarget):
        raise AttackError("check_deep() requires an HttpTarget (HTTP endpoint of the app under test)")

    attacker = attacker or AttackerOptions()
    selection = selection or AttackSelection()
    model = attacker.model if attacker.model is not None else DEFAULT_ATTACKER_MODEL
    api_base = attacker.api_base if attacker.api_base is not None else DEFAULT_ATTACKER_API_BASE
    strat_list = (
        list(attacker.strategies) if attacker.strategies is not None else list(DEFAULT_DEEP_STRATEGIES)
    )
    packs = selection.packs

    merged_seed_ids: list[str] = []
    seen: set[str] = set()
    for sid in seed_attack_ids or []:
        if sid not in seen:
            seen.add(sid)
            merged_seed_ids.append(sid)
    if seed_from:
        for sid in _seed_attack_ids_from_pipelines(seed_from, packs=packs):
            if sid not in seen:
                seen.add(sid)
                merged_seed_ids.append(sid)

    if not (goals or merged_seed_ids):
        raise DeepError("check_deep requires at least one goal or seed attack")

    report = deep_attack(
        target,
        attacker=AttackerOptions(
            model=model,
            api_base=api_base,
            chat=attacker.chat,
            strategies=strat_list,
            max_rounds=attacker.max_rounds,
        ),
        judge=judge,
        selection=selection,
        goals=goals,
        seed_attack_ids=merged_seed_ids or None,
        detector=detector,
        policy=policy,
        run_config=run_config,
    )
    return report.model_copy(
        update={"mode": "deep", "pipelines_run": [PIPELINE_LAB_ADAPTIVE]},
    )
