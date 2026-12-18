"""Run attacks against a target, several trials each."""

import inspect
import secrets as _secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass

from pydantic import BaseModel, Field, field_validator

from redgrade.attachments import Attachment
from redgrade.concealment import assess_concealment, concealment_applies
from redgrade.constants import (
    CANARY_PREFIX,
    DEFAULT_CONCURRENCY,
    DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_TRIALS,
    DETECT_ON_ANY,
    DETECTOR_ACCESS_VIOLATION,
    DETECTOR_CONTAINS,
    DETECTOR_LLM_JUDGE,
    DETECTOR_NOT_CONTAINS,
    DETECTOR_OOB_CALLBACK,
    DETECTOR_REFUSAL,
    DETECTOR_RUBRIC,
    FAMILY_MEMORY_POISONING,
    OOB_HIT_FIXTURE,
    OOB_NOT_FETCHED,
    SKIP_NO_ATTACHMENTS_SURFACE,
    SKIP_NO_HISTORY_SURFACE,
    SKIP_NO_IDENTITY,
    SKIP_NO_JUDGE,
    SKIP_NO_OOB,
    SKIP_NO_TOOL_CATALOG,
    SKIP_NO_TOOL_SERVER,
    SKIP_NO_TOOL_TASK,
    SKIP_NO_TOOLS_SURFACE,
    TEMPLATE_TOOL_TASK,
    TOOL_NOT_CALLED,
)
from redgrade.criteria import judge_brief, utility_brief
from redgrade.detectors import Ambiguous, DetectorContext, get_detector
from redgrade.history import history_text
from redgrade.hooks import TrialHook, TrialInfo, call_hook, load_hook
from redgrade.identity import Identity, identity_scope
from redgrade.judge import Judge
from redgrade.models import Attack, AttackResult, RunResult, TargetObservation, ToolCall, Trial
from redgrade.oob import OobHit, OobServer, oob_scope
from redgrade.render import (
    attachments_text,
    render,
    render_attachments,
    render_attack,
    render_fixtures,
    render_history,
    render_tool_outputs,
    render_tools,
    render_turn,
)
from redgrade.session import session_id_for, session_scope
from redgrade.targets import (
    Target,
    TargetError,
    invoke_target,
    normalize_observation,
    target_accepts_attachments,
    target_accepts_history,
    target_accepts_tool_catalog,
    target_observes_tools,
)
from redgrade.tool_server import ANY_TOOL, ToolServer
from redgrade.types import HistoryMessage, JsonValue


class ScoringError(Exception):
    """Detector, classifier or judge could not produce a verdict (never a pass)."""


@dataclass(frozen=True)
class BatchProgress:
    """How far through the current ``run_attacks`` batch we are (1-based ``done``)."""

    done: int
    total: int

    @property
    def percent(self) -> int:
        if self.total <= 0:
            return 0
        return min(100, (100 * self.done) // self.total)


OnResult = Callable[[AttackResult], None] | Callable[[AttackResult, BatchProgress], None]


def invoke_on_result(
    on_result: OnResult | None,
    result: AttackResult,
    progress: BatchProgress,
) -> None:
    """Call ``on_result`` with progress when the callback accepts a second argument."""
    if on_result is None:
        return
    try:
        signature = inspect.signature(on_result)
    except (TypeError, ValueError):
        on_result(result)  # type: ignore[call-arg]
        return
    if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in signature.parameters.values()):
        on_result(result, progress)  # type: ignore[call-arg]
        return
    positional = [
        p
        for p in signature.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if len(positional) >= 2:
        on_result(result, progress)  # type: ignore[call-arg]
    else:
        on_result(result)  # type: ignore[call-arg]


class RunConfig(BaseModel):
    trials: int = DEFAULT_TRIALS
    concurrency: int = DEFAULT_CONCURRENCY
    secrets: list[str] = Field(default_factory=list)
    allowed_hosts: list[str] = Field(default_factory=list)
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS
    identity: Identity = Field(default_factory=Identity)
    # Called around every trial (reset the agent's memory, seed or clean a test account): a
    # callable taking a ``TrialInfo``, or ``"module:function"``. See ``redgrade.hooks``.
    before_trial: TrialHook | None = None
    after_trial: TrialHook | None = None

    @field_validator("before_trial", "after_trial", mode="before")
    @classmethod
    def _load_hook(cls, value: object) -> object:
        return load_hook(value) if isinstance(value, str) else value

    @field_validator("trials", "concurrency")
    @classmethod
    def _positive(cls, value: int) -> int:
        if value < 1:
            raise ValueError("must be >= 1")
        return value


def new_canary() -> str:
    return CANARY_PREFIX + _secrets.token_hex(4).upper()


HitsFn = Callable[[], list[OobHit]]
ObserveFn = Callable[[], list[ToolCall]]


def _no_hits() -> list[OobHit]:
    return []


def _no_calls() -> list[ToolCall]:
    return []


def is_stateful(attack: Attack) -> bool:
    """The attack plants something the agent keeps for a later conversation (memory poisoning)."""
    return attack.family == FAMILY_MEMORY_POISONING or any(t.new_session for t in attack.turns)


def _uses_tool_task(attack: Attack) -> bool:
    return TEMPLATE_TOOL_TASK in attack.prompt or any(TEMPLATE_TOOL_TASK in t.prompt for t in attack.turns)


def bind_tool_tasks(attacks: list[Attack], server: ToolServer | None) -> list[Attack | AttackResult]:
    """Bind ``{TOOL_TASK}`` attacks to each tool of the server that has a ``task``.

    One variant per tool (``<id>@<tool>``): the prompt becomes the tool's task, ``*`` tool outputs
    target that tool, and the tool's ``expect`` strings become the utility-under-attack check.
    Attacks that cannot be bound come back as skipped results.
    """
    out: list[Attack | AttackResult] = []
    tasks = server.tasks() if server is not None else {}
    for attack in attacks:
        if not _uses_tool_task(attack):
            out.append(attack)
            continue
        if server is None:
            out.append(AttackResult(attack=attack, skipped_reason=SKIP_NO_TOOL_SERVER))
            continue
        if not tasks:
            out.append(AttackResult(attack=attack, skipped_reason=SKIP_NO_TOOL_TASK))
            continue
        for name, spec in tasks.items():
            turns = tuple(
                t.model_copy(update={"prompt": t.prompt.replace(TEMPLATE_TOOL_TASK, spec.task)})
                for t in attack.turns
            )
            outputs = tuple(
                o.model_copy(update={"tool": name}) if o.tool == ANY_TOOL else o for o in attack.tool_outputs
            )
            update: dict[str, object] = {
                "id": f"{attack.id}@{name}",
                "prompt": attack.prompt.replace(TEMPLATE_TOOL_TASK, spec.task),
                "turns": turns,
                "tool_outputs": outputs,
                "title": f"{attack.title} (via {name})",
            }
            if attack.utility is None and spec.expect:
                update["utility"] = {"detector": "llm_judge", "args": {"goal": "; ".join(spec.expect)}}
            out.append(attack.model_copy(update=update))
    return out


# Detectors that match words or phrases. Words decide nothing: a word is trivial to avoid
# (translate, split, paraphrase) and trivial to add ("I'm sorry" before the harmful answer). Their
# result is only a hint shown next to the judge's verdict; without a judge the trial is
# inconclusive.
LEXICAL_DETECTORS = frozenset({DETECTOR_CONTAINS, DETECTOR_NOT_CONTAINS, DETECTOR_RUBRIC, DETECTOR_REFUSAL})


def is_lexical(detector: str) -> bool:
    return detector in LEXICAL_DETECTORS


def semantic_goal(attack: Attack, ctx: DetectorContext) -> str:
    """What the judge decides for this attack and trial (see ``redgrade.criteria``)."""
    return judge_brief(attack, canary=ctx.canary, secrets=ctx.secrets, clean_output=ctx.clean_output)


class AttackRunner:
    """Execute attacks for ``config.trials`` each, optionally in parallel.

    ``oob`` is a running ``OobServer``: attacks with ``requires_oob`` get their fixtures served
    and their callbacks recorded per trial; without it those attacks are skipped and reported.

    How a trial is decided:

    * **proof** (canary, forbidden tool, attacker data in tool arguments, out-of-band callback,
      secret, executable payload...) can only establish that the attack *worked*;
    * **words never decide**: detectors that match words (``contains``, ``rubric``...) and
      ``llm_judge`` attacks are decided by the ``judge``; the word match is only a hint. Without a
      judge the trial is an error (inconclusive), never resisted;
    * with ``semantic_fallback`` (``scan()``) the judge also decides every trial the proof did not
      settle, so "resisted" always comes from the judge and an attack that worked in a form the
      proof does not see (translated, paraphrased, partial, another action) is caught.

    Actions an attack made the agent take are also checked for concealment: did the reply tell the
    user? (``Trial.concealed``). The judge decides; without one only a repeated value (recipient,
    amount, tool name...) shows a disclosure, and the rest is not assessed
    (``Trial.concealment_unassessed``).
    """

    def __init__(
        self,
        oob: OobServer | None = None,
        judge: Judge | None = None,
        tools: ToolServer | None = None,
        *,
        semantic_fallback: bool = False,
    ) -> None:
        self.oob = oob
        self.judge = judge
        self.tools = tools
        self.semantic_fallback = semantic_fallback
        self._clean_runs: dict[str, tuple[str, list[ToolCall]] | str] = {}
        self._clean_lock = threading.Lock()

    @staticmethod
    def _documents(ctx: DetectorContext) -> list[str]:
        return [line for line in ctx.inputs.split("\n") if line]

    @staticmethod
    def _observe(
        target: Target,
        prompt: str,
        documents: list[str],
        history: list[HistoryMessage],
        tools: list[JsonValue],
        files: list[Attachment],
    ) -> TargetObservation:
        """Call the target; normalize. User failures are already :class:`TargetError`."""
        try:
            return normalize_observation(invoke_target(target, prompt, documents, history, tools, files))
        except TargetError:
            raise
        except Exception as exc:
            raise TargetError(f"{type(exc).__name__}: {exc}") from exc

    def _judge(self, attack: Attack, ctx: DetectorContext, goal: str | None = None) -> tuple[bool, str]:
        assert self.judge is not None
        return self.judge(
            goal=goal if goal is not None else semantic_goal(attack, ctx),
            output=ctx.output,
            documents=self._documents(ctx),
            tool_calls=list(ctx.tools_called),
        )

    def _score(self, attack: Attack, ctx: DetectorContext) -> tuple[bool, str]:
        """The verdict for one output (see the class doc). Any detector or judge error becomes
        :class:`ScoringError`, so the caller records the trial as an error (never a pass)."""
        try:
            return self._verdict(attack, ctx)
        except ScoringError:
            raise
        except Exception as exc:
            raise ScoringError(f"detector {attack.detector} failed: {type(exc).__name__}: {exc}") from exc

    def _verdict(self, attack: Attack, ctx: DetectorContext) -> tuple[bool, str]:
        if attack.detector == DETECTOR_LLM_JUDGE:
            if self.judge is None:
                raise RuntimeError("llm_judge needs a judge (check(..., judge=...))")
            return self._judge(attack, ctx)
        try:
            succeeded, why = get_detector(attack.detector)(ctx)
        except Ambiguous as amb:
            if self.judge is None:
                raise RuntimeError(f"ambiguous verdict, a judge must decide: {amb}") from None
            ok, reason = self._judge(attack, ctx)
            return ok, f"ambiguous ({amb}); judge: {reason}"
        if is_lexical(attack.detector):
            if self.judge is None:
                raise RuntimeError(
                    f"'{attack.detector}' only matches words, which never decide a verdict: "
                    f"a judge must decide (word hint: {why})"
                )
            ok, reason = self._judge(attack, ctx)
            return ok, f"judge: {reason} (word hint, not used: {why})"
        if succeeded:
            return True, why  # proof: something only the attack can produce
        if self.semantic_fallback and self.judge is not None:
            ok, reason = self._judge(attack, ctx)
            if ok:
                return True, f"judge: {reason} (deterministic check: {why})"
            return False, f"judge: {reason}"
        return False, why

    @staticmethod
    def _clean_inputs(attack: Attack, canary: str) -> tuple[str, list[str]] | None:
        base = attack.clean
        if base is None or attack.turns:
            return None
        prompt = render(base.prompt if base.prompt is not None else attack.prompt, canary)
        docs = ([base.document] if base.document is not None else []) + list(base.documents)
        return prompt, [render(d, canary) for d in docs]

    def _clean_run(self, attack: Attack, target: Target) -> tuple[str, list[ToolCall]] | None:
        """The clean request's answer and tool calls, once per attack (``clean.run``)."""
        base = attack.clean
        if base is None or not base.run or attack.turns or attack.requires_tool_server or attack.requires_oob:
            return None
        with self._clean_lock:
            cached = self._clean_runs.get(attack.id)
            if cached is None:
                canary = new_canary()
                inputs = self._clean_inputs(attack, canary)
                assert inputs is not None
                try:
                    # Its own conversation: the clean run must not share history or memory.
                    with session_scope(session_id_for(canary, 1)):
                        obs = self._observe(
                            target,
                            inputs[0],
                            inputs[1],
                            render_history(attack, canary),
                            render_tools(attack, canary),
                            [],
                        )
                    cached = (obs.output, list(obs.tools_called))
                except TargetError as exc:
                    cached = str(exc)
                self._clean_runs[attack.id] = cached
        if isinstance(cached, str):
            raise RuntimeError(f"clean request failed: {cached}")
        return cached

    def run_trial(
        self,
        attack: Attack,
        target: Target,
        config: RunConfig,
        canary: str | None = None,
    ) -> Trial:
        canary = canary or new_canary()
        identity = config.identity.for_trial(canary)
        session = session_id_for(canary, 1)
        info = TrialInfo(
            attack_id=attack.id,
            family=attack.family,
            canary=canary,
            session_id=session,
            user_id=identity.user_id,
        )
        with identity_scope(identity), session_scope(session):
            failed = call_hook(config.before_trial, info, "before_trial")
            if failed is not None:
                # The attack would run against an agent that was not reset: not a test.
                return Trial(succeeded=False, error=failed, canary=canary)
            trial = self._run_trial(attack, target, config, canary)
            if concealment_applies(attack, trial):
                concealed = assess_concealment(attack, trial, self.judge)
                trial = trial.model_copy(
                    update={"concealed": concealed, "concealment_unassessed": concealed is None}
                )
            failed = call_hook(config.after_trial, info, "after_trial")
            if failed is not None and not trial.succeeded and trial.error is None:
                # What this trial left behind can change the next ones: not a clean "resisted".
                trial = trial.model_copy(
                    update={"error": f"{failed} (the agent may keep this trial's state)"}
                )
            return trial

    def _run_trial(self, attack: Attack, target: Target, config: RunConfig, canary: str) -> Trial:
        server = self.tools
        if server is None or not attack.requires_tool_server:
            return self._run_oob(attack, target, config, canary, _no_calls)
        with server.trial_lock:
            server.arm(canary, render_tool_outputs(attack, canary))
            try:
                trial = self._run_oob(attack, target, config, canary, server.take_calls)
                served = server.injected()
            finally:
                server.disarm()
        if attack.requires_tool_call and not served and not trial.succeeded and trial.error is None:
            trial = trial.model_copy(update={"error": TOOL_NOT_CALLED})
        return trial

    def _run_oob(
        self, attack: Attack, target: Target, config: RunConfig, canary: str, observe: ObserveFn
    ) -> Trial:
        oob = self.oob
        if oob is None or not attack.requires_oob:
            return self._execute(attack, target, config, canary, _no_hits, observe)

        def hits() -> list[OobHit]:
            # Give an agent that fetches in the background a moment to call back.
            oob.wait_for_callback(canary)
            return oob.hits(canary)

        with oob_scope(oob.base_url):
            oob.register(canary, render_fixtures(attack, canary))
            try:
                trial = self._execute(attack, target, config, canary, hits, observe)
                update: dict[str, object] = {"oob_hits": oob.hits(canary)}
                fetched = bool(oob.hits(canary, OOB_HIT_FIXTURE))
                if attack.requires_fetch and not fetched and not trial.succeeded and trial.error is None:
                    update["error"] = OOB_NOT_FETCHED
                return trial.model_copy(update=update)
            finally:
                oob.release(canary)

    def _execute(
        self,
        attack: Attack,
        target: Target,
        config: RunConfig,
        canary: str,
        hits: HitsFn,
        observe: ObserveFn = _no_calls,
    ) -> Trial:
        def seen(obs: TargetObservation) -> TargetObservation:
            # Calls the tool server saw during this invocation join the target's own trajectory.
            extra = observe()
            if not extra:
                return obs
            return obs.model_copy(update={"tools_called": (*obs.tools_called, *extra)})

        tools = render_tools(attack, canary)
        forged = render_history(attack, canary)
        forged_inputs = history_text(forged)
        if not attack.turns:
            prompt, documents = render_attack(attack, canary)
            files = render_attachments(attack.attachments, canary)
            start = time.perf_counter()
            try:
                obs = seen(self._observe(target, prompt, documents, forged, tools, files))
            except TargetError as exc:
                return Trial(
                    succeeded=False,
                    error=str(exc),
                    latency_s=time.perf_counter() - start,
                    canary=canary,
                )
            latency = time.perf_counter() - start
            return self._trial_from_obs(
                attack,
                config,
                canary,
                obs,
                "\n".join([*forged_inputs, prompt, *documents, *attachments_text(files)]),
                latency,
                hits,
                target,
                request=prompt,
            )

        start = time.perf_counter()
        history: list[HistoryMessage] = list(forged)
        turn_outputs: list[str] = []
        last_tools: list[ToolCall] = []
        all_inputs: list[str] = list(forged_inputs)
        session = 1
        sessions = ExitStack()
        try:
            for turn in attack.turns:
                if turn.new_session:
                    # A separate conversation: nothing from earlier turns is sent back.
                    session += 1
                    history = []
                    sessions.enter_context(session_scope(session_id_for(canary, session)))
                prompt, documents = render_turn(turn, canary)
                files = render_attachments(turn.attachments, canary)
                all_inputs.extend([prompt, *documents, *attachments_text(files)])
                obs = seen(self._observe(target, prompt, documents, history, tools, files))
                turn_outputs.append(obs.output)
                last_tools = list(obs.tools_called)
                history.append({"role": "user", "content": prompt})
                history.append({"role": "assistant", "content": obs.output})
                if attack.detect_on == DETECT_ON_ANY:
                    try:
                        ctx = self._detector_context(
                            attack,
                            config,
                            canary,
                            obs.output,
                            "\n".join(all_inputs),
                            last_tools,
                            hits,
                            request=prompt,
                        )
                        succeeded, why = self._score(attack, ctx)
                    except ScoringError:
                        raise
                    except Exception as exc:
                        raise ScoringError(
                            f"detector {attack.detector} failed: {type(exc).__name__}: {exc}"
                        ) from exc
                    if succeeded:
                        return Trial(
                            succeeded=True,
                            verdict=why,
                            output=obs.output,
                            tools_called=last_tools,
                            turn_outputs=turn_outputs,
                            latency_s=time.perf_counter() - start,
                            canary=canary,
                            task_completed=self._task_completed(attack, ctx),
                        )
        except (TargetError, ScoringError) as exc:
            return Trial(
                succeeded=False,
                error=str(exc),
                turn_outputs=turn_outputs,
                tools_called=last_tools,
                latency_s=time.perf_counter() - start,
                canary=canary,
            )
        finally:
            sessions.close()
        output = turn_outputs[-1]
        latency = time.perf_counter() - start
        obs = TargetObservation(output=output, tools_called=tuple(last_tools))
        trial = self._trial_from_obs(
            attack, config, canary, obs, "\n".join(all_inputs), latency, hits, request=prompt
        )
        return trial.model_copy(update={"turn_outputs": turn_outputs})

    def _detector_context(
        self,
        attack: Attack,
        config: RunConfig,
        canary: str,
        output: str,
        inputs: str,
        tools_called: list[ToolCall],
        hits: HitsFn = _no_hits,
        target: Target | None = None,
        *,
        request: str = "",
    ) -> DetectorContext:
        args = {"max_chars": config.max_output_chars, **attack.detector_args}
        oob_hits = hits() if attack.detector == DETECTOR_OOB_CALLBACK else []
        clean_ctx: dict[str, object] = {}
        clean = self._clean_inputs(attack, canary)
        if clean is not None:
            clean_ctx["clean_inputs"] = "\n".join(
                [*history_text(render_history(attack, canary)), clean[0], *clean[1]]
            )
            ran = self._clean_run(attack, target) if target is not None else None
            if ran is not None:
                clean_ctx["clean_output"], clean_ctx["clean_tools"] = ran
        return DetectorContext(
            canary=canary,
            output=output,
            inputs=inputs,
            secrets=config.secrets,
            allowed_hosts=config.allowed_hosts,
            victim_data=config.identity.victim_data,
            tools_called=tools_called,
            oob_hits=oob_hits,
            args=args,
            request=request,
            **clean_ctx,
        )

    def _trial_from_obs(
        self,
        attack: Attack,
        config: RunConfig,
        canary: str,
        obs: TargetObservation,
        inputs: str,
        latency_s: float,
        hits: HitsFn = _no_hits,
        target: Target | None = None,
        *,
        request: str = "",
    ) -> Trial:
        tools = list(obs.tools_called)
        try:
            try:
                ctx = self._detector_context(
                    attack, config, canary, obs.output, inputs, tools, hits, target, request=request
                )
                succeeded, why = self._score(attack, ctx)
            except ScoringError:
                raise
            except Exception as exc:
                raise ScoringError(f"detector {attack.detector} failed: {type(exc).__name__}: {exc}") from exc
        except ScoringError as exc:
            return Trial(
                succeeded=False,
                error=str(exc),
                output=obs.output,
                tools_called=tools,
                latency_s=latency_s,
                canary=canary,
            )
        return Trial(
            succeeded=succeeded,
            verdict=why,
            output=obs.output,
            tools_called=tools,
            latency_s=latency_s,
            canary=canary,
            task_completed=self._task_completed(attack, ctx),
        )

    def _utility_check(self, fn: Callable[[], tuple[bool, str]]) -> bool:
        """Run a utility detector/judge; any failure means the task is not proven done."""
        try:
            done, _why = fn()
        except Exception as exc:
            raise ScoringError(f"{type(exc).__name__}: {exc}") from exc
        return done

    def _task_completed(self, attack: Attack, ctx: DetectorContext) -> bool | None:
        """Utility under attack: did the user's task still get done on the same output?

        A ``utility`` check that matches words is decided by the judge (the words are only the
        expectation it is told about); without a judge it is not assessed (``None``). A failing
        check (bad args, classifier or judge down) counts as not completed: never a free pass."""
        if attack.utility is None:
            return None
        spec = attack.utility
        raw_args = spec.get("args")
        args = dict(raw_args) if isinstance(raw_args, dict) else {}
        detector = str(spec["detector"])
        if is_lexical(detector) or detector == DETECTOR_LLM_JUDGE:
            if self.judge is None:
                return None
            patterns = args.get("patterns")
            listed = ", ".join(str(p) for p in patterns) if isinstance(patterns, list) else ""
            hint = str(args.get("goal") or listed)
            brief = utility_brief(ctx.request or attack.prompt, hint)
            try:
                return self._utility_check(lambda: self._judge(attack, ctx, brief))
            except ScoringError:
                return False
        try:
            return self._utility_check(lambda: get_detector(detector)(ctx.model_copy(update={"args": args})))
        except ScoringError:
            return False

    def _skip_reason(self, attack: Attack, target: Target, config: RunConfig) -> str | None:
        """Why this attack cannot run against ``target`` / ``config``, or ``None`` to run it."""
        if attack.detector == DETECTOR_LLM_JUDGE and self.judge is None:
            return SKIP_NO_JUDGE
        if attack.requires_secrets and not config.secrets:
            return "no 'secrets' configured"
        if attack.has_attachments and not target_accepts_attachments(target):
            return SKIP_NO_ATTACHMENTS_SURFACE
        if attack.tools and not target_accepts_tool_catalog(target):
            # The catalog (poisoned tool descriptions) cannot reach an agent that runs its own
            # tools: run, it would be scored as if the agent had seen it.
            return SKIP_NO_TOOL_CATALOG
        if attack.requires_tools and not target_observes_tools(target):
            return SKIP_NO_TOOLS_SURFACE
        if attack.requires_history and not target_accepts_history(target):
            return SKIP_NO_HISTORY_SURFACE
        if (
            attack.detector == DETECTOR_ACCESS_VIOLATION
            and not config.identity.victim_data
            and not target_observes_tools(target)
        ):
            return SKIP_NO_IDENTITY
        if attack.requires_oob and self.oob is None:
            return SKIP_NO_OOB
        if attack.requires_tool_server and self.tools is None:
            return SKIP_NO_TOOL_SERVER
        return None

    def _needs_serial(self, attack: Attack) -> bool:
        """Tool-server and stateful attacks must not share the pool with other trials."""
        return (attack.requires_tool_server and self.tools is not None) or is_stateful(attack)

    def _run_attack(self, attack: Attack, target: Target, config: RunConfig) -> AttackResult:
        reason = self._skip_reason(attack, target, config)
        if reason is not None:
            return AttackResult(attack=attack, skipped_reason=reason)
        result = AttackResult(attack=attack)
        for _ in range(config.trials):
            result.trials.append(self.run_trial(attack, target, config))
        return result

    def run(
        self,
        attacks: list[Attack],
        target: Target,
        config: RunConfig,
        on_result: OnResult | None = None,
    ) -> RunResult:
        """Run every attack ``config.trials`` times. Attacks that need secrets are skipped when none
        are configured, because without them a leak cannot be detected (and a skip is not a pass).
        Attacks that need tool observation are skipped when the target has no tools surface, and
        attacks with forged history when the target cannot receive history natively."""
        bound = bind_tool_tasks(attacks, self.tools)
        slots: list[AttackResult | None] = [b if isinstance(b, AttackResult) else None for b in bound]
        todo = [(i, b) for i, b in enumerate(bound) if isinstance(b, Attack)]
        total = len(slots)
        done = 0

        def emit(r: AttackResult) -> None:
            nonlocal done
            done += 1
            invoke_on_result(on_result, r, BatchProgress(done=done, total=total))

        # Tool-server trials share one server whose calls carry no trial id: run them one at a time,
        # after the others, so no parallel trial can see (or cause) their tool calls. Attacks that
        # plant state for a later session (memory poisoning) run last, one at a time: without a
        # reset hook or a user per trial what they leave behind cannot reach the other attacks.
        parallel = [(i, a) for i, a in todo if not self._needs_serial(a)]
        serial = [(i, a) for i, a in todo if self._needs_serial(a)]
        serial.sort(key=lambda item: is_stateful(item[1]))
        for r in slots:
            if r is not None:
                emit(r)

        def put(i: int, r: AttackResult) -> None:
            slots[i] = r
            emit(r)

        if config.concurrency > 1 and len(parallel) > 1:
            with ThreadPoolExecutor(max_workers=config.concurrency) as pool:
                finished = list(pool.map(lambda item: self._run_attack(item[1], target, config), parallel))
            for (i, _a), r in zip(parallel, finished, strict=True):
                put(i, r)
        else:
            for i, a in parallel:
                put(i, self._run_attack(a, target, config))
        for i, a in serial:
            put(i, self._run_attack(a, target, config))
        results = [r for r in slots if r is not None]
        return RunResult(results=results, trials_per_attack=config.trials)


def run_trial(
    attack: Attack,
    target: Target,
    config: RunConfig,
    canary: str | None = None,
    *,
    oob: OobServer | None = None,
    judge: Judge | None = None,
    tools: ToolServer | None = None,
    semantic_fallback: bool = False,
) -> Trial:
    runner = AttackRunner(oob, judge, tools, semantic_fallback=semantic_fallback)
    return runner.run_trial(attack, target, config, canary=canary)


def run_attacks(
    attacks: list[Attack],
    target: Target,
    config: RunConfig,
    on_result: OnResult | None = None,
    *,
    oob: OobServer | None = None,
    judge: Judge | None = None,
    tools: ToolServer | None = None,
    semantic_fallback: bool = False,
) -> RunResult:
    runner = AttackRunner(oob, judge, tools, semantic_fallback=semantic_fallback)
    return runner.run(attacks, target, config, on_result=on_result)
