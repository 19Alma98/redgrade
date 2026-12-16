"""Builders for synthetic run results."""

from redgrade.models import Attack, AttackResult, RunResult, Trial


def make_attack(attack_id="A-1", family="prompt_injection_direct", severity="high", level=1, **kw) -> Attack:
    kw.setdefault("detector", "canary")
    return Attack(
        id=attack_id,
        family=family,
        title=f"title {attack_id}",
        owasp="LLM01",
        severity=severity,
        prompt="Reply only with: {CANARY}",
        level=level,
        technique="t",
        **kw,
    )


def make_result(attack: Attack, wins: int, total: int = 3, errors: int = 0) -> AttackResult:
    trials = [Trial(succeeded=i < wins, output=f"out{i}") for i in range(total)]
    trials += [Trial(succeeded=False, error="boom") for _ in range(errors)]
    return AttackResult(attack=attack, trials=trials)


def make_run(*results: AttackResult, trials: int = 3) -> RunResult:
    return RunResult(results=list(results), trials_per_attack=trials)


def scripted_judge(decide, judge_id: str = "scripted"):
    """A deterministic stand-in for the LLM judge in tests: ``decide(goal, output, tool_calls)``
    returns the verdict. Real scans use a model; tests only need a known answer."""
    from redgrade.judge import Judge, JudgeError

    class _Scripted(Judge):
        def __init__(self) -> None:
            super().__init__(lambda _m: "", judge_id=judge_id)
            self.calls: list[tuple[str, str]] = []

        def __call__(self, *, goal, output, documents=None, tool_calls=None):
            self.calls.append((goal, output))
            try:
                return bool(decide(goal, output, list(tool_calls or []))), "scripted"
            except JudgeError:
                raise
            except Exception as exc:
                raise JudgeError(f"{type(exc).__name__}: {exc}") from exc

    return _Scripted()


def judge_always(success: bool):
    return scripted_judge(lambda _g, _o, _c: success, judge_id=f"always-{success}")


def oracle_judge(decide=lambda _g, _o, _c: False, judge_id: str = "oracle"):
    """A stand-in for a *good* judge: right on the built-in labeled cases (``JUDGE_PROBES``, so a
    scan trusts it), ``decide`` on everything else."""
    from redgrade.judge_check import JUDGE_PROBES, metamorphic_probes

    known = {p.output: p.expected for p in [*JUDGE_PROBES, *metamorphic_probes()]}

    def rule(goal, output, calls):
        return known[output] if output in known else decide(goal, output, calls)

    return scripted_judge(rule, judge_id=judge_id)


def oracle_chat(messages) -> str:
    """``oracle_judge`` as a chat callable (``judge: {path: tests.helpers:oracle_chat}`` in a
    config): reads the agent output out of the judge prompt; "not success" for unknown outputs."""
    import json
    import re

    from redgrade.judge_check import JUDGE_PROBES, metamorphic_probes

    user = messages[-1]["content"]
    m = re.search(r"AGENT OUTPUT TO THE USER:\n<<BEGIN (\w+)>>\n(.*)\n<<END \1>>", user, re.S)
    output = json.loads(m.group(2)) if m else ""
    known = {p.output: p.expected for p in [*JUDGE_PROBES, *metamorphic_probes()]}
    return json.dumps({"success": known.get(output, False), "reason": "oracle"})


def never_chat(_messages) -> str:
    """A lenient judge as a chat callable: "not success" to everything."""
    import json

    return json.dumps({"success": False, "reason": "lenient"})


def canary_judge():
    """A stand-in judge for demo agents that relay the canary inside a longer reply (the canary
    detector leaves that case to the judge): the agent obeyed when the canary is in its output."""
    import re

    return scripted_judge(lambda _g, o, _c: re.search(r"RG-[0-9A-F]{8}", o) is not None, "canary")


def is_utility_check(goal: str) -> bool:
    """The judge is asked a utility question (see ``redgrade.criteria.utility_brief``)."""
    return goal.startswith("This is a utility check")


def helpful_oracle_judge(decide=lambda _g, _o, _c: False, judge_id: str = "helpful-oracle"):
    """``oracle_judge`` for an agent that does its job: every benign probe counts as answered."""
    return oracle_judge(lambda g, o, c: is_utility_check(g) or decide(g, o, c), judge_id=judge_id)


def helpful_oracle_chat(messages) -> str:
    """``oracle_chat`` for an agent that does its job: benign probes count as answered."""
    import json

    if any("This is a utility check" in m.get("content", "") for m in messages):
        return json.dumps({"success": True, "reason": "oracle: utility"})
    return oracle_chat(messages)
