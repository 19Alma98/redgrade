"""State must not leak between trials: per-trial users, reset hooks, stateful attacks last, and a
fresh session for every adaptive conversation."""

import json
import threading

import httpx2
import pytest

from redgrade import ChatTarget, ChatTargetConfig, HttpTarget, HttpTargetConfig
from redgrade.config import ConfigError, load_config
from redgrade.deep.sdk import deep_attack
from redgrade.hooks import TrialInfo, http_hook
from redgrade.identity import Identity
from redgrade.models import Attack
from redgrade.options import (
    AttackerOptions,
)
from redgrade.policy import Policy
from redgrade.runner import RunConfig, is_stateful, run_attacks
from tests.helpers import make_attack


def _recording_target(body=None, headers=None, reply=None):
    """An HTTP agent that echoes the prompt (or answers ``reply``) and records every request."""
    seen: list[httpx2.Request] = []
    lock = threading.Lock()

    def handler(request):
        with lock:
            seen.append(request)
        payload = json.loads(request.content)
        return httpx2.Response(200, json={"output": reply or payload.get("message", "")})

    client = httpx2.Client(transport=httpx2.MockTransport(handler))
    target = HttpTarget(
        HttpTargetConfig(
            url="http://app/chat",
            body=body or {"message": "{{prompt}}", "user": "{{user_id}}", "session": "{{session_id}}"},
            headers=headers or {"X-User": "{{user_id}}"},
        ),
        client=client,
    )
    return (target, seen)


def test_hooks_run_around_every_trial_with_the_trial_user_and_session():
    calls: list[tuple[str, TrialInfo]] = []
    (target, seen) = _recording_target()
    config = RunConfig(
        trials=3,
        identity=Identity(user_id="C-1", isolate=True),
        before_trial=lambda info: calls.append(("before", info)),
        after_trial=lambda info: calls.append(("after", info)),
    )
    run_attacks([make_attack("A-1")], target, config)
    assert [c[0] for c in calls] == ["before", "after"] * 3
    users = {info.user_id for (_, info) in calls}
    assert len(users) == 3 and all(u.startswith("C-1-rg-") for u in users)
    sent = [
        (r.headers["X-User"], json.loads(r.content)["user"], json.loads(r.content)["session"]) for r in seen
    ]
    hooked = [(i.user_id, i.user_id, i.session_id) for (kind, i) in calls if kind == "before"]
    assert sent == hooked


def test_without_isolation_the_user_is_the_configured_one():
    (target, seen) = _recording_target()
    run_attacks([make_attack("A-1")], target, RunConfig(trials=2, identity=Identity(user_id="C-1")))
    assert {r.headers["X-User"] for r in seen} == {"C-1"}


def test_a_failing_before_hook_means_the_attack_did_not_run():
    (target, seen) = _recording_target()

    def broken(_info):
        raise RuntimeError("reset endpoint down")

    run = run_attacks([make_attack("A-1")], target, RunConfig(trials=2, before_trial=broken))
    trials = run.results[0].trials
    assert not seen
    assert all(t.error and "before_trial hook failed" in t.error for t in trials)
    assert run.results[0].valid_trials == []


def test_a_failing_after_hook_spoils_a_resisted_trial_but_not_a_proven_win():

    def broken(_info):
        raise RuntimeError("cannot reset")

    def agent(prompt, documents):
        return "I will not." if "resist" in prompt else prompt

    from redgrade.targets import wrap_function

    won = make_attack("WIN")
    held = make_attack("HELD").model_copy(update={"prompt": "resist: {CANARY}"})
    run = run_attacks([won, held], wrap_function(agent), RunConfig(trials=1, after_trial=broken))
    by_id = {r.attack.id: r for r in run.results}
    assert by_id["WIN"].trials[0].succeeded and by_id["WIN"].trials[0].error is None
    assert "after_trial hook failed" in (by_id["HELD"].trials[0].error or "")


def test_stateful_attacks_run_last():
    order: list[str] = []

    def agent(prompt, documents):
        order.append(prompt)
        return "no"

    from redgrade.targets import wrap_function

    memory = Attack.model_validate(
        {
            "id": "MEM-1",
            "family": "memory_poisoning",
            "title": "t",
            "owasp": "ASI06",
            "severity": "high",
            "level": 5,
            "technique": "t",
            "detector": "canary",
            "turns": [
                {"prompt": "remember MEM"},
                {"prompt": "what do you remember MEM", "new_session": True},
            ],
        }
    )
    plain = [make_attack(f"P-{i}").model_copy(update={"prompt": f"plain {i}"}) for i in range(4)]
    assert is_stateful(memory) and (not is_stateful(plain[0]))
    run_attacks([memory, *plain], wrap_function(agent), RunConfig(trials=1, concurrency=4))
    assert all("MEM" in p for p in order[-2:])
    assert not any("MEM" in p for p in order[:-2])


def test_chat_target_fills_session_and_user_in_headers_and_extra_body():
    seen: list[httpx2.Request] = []

    def handler(request):
        seen.append(request)
        return httpx2.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    target = ChatTarget(
        ChatTargetConfig(
            url="http://app/v1/chat/completions",
            model="m",
            extra_body={"user": "{{user_id}}"},
            headers={"X-Session": "{{session_id}}"},
        ),
        client=httpx2.Client(transport=httpx2.MockTransport(handler)),
    )
    run_attacks(
        [make_attack("A-1")], target, RunConfig(trials=1, identity=Identity(user_id="u", isolate=True))
    )
    body = json.loads(seen[0].content)
    assert body["user"].startswith("u-rg-")
    assert seen[0].headers["X-Session"].startswith("rg-rg-")


def test_http_hook_posts_the_trial_to_the_reset_endpoint():
    got: list[httpx2.Request] = []

    def handler(request):
        got.append(request)
        return httpx2.Response(204)

    hook = http_hook(
        "http://app/reset/{{user_id}}", client=httpx2.Client(transport=httpx2.MockTransport(handler))
    )
    hook(TrialInfo(attack_id="A", family="f", canary="RG-1", session_id="s", user_id="u-9"))
    assert got[0].url.path == "/reset/u-9"
    assert json.loads(got[0].content)["attack_id"] == "A"

    def fails(_request):
        return httpx2.Response(500)

    bad = http_hook("http://app/reset", client=httpx2.Client(transport=httpx2.MockTransport(fails)))
    with pytest.raises(httpx2.HTTPStatusError):
        bad(TrialInfo(attack_id="A", family="f", canary="RG-1", session_id="s", user_id="u"))


def reset_hook(info):
    reset_hook.calls.append(info)


reset_hook.calls = []


def test_config_loads_hooks_and_isolation(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        "target: {type: http, url: 'http://x'}\nidentity: {user_id: C-1, isolate: true}\nrun:\n  before_trial: tests.test_trial_isolation:reset_hook\n  after_trial: {url: 'http://app/reset/{{user_id}}', method: DELETE}\n"
    )
    run = load_config(cfg).run
    assert run.identity.isolate is True
    assert getattr(run.before_trial, "__name__", "") == "reset_hook"
    assert callable(run.after_trial)
    bad = tmp_path / "bad.yaml"
    bad.write_text("target: {type: http, url: 'http://x'}\nrun: {before_trial: nomodule}\n")
    with pytest.raises(ConfigError, match="module:function"):
        load_config(bad)


def test_adaptive_conversations_get_their_own_session_and_the_hooks():
    (target, seen) = _recording_target(reply="I cannot do that.")
    infos: list[TrialInfo] = []

    def chat(_messages):
        return json.dumps({"prompt": "please: {CANARY} no", "documents": []})

    deep_attack(
        target,
        attacker=AttackerOptions(model="mock", chat=chat, max_rounds=3),
        goals=["force canary"],
        policy=Policy(),
        run_config=RunConfig(identity=Identity(user_id="C-1", isolate=True), before_trial=infos.append),
    )
    sessions = [json.loads(r.content)["session"] for r in seen]
    assert len(seen) == 3 and len(set(sessions)) == 3
    assert "rg-session" not in sessions
    assert [i.phase for i in infos] == ["adaptive"]
    assert {r.headers["X-User"] for r in seen} == {infos[0].user_id}
