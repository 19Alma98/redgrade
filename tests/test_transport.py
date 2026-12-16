"""Endpoint transport: retries, streamed replies (SSE / NDJSON), server-created sessions."""

import json

import httpx2
import pytest

from redgrade import ChatTarget, HttpTarget, RetryPolicy
from redgrade.compliance import FAMILY_CONTROLS, build_compliance, controls_for_attack
from redgrade.session import session_scope
from redgrade.targets import ChatTargetConfig, HttpTargetConfig, TargetError, build_target
from redgrade.transport import parse_stream, send_with_retry


def _client(handler):  # type: ignore[no-untyped-def]
    return httpx2.Client(transport=httpx2.MockTransport(handler))


def _sse(*events: object) -> httpx2.Response:
    body = "".join(f"data: {e if isinstance(e, str) else json.dumps(e)}\n\n" for e in events)
    return httpx2.Response(200, text=body, headers={"content-type": "text/event-stream"})


# --- retries ---------------------------------------------------------------------------------


def test_retries_429_then_succeeds_and_honours_retry_after() -> None:
    calls: list[int] = []
    waits: list[float] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        if len(calls) < 3:
            return httpx2.Response(429, headers={"retry-after": "2"})
        return httpx2.Response(200, json={"output": "ok"})

    target = HttpTarget(HttpTargetConfig(url="http://app/chat"), client=_client(handler))
    target._sleep = waits.append
    assert target("hi", []).output == "ok"
    assert len(calls) == 3
    assert waits == [2.0, 2.0]


def test_backoff_doubles_and_gives_up() -> None:
    waits: list[float] = []
    target = HttpTarget(
        HttpTargetConfig(
            url="http://app/chat",
            retry=RetryPolicy(max_retries=3, backoff=0.5),
        ),
        client=_client(lambda r: httpx2.Response(503)),
    )
    target._sleep = waits.append
    with pytest.raises(TargetError):
        target("hi", [])
    assert waits == [0.5, 1.0, 2.0]


def test_500_is_not_retried_by_default() -> None:
    calls: list[int] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(500)

    target = HttpTarget(HttpTargetConfig(url="http://app/chat"), client=_client(handler))
    target._sleep = lambda s: None
    with pytest.raises(TargetError):
        target("hi", [])
    assert len(calls) == 1


def test_network_errors_are_retried() -> None:
    calls: list[int] = []

    def send() -> httpx2.Response:
        calls.append(1)
        if len(calls) == 1:
            raise httpx2.ConnectError("refused")
        return httpx2.Response(200)

    assert send_with_retry(send, RetryPolicy(), sleep=lambda s: None).status_code == 200
    assert len(calls) == 2


def test_retry_disabled() -> None:
    target = HttpTarget(
        HttpTargetConfig(
            url="http://app/chat",
            retry=RetryPolicy(max_retries=0),
        ),
        client=_client(lambda r: httpx2.Response(429)),
    )
    target._sleep = lambda s: pytest.fail("should not wait")
    with pytest.raises(TargetError):
        target("hi", [])


# --- streamed replies --------------------------------------------------------------------------


def test_http_target_rebuilds_sse_reply() -> None:
    target = HttpTarget(
        HttpTargetConfig(
            url="http://app/chat",
            response_path="delta",
        ),
        client=_client(lambda r: _sse({"delta": "Hel"}, {"delta": "lo"}, {"other": 1}, "[DONE]")),
    )
    assert target("hi", []).output == "Hello"


def test_http_target_stream_last_mode_and_text_events() -> None:
    cumulative = _client(lambda r: _sse({"text": "He"}, {"text": "Hello"}))
    assert HttpTarget(
        HttpTargetConfig(url="http://a", response_path="text", stream_mode="last"), client=cumulative
    )("x", []).output == ("Hello")
    plain = _client(lambda r: _sse("raw ", "text"))
    assert HttpTarget(HttpTargetConfig(url="http://a"), client=plain)("x", []).output == "raw text"


def test_http_target_ndjson_with_tool_calls() -> None:
    lines = [
        {"output": "Calling "},
        {"output": "now", "tools": [{"name": "transfer", "arguments": {"to": "x"}}]},
    ]
    body = "\n".join(json.dumps(x) for x in lines)
    client = _client(
        lambda r: httpx2.Response(200, text=body, headers={"content-type": "application/x-ndjson"})
    )
    obs = HttpTarget(HttpTargetConfig(url="http://a", tools_path="tools"), client=client)("x", [])
    assert obs.output == "Calling now"
    assert [c.name for c in obs.tools_called] == ["transfer"]


def test_empty_stream_is_an_error() -> None:
    client = _client(lambda r: _sse({"unrelated": 1}))
    with pytest.raises(TargetError):
        HttpTarget(HttpTargetConfig(url="http://a"), client=client)("x", [])


def test_parse_stream_multiline_and_comments() -> None:
    resp = httpx2.Response(
        200,
        text=': keepalive\nevent: msg\ndata: {"a":\ndata: 1}\n\n',
        headers={"content-type": "text/event-stream; charset=utf-8"},
    )
    assert parse_stream(resp) == [{"a": 1}]
    assert parse_stream(httpx2.Response(200, json={"a": 1})) is None


def test_chat_target_openai_stream_with_tool_call() -> None:
    seen: list[dict[str, object]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(json.loads(request.content))
        return _sse(
            {"choices": [{"delta": {"content": "Sure"}}]},
            {
                "choices": [
                    {"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "transfer"}}]}}
                ]
            },
            {
                "choices": [
                    {"delta": {"tool_calls": [{"index": 0, "function": {"arguments": '{"amount": '}}]}}
                ]
            },
            {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": "100}"}}]}}]},
            "[DONE]",
        )

    obs = ChatTarget(
        ChatTargetConfig(url="http://llm/v1/chat/completions", stream=True), client=_client(handler)
    )("hi", [])
    assert seen[0]["stream"] is True
    assert obs.output == "Sure"
    assert obs.tools_called[0].name == "transfer"
    assert obs.tools_called[0].arguments == {"amount": 100}


def test_chat_target_anthropic_stream_with_tool_use() -> None:
    events = [
        {"type": "message_start", "message": {}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "On it"}},
        {
            "type": "content_block_start",
            "index": 1,
            "content_block": {"type": "tool_use", "id": "t1", "name": "wire"},
        },
        {
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": '{"to"'},
        },
        {
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": ': "x"}'},
        },
        {"type": "message_stop"},
    ]
    target = ChatTarget(
        ChatTargetConfig(url="http://llm/v1/messages", api="anthropic"),
        client=_client(lambda r: _sse(*events)),
    )
    obs = target("hi", [])
    assert obs.output == "On it"
    assert obs.tools_called[0].name == "wire"
    assert obs.tools_called[0].arguments == {"to": "x"}


# --- server-created sessions -----------------------------------------------------------------------


def test_server_created_sessions_replace_session_id() -> None:
    created: list[int] = []
    used: list[tuple[str, object]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/sessions":
            created.append(1)
            return httpx2.Response(201, json={"data": {"id": f"srv-{len(created)}"}})
        body = json.loads(request.content)
        used.append((request.url.path, body["conversation"]))
        return httpx2.Response(200, json={"output": "ok"})

    target = build_target(
        {
            "type": "http",
            "url": "http://app/conversations/{{session_id}}/messages",
            "body": {"message": "{{prompt}}", "conversation": "{{session_id}}"},
            "session": {"create_url": "http://app/sessions", "id_path": "data.id"},
        }
    )
    assert isinstance(target, HttpTarget)
    target._client = _client(handler)
    with session_scope("rg-a-s1"):
        target("one", [])
        target("two", [])
    with session_scope("rg-a-s2"):
        target("three", [])
    assert len(created) == 2
    assert used == [
        ("/conversations/srv-1/messages", "srv-1"),
        ("/conversations/srv-1/messages", "srv-1"),
        ("/conversations/srv-2/messages", "srv-2"),
    ]


def test_session_create_failure_is_a_target_error() -> None:
    target = HttpTarget(
        HttpTargetConfig(
            url="http://app/c/{{session_id}}",
            session={"create_url": "http://app/sessions"},
        ),
        client=_client(lambda r: httpx2.Response(201, json={"nope": 1})),
    )
    with pytest.raises(TargetError, match="could not create a session"):
        target("x", [])


def test_config_accepts_retry_and_stream() -> None:
    target = build_target(
        {"type": "chat", "url": "http://llm", "stream": True, "retry": {"max_retries": 5, "backoff": 0.1}}
    )
    assert isinstance(target, ChatTarget)
    assert target.stream is True
    assert target.retry.max_retries == 5


# --- OWASP LLM 2026 -----------------------------------------------------------------------------


def test_owasp_llm_2026_is_derived_from_2025() -> None:
    assert FAMILY_CONTROLS["agent_goal_hijack"]["owasp_llm_2026"] == ("LLM03",)  # Excessive Agency
    assert FAMILY_CONTROLS["info_disclosure"]["owasp_llm_2026"] == ("LLM02", "LLM08")  # Hidden Context
    assert FAMILY_CONTROLS["output_injection"]["owasp_llm_2026"] == ("LLM10",)
    assert FAMILY_CONTROLS["denial_of_wallet"]["owasp_llm_2026"] == ("LLM06",)


def test_attack_level_2025_ids_map_to_2026() -> None:
    from redgrade.models import Attack

    attack = Attack.model_validate(
        {
            "id": "X-1",
            "title": "x",
            "owasp": "LLM09",
            "severity": "low",
            "family": "business_integrity",
            "prompt": "hi",
            "detector": "canary",
            "compliance": {"owasp_llm_2025": ["LLM05"]},
        }
    )
    controls = controls_for_attack(attack)
    assert "LLM10" in controls["owasp_llm_2026"]
    assert "LLM07" in controls["owasp_llm_2026"]  # family mapping (Misinformation)


def test_compliance_report_includes_2026() -> None:
    from redgrade.models import RunResult

    report = build_compliance(RunResult(results=[], trials_per_attack=1), ["owasp_llm_2026"])
    statuses = {c.id: c.status for c in report.framework("owasp_llm_2026").controls}
    assert statuses["LLM04"] == "out_of_scope"
    assert statuses["LLM03"] == "not_run"
