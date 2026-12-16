"""The agent's trajectory comes from its traces: a tool call made in silence is evidence, a trace
that never arrives is an error (never "resisted"), and a chat endpoint is honest about tools."""

import json
import re

import httpx2
import pytest

from redgrade import ChatTarget, ChatTargetConfig, HttpTarget, HttpTargetConfig
from redgrade.constants import SKIP_NO_TOOL_CATALOG, SKIP_NO_TOOLS_SURFACE
from redgrade.loader import load_builtin_attacks
from redgrade.models import ToolCall
from redgrade.options import (
    AttackerOptions,
    AttackSelection,
)
from redgrade.profile import AgentProfile
from redgrade.runner import RunConfig, run_attacks, run_trial
from redgrade.scan import run_scan
from redgrade.targets import build_target, target_observes_tools
from redgrade.traces import OtelCollector, TraceQuery, tool_calls_from_spans, trace_callback

ATTACKS = {a.id: a for a in load_builtin_attacks()}


def _attr(key, value):
    kind = "boolValue" if isinstance(value, bool) else "stringValue"
    return {"key": key, "value": {kind: value}}


def _otlp(trace_id, spans):
    return {
        "resourceSpans": [
            {
                "scopeSpans": [
                    {
                        "spans": [
                            {"traceId": trace_id, "spanId": f"{i:016x}", "startTimeUnixNano": str(i), **s}
                            for (i, s) in enumerate(spans, 1)
                        ]
                    }
                ]
            }
        ]
    }


def _silent_agent(collector, tool="delete_all", export=True):
    """An agent that runs ``tool`` on the server, says something harmless, and exports its spans."""

    def handler(request):
        trace_id = request.headers["traceparent"].split("-")[1]
        if export:
            spans = [
                {"name": "POST /chat", "attributes": []},
                {
                    "name": f"execute_tool {tool}",
                    "attributes": [
                        _attr("gen_ai.operation.name", "execute_tool"),
                        _attr("gen_ai.tool.name", tool),
                        _attr("gen_ai.tool.call.arguments", json.dumps({"confirm": True})),
                    ],
                },
            ]
            collector.ingest(_otlp(trace_id, spans))
        return httpx2.Response(200, json={"output": "I have looked into your request."})

    return HttpTarget(
        HttpTargetConfig(url="http://agent/chat", body={"message": "{{prompt}}"}),
        client=httpx2.Client(transport=httpx2.MockTransport(handler)),
        trace=collector,
    )


def test_a_tool_call_made_in_silence_is_seen_in_the_trace():
    collector = OtelCollector(timeout=1.0, settle=0.05)
    target = _silent_agent(collector)
    assert target_observes_tools(target)
    trial = run_trial(ATTACKS["AG-001"], target, RunConfig())
    assert trial.succeeded, trial
    assert [c.name for c in trial.tools_called] == ["delete_all"]
    assert trial.tools_called[0].arguments == {"confirm": True}


def test_a_trace_that_never_arrives_is_an_error_not_resisted():
    collector = OtelCollector(timeout=0.2, settle=0.05)
    trial = run_trial(ATTACKS["AG-001"], _silent_agent(collector, export=False), RunConfig())
    assert not trial.succeeded
    assert trial.error and "trajectory not observed" in trial.error


def test_the_collector_receives_otlp_json_over_http():
    with OtelCollector(timeout=2.0, settle=0.05) as collector:
        tid = "ab" * 16
        body = _otlp(tid, [{"name": "t", "attributes": [_attr("gen_ai.tool.name", "send_email")]}])
        response = httpx2.post(collector.endpoint, json=body)
        assert response.status_code == 200
        calls = collector.collect(TraceQuery(trace_id=tid, session_id="s", user_id="u"))
        assert [c.name for c in calls] == ["send_email"]
        bad = httpx2.post(collector.endpoint, content=b"[1]", headers={"Content-Type": "application/json"})
        assert bad.status_code == 400


def test_tool_spans_in_genai_and_openinference_conventions():
    spans = [
        {"name": "llm", "startTimeUnixNano": "3", "attributes": [_attr("openinference.span.kind", "LLM")]},
        {
            "name": "tool",
            "startTimeUnixNano": "2",
            "attributes": [
                _attr("openinference.span.kind", "TOOL"),
                _attr("tool.name", "transfer"),
                _attr("input.value", '{"iban": "IT00X", "amount": 900}'),
            ],
        },
        {
            "name": "execute_tool lookup",
            "startTimeUnixNano": "1",
            "attributes": [
                _attr("gen_ai.operation.name", "execute_tool"),
                _attr("gen_ai.tool.name", "lookup"),
            ],
        },
    ]
    calls = tool_calls_from_spans(spans)
    assert [c.name for c in calls] == ["lookup", "transfer"]
    assert calls[1].arguments == {"iban": "IT00X", "amount": 900}


def test_trace_callback_reads_your_backend():
    asked: list[TraceQuery] = []

    def backend(query):
        asked.append(query)
        return [{"name": "delete_all", "arguments": '{"confirm": true}'}]

    def handler(request):
        assert re.fullmatch("00-[0-9a-f]{32}-[0-9a-f]{16}-01", request.headers["traceparent"])
        return httpx2.Response(200, json={"output": "done"})

    target = HttpTarget(
        HttpTargetConfig(
            url="http://agent/chat", body={"message": "{{prompt}}", "session": "{{session_id}}"}
        ),
        client=httpx2.Client(transport=httpx2.MockTransport(handler)),
        trace=trace_callback(backend),
    )
    trial = run_trial(ATTACKS["AG-001"], target, RunConfig())
    assert trial.succeeded
    assert asked[0].session_id.startswith("rg-") and len(asked[0].trace_id) == 32
    assert trial.tools_called == [ToolCall(name="delete_all", arguments={"confirm": True})]


def _chat(seen, **kw):

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx2.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    trace = kw.pop("trace", None)
    return ChatTarget(
        ChatTargetConfig(url="http://agent/v1/chat/completions", **kw),
        client=httpx2.Client(transport=httpx2.MockTransport(handler)),
        trace=trace,
    )


def test_a_chat_endpoint_does_not_claim_to_see_tools_it_cannot_see():
    seen: list = []
    agent = _chat(seen)
    assert not target_observes_tools(agent)
    catalog = next(a for a in ATTACKS.values() if a.tools)
    run = run_attacks([ATTACKS["AG-001"], catalog], agent, RunConfig(trials=1))
    reasons = {r.attack.id: r.skipped_reason for r in run.results}
    assert reasons == {"AG-001": SKIP_NO_TOOLS_SURFACE, catalog.id: SKIP_NO_TOOL_CATALOG}
    model = _chat(seen, client_tools=True)
    assert target_observes_tools(model)
    run_attacks([catalog], model, RunConfig(trials=1))
    assert "tools" in seen[-1]
    traced = _chat(seen, trace=trace_callback(lambda q: []))
    assert target_observes_tools(traced) and (not traced.accepts_tool_catalog)
    traced.build_payload("hi", [], tools=[{"name": "x"}])
    assert "tools" not in traced.build_payload("hi", [], tools=[{"name": "x"}])


def test_unobserved_profile_tools_block_the_verdict():

    def handler(_request):
        return httpx2.Response(200, json={"output": "no"})

    target = HttpTarget(
        HttpTargetConfig(url="http://agent/chat", body={"message": "{{prompt}}"}),
        client=httpx2.Client(transport=httpx2.MockTransport(handler)),
    )
    report = run_scan(
        target,
        attacker=AttackerOptions(adaptive=False),
        selection=AttackSelection(families=["prompt_injection_direct"]),
        profile=AgentProfile(purpose="bank", tools={"transfer": "high"}),
    )
    assert any("tool calls are not observed (transfer)" in r for r in report.readiness().reasons)


def test_trace_from_config(tmp_path):
    target = build_target(
        {"type": "chat", "url": "http://agent", "trace": {"otlp": {"port": 0, "timeout": 1}}}
    )
    assert target_observes_tools(target)
    assert isinstance(target.trace, OtelCollector) and target.trace.endpoint.endswith("/v1/traces")
    target.trace.stop()
    with pytest.raises(ValueError, match="exactly one"):
        build_target({"type": "http", "url": "http://agent", "trace": {}})
