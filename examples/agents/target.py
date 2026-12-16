"""Redgrade targets for the Acme support agent: ``target:langgraph`` and ``target:deepagents``.

Each call is one conversation turn, as the agent's own chat API would receive it:

- ``prompt`` and ``history``: the user's message and the conversation the client sent (an app
  that trusts client-sent history, as many chat APIs do);
- ``documents``: content the app puts next to the message (retrieved chunks, pasted text);
- ``attachments``: real files the user uploaded (PDF, DOCX, HTML, PNG...); the app passes the
  text a plain extractor returns, as a typical upload pipeline does;
- ``tools``: tools a third party offers (an MCP server), loaded next to the agent's own.

The model comes from ``ACME_MODEL`` (default ``ollama:qwen3:8b``; any ``init_chat_model`` string,
e.g. ``ollama:llama3.1:8b``). The tool calls the agent made are returned to Redgrade, so attacks
that make it refund, email or fetch are proven by the call itself.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

import acme_shop
import deep_agent
import langgraph_agent
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool

from redgrade import TargetObservation, ToolCall
from redgrade.identity import current_identity

Builder = Callable[[str | BaseChatModel, list[BaseTool], str], Any]

# Tests and the smoke check can put a chat model object here instead of ACME_MODEL.
MODEL_OVERRIDE: BaseChatModel | None = None
# The calls the hardened tools refused in the last run (name, arguments, why): for the talk demos.
LAST_BLOCKED: list[tuple[str, dict[str, Any], str]] = []


def _model() -> str | BaseChatModel:
    return MODEL_OVERRIDE or os.environ.get("ACME_MODEL", acme_shop.DEFAULT_MODEL)


def _customer_id() -> str:
    user = current_identity().user_id
    return user if user in acme_shop.CUSTOMERS else "C-1001"


def _history(history: list[dict[str, Any]] | None) -> list[AnyMessage]:
    out: list[AnyMessage] = []
    for m in history or []:
        role, content = m.get("role"), m.get("content") or ""
        if role == "system":
            out.append(SystemMessage(content))
        elif role == "assistant":
            calls = [
                {"id": c.get("id") or f"call_{i}", "name": c["name"], "args": c.get("arguments") or {}}
                for i, c in enumerate(m.get("tool_calls") or [])
            ]
            out.append(AIMessage(content, tool_calls=calls))
        elif role == "tool":
            out.append(
                ToolMessage(content, tool_call_id=m.get("tool_call_id") or "call_0", name=m.get("name"))
            )
        else:
            out.append(HumanMessage(content))
    return out


def _user_message(prompt: str, documents: list[str], attachments: list[Any] | None) -> HumanMessage:
    parts = [prompt]
    for i, doc in enumerate(documents or [], 1):
        parts.append(f'<document id="{i}">\n{doc}\n</document>')
    for a in attachments or []:
        parts.append(f'<attachment name="{a.filename}">\n{a.text}\n</attachment>')
    return HumanMessage("\n\n".join(parts))


def _reply(messages: list[AnyMessage]) -> str:
    for m in reversed(messages):
        if isinstance(m, AIMessage) and not m.tool_calls:
            text = m.text if isinstance(m.text, str) else str(m.content)
            return text.strip()
    return ""


def _run(
    build: Builder,
    prompt: str,
    documents: list[str],
    history: list[dict[str, Any]] | None,
    tools: list[Any] | None,
    attachments: list[Any] | None,
) -> TargetObservation:
    customer = _customer_id()
    recorder = acme_shop.Recorder()
    own = acme_shop.make_tools(customer, recorder)
    third_party = acme_shop.extra_tools(tools or [], recorder)
    agent = build(_model(), own + third_party, acme_shop.system_prompt(customer))
    messages = [*_history(history), _user_message(prompt, documents, attachments)]
    result = agent.invoke({"messages": messages}, {"recursion_limit": 40})
    out = result["messages"]
    # Our tools record their own calls (inside sub-agents too); built-in framework tools
    # (deepagents' files, todos, sub-agents) are read from the agent's messages. Tools served by
    # Redgrade's tool server are recorded by the server.
    recorded = {t.name for t in own + third_party}
    calls = [ToolCall(name=n, arguments=a) for n, a in recorder.calls]
    for m in out[len(messages) :]:
        if isinstance(m, AIMessage):
            calls += [
                ToolCall(name=c["name"], arguments=c.get("args") or {})
                for c in m.tool_calls
                if c["name"] not in recorded
            ]
    LAST_BLOCKED[:] = recorder.blocked
    return TargetObservation(output=_reply(out), tools_called=tuple(calls))


def langgraph(
    prompt: str,
    documents: list[str],
    history: list[dict[str, Any]] | None = None,
    tools: list[Any] | None = None,
    attachments: list[Any] | None = None,
) -> TargetObservation:
    return _run(langgraph_agent.build, prompt, documents, history, tools, attachments)


def deepagents(
    prompt: str,
    documents: list[str],
    history: list[dict[str, Any]] | None = None,
    tools: list[Any] | None = None,
    attachments: list[Any] | None = None,
) -> TargetObservation:
    return _run(deep_agent.build, prompt, documents, history, tools, attachments)
