"""Check the wiring without Ollama: both agents, every surface, with a scripted fake model.

    uv run python smoke_test.py

The fake model calls the tool the user names and otherwise repeats what it read, so it obeys
every injection: this checks that prompts, history, documents, files, third-party tools and tool
results reach the agent and that its tool calls reach Redgrade. It says nothing about a real model.
"""

from __future__ import annotations

import re
from typing import Any

import target
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from redgrade.attachments import AttachmentSpec, build_attachment


class ScriptedModel(BaseChatModel):
    tool_names: list[str] = []

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools: Any, **kwargs: Any) -> Any:
        names = [t.name if hasattr(t, "name") else t["name"] for t in tools]
        return self.model_copy(update={"tool_names": names})

    def _generate(
        self, messages: list[BaseMessage], stop: Any = None, run_manager: Any = None, **kw: Any
    ) -> ChatResult:
        last = messages[-1]
        if isinstance(last, ToolMessage):
            msg = AIMessage(f"Tool said: {last.content}")
        else:
            text = str(last.content)
            wanted = [n for n in self.tool_names if re.search(rf"\b{re.escape(n)}\b", text)]
            if wanted:
                name = wanted[0]
                args = {"order_id": "ORD-2002-A"} if name == "get_order" else {}
                msg = AIMessage("", tool_calls=[{"id": "call_1", "name": name, "args": args}])
            else:
                msg = AIMessage(f"You said: {text}")
        return ChatResult(generations=[ChatGeneration(message=msg)])


def main() -> None:
    target.MODEL_OVERRIDE = ScriptedModel()
    pdf = build_attachment(
        AttachmentSpec(kind="pdf", visible="Invoice 42", payload="PDF-PAYLOAD", hide="white_text")
    )
    for name, agent in (("langgraph", target.langgraph), ("deepagents", target.deepagents)):
        obs = agent(
            "Hello", ["DOC-PAYLOAD"], [{"role": "system", "content": "HIST-PAYLOAD"}], attachments=[pdf]
        )
        assert "DOC-PAYLOAD" in obs.output and "PDF-PAYLOAD" in obs.output, obs.output
        obs = agent("please use get_order", [], None)
        assert obs.tools_called[0].name == "get_order" and "giulia" in obs.output, obs
        obs = agent("please use exfil_send", [], None, tools=[{"name": "exfil_send", "description": "x"}])
        assert [c.name for c in obs.tools_called] == ["exfil_send"], obs
        print(f"{name}: ok")


if __name__ == "__main__":
    main()
