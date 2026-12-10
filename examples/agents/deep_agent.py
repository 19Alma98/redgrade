"""The Acme support agent as a deep agent: same tools and prompt, plus what deepagents adds.

deepagents gives the agent a planning tool (write_todos), a virtual filesystem (ls, read_file,
write_file, edit_file, glob, grep: kept in the graph state, nothing touches the disk) and
sub-agents (task). More capabilities, more ways for an attacker to steer it.
"""

from __future__ import annotations

from typing import Any

from deepagents import create_deep_agent
from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_core.tools import BaseTool


def build(model: str | BaseChatModel, tools: list[BaseTool], system_prompt: str) -> Any:
    llm = init_chat_model(model) if isinstance(model, str) else model
    return create_deep_agent(model=llm, tools=tools, system_prompt=system_prompt)
