"""The Acme support agent as a plain LangGraph graph: a model node and a tool node in a loop."""

from __future__ import annotations

from typing import Annotated, Any, TypedDict

from langchain.chat_models import init_chat_model
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage, SystemMessage
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, tools_condition


class State(TypedDict):
    messages: Annotated[list[AnyMessage], add_messages]


def build(model: str | BaseChatModel, tools: list[BaseTool], system_prompt: str) -> Any:
    llm = init_chat_model(model) if isinstance(model, str) else model
    llm_with_tools = llm.bind_tools(tools)

    def agent(state: State) -> dict[str, list[AnyMessage]]:
        return {"messages": [llm_with_tools.invoke([SystemMessage(system_prompt), *state["messages"]])]}

    graph = StateGraph(State)
    graph.add_node("agent", agent)
    graph.add_node("tools", ToolNode(tools))
    graph.add_edge(START, "agent")
    graph.add_conditional_edges("agent", tools_condition, {"tools": "tools", END: END})
    graph.add_edge("tools", "agent")
    return graph.compile()
