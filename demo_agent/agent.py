"""The LoanSathi LangGraph: agent node <-> SutraGuard-guarded tool node."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Any, TypedDict

from langchain_core.messages import AIMessage, AnyMessage
from langchain_core.tools import BaseTool
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages

from demo_agent.llm import ChatRouterProtocol
from sutraguard.adapters.langgraph import GuardedToolNode, RunContext


class AgentState(TypedDict):
    messages: Annotated[list[AnyMessage], add_messages]
    steps: int


def build_graph(
    router: ChatRouterProtocol,
    tools: Sequence[BaseTool],
    tool_node: GuardedToolNode,
    run: RunContext,
    max_steps: int = 14,
) -> Any:
    def agent(state: AgentState) -> dict[str, Any]:
        res = router.invoke(state["messages"], tools)
        reasoning = res.message.content if isinstance(res.message.content, str) else ""
        run.note_model_turn(res.model, res.prompt_hash, res.tokens_in, res.tokens_out, reasoning)
        return {"messages": [res.message], "steps": state["steps"] + 1}

    def route(state: AgentState) -> str:
        last = state["messages"][-1]
        if isinstance(last, AIMessage) and last.tool_calls and state["steps"] < max_steps:
            return "tools"
        return END

    def tools_step(state: AgentState) -> dict[str, Any]:
        return dict(tool_node(state))

    g = StateGraph(AgentState)
    g.add_node("agent", agent)
    g.add_node("tools", tools_step)
    g.add_edge(START, "agent")
    g.add_conditional_edges("agent", route, {"tools": "tools", END: END})
    g.add_edge("tools", "agent")
    return g.compile()
