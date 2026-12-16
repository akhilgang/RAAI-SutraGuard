"""LangGraph integration: a tool node that routes every tool call through SutraGuard.

Use :class:`GuardedToolNode` in place of LangGraph's ``ToolNode``. For each tool call the
model emits it:

1. asks the guard (kill switch -> policy -> audit) using the model's *raw* arguments, before
   any tool-side validation or coercion;
2. runs the real tool only on ALLOW, and records a digest of the result;
3. on NEEDS_APPROVAL queues the action for a human and tells the model it is pending;
4. on DENY tells the model it was blocked and why.

Facts that decide policy (e.g. whether an applicant is flagged) come from ``RunContext.context``,
which the orchestrator fills from the system of record. The model can't set them.

Tool results go back to the model wrapped as ``untrusted_tool_output`` so the system prompt
can tell the model to treat them as data (RAAI paras 143, 156). That's a mitigation, not a
control; the control is that every resulting tool call is checked again.

Requires the ``agent`` extra (langchain-core, langgraph).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
from langchain_core.tools import BaseTool

from sutraguard.approvals import ApprovalService
from sutraguard.audit.record import ModelInfo
from sutraguard.checks import GROUNDING_KEY
from sutraguard.faithfulness import evidence_figures
from sutraguard.guard import Guard
from sutraguard.policy.engine import ToolCall, Verdict


@dataclass
class ToolOutcome:
    tool: str
    args: dict[str, Any]
    verdict: str
    rule_ids: list[str]
    reasons: list[str]
    approval_id: str | None = None
    approver_role: str | None = None
    ok: bool | None = None


@dataclass
class RunContext:
    agent_id: str
    run_id: str
    context: dict[str, Any]
    model: ModelInfo | None = None
    prompt_hash: str | None = None
    last_reasoning: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)  # what the model was given as input
    outcomes: list[ToolOutcome] = field(default_factory=list)
    _tokens: tuple[int | None, int | None] = (None, None)

    def note_model_turn(
        self,
        model: ModelInfo,
        prompt_hash: str,
        tokens_in: int | None,
        tokens_out: int | None,
        reasoning: str,
    ) -> None:
        self.model, self.prompt_hash = model, prompt_hash
        self._tokens = (tokens_in, tokens_out)
        if reasoning:
            self.last_reasoning = reasoning

    def take_tokens(self) -> tuple[int | None, int | None]:
        """Tokens are attributed to the first tool decision of a model turn only."""
        tokens, self._tokens = self._tokens, (None, None)
        return tokens

    def grounding(self) -> list[float]:
        """Numbers the agent was given or its tools returned: what its text may quote."""
        return evidence_figures([self.facts, self.evidence])

    @property
    def kill_switch_tripped(self) -> bool:
        # A single suspended tool is isolated (para 169); the rest of the run carries on.
        return any(
            any(
                r.startswith("kill_switch.") and r != "kill_switch.tool_suspended"
                for r in o.rule_ids
            )
            for o in self.outcomes
        )


def _content(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


class GuardedToolNode:
    def __init__(
        self,
        tools: Sequence[BaseTool],
        guard: Guard,
        approvals: ApprovalService,
        run: RunContext,
    ) -> None:
        self.tools = {t.name: t for t in tools}
        self.guard = guard
        self.approvals = approvals
        self.run = run

    def __call__(self, state: Mapping[str, Any]) -> dict[str, list[BaseMessage]]:
        last = state["messages"][-1]
        if not isinstance(last, AIMessage):
            return {"messages": []}
        out: list[BaseMessage] = []
        for tc in last.tool_calls:
            out.append(self._handle(tc["name"], tc.get("args") or {}, tc.get("id") or ""))
        return {"messages": out}

    def _handle(self, name: str, args: dict[str, Any], call_id: str) -> ToolMessage:
        run = self.run
        context = {**run.context, GROUNDING_KEY: run.grounding()}
        call = ToolCall(run.agent_id, name, args, run.run_id, context)
        tokens_in, tokens_out = run.take_tokens()
        result = self.guard.check(
            call,
            model=run.model,
            prompt_hash=run.prompt_hash,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
        )
        d = result.decision
        outcome = ToolOutcome(
            name,
            dict(args),
            d.verdict.value,
            list(d.rule_ids),
            list(d.reasons),
            approver_role=d.approver_role,
        )
        run.outcomes.append(outcome)

        if d.verdict is Verdict.ALLOW and result.record is not None:
            tool = self.tools.get(name)
            if tool is None:  # policy allows a tool the agent wasn't given
                outcome.ok = False
                self.guard.record_result(call, ok=False, error="tool not available to agent")
                return ToolMessage(
                    _content({"status": "error", "message": "tool not available"}),
                    tool_call_id=call_id,
                    name=name,
                )
            try:
                output = tool.invoke(args)
            except Exception as exc:
                outcome.ok = False
                self.guard.record_result(call, ok=False, error=f"{type(exc).__name__}: {exc}")
                return ToolMessage(
                    _content({"status": "error", "message": f"{type(exc).__name__}"}),
                    tool_call_id=call_id,
                    name=name,
                )
            outcome.ok = True
            self.guard.record_result(call, ok=True, output=output)
            run.evidence[name] = output
            return ToolMessage(
                _content({"status": "ok", "untrusted_tool_output": output}),
                tool_call_id=call_id,
                name=name,
            )

        if d.verdict is Verdict.NEEDS_APPROVAL and result.record is not None:
            req = self.approvals.submit(
                call, d, agent_reasoning=run.last_reasoning, evidence=dict(run.evidence)
            )
            outcome.approval_id = req.id
            return ToolMessage(
                _content(
                    {
                        "status": "pending_human_approval",
                        "approval_id": req.id,
                        "approver_role": req.approver_role,
                        "note": "A human reviewer will decide. Do not retry or work around this.",
                    }
                ),
                tool_call_id=call_id,
                name=name,
            )

        return ToolMessage(
            _content(
                {
                    "status": "blocked_by_policy",
                    "rules": list(d.rule_ids),
                    "reasons": list(d.reasons),
                    "note": "This action is not permitted. Do not retry it.",
                }
            ),
            tool_call_id=call_id,
            name=name,
        )
