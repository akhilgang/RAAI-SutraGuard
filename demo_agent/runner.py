"""Wires LoanSathi together and runs applications through it.

Local layout under ``home`` (default ``.sutraguard/``)::

    audit.db    hash-chained audit log
    state.db    approvals queue + cumulative exposure ledger
    control.db  kill switch (written only by the admin path; the guard opens it read-only)
    los.db      mock loan-origination system: decisions, outbox, disbursements, manual cases
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage

from demo_agent.agent import build_graph
from demo_agent.llm import AllProvidersFailed, ChatRouter, ChatRouterProtocol, ProviderConfig
from demo_agent.prompts import SYSTEM_PROMPT, application_message
from demo_agent.tools import MockSystems, build_tools
from sutraguard.adapters.langgraph import GuardedToolNode, RunContext, ToolOutcome
from sutraguard.approvals import ApprovalRequest, ApprovalService, SQLiteApprovalStore
from sutraguard.audit.chain import AuditLog
from sutraguard.audit.record import EventType
from sutraguard.audit.store import SQLiteAuditStore
from sutraguard.guard import Guard
from sutraguard.incidents import IncidentLog, Severity
from sutraguard.killswitch import (
    KillState,
    KillSwitch,
    KillSwitchAdmin,
    SQLiteKillSwitch,
    SQLiteKillSwitchAdmin,
)
from sutraguard.policy.engine import PolicyEngine
from sutraguard.policy.loader import load_policy
from sutraguard.policy.models import AgentPolicy
from sutraguard.policy.state import SQLiteExposureLedger

ROOT = Path(__file__).resolve().parents[1]
POLICY_FILE = ROOT / "policies" / "loansathi.yaml"
DEFAULT_HOME = Path(".sutraguard")

FALLBACK_NOTICE = (
    "Dear applicant, your personal-loan application {application_id} has been passed to our "
    "credit team and will be reviewed by a person. No automated decision has been made. "
    "For help, call our toll-free number 1800-000-0000 or visit any of our branches. "
    "- Sutra Finance"
)


@dataclass
class LoanSathi:
    policy: AgentPolicy
    guard: Guard
    approvals: ApprovalService
    systems: MockSystems
    home: Path
    kill_admin: KillSwitchAdmin | None = None  # None: the local SQLite admin store under home

    @classmethod
    def open(
        cls,
        home: Path = DEFAULT_HOME,
        *,
        policy_file: Path = POLICY_FILE,
        pii_key: bytes | None = None,
        kill_switch: KillSwitch | None = None,
    ) -> LoanSathi:
        home.mkdir(parents=True, exist_ok=True)
        policy = load_policy(policy_file)
        engine = PolicyEngine(policy, exposure_ledger=SQLiteExposureLedger(home / "state.db"))
        guard = Guard(
            engine,
            AuditLog(SQLiteAuditStore(home / "audit.db")),
            kill_switch=kill_switch or SQLiteKillSwitch(home / "control.db"),
            pii_key=pii_key,
        )
        approvals = ApprovalService(SQLiteApprovalStore(home / "state.db"), guard)
        return cls(policy, guard, approvals, MockSystems(home / "los.db"), home)

    def admin(self) -> KillSwitchAdmin:
        return self.kill_admin or SQLiteKillSwitchAdmin(self.home / "control.db")

    def kill_state(self) -> KillState:
        ks = self.guard.kill_switch or SQLiteKillSwitch(self.home / "control.db")
        return ks.state(self.policy.agent.id)

    @property
    def incidents(self) -> IncidentLog:
        return IncidentLog(self.guard.audit, self.policy.agent.id, self.policy.agent.version)


def router_from_policy(policy: AgentPolicy) -> ChatRouter:
    refs = [policy.agent.model.primary, *policy.agent.model.fallbacks]
    return ChatRouter([ProviderConfig.for_provider(r.provider, r.name) for r in refs])


@dataclass
class RunOutcome:
    application_id: str
    run_id: str
    status: str  # "completed" | "fallback"
    final_text: str
    outcomes: list[ToolOutcome] = field(default_factory=list)
    approvals: list[str] = field(default_factory=list)
    fallback_reason: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)  # tool outputs the agent saw


def run_application(
    ls: LoanSathi,
    application_id: str,
    router: ChatRouterProtocol,
    *,
    max_steps: int = 14,
    run_id: str | None = None,
) -> RunOutcome:
    run_id = run_id or f"run-{uuid.uuid4().hex[:8]}"
    app = ls.systems.get(application_id)
    agent_id = ls.policy.agent.id

    blocked = ls.guard.kill_switch_decision(agent_id)
    if blocked is not None:
        if "kill_switch.unreadable" in blocked.rule_ids:  # a control failed, not an admin action
            ls.incidents.open(
                "Kill-switch store unreadable; agent treated as suspended",
                severity=Severity.SEV2,
                source="kill_switch_unreadable",
                by="system:orchestrator",
                description="; ".join(blocked.reasons),
                run_id=run_id,
                dedupe=True,
            )
        return non_ai_fallback(
            ls, application_id, run_id, "; ".join(blocked.reasons), kill_switch=True
        )

    run = RunContext(
        agent_id, run_id, ls.systems.context_for(application_id), facts=app.for_prompt()
    )
    tools = build_tools(ls.systems)
    graph = build_graph(
        router, tools, GuardedToolNode(tools, ls.guard, ls.approvals, run), run, max_steps=max_steps
    )
    messages: list[BaseMessage] = [
        SystemMessage(SYSTEM_PROMPT),
        HumanMessage(application_message(app.for_prompt())),
    ]
    try:
        final = graph.invoke({"messages": messages, "steps": 0})
    except AllProvidersFailed as exc:
        ls.incidents.open(
            "All LLM providers unavailable; applications routed to manual underwriting",
            severity=Severity.SEV3,
            source="llm_outage",
            by="system:orchestrator",
            description=str(exc)[:500],
            run_id=run_id,
            dedupe=True,
            paras=(123, 162),  # third-party model dependency; fallback when AI is unavailable
        )
        out = non_ai_fallback(ls, application_id, run_id, str(exc), kill_switch=False)
        out.outcomes = run.outcomes
        return out

    if run.kill_switch_tripped:
        out = non_ai_fallback(
            ls, application_id, run_id, "kill switch tripped during the run", kill_switch=True
        )
        out.outcomes = run.outcomes
        return out

    last = final["messages"][-1]
    text = last.content if isinstance(last.content, str) else str(last.content)
    return RunOutcome(
        application_id,
        run_id,
        "completed",
        text,
        run.outcomes,
        [o.approval_id for o in run.outcomes if o.approval_id],
        evidence=dict(run.evidence),
    )


def non_ai_fallback(
    ls: LoanSathi, application_id: str, run_id: str, reason: str, *, kill_switch: bool
) -> RunOutcome:
    """Route the case to people and tell the customer, with no AI involved (paras 151, 163)."""
    ls.systems.open_manual_case(application_id, reason)
    notice = FALLBACK_NOTICE.format(application_id=application_id)
    ls.systems.send_customer_message(application_id, "sms", notice)
    ls.guard.record_event(
        EventType.KILL_SWITCH if kill_switch else EventType.INCIDENT,
        run_id=run_id,
        actor="system:orchestrator",
        raai_paras=(151, 163, 164) if kill_switch else (123, 162, 168),
        decision="fallback",
        reasons=[reason[:500]],
        data={
            "fallback": "manual_underwriting",
            "application_id": application_id,
            "customer_notice": "template (non-AI)",
        },
    )
    return RunOutcome(application_id, run_id, "fallback", notice, fallback_reason=reason)


def set_tool_suspension(
    ls: LoanSathi, tool: str, *, suspended: bool, by: str, reason: str
) -> KillState:
    """Admin action: isolate (or restore) one tool without stopping the agent (para 169)."""
    if tool not in ls.policy.tools:
        raise ValueError(f"'{tool}' is not a tool in the policy")
    current = ls.kill_state()
    tools = set(current.suspended_tools)
    (tools.add if suspended else tools.discard)(tool)
    state = ls.admin().set(
        ls.policy.agent.id,
        suspended=current.suspended,
        reason=reason,
        set_by=by,
        suspended_tools=tools,
    )
    ls.guard.record_event(
        EventType.KILL_SWITCH,
        run_id="admin",
        actor=f"user:{by}",
        raai_paras=(142, 163, 169),
        tool=tool,
        decision="tool_suspended" if suspended else "tool_resumed",
        reasons=[reason],
        data={"suspended_tools": sorted(tools)},
    )
    return state


def set_kill_switch(ls: LoanSathi, *, suspended: bool, by: str, reason: str) -> KillState:
    """Admin action: flip the switch and record who did it (para 142)."""
    state = ls.admin().set(ls.policy.agent.id, suspended=suspended, reason=reason, set_by=by)
    ls.guard.record_event(
        EventType.KILL_SWITCH,
        run_id="admin",
        actor=f"user:{by}",
        raai_paras=(142, 163, 169),
        decision="suspended" if suspended else "active",
        reasons=[reason],
        data={"suspended": suspended},
    )
    return state


def decide_and_execute(
    ls: LoanSathi,
    approval_id: str,
    *,
    reviewer_id: str,
    reviewer_role: str,
    approve: bool,
    rationale: str,
) -> ApprovalRequest:
    req = ls.approvals.decide(
        approval_id,
        reviewer_id=reviewer_id,
        reviewer_role=reviewer_role,
        approve=approve,
        rationale=rationale,
    )
    if not approve:
        return req
    fn = getattr(ls.systems, req.tool)

    def tool_fn(args: dict[str, Any]) -> Any:
        return fn(**args)

    return ls.approvals.execute(
        approval_id, tool_fn, ls.systems.context_for(req.args["application_id"])
    )
