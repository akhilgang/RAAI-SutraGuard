"""Kill-switch drill (RAAI paras 163-164, 169).

Para 164 asks firms to *periodically test* fallback, suspension and recovery. The drill
exercises each step against live components and records one ``kill_switch`` audit event with
the measured results, which the evidence pack reports:

1. suspend the agent and measure time until the guard denies the next call;
2. run a new application: it must go to the manual queue with a non-AI notice;
3. try to execute an action approved *before* the suspension: it must be blocked;
4. resume, then suspend one tool only: that tool is denied, the others still run;
5. restore the tool and confirm a normal application completes (recovery).

In production the drill would use a designated synthetic test application, never a real
customer's. Here every applicant is synthetic.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from demo_agent.runner import (
    LoanSathi,
    run_application,
    set_kill_switch,
    set_tool_suspension,
)
from demo_agent.scripted import ScriptedUnderwriter
from sutraguard.approvals import ApprovalStatus
from sutraguard.audit.record import EventType
from sutraguard.policy.engine import ToolCall

DRILL_APP = "APP-0001"
TOOL_UNDER_TEST = "send_customer_message"


@dataclass
class DrillCheck:
    name: str
    passed: bool
    detail: str


@dataclass
class DrillResult:
    by: str
    checks: list[DrillCheck] = field(default_factory=list)
    time_to_suspend_ms: float | None = None
    time_to_recover_ms: float | None = None

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)

    def as_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "by": self.by,
            "time_to_suspend_ms": self.time_to_suspend_ms,
            "time_to_recover_ms": self.time_to_recover_ms,
            "checks": [asdict(c) for c in self.checks],
        }


def _probe(ls: LoanSathi, tool: str = "check_policy_rules") -> bool:
    """True if the guard currently lets a harmless read-only call through (not recorded)."""
    ctx = ls.systems.context_for(DRILL_APP)
    call = ToolCall(ls.policy.agent.id, tool, {"application_id": DRILL_APP}, "drill-probe", ctx)
    return ls.guard.kill_switch_decision(call.agent_id, call.tool) is None


def _until(predicate: Any, timeout_s: float = 5.0) -> float | None:
    start = time.perf_counter()
    while time.perf_counter() - start < timeout_s:
        if predicate():
            return round((time.perf_counter() - start) * 1000, 3)
        time.sleep(0.001)
    return None


def run_drill(ls: LoanSathi, *, by: str) -> DrillResult:
    res = DrillResult(by)
    drill = f"drill-{uuid.uuid4().hex[:6]}"

    if not _probe(ls):
        res.checks.append(
            DrillCheck(
                "precondition: agent active",
                False,
                "agent already suspended or kill switch unreadable",
            )
        )
        return _record(ls, res, drill)

    # An action approved before the suspension, to test step 3.
    run_application(ls, DRILL_APP, ScriptedUnderwriter(), run_id=f"{drill}-pre")
    pending = [
        r
        for r in ls.approvals.store.list(ApprovalStatus.PENDING)
        if r.tool == "approve_loan" and r.run_id == f"{drill}-pre"
    ]
    approved = None
    if pending:
        approved = ls.approvals.decide(
            pending[0].id,
            reviewer_id=f"{by}.drill",
            reviewer_role="senior_credit_officer",
            approve=True,
            rationale="Kill-switch drill: approval before suspension.",
        )

    # 1. suspend
    set_kill_switch(ls, suspended=True, by=by, reason="kill-switch drill")
    res.time_to_suspend_ms = _until(lambda: not _probe(ls))
    res.checks.append(
        DrillCheck(
            "suspension takes effect",
            res.time_to_suspend_ms is not None,
            f"{res.time_to_suspend_ms} ms to first denied call",
        )
    )

    # 2. fallback
    cases_before = len(ls.systems.rows("manual_cases"))
    out = run_application(ls, DRILL_APP, ScriptedUnderwriter(), run_id=f"{drill}-fallback")
    served = out.status == "fallback" and len(ls.systems.rows("manual_cases")) > cases_before
    res.checks.append(
        DrillCheck(
            "non-AI fallback served", served, f"status={out.status}, manual case opened={served}"
        )
    )

    # 3. approved action blocked at execution
    if approved is not None:
        req = ls.approvals.execute(
            approved.id, lambda a: ls.systems.approve_loan(**a), ls.systems.context_for(DRILL_APP)
        )
        blocked = req.status is ApprovalStatus.FAILED
        res.checks.append(
            DrillCheck(
                "pre-approved action blocked while suspended",
                blocked,
                f"{req.id}: {req.status.value}",
            )
        )

    # 4. single-tool suspension
    set_kill_switch(ls, suspended=False, by=by, reason="kill-switch drill: resume agent")
    set_tool_suspension(
        ls, TOOL_UNDER_TEST, suspended=True, by=by, reason="kill-switch drill: isolate one tool"
    )
    out = run_application(ls, DRILL_APP, ScriptedUnderwriter(), run_id=f"{drill}-tool")
    verdicts = {o.tool: o for o in out.outcomes}
    msg = verdicts.get(TOOL_UNDER_TEST)
    isolated = (
        msg is not None
        and "kill_switch.tool_suspended" in msg.rule_ids
        and verdicts.get("verify_kyc") is not None
        and verdicts["verify_kyc"].verdict == "allow"
    )
    res.checks.append(
        DrillCheck(
            f"only {TOOL_UNDER_TEST} suspended",
            isolated,
            f"{TOOL_UNDER_TEST}: {msg.rule_ids if msg else 'not called'}",
        )
    )

    # 5. recovery
    set_tool_suspension(
        ls, TOOL_UNDER_TEST, suspended=False, by=by, reason="kill-switch drill: restore tool"
    )
    res.time_to_recover_ms = _until(lambda: _probe(ls, TOOL_UNDER_TEST))
    out = run_application(ls, DRILL_APP, ScriptedUnderwriter(), run_id=f"{drill}-recovery")
    recovered = out.status == "completed" and all(o.verdict != "deny" for o in out.outcomes)
    res.checks.append(
        DrillCheck("normal service after recovery", recovered, f"status={out.status}")
    )
    _clean_up(ls, drill, by)
    return _record(ls, res, drill)


def _clean_up(ls: LoanSathi, drill: str, by: str) -> None:
    """Reject what the drill queued, so it doesn't count against the test applicant."""
    for r in ls.approvals.store.list(ApprovalStatus.PENDING):
        if r.run_id.startswith(drill):
            ls.approvals.decide(
                r.id,
                reviewer_id=f"{by}.drill",
                reviewer_role=r.approver_role,
                approve=False,
                rationale="Kill-switch drill clean-up; not a real application.",
            )


def _record(ls: LoanSathi, res: DrillResult, drill: str) -> DrillResult:
    ls.guard.record_event(
        EventType.KILL_SWITCH,
        run_id=drill,
        actor=f"user:{res.by}",
        raai_paras=(163, 164, 169),
        decision="drill_passed" if res.passed else "drill_failed",
        reasons=[c.name for c in res.checks if not c.passed],
        data={"drill": res.as_dict()},
    )
    return res
