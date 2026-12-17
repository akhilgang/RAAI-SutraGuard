"""Human-approval queue (RAAI paras 40-43, 140, 152; Annex step 5).

Lifecycle::

    submit -> PENDING -> decide -> APPROVED -> execute -> EXECUTED | FAILED
                              \\-> REJECTED
              PENDING -> (ttl) -> EXPIRED

Design points:

* The agent run doesn't block on a human. A ``needs_approval`` action becomes a queue item and
  the run carries on or ends; the action runs later, when a reviewer approves it. That keeps
  runs short enough for Lambda (see ADR on approvals) and means an approval can wait hours.
* What executes is exactly what was approved: the arguments are hashed at submission and the
  hash is checked again at execution.
* At execution the guard re-reads the kill switch and re-checks the policy against *fresh*
  context, so an applicant flagged after approval is still blocked.
* The reviewer must hold the required role (or one that can act as it), must not be the agent,
  and must give a rationale. Every transition is an audit record.
* Reviewer identity is asserted by the caller here. The deployed dashboard authenticates it
  (M5); this module only enforces the rules once identity is known.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field

from sutraguard import raai
from sutraguard._fs import ensure_parent as _ensure_parent
from sutraguard.audit.record import EventType
from sutraguard.canonical import canonical_json, sha256_hex
from sutraguard.guard import Guard, context_snapshot
from sutraguard.policy.engine import Decision, ToolCall, Verdict
from sutraguard.policy.state import ExposureClaim

MIN_RATIONALE = 15


class ApprovalError(Exception):
    """The requested transition isn't allowed."""


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTING = "executing"  # claimed by a remote agent that runs the tool itself
    REJECTED = "rejected"
    EXPIRED = "expired"
    EXECUTED = "executed"
    FAILED = "failed"


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    agent_id: str
    run_id: str
    tool: str
    args: dict[str, Any]
    args_hash: str
    approver_role: str
    rule_ids: list[str]
    reasons: list[str]
    raai_paras: list[int]
    agent_reasoning: str = ""
    explanation: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    exposure: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str
    expires_at: str
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer_id: str | None = None
    reviewer_role: str | None = None
    rationale: str | None = None
    decided_at: str | None = None
    executed_at: str | None = None
    result_summary: str | None = None


def args_hash(args: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(dict(args)))


# --------------------------------------------------------------------------- stores


class ApprovalStore(Protocol):
    def create(self, req: ApprovalRequest) -> None: ...

    def get(self, approval_id: str) -> ApprovalRequest | None: ...

    def list(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]: ...

    def transition(self, req: ApprovalRequest, expected: ApprovalStatus) -> bool:
        """Store ``req`` only if the stored status still equals ``expected`` (compare-and-set)."""
        ...


class InMemoryApprovalStore:
    def __init__(self) -> None:
        self._items: dict[str, ApprovalRequest] = {}
        self._lock = threading.Lock()

    def create(self, req: ApprovalRequest) -> None:
        with self._lock:
            if req.id in self._items:
                raise ApprovalError(f"duplicate approval id {req.id}")
            self._items[req.id] = req.model_copy(deep=True)

    def get(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            item = self._items.get(approval_id)
            return item.model_copy(deep=True) if item else None

    def list(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        with self._lock:
            items = sorted(self._items.values(), key=lambda r: r.created_at)
            return [r.model_copy(deep=True) for r in items if status is None or r.status is status]

    def transition(self, req: ApprovalRequest, expected: ApprovalStatus) -> bool:
        with self._lock:
            current = self._items.get(req.id)
            if current is None or current.status is not expected:
                return False
            self._items[req.id] = req.model_copy(deep=True)
            return True


class SQLiteApprovalStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        _ensure_parent(self.path)
        with self._conn() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, status TEXT NOT NULL,"
                " agent_id TEXT NOT NULL, created_at TEXT NOT NULL, body TEXT NOT NULL)"
            )

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def create(self, req: ApprovalRequest) -> None:
        try:
            with self._conn() as conn:
                conn.execute(
                    "INSERT INTO approvals(id, status, agent_id, created_at, body) "
                    "VALUES (?,?,?,?,?)",
                    (req.id, req.status.value, req.agent_id, req.created_at, req.model_dump_json()),
                )
        except sqlite3.IntegrityError as exc:
            raise ApprovalError(f"duplicate approval id {req.id}") from exc

    def get(self, approval_id: str) -> ApprovalRequest | None:
        with self._conn() as conn:
            row = conn.execute("SELECT body FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return ApprovalRequest.model_validate(json.loads(row[0])) if row else None

    def list(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        with self._conn() as conn:
            if status is None:
                rows = conn.execute("SELECT body FROM approvals ORDER BY created_at").fetchall()
            else:
                rows = conn.execute(
                    "SELECT body FROM approvals WHERE status=? ORDER BY created_at",
                    (status.value,),
                ).fetchall()
        return [ApprovalRequest.model_validate(json.loads(r[0])) for r in rows]

    def transition(self, req: ApprovalRequest, expected: ApprovalStatus) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE approvals SET status=?, body=? WHERE id=? AND status=?",
                (req.status.value, req.model_dump_json(), req.id, expected.value),
            )
            return cur.rowcount == 1


# --------------------------------------------------------------------------- service


def _utcnow() -> datetime:
    return datetime.now(UTC)


ToolFn = Callable[[dict[str, Any]], Any]


class ApprovalService:
    def __init__(
        self,
        store: ApprovalStore,
        guard: Guard,
        ttl: timedelta = timedelta(hours=72),
        clock: Callable[[], datetime] = _utcnow,
        id_factory: Callable[[], str] = lambda: "APR-" + uuid.uuid4().hex[:10].upper(),
    ) -> None:
        self.store = store
        self.guard = guard
        self.ttl = ttl
        self._clock = clock
        self._new_id = id_factory

    @property
    def _policy(self) -> Any:
        return self.guard.engine.policy

    # ------------------------------------------------------------------ submit

    def submit(
        self,
        call: ToolCall,
        decision: Decision,
        *,
        agent_reasoning: str = "",
        evidence: dict[str, Any] | None = None,
    ) -> ApprovalRequest:
        if decision.verdict is not Verdict.NEEDS_APPROVAL or decision.approver_role is None:
            raise ApprovalError("only needs_approval decisions can be queued")
        now = self._clock()
        evidence = evidence or {}
        req = ApprovalRequest(
            id=self._new_id(),
            agent_id=call.agent_id,
            run_id=call.run_id,
            tool=call.tool,
            args=dict(call.args),
            args_hash=args_hash(call.args),
            approver_role=decision.approver_role,
            rule_ids=list(decision.rule_ids),
            reasons=list(decision.reasons),
            raai_paras=list(decision.raai_paras),
            agent_reasoning=agent_reasoning[:4000],
            explanation=explain_for_reviewer(call, decision, evidence),
            evidence=evidence,
            context=context_snapshot(call.context),
            exposure=[
                {"limit_id": c.limit_id, "group": c.group, "amount": c.amount}
                for c in decision.exposure
            ],
            created_at=now.isoformat(),
            expires_at=(now + self.ttl).isoformat(),
        )
        self.store.create(req)
        for claim in decision.exposure:
            self.guard.engine.exposure_ledger.reserve(claim, req.id)
        self._audit(req, "submitted", actor=f"agent:{call.agent_id}")
        return req

    # ------------------------------------------------------------------ decide

    def decide(
        self,
        approval_id: str,
        *,
        reviewer_id: str,
        reviewer_role: str,
        approve: bool,
        rationale: str,
    ) -> ApprovalRequest:
        req = self._get(approval_id)
        if reviewer_id.startswith("agent:") or reviewer_id in (
            req.agent_id,
            f"agent:{req.agent_id}",
        ):
            raise ApprovalError("an agent can't approve its own actions")
        if len(rationale.strip()) < MIN_RATIONALE:
            raise ApprovalError(f"rationale must be at least {MIN_RATIONALE} characters")
        if req.status is not ApprovalStatus.PENDING:
            raise ApprovalError(f"approval {req.id} is {req.status.value}, not pending")
        if self._expired(req):
            self._expire(req)
            raise ApprovalError(f"approval {req.id} expired at {req.expires_at}")
        if not self._policy.can_review(reviewer_role, req.approver_role):
            raise ApprovalError(
                f"role '{reviewer_role}' can't approve this; it needs '{req.approver_role}'"
            )

        updated = req.model_copy(
            update={
                "status": ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED,
                "reviewer_id": reviewer_id,
                "reviewer_role": reviewer_role,
                "rationale": rationale.strip(),
                "decided_at": self._clock().isoformat(),
            }
        )
        if not self.store.transition(updated, ApprovalStatus.PENDING):
            raise ApprovalError(f"approval {req.id} was changed by someone else; reload it")
        if not approve:
            self.guard.engine.exposure_ledger.release(req.id)
        self._audit(updated, "approved" if approve else "rejected", actor=f"user:{reviewer_id}")
        return updated

    # ------------------------------------------------------------------ execute

    def execute(
        self, approval_id: str, tool_fn: ToolFn, fresh_context: Mapping[str, Any]
    ) -> ApprovalRequest:
        """Run an approved action, re-checking the kill switch and policy first."""
        req = self._get(approval_id)
        if req.status is not ApprovalStatus.APPROVED:
            raise ApprovalError(f"approval {req.id} is {req.status.value}, not approved")
        if args_hash(req.args) != req.args_hash:
            raise ApprovalError("stored arguments don't match the approved hash; not executing")
        reviewer = req.reviewer_id or "unknown"
        call = ToolCall(req.agent_id, req.tool, req.args, req.run_id, dict(fresh_context))

        check = self.guard.recheck_approved(call, req.id, reviewer)
        if not check.allowed:
            return self._finish(
                req, ok=False, summary="blocked at execution: " + "; ".join(check.decision.reasons)
            )
        try:
            output = tool_fn(dict(req.args))
        except Exception as exc:
            self.guard.record_result(
                call,
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
                actor=f"user:{reviewer}",
                extra={"approval_id": req.id},
            )
            return self._finish(req, ok=False, summary=f"tool failed: {type(exc).__name__}")
        self.guard.record_result(
            call, ok=True, output=output, actor=f"user:{reviewer}", extra={"approval_id": req.id}
        )
        return self._finish(req, ok=True, summary=str(output)[:300])

    # ------------------------------------------------------------------ remote execution

    def claim(
        self, approval_id: str, args: Mapping[str, Any], fresh_context: Mapping[str, Any]
    ) -> ApprovalRequest:
        """For agents that run the tool in their own process (via the HTTP gateway).

        The agent sends the arguments it is about to use. They must hash to what the reviewer
        approved, and the kill switch and policy are re-checked, before the approval moves to
        ``executing``. If the re-check fails the approval ends ``failed`` and the agent must
        not run the tool. The agent then reports the outcome with :meth:`report`.
        """
        req = self._get(approval_id)
        if req.status is not ApprovalStatus.APPROVED:
            raise ApprovalError(f"approval {req.id} is {req.status.value}, not approved")
        if args_hash(args) != req.args_hash:
            raise ApprovalError("these arguments are not the ones the reviewer approved")
        call = ToolCall(req.agent_id, req.tool, req.args, req.run_id, dict(fresh_context))
        check = self.guard.recheck_approved(call, req.id, req.reviewer_id or "unknown")
        if not check.allowed:
            return self._finish(
                req, ok=False, summary="blocked at execution: " + "; ".join(check.decision.reasons)
            )
        updated = req.model_copy(update={"status": ApprovalStatus.EXECUTING})
        if not self.store.transition(updated, ApprovalStatus.APPROVED):
            raise ApprovalError(f"approval {req.id} was claimed by someone else")
        self._audit(updated, "claimed", actor=f"agent:{req.agent_id}")
        return updated

    def report(
        self, approval_id: str, *, ok: bool, output: Any = None, error: str | None = None
    ) -> ApprovalRequest:
        """Record the outcome of a claimed approval."""
        req = self._get(approval_id)
        if req.status is not ApprovalStatus.EXECUTING:
            raise ApprovalError(f"approval {req.id} is {req.status.value}, not executing")
        call = ToolCall(req.agent_id, req.tool, req.args, req.run_id, dict(req.context))
        self.guard.record_result(
            call,
            ok=ok,
            output=output if ok else None,
            error=None if ok else (error or "reported as failed"),
            actor=f"agent:{req.agent_id}",
            extra={"approval_id": req.id},
        )
        summary = str(output)[:300] if ok else f"tool failed: {(error or '')[:200]}"
        return self._finish(req, ok=ok, summary=summary, expected=ApprovalStatus.EXECUTING)

    def expire_due(self) -> list[ApprovalRequest]:
        expired = []
        for req in self.store.list(ApprovalStatus.PENDING):
            if self._expired(req):
                expired.append(self._expire(req))
        return expired

    # ------------------------------------------------------------------ internals

    def _get(self, approval_id: str) -> ApprovalRequest:
        req = self.store.get(approval_id)
        if req is None:
            raise ApprovalError(f"no approval with id {approval_id}")
        return req

    def _expired(self, req: ApprovalRequest) -> bool:
        return self._clock() >= datetime.fromisoformat(req.expires_at)

    def _expire(self, req: ApprovalRequest) -> ApprovalRequest:
        updated = req.model_copy(update={"status": ApprovalStatus.EXPIRED})
        if self.store.transition(updated, ApprovalStatus.PENDING):
            self.guard.engine.exposure_ledger.release(req.id)
            self._audit(updated, "expired", actor="system:approvals")
        return updated

    def _finish(
        self,
        req: ApprovalRequest,
        *,
        ok: bool,
        summary: str,
        expected: ApprovalStatus = ApprovalStatus.APPROVED,
    ) -> ApprovalRequest:
        updated = req.model_copy(
            update={
                "status": ApprovalStatus.EXECUTED if ok else ApprovalStatus.FAILED,
                "executed_at": self._clock().isoformat(),
                "result_summary": summary,
            }
        )
        if not self.store.transition(updated, expected):
            raise ApprovalError(f"approval {req.id} changed during execution")
        if not ok:
            self.guard.engine.exposure_ledger.release(req.id)
        self._audit(
            updated,
            "executed" if ok else "execution_failed",
            actor=f"user:{req.reviewer_id or 'unknown'}",
        )
        return updated

    def _audit(self, req: ApprovalRequest, action: str, actor: str) -> None:
        data: dict[str, Any] = {
            "action": action,
            "approval_id": req.id,
            "args_hash": req.args_hash,
            "required_role": req.approver_role,
        }
        if req.reviewer_id:
            data.update(
                reviewer_id=req.reviewer_id,
                reviewer_role=req.reviewer_role,
                rationale=req.rationale,
            )
        if req.result_summary and action in ("executed", "execution_failed"):
            data["result_summary"] = req.result_summary
        self.guard.record_event(
            EventType.APPROVAL,
            run_id=req.run_id,
            actor=actor,
            tool=req.tool,
            decision=req.status.value,
            raai_paras=raai.merge(raai.NEEDS_APPROVAL, (43, 152)),
            data=data,
        )


# --------------------------------------------------------------------------- explanation


def explain_for_reviewer(call: ToolCall, decision: Decision, evidence: Mapping[str, Any]) -> str:
    """Plain-language summary for the reviewer, built from data, not by the LLM (para 43)."""
    lines = [f"The agent asks to run '{call.tool}' with:"]
    for k, v in call.args.items():
        shown = v if not isinstance(v, str) or len(v) <= 160 else v[:157] + "..."
        lines.append(f"  - {k}: {shown}")
    lines.append(f"It needs approval from a {decision.approver_role} because:")
    lines += [f"  - {r}" for r in decision.reasons]
    if evidence:
        lines.append("Tool results the agent relied on in this run:")
        for tool, result in evidence.items():
            text = json.dumps(result, ensure_ascii=False, default=str)
            lines.append(f"  - {tool}: {text[:240]}")
    lines.append(
        "Approving runs exactly these arguments; the kill switch and policy are "
        "checked again at execution."
    )
    return "\n".join(lines)


__all__ = [
    "ApprovalError",
    "ApprovalRequest",
    "ApprovalService",
    "ApprovalStatus",
    "ApprovalStore",
    "ExposureClaim",
    "InMemoryApprovalStore",
    "SQLiteApprovalStore",
    "args_hash",
    "explain_for_reviewer",
]
