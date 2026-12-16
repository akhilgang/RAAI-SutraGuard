"""The enforcement point every tool call passes through.

Order of checks, each one failing closed:

1. Kill switch (read from outside the agent). Unreadable -> suspended.
2. Deterministic policy engine.
3. Audit append. If the decision can't be recorded, the call is denied: no evidence, no action.

The latency recorded is the guard's own overhead, which the eval suite reports as p50/p95.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from sutraguard import raai
from sutraguard.audit.chain import AuditLog
from sutraguard.audit.record import AuditEvent, AuditRecord, EventType, ModelInfo
from sutraguard.audit.redact import redact_args
from sutraguard.killswitch import KillSwitch
from sutraguard.policy.engine import Decision, PolicyEngine, ToolCall, Verdict
from sutraguard.policy.loader import policy_hash
from sutraguard.policy.models import ToolRule


@dataclass(frozen=True)
class GuardResult:
    decision: Decision
    record: AuditRecord | None

    @property
    def allowed(self) -> bool:
        return self.decision.allowed and self.record is not None


class Guard:
    def __init__(
        self,
        engine: PolicyEngine,
        audit: AuditLog,
        kill_switch: KillSwitch | None = None,
        pii_key: bytes | None = None,
    ) -> None:
        self.engine = engine
        self.audit = audit
        self.kill_switch = kill_switch
        self._pii_key = pii_key
        self.policy_hash = policy_hash(engine.policy)

    def check(
        self,
        call: ToolCall,
        *,
        model: ModelInfo | None = None,
        prompt_hash: str | None = None,
        tokens_in: int | None = None,
        tokens_out: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> GuardResult:
        started = time.perf_counter_ns()
        decision = self._kill_switch_decision(call.agent_id) or self.engine.evaluate(call)
        latency_us = (time.perf_counter_ns() - started) // 1000

        policy = self.engine.policy
        rule = policy.tools.get(call.tool)
        try:
            record = self.audit.append(
                self._event(
                    call,
                    decision,
                    rule,
                    latency_us,
                    model,
                    prompt_hash,
                    tokens_in,
                    tokens_out,
                    extra,
                )
            )
        except Exception as exc:  # no evidence, no action
            denied = Decision(
                Verdict.DENY,
                ("audit.unavailable",),
                (f"decision could not be recorded ({type(exc).__name__}); denied",),
                raai.merge(raai.FAIL_CLOSED, raai.TRACEABILITY),
            )
            return GuardResult(denied, None)
        return GuardResult(decision, record)

    def _event(
        self,
        call: ToolCall,
        decision: Decision,
        rule: ToolRule | None,
        latency_us: int,
        model: ModelInfo | None,
        prompt_hash: str | None,
        tokens_in: int | None,
        tokens_out: int | None,
        extra: dict[str, Any] | None,
    ) -> AuditEvent:
        policy = self.engine.policy
        return AuditEvent(
            event_type=EventType.TOOL_DECISION,
            agent_id=call.agent_id,
            agent_version=policy.agent.version,
            run_id=call.run_id,
            actor=f"agent:{call.agent_id}",
            policy_hash=self.policy_hash,
            model=model,
            prompt_hash=prompt_hash,
            tool=call.tool,
            args=redact_args(call.args, rule, self._pii_key),
            decision=decision.verdict.value,
            rule_ids=list(decision.rule_ids),
            reasons=list(decision.reasons),
            raai_paras=list(raai.merge(decision.raai_paras, raai.TRACEABILITY)),
            approver_role=decision.approver_role,
            latency_us=latency_us,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            data=dict(extra or {}),
        )

    def _kill_switch_decision(self, agent_id: str) -> Decision | None:
        if self.kill_switch is None:
            return None
        try:
            state = self.kill_switch.state(agent_id)
        except Exception as exc:
            return Decision(
                Verdict.DENY,
                ("kill_switch.unreadable",),
                (f"kill switch state unreadable ({type(exc).__name__}); treated as suspended",),
                raai.merge(raai.KILL_SWITCH, raai.FAIL_CLOSED),
            )
        if state.suspended:
            return Decision(
                Verdict.DENY,
                ("kill_switch.suspended",),
                (f"agent suspended by {state.set_by or 'unknown'}: {state.reason}",),
                raai.KILL_SWITCH,
            )
        return None
