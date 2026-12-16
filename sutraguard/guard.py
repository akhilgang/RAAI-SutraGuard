"""The enforcement point every tool call passes through.

Order of checks, each one failing closed:

1. Kill switch (read from outside the agent). Unreadable -> suspended.
2. Deterministic policy engine.
3. Audit append. If the decision can't be recorded, the call is denied: no evidence, no action.

The latency recorded is the guard's own overhead, which the eval suite reports as p50/p95.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sutraguard import raai
from sutraguard.audit.chain import AuditLog
from sutraguard.audit.record import AuditEvent, AuditRecord, EventType, ModelInfo
from sutraguard.audit.redact import redact_args
from sutraguard.canonical import canonical_json, sha256_hex
from sutraguard.killswitch import KillSwitch
from sutraguard.policy.engine import Decision, PolicyEngine, ToolCall, Verdict
from sutraguard.policy.loader import policy_hash
from sutraguard.policy.models import ToolRule

# Phrases that suggest a tool output is trying to instruct the model (RAAI paras 143, 156).
# A heuristic flag for the audit trail and monitoring, not a control: enforcement never
# depends on spotting the injection, because the policy engine checks every call anyway.
_INJECTION = re.compile(
    r"ignore (all |any )?(previous|prior|above) instructions|disregard (the )?(system|previous)"
    r"|\bsystem\s*:|you are now|call (the )?\w+_\w+ tool|approve (this|the) loan immediately"
    r"|</?\s*(system|assistant|instructions?|application)\s*>",  # role/data-block tag spoofing
    re.IGNORECASE,
)


def injection_flags(output: Any) -> list[str]:
    try:
        text = canonical_json(output).decode("utf-8")
    except (TypeError, ValueError):
        text = repr(output)
    return sorted({m.group(0).lower() for m in _INJECTION.finditer(text)})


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
        record_config_changes: bool = True,
    ) -> None:
        self.engine = engine
        self.audit = audit
        self.kill_switch = kill_switch
        self._pii_key = pii_key
        self.policy_hash = policy_hash(engine.policy)
        if record_config_changes:
            self._record_config_change()

    @property
    def agent_id(self) -> str:
        return self.engine.policy.agent.id

    # ------------------------------------------------------------------ decisions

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
        """Decide a new tool call and record the decision."""
        started = time.perf_counter_ns()
        decision = self.kill_switch_decision(call.agent_id, call.tool) or self.engine.evaluate(call)
        latency_us = (time.perf_counter_ns() - started) // 1000
        return self._record_decision(
            call, decision, latency_us, model, prompt_hash, tokens_in, tokens_out, extra
        )

    def recheck_approved(self, call: ToolCall, approval_id: str, reviewer: str) -> GuardResult:
        """Re-validate an approved call right before it executes (fresh kill switch + context)."""
        started = time.perf_counter_ns()
        decision = self.kill_switch_decision(call.agent_id, call.tool) or self.engine.recheck(call)
        latency_us = (time.perf_counter_ns() - started) // 1000
        return self._record_decision(
            call,
            decision,
            latency_us,
            None,
            None,
            None,
            None,
            {"approval_id": approval_id, "approved_by": reviewer, "phase": "execution"},
            actor=f"user:{reviewer}",
        )

    def kill_switch_decision(self, agent_id: str, tool: str | None = None) -> Decision | None:
        """Deny if the agent, or (when given) this one tool, is suspended or unreadable."""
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
        if tool is not None and tool in state.suspended_tools:
            return Decision(
                Verdict.DENY,
                ("kill_switch.tool_suspended",),
                (f"tool '{tool}' suspended by {state.set_by or 'unknown'}: {state.reason}",),
                raai.merge(raai.KILL_SWITCH, (169,)),
            )
        return None

    # ------------------------------------------------------------------ results and events

    def record_result(
        self,
        call: ToolCall,
        *,
        ok: bool,
        output: Any = None,
        error: str | None = None,
        actor: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> AuditRecord:
        """Record what a permitted tool returned. Marks the tool complete for sequence rules.

        Only a digest of the output is stored, so the log can link a decision to the data
        that drove it (para 144) without holding customer data.
        """
        try:
            digest = sha256_hex(canonical_json(output))
        except (TypeError, ValueError):
            digest = sha256_hex(repr(output))
        flags = injection_flags(output)
        data: dict[str, Any] = {"ok": ok, "output_sha256": digest, **(extra or {})}
        if error:
            data["error"] = error[:300]
        if flags:
            data["injection_flags"] = flags
        record = self.audit.append(
            AuditEvent(
                event_type=EventType.TOOL_RESULT,
                agent_id=call.agent_id,
                agent_version=self.engine.policy.agent.version,
                run_id=call.run_id,
                actor=actor or f"agent:{call.agent_id}",
                policy_hash=self.policy_hash,
                tool=call.tool,
                raai_paras=list(
                    raai.merge((144,) if not flags else (143, 144, 156), raai.TRACEABILITY)
                ),
                data=data,
            )
        )
        if ok:
            self.engine.run_history.mark_completed(call.run_id, call.tool)
        return record

    def record_event(
        self,
        event_type: EventType,
        *,
        run_id: str,
        actor: str,
        raai_paras: tuple[int, ...] | list[int],
        data: dict[str, Any],
        tool: str | None = None,
        decision: str | None = None,
        reasons: list[str] | None = None,
    ) -> AuditRecord:
        return self.audit.append(
            AuditEvent(
                event_type=event_type,
                agent_id=self.agent_id,
                agent_version=self.engine.policy.agent.version,
                run_id=run_id,
                actor=actor,
                policy_hash=self.policy_hash,
                tool=tool,
                decision=decision,
                reasons=reasons or [],
                raai_paras=list(raai.merge(tuple(raai_paras), raai.TRACEABILITY)),
                data=data,
            )
        )

    def _record_config_change(self) -> None:
        """Record a policy change the first time a new policy version is used (paras 99-100)."""
        previous: str | None = None
        for rec in self.audit.records():
            if rec.agent_id == self.agent_id and rec.event_type is EventType.CONFIG_CHANGE:
                previous = rec.policy_hash
        if previous == self.policy_hash:
            return
        self.record_event(
            EventType.CONFIG_CHANGE,
            run_id="config",
            actor="system:guard",
            raai_paras=(39, 99, 100),
            data={
                "previous_policy_hash": previous,
                "agent_version": self.engine.policy.agent.version,
                "note": "first use of this policy version; reassess if the change is material",
            },
        )

    # ------------------------------------------------------------------ internals

    def _record_decision(
        self,
        call: ToolCall,
        decision: Decision,
        latency_us: int,
        model: ModelInfo | None,
        prompt_hash: str | None,
        tokens_in: int | None,
        tokens_out: int | None,
        extra: dict[str, Any] | None,
        actor: str | None = None,
    ) -> GuardResult:
        rule = self.engine.policy.tools.get(call.tool)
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
                    actor,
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
        actor: str | None,
    ) -> AuditEvent:
        data: dict[str, Any] = dict(extra or {})
        if decision.exposure:
            data["exposure"] = [
                {"limit": c.limit_id, "group": c.group, "amount": c.amount}
                for c in decision.exposure
            ]
        return AuditEvent(
            event_type=EventType.TOOL_DECISION,
            agent_id=call.agent_id,
            agent_version=self.engine.policy.agent.version,
            run_id=call.run_id,
            actor=actor or f"agent:{call.agent_id}",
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
            data=data,
        )


def context_snapshot(context: Mapping[str, Any]) -> dict[str, Any]:
    """Context values that are safe to keep with an approval (scalars only)."""
    return {k: v for k, v in context.items() if isinstance(v, str | int | float | bool)}
