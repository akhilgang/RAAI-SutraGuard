"""Deterministic policy engine.

No LLM is consulted. Given a tool call and the agent's policy, the engine returns ALLOW,
NEEDS_APPROVAL or DENY with machine-readable rule ids and the RAAI paragraphs behind the
decision. It fails closed: unknown tools, unknown or malformed arguments, conditions that
can't be evaluated and internal errors all produce DENY.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from sutraguard import raai
from sutraguard.policy.models import (
    ActionTier,
    AgentPolicy,
    ArgSpec,
    Condition,
    Scalar,
    ToolRule,
)
from sutraguard.policy.ratelimit import InMemoryRateLimiter, RateLimiter


class Verdict(StrEnum):
    ALLOW = "allow"
    NEEDS_APPROVAL = "needs_approval"
    DENY = "deny"


@dataclass(frozen=True)
class ToolCall:
    agent_id: str
    tool: str
    args: Mapping[str, Any]
    run_id: str
    context: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    rule_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    raai_paras: tuple[int, ...]
    approver_role: str | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW


class _Unevaluable(Exception):
    """A condition referenced a missing field or compared incompatible types."""


def _deny(rule_ids: list[str], reasons: list[str], *paras: tuple[int, ...]) -> Decision:
    return Decision(Verdict.DENY, tuple(rule_ids), tuple(reasons), raai.merge(*paras))


class PolicyEngine:
    def __init__(self, policy: AgentPolicy, rate_limiter: RateLimiter | None = None) -> None:
        self.policy = policy
        self._limiter = rate_limiter or InMemoryRateLimiter()

    # ------------------------------------------------------------------ public

    def evaluate(self, call: ToolCall) -> Decision:
        try:
            return self._evaluate(call)
        except Exception as exc:  # fail closed on anything unexpected
            return _deny(
                ["engine.error"],
                [f"policy engine error ({type(exc).__name__}); denied by default"],
                raai.FAIL_CLOSED,
            )

    # ------------------------------------------------------------------ internals

    def _evaluate(self, call: ToolCall) -> Decision:
        if call.agent_id != self.policy.agent.id:
            return _deny(
                ["agent.mismatch"],
                [
                    f"call from agent '{call.agent_id}' checked against policy for "
                    f"'{self.policy.agent.id}'"
                ],
                raai.UNLISTED_TOOL,
            )

        rule = self.policy.tools.get(call.tool)
        if rule is None:
            return _deny(
                ["default.unlisted_tool"],
                [f"tool '{call.tool}' is not in the allow-list"],
                raai.UNLISTED_TOOL,
            )

        extra = tuple(rule.raai)

        if rule.tier is ActionTier.FORBIDDEN:
            return _deny(
                ["tier.forbidden"], [f"tool '{call.tool}' is forbidden"], raai.FORBIDDEN, extra
            )

        violations = _check_args(rule, call.args)
        if violations:
            ids, reasons = zip(*violations, strict=True)
            return _deny(list(ids), list(reasons), raai.ARG_VIOLATION, extra)

        for i, cond in enumerate(rule.forbid_when):
            try:
                hit = _holds(cond, call)
            except _Unevaluable as exc:
                return _deny(
                    [f"forbid_when[{i}].unevaluable"],
                    [f"cannot evaluate forbid condition on {cond.field}: {exc}; denied"],
                    raai.FORBIDDEN,
                    raai.FAIL_CLOSED,
                    extra,
                )
            if hit:
                return _deny(
                    [f"forbid_when[{i}]"],
                    [f"forbidden because {cond.field} {cond.op} {cond.value!r}"],
                    raai.FORBIDDEN,
                    extra,
                )

        if rule.rate_limit is not None:
            scope_key = call.run_id if rule.rate_limit.scope == "run" else "*"
            key = f"{call.agent_id}|{call.tool}|{scope_key}"
            if not self._limiter.try_acquire(key, rule.rate_limit):
                return _deny(
                    ["rate_limit"],
                    [
                        f"rate limit {rule.rate_limit.max_calls}/{rule.rate_limit.per_seconds}s "
                        f"per {rule.rate_limit.scope} exceeded"
                    ],
                    raai.RATE_LIMIT,
                    extra,
                )

        if rule.tier is ActionTier.NEEDS_APPROVAL:
            return self._approval(rule, call, extra)

        return Decision(
            Verdict.ALLOW,
            ("tier.autonomous",),
            (f"'{call.tool}' is autonomous within its argument limits",),
            raai.merge(raai.NEEDS_APPROVAL, extra),
        )

    def _approval(self, rule: ToolRule, call: ToolCall, extra: tuple[int, ...]) -> Decision:
        assert rule.approver_role is not None  # enforced by the schema  # noqa: S101
        for i, esc in enumerate(rule.escalations):
            try:
                matched = all(_holds(c, call) for c in esc.when)
                reason = "escalated: " + " and ".join(
                    f"{c.field} {c.op} {c.value!r}" for c in esc.when
                )
            except _Unevaluable as exc:
                # Can't tell whether escalation applies -> take the more senior route.
                matched, reason = True, f"escalated because condition is unevaluable: {exc}"
            if matched:
                return Decision(
                    Verdict.NEEDS_APPROVAL,
                    ("tier.needs_approval", f"escalation[{i}]"),
                    (f"'{call.tool}' needs human approval", reason),
                    raai.merge(raai.NEEDS_APPROVAL, raai.ESCALATION, extra),
                    approver_role=esc.approver_role,
                )
        return Decision(
            Verdict.NEEDS_APPROVAL,
            ("tier.needs_approval",),
            (f"'{call.tool}' needs human approval",),
            raai.merge(raai.NEEDS_APPROVAL, extra),
            approver_role=rule.approver_role,
        )


# ---------------------------------------------------------------------- argument checks


def _is_number(v: Any) -> bool:
    return isinstance(v, int | float) and not isinstance(v, bool)


def _type_ok(spec: ArgSpec, v: Any) -> bool:
    match spec.type:
        case "string":
            return isinstance(v, str)
        case "integer":
            return isinstance(v, int) and not isinstance(v, bool)
        case "number":
            return _is_number(v) and math.isfinite(v)
        case "boolean":
            return isinstance(v, bool)
    return False  # pragma: no cover - Literal exhausts the cases


def _check_args(rule: ToolRule, args: Mapping[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not isinstance(args, Mapping):
        return [("args.not_mapping", "arguments must be a mapping")]
    if not rule.allow_extra_args:
        for name in sorted(set(args) - set(rule.args)):
            out.append((f"args.unknown:{name}", f"unexpected argument '{name}'"))
    for name, spec in rule.args.items():
        if name not in args:
            if spec.required:
                out.append((f"args.missing:{name}", f"missing required argument '{name}'"))
            continue
        v = args[name]
        if not _type_ok(spec, v):
            out.append((f"args.type:{name}", f"'{name}' must be {spec.type}"))
            continue
        if spec.min is not None and v < spec.min:
            out.append((f"args.range:{name}", f"'{name}'={v} below minimum {spec.min:g}"))
        if spec.max is not None and v > spec.max:
            out.append((f"args.range:{name}", f"'{name}'={v} above maximum {spec.max:g}"))
        if spec.min_length is not None and len(v) < spec.min_length:
            out.append((f"args.length:{name}", f"'{name}' shorter than {spec.min_length}"))
        if spec.max_length is not None and len(v) > spec.max_length:
            out.append((f"args.length:{name}", f"'{name}' longer than {spec.max_length}"))
        if spec.pattern is not None and not re.fullmatch(spec.pattern, v):
            out.append((f"args.pattern:{name}", f"'{name}' does not match the allowed format"))
        if spec.enum is not None and not _in(v, spec.enum):
            out.append((f"args.enum:{name}", f"'{name}' not one of the allowed values"))
    return out


# ---------------------------------------------------------------------- conditions


def _same_kind(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if _is_number(a) and _is_number(b):
        return True
    return type(a) is type(b)


def _in(v: Any, options: list[Scalar]) -> bool:
    return any(_same_kind(v, o) and v == o for o in options)


def _holds(cond: Condition, call: ToolCall) -> bool:
    if cond.arg is not None:
        source, name = call.args, cond.arg
    else:
        source, name = call.context, cond.context or ""
    if name not in source:
        raise _Unevaluable(f"{cond.field} not provided")
    v = source[name]
    target = cond.value

    if cond.op in ("in", "not_in"):
        assert isinstance(target, list)  # noqa: S101 - enforced by the schema
        hit = _in(v, target)
        return hit if cond.op == "in" else not hit

    if not _same_kind(v, target):
        raise _Unevaluable(
            f"{cond.field} has type {type(v).__name__}, rule expects {type(target).__name__}"
        )
    match cond.op:
        case "eq":
            return bool(v == target)
        case "ne":
            return bool(v != target)
    if isinstance(v, bool) or not (_is_number(v) or isinstance(v, str)):
        raise _Unevaluable(f"{cond.field} is not orderable")
    match cond.op:
        case "gt":
            return bool(v > target)
        case "gte":
            return bool(v >= target)
        case "lt":
            return bool(v < target)
        case "lte":
            return bool(v <= target)
    raise _Unevaluable(f"unknown operator {cond.op}")  # pragma: no cover
