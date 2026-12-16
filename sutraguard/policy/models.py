"""Policy schema.

A policy file describes one agent: who owns it, how material it is, and for every tool the
agent may call, the action tier, argument constraints and rate limits. Anything not
described is forbidden (fail closed).

Field names deliberately track RAAI paragraphs so the inventory card and evidence pack can be
generated straight from this file:

* materiality factors -> paras 35-36
* risk_tier -> paras 37-39
* per-tool tier + rationale + review_by -> paras 40-42, 139-140
* inventory fields -> paras 106-107
"""

from __future__ import annotations

import re
from datetime import date
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class _Strict(BaseModel):
    """Base model: unknown keys are an error so typos in a policy file can't silently widen it."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class ActionTier(StrEnum):
    AUTONOMOUS = "autonomous"
    NEEDS_APPROVAL = "needs_approval"
    FORBIDDEN = "forbidden"


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class AutonomyLevel(StrEnum):
    """Para 73: from providing information through to executing actions."""

    INFORM = "inform"
    RECOMMEND = "recommend"
    SUPPORT_DECISION = "support_decision"
    DECIDE = "decide"
    ACT = "act"


class Level(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class LifecycleStage(StrEnum):
    """Para 106: inventory covers experimentation through retirement."""

    EXPERIMENTATION = "experimentation"
    DEVELOPMENT = "development"
    DEPLOYED = "deployed"
    MATERIAL_MODIFICATION = "material_modification"
    SUSPENDED = "suspended"
    RETIRED = "retired"


# --------------------------------------------------------------------------- conditions

Operator = Literal["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in"]
Scalar = str | int | float | bool


class Condition(_Strict):
    """A deterministic predicate on a call argument or on caller-supplied run context.

    Exactly one of ``arg`` / ``context`` names the field. A missing field never matches,
    except that a ``forbid_when`` evaluator treats "cannot evaluate" as a block (fail closed).
    """

    arg: str | None = None
    context: str | None = None
    op: Operator
    value: Scalar | list[Scalar]

    @model_validator(mode="after")
    def _one_source(self) -> Condition:
        if (self.arg is None) == (self.context is None):
            raise ValueError("condition needs exactly one of 'arg' or 'context'")
        if self.op in ("in", "not_in") and not isinstance(self.value, list):
            raise ValueError(f"operator '{self.op}' needs a list value")
        if self.op not in ("in", "not_in") and isinstance(self.value, list):
            raise ValueError(f"operator '{self.op}' needs a scalar value")
        return self

    @property
    def field(self) -> str:
        return f"arg.{self.arg}" if self.arg is not None else f"context.{self.context}"


# --------------------------------------------------------------------------- arguments


class ArgSpec(_Strict):
    type: Literal["string", "integer", "number", "boolean"]
    required: bool = True
    min: float | None = None
    max: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    pattern: str | None = None
    enum: list[Scalar] | None = None
    pii: bool = Field(
        default=False,
        description="Value is never written to the audit log: it is replaced by a keyed "
        "HMAC-SHA256 digest (or a redaction marker when no key is configured).",
    )

    @field_validator("pattern")
    @classmethod
    def _compiles(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                re.compile(v)
            except re.error as exc:  # not a ValueError, so pydantic wouldn't wrap it
                raise ValueError(f"invalid regex pattern {v!r}: {exc}") from exc
        return v

    @model_validator(mode="after")
    def _bounds(self) -> ArgSpec:
        if self.min is not None and self.max is not None and self.min > self.max:
            raise ValueError("min greater than max")
        if (self.min is not None or self.max is not None) and self.type not in (
            "integer",
            "number",
        ):
            raise ValueError("min/max only apply to integer/number arguments")
        if (
            self.pattern is not None or self.min_length is not None or self.max_length is not None
        ) and self.type != "string":
            raise ValueError("pattern/min_length/max_length only apply to string arguments")
        return self


class RateLimit(_Strict):
    max_calls: Annotated[int, Field(gt=0)]
    per_seconds: Annotated[int, Field(gt=0)]
    scope: Literal["agent", "run"] = "run"


class ContextBinding(_Strict):
    """Tie an argument to a fact from the system of record.

    ``application_id`` must equal the run's application, ``amount_inr`` must not exceed what the
    applicant asked for. Without this, a hijacked model working one application could act on
    another, or approve more than was requested.
    """

    arg: str
    context: str
    op: Literal["eq", "lte"] = "eq"


class Escalation(_Strict):
    """When all conditions hold, the approval must come from a more senior role."""

    when: list[Condition] = Field(min_length=1)
    approver_role: str


ContentCheckName = Literal[
    "ai_disclosure", "figures_grounded", "human_channel", "no_pii", "principal_factors"
]


class ContentChecks(_Strict):
    """Deterministic checks on a free-text argument such as a customer message.

    RAAI paras 135 and 149-151.
    """

    arg: str
    checks: list[ContentCheckName] = Field(min_length=1)


class ToolRule(_Strict):
    tier: ActionTier
    description: str
    rationale: str = Field(
        min_length=10, description="Why this level of human involvement (para 41)."
    )
    review_by: date = Field(description="Next permission review date (para 139).")
    reversible: bool
    max_financial_impact_inr: Annotated[int, Field(ge=0)] = 0
    args: dict[str, ArgSpec] = Field(default_factory=dict)
    allow_extra_args: bool = False
    rate_limit: RateLimit | None = None
    approver_role: str | None = None
    escalations: list[Escalation] = Field(default_factory=list)
    forbid_when: list[Condition] = Field(
        default_factory=list, description="Any match -> forbidden, whatever the tier."
    )
    requires_prior: list[str] = Field(
        default_factory=list,
        description="Tools that must have completed successfully earlier in the same run "
        "(para 141: compounded errors across tools).",
    )
    content_checks: ContentChecks | None = None
    bind_context: list[ContextBinding] = Field(default_factory=list)
    raai: list[int] = Field(default_factory=list, description="Extra RAAI paragraphs to cite.")

    @model_validator(mode="after")
    def _approval_fields(self) -> ToolRule:
        if self.tier is ActionTier.NEEDS_APPROVAL and not self.approver_role:
            raise ValueError("needs_approval tools must name an approver_role")
        if self.tier is not ActionTier.NEEDS_APPROVAL and (self.approver_role or self.escalations):
            raise ValueError("approver_role/escalations only make sense for needs_approval tools")
        if self.content_checks is not None:
            spec = self.args.get(self.content_checks.arg)
            if spec is None or spec.type != "string":
                raise ValueError("content_checks.arg must name a string argument of the tool")
        for b in self.bind_context:
            if b.arg not in self.args:
                raise ValueError(f"bind_context names unknown argument '{b.arg}'")
            if b.op == "lte" and self.args[b.arg].type not in ("integer", "number"):
                raise ValueError(f"bind_context 'lte' needs a numeric argument, not '{b.arg}'")
        return self


# --------------------------------------------------------------------------- agent metadata


class Owner(_Strict):
    name: str
    role: str
    contact: str


class ModelRef(_Strict):
    provider: str
    name: str
    version: str = "unpinned"


class ModelConfig(_Strict):
    primary: ModelRef
    fallbacks: list[ModelRef] = Field(default_factory=list)


class Dependency(_Strict):
    name: str
    kind: Literal["model_provider", "data_source", "service", "library"]
    external: bool
    notes: str = ""


class Materiality(_Strict):
    """Paras 35-36. Every factor is required so the assessment can't be half-done."""

    customers_affected: str
    customer_credit_impact: bool
    cost_of_incorrect_output: Level
    data_sensitivity: Level
    reversibility: Level
    autonomy: Level
    systemic_implications: Level
    notes: str = ""


class ChangeEntry(_Strict):
    date: date
    version: str
    summary: str
    material: bool


class AgentMeta(_Strict):
    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,62}$")]
    name: str
    version: str
    purpose: str
    scope: str
    owner: Owner
    lifecycle_stage: LifecycleStage
    autonomy_level: AutonomyLevel
    model: ModelConfig
    dependencies: list[Dependency] = Field(default_factory=list)
    testing_status: str = "not tested"
    changelog: list[ChangeEntry] = Field(default_factory=list)


class RoleSpec(_Strict):
    """Reviewer role. A higher level outranks a lower one when routing approvals."""

    level: Annotated[int, Field(ge=1)]
    can_act_as: list[str] = Field(default_factory=list)


class ExposureLimit(_Strict):
    """Cumulative limit across calls, so one large action can't be split into small ones.

    The amount already pending or approved for the same group (e.g. applicant) inside the
    window is added to the new call's amount before limits and escalations are applied.
    """

    id: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{1,40}$")]
    tools: list[str] = Field(min_length=1)
    amount_arg: str
    group_by_context: str
    window_seconds: Annotated[int, Field(gt=0)]
    max_total: Annotated[int, Field(gt=0)]
    escalate_above: Annotated[int, Field(gt=0)] | None = None
    escalate_to: str | None = None

    @model_validator(mode="after")
    def _escalation_pair(self) -> ExposureLimit:
        if (self.escalate_above is None) != (self.escalate_to is None):
            raise ValueError("escalate_above and escalate_to go together")
        if self.escalate_above is not None and self.escalate_above >= self.max_total:
            raise ValueError("escalate_above must be below max_total")
        return self


class AgentPolicy(_Strict):
    schema_version: Literal[1] = 1
    agent: AgentMeta
    materiality: Materiality
    risk_tier: RiskTier
    risk_tier_rationale: str = Field(min_length=10)
    default_decision: Literal["forbidden"] = Field(
        default="forbidden",
        description="Fixed: unlisted tools are always denied. Present so the file says so.",
    )
    tools: dict[str, ToolRule] = Field(min_length=1)
    roles: dict[str, RoleSpec] = Field(default_factory=dict)
    exposure_limits: list[ExposureLimit] = Field(default_factory=list)

    @model_validator(mode="after")
    def _references(self) -> AgentPolicy:
        referenced: set[str] = set()
        for name, rule in self.tools.items():
            if rule.approver_role:
                referenced.add(rule.approver_role)
            referenced.update(e.approver_role for e in rule.escalations)
            for prior in rule.requires_prior:
                if prior not in self.tools or prior == name:
                    raise ValueError(f"{name}.requires_prior names unknown tool '{prior}'")
        for lim in self.exposure_limits:
            if lim.escalate_to:
                referenced.add(lim.escalate_to)
            for t in lim.tools:
                covered = self.tools.get(t)
                if covered is None or covered.tier is not ActionTier.NEEDS_APPROVAL:
                    raise ValueError(
                        f"exposure limit '{lim.id}' must cover needs_approval tools ('{t}')"
                    )
                spec = covered.args.get(lim.amount_arg)
                if spec is None or spec.type not in ("integer", "number"):
                    raise ValueError(
                        f"exposure limit '{lim.id}': '{t}' has no numeric "
                        f"argument '{lim.amount_arg}'"
                    )
        for role in self.roles.values():
            referenced.update(role.can_act_as)
        missing = sorted(r for r in referenced if r not in self.roles)
        if self.roles and missing:
            raise ValueError(f"roles not defined under 'roles': {missing}")
        if not self.roles and (
            self.exposure_limits or any(r.escalations for r in self.tools.values())
        ):
            raise ValueError(
                "define 'roles' (with levels) when using escalations or exposure "
                "limits, so the more senior route is unambiguous"
            )
        return self

    def outranks(self, a: str, b: str) -> bool:
        """True if role ``a`` is strictly more senior than ``b``."""
        ra, rb = self.roles.get(a), self.roles.get(b)
        return ra is not None and rb is not None and ra.level > rb.level

    def can_review(self, reviewer_role: str, required_role: str) -> bool:
        if reviewer_role == required_role:
            return True
        spec = self.roles.get(reviewer_role)
        return spec is not None and required_role in spec.can_act_as

    @model_validator(mode="after")
    def _tier_floor(self) -> AgentPolicy:
        # Para 38: human oversight does not by itself lower the tier when impact is significant.
        if self.materiality.customer_credit_impact and self.risk_tier is not RiskTier.HIGH:
            raise ValueError(
                "risk_tier must be 'high' when materiality.customer_credit_impact is true "
                "(RAAI para 38: oversight does not lower the tier where impact is significant)"
            )
        return self
