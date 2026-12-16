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


class Escalation(_Strict):
    """When all conditions hold, the approval must come from a more senior role."""

    when: list[Condition] = Field(min_length=1)
    approver_role: str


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
    raai: list[int] = Field(default_factory=list, description="Extra RAAI paragraphs to cite.")

    @model_validator(mode="after")
    def _approval_fields(self) -> ToolRule:
        if self.tier is ActionTier.NEEDS_APPROVAL and not self.approver_role:
            raise ValueError("needs_approval tools must name an approver_role")
        if self.tier is not ActionTier.NEEDS_APPROVAL and (self.approver_role or self.escalations):
            raise ValueError("approver_role/escalations only make sense for needs_approval tools")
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

    @model_validator(mode="after")
    def _tier_floor(self) -> AgentPolicy:
        # Para 38: human oversight does not by itself lower the tier when impact is significant.
        if self.materiality.customer_credit_impact and self.risk_tier is not RiskTier.HIGH:
            raise ValueError(
                "risk_tier must be 'high' when materiality.customer_credit_impact is true "
                "(RAAI para 38: oversight does not lower the tier where impact is significant)"
            )
        return self
