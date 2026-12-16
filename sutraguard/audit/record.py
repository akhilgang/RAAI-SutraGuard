"""Audit record schema and hashing.

A record's ``hash`` is SHA-256 over the canonical JSON of every other field, including
``prev_hash``. Changing any field, reordering records or deleting one from the middle breaks
the chain. Deleting from the tail is caught by comparing against an anchor kept elsewhere.

Integers only for measurements (latency in microseconds) so hashes don't depend on float
formatting.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from sutraguard.canonical import canonical_json, sha256_hex


class EventType(StrEnum):
    TOOL_DECISION = "tool_decision"
    TOOL_RESULT = "tool_result"
    APPROVAL = "approval"
    KILL_SWITCH = "kill_switch"
    CONFIG_CHANGE = "config_change"
    OUTPUT_CHECK = "output_check"
    INCIDENT = "incident"


class ModelInfo(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    provider: str
    name: str
    version: str = "unpinned"


class AuditEvent(BaseModel):
    """What callers supply. The log adds seq, id, timestamp and the chain fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: EventType
    agent_id: str
    agent_version: str
    run_id: str
    actor: str = Field(description="'agent:<id>', 'user:<id>' or 'system:<component>'")
    policy_hash: str | None = None
    model: ModelInfo | None = None
    prompt_hash: str | None = None
    tool: str | None = None
    args: dict[str, Any] = Field(default_factory=dict)
    decision: str | None = None
    rule_ids: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    raai_paras: list[int] = Field(default_factory=list)
    approver_role: str | None = None
    latency_us: int | None = Field(default=None, ge=0)
    tokens_in: int | None = Field(default=None, ge=0)
    tokens_out: int | None = Field(default=None, ge=0)
    data: dict[str, Any] = Field(default_factory=dict)


class AuditRecord(AuditEvent):
    seq: int = Field(ge=0)
    record_id: str
    timestamp: str
    prev_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    hash: str = Field(pattern=r"^[0-9a-f]{64}$")

    def body(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


def compute_hash(fields: dict[str, Any]) -> str:
    """Hash of a record dict, ignoring any existing ``hash`` key."""
    material = {k: v for k, v in fields.items() if k != "hash"}
    return sha256_hex(canonical_json(material))
