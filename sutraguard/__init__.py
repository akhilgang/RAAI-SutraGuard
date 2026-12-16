"""SutraGuard: runtime control plane that makes AI agents meet RBI's RAAI Guidance (2026).

Not legal advice. The RAAI Guidance is voluntary; this is a reference implementation.
"""

from sutraguard.audit.chain import Anchor, AuditLog, VerifyReport, verify
from sutraguard.audit.record import AuditEvent, AuditRecord, EventType, ModelInfo
from sutraguard.audit.store import InMemoryAuditStore, SQLiteAuditStore
from sutraguard.guard import Guard, GuardResult
from sutraguard.killswitch import InMemoryKillSwitch, KillState, KillSwitch
from sutraguard.policy.engine import Decision, PolicyEngine, ToolCall, Verdict
from sutraguard.policy.loader import PolicyError, load_policy, policy_hash
from sutraguard.policy.models import ActionTier, AgentPolicy, RiskTier

__version__ = "0.1.0"

__all__ = [
    "ActionTier",
    "AgentPolicy",
    "Anchor",
    "AuditEvent",
    "AuditLog",
    "AuditRecord",
    "Decision",
    "EventType",
    "Guard",
    "GuardResult",
    "InMemoryAuditStore",
    "InMemoryKillSwitch",
    "KillState",
    "KillSwitch",
    "ModelInfo",
    "PolicyEngine",
    "PolicyError",
    "RiskTier",
    "SQLiteAuditStore",
    "ToolCall",
    "Verdict",
    "VerifyReport",
    "load_policy",
    "policy_hash",
    "verify",
]
