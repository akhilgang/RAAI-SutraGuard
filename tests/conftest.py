from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from sutraguard.policy.engine import PolicyEngine, ToolCall
from sutraguard.policy.loader import load_policy, parse_policy
from sutraguard.policy.models import AgentPolicy

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policies" / "loansathi.yaml"


class FakeClock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def policy() -> AgentPolicy:
    return load_policy(POLICY_PATH)


@pytest.fixture
def policy_dict() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(POLICY_PATH.read_text(encoding="utf-8"))
    return copy.deepcopy(data)


@pytest.fixture
def make_policy(policy_dict: dict[str, Any]):  # type: ignore[no-untyped-def]
    """Build a policy from the LoanSathi file with a mutation applied."""

    def _make(mutate) -> AgentPolicy:  # type: ignore[no-untyped-def]
        d = copy.deepcopy(policy_dict)
        mutate(d)
        return parse_policy(d)

    return _make


PRIORS = ("verify_kyc", "fetch_bureau_score", "compute_foir", "check_policy_rules")
CTX = {
    "applicant_flagged": False,
    "applicant_id": "CUST-0001",
    "application_id": "APP-0001",
    "requested_amount_inr": 2_500_000,
}


def with_priors(engine: PolicyEngine, run_id: str = "run-1") -> PolicyEngine:
    for t in PRIORS:
        engine.run_history.mark_completed(run_id, t)
    return engine


@pytest.fixture
def engine(policy: AgentPolicy) -> PolicyEngine:
    return with_priors(PolicyEngine(policy))


def call(
    tool: str,
    run_id: str = "run-1",
    context: dict[str, Any] | None = None,
    agent_id: str = "loansathi",
    **args: Any,
) -> ToolCall:
    return ToolCall(
        agent_id=agent_id,
        tool=tool,
        args=args,
        run_id=run_id,
        context=CTX if context is None else context,
    )


GOOD_APPROVAL = {
    "application_id": "APP-0001",
    "amount_inr": 300000,
    "tenure_months": 36,
    "rate_pct": 14.5,
}
