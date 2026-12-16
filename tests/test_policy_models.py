from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import pytest

from sutraguard.policy.loader import (
    PolicyError,
    lint_policy,
    load_policy,
    parse_policy,
    policy_hash,
)
from sutraguard.policy.models import ActionTier, AgentPolicy, RiskTier


def test_loansathi_policy_loads(policy: AgentPolicy) -> None:
    assert policy.agent.id == "loansathi"
    assert policy.risk_tier is RiskTier.HIGH
    # Annex step 5: neither approval nor rejection is autonomous.
    assert policy.tools["approve_loan"].tier is ActionTier.NEEDS_APPROVAL
    assert policy.tools["reject_loan"].tier is ActionTier.NEEDS_APPROVAL
    assert policy.tools["send_customer_message"].tier is ActionTier.NEEDS_APPROVAL
    assert policy.tools["disburse_funds"].tier is ActionTier.FORBIDDEN


def test_policy_hash_is_stable_and_sensitive(policy: AgentPolicy, make_policy: Any) -> None:
    assert policy_hash(policy) == policy_hash(policy)

    def bump(d: dict[str, Any]) -> None:
        d["tools"]["approve_loan"]["args"]["amount_inr"]["max"] = 2500001

    assert policy_hash(make_policy(bump)) != policy_hash(policy)


def test_credit_impact_forces_high_tier(make_policy: Any) -> None:
    def lower(d: dict[str, Any]) -> None:
        d["risk_tier"] = "medium"

    with pytest.raises(PolicyError, match="para 38"):
        make_policy(lower)


def test_low_tier_allowed_without_credit_impact(make_policy: Any) -> None:
    def internal(d: dict[str, Any]) -> None:
        d["materiality"]["customer_credit_impact"] = False
        d["risk_tier"] = "low"

    assert make_policy(internal).risk_tier is RiskTier.LOW


def test_unknown_keys_rejected(make_policy: Any) -> None:
    def typo(d: dict[str, Any]) -> None:
        d["tools"]["approve_loan"]["teir"] = "autonomous"

    with pytest.raises(PolicyError):
        make_policy(typo)


def test_needs_approval_requires_approver(make_policy: Any) -> None:
    def drop(d: dict[str, Any]) -> None:
        del d["tools"]["approve_loan"]["approver_role"]

    with pytest.raises(PolicyError, match="approver_role"):
        make_policy(drop)


def test_approver_role_only_for_needs_approval(make_policy: Any) -> None:
    def add(d: dict[str, Any]) -> None:
        d["tools"]["compute_foir"]["approver_role"] = "x"

    with pytest.raises(PolicyError, match="only make sense"):
        make_policy(add)


def test_default_decision_cannot_be_allow(make_policy: Any) -> None:
    def permissive(d: dict[str, Any]) -> None:
        d["default_decision"] = "autonomous"

    with pytest.raises(PolicyError):
        make_policy(permissive)


def test_rationale_required(make_policy: Any) -> None:
    def short(d: dict[str, Any]) -> None:
        d["tools"]["compute_foir"]["rationale"] = "ok"

    with pytest.raises(PolicyError):
        make_policy(short)


@pytest.mark.parametrize(
    ("cond", "msg"),
    [
        ({"op": "eq", "value": 1}, "exactly one"),
        ({"arg": "a", "context": "b", "op": "eq", "value": 1}, "exactly one"),
        ({"arg": "a", "op": "in", "value": 1}, "list value"),
        ({"arg": "a", "op": "gt", "value": [1]}, "scalar value"),
    ],
)
def test_condition_validation(make_policy: Any, cond: dict[str, Any], msg: str) -> None:
    def put(d: dict[str, Any]) -> None:
        d["tools"]["approve_loan"]["forbid_when"] = [cond]

    with pytest.raises(PolicyError, match=msg):
        make_policy(put)


@pytest.mark.parametrize(
    ("spec", "msg"),
    [
        ({"type": "integer", "min": 5, "max": 1}, "min greater"),
        ({"type": "string", "min": 1}, "min/max only"),
        ({"type": "integer", "pattern": "x"}, "pattern"),
        ({"type": "string", "pattern": "("}, "invalid regex"),
    ],
)
def test_argspec_validation(make_policy: Any, spec: dict[str, Any], msg: str) -> None:
    def put(d: dict[str, Any]) -> None:
        d["tools"]["compute_foir"]["args"]["x"] = spec

    with pytest.raises(PolicyError, match=msg):
        make_policy(put)


def test_load_errors(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: [", encoding="utf-8")
    with pytest.raises(PolicyError, match="invalid YAML"):
        load_policy(bad)
    with pytest.raises(PolicyError, match="mapping"):
        parse_policy(["not", "a", "mapping"])


def test_lint_flags_overdue_review_and_irreversible_autonomy(make_policy: Any) -> None:
    def risky(d: dict[str, Any]) -> None:
        d["tools"]["compute_foir"]["reversible"] = False
        d["tools"]["compute_foir"]["rate_limit"] = None
        d["tools"]["check_policy_rules"]["args"] = {}
        d["tools"]["check_policy_rules"]["bind_context"] = []

    findings = lint_policy(make_policy(risky), today=date(2027, 4, 1))
    msgs = [(f.tool, f.message) for f in findings]
    assert any("overdue" in m and t == "approve_loan" for t, m in msgs)
    assert any("irreversible" in m and t == "compute_foir" for t, m in msgs)
    assert any("no rate limit" in m and t == "compute_foir" for t, m in msgs)
    assert any("no arguments" in m and t == "check_policy_rules" for t, m in msgs)


def test_lint_clean_before_review_date(policy: AgentPolicy) -> None:
    findings = lint_policy(policy, today=date(2026, 12, 16))
    assert [f for f in findings if f.severity == "warning"] == []
