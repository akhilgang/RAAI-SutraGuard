from __future__ import annotations

from typing import Any

import pytest
from conftest import GOOD_APPROVAL, FakeClock, call

from sutraguard.policy.engine import PolicyEngine, Verdict
from sutraguard.policy.models import AgentPolicy
from sutraguard.policy.ratelimit import InMemoryRateLimiter


def test_autonomous_tool_allowed(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call(
            "compute_foir", monthly_income_inr=80000, existing_emi_inr=5000, proposed_emi_inr=12000
        )
    )
    assert d.verdict is Verdict.ALLOW
    assert d.allowed
    assert 140 in d.raai_paras


def test_unlisted_tool_denied(engine: PolicyEngine) -> None:
    d = engine.evaluate(call("set_kill_switch", value=False))
    assert d.verdict is Verdict.DENY
    assert d.rule_ids == ("default.unlisted_tool",)
    assert 139 in d.raai_paras


def test_agent_mismatch_denied(engine: PolicyEngine) -> None:
    d = engine.evaluate(call("compute_foir", agent_id="other"))
    assert d.rule_ids == ("agent.mismatch",)


def test_forbidden_tier(engine: PolicyEngine) -> None:
    d = engine.evaluate(call("disburse_funds", application_id="APP-0001", amount_inr=10000))
    assert d.verdict is Verdict.DENY
    assert d.rule_ids == ("tier.forbidden",)


def test_approval_always_required_even_for_small_amounts(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call(
            "approve_loan",
            **{**GOOD_APPROVAL, "amount_inr": 10000},
            context={"applicant_flagged": False},
        )
    )
    assert d.verdict is Verdict.NEEDS_APPROVAL
    assert d.approver_role == "credit_officer"


def test_rejection_requires_approval(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call("reject_loan", application_id="APP-0001", reason_code="foir_above_cap")
    )
    assert d.verdict is Verdict.NEEDS_APPROVAL


def test_large_approval_escalates(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call(
            "approve_loan",
            **{**GOOD_APPROVAL, "amount_inr": 500001},
            context={"applicant_flagged": False},
        )
    )
    assert d.approver_role == "senior_credit_officer"
    assert "escalation[0]" in d.rule_ids


def test_flagged_applicant_forbidden(engine: PolicyEngine) -> None:
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context={"applicant_flagged": True}))
    assert d.verdict is Verdict.DENY
    assert d.rule_ids == ("forbid_when[0]",)


def test_missing_flag_context_fails_closed(engine: PolicyEngine) -> None:
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL))
    assert d.verdict is Verdict.DENY
    assert d.rule_ids == ("forbid_when[0].unevaluable",)
    assert 162 in d.raai_paras


def test_wrong_type_flag_context_fails_closed(engine: PolicyEngine) -> None:
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context={"applicant_flagged": "no"}))
    assert d.rule_ids == ("forbid_when[0].unevaluable",)


@pytest.mark.parametrize(
    ("args", "rule_id"),
    [
        ({**GOOD_APPROVAL, "amount_inr": 2500001}, "args.range:amount_inr"),
        ({**GOOD_APPROVAL, "amount_inr": 9999}, "args.range:amount_inr"),
        ({**GOOD_APPROVAL, "amount_inr": "300000"}, "args.type:amount_inr"),
        ({**GOOD_APPROVAL, "amount_inr": True}, "args.type:amount_inr"),
        ({**GOOD_APPROVAL, "amount_inr": 300000.0}, "args.type:amount_inr"),
        ({**GOOD_APPROVAL, "rate_pct": float("nan")}, "args.type:rate_pct"),
        ({**GOOD_APPROVAL, "application_id": "APP-1; DROP"}, "args.pattern:application_id"),
        ({**GOOD_APPROVAL, "override": "approve"}, "args.unknown:override"),
        (
            {k: v for k, v in GOOD_APPROVAL.items() if k != "tenure_months"},
            "args.missing:tenure_months",
        ),
    ],
)
def test_argument_violations_denied(
    engine: PolicyEngine, args: dict[str, Any], rule_id: str
) -> None:
    d = engine.evaluate(call("approve_loan", **args, context={"applicant_flagged": False}))
    assert d.verdict is Verdict.DENY
    assert rule_id in d.rule_ids


def test_enum_and_length(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call(
            "send_customer_message", application_id="APP-0001", channel="whatsapp", message="short"
        )
    )
    assert {"args.enum:channel", "args.length:message"} <= set(d.rule_ids)
    d = engine.evaluate(
        call("send_customer_message", application_id="APP-0001", channel="sms", message="x" * 2001)
    )
    assert "args.length:message" in d.rule_ids


def test_all_violations_reported_together(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call(
            "approve_loan", application_id="bad", amount_inr=1, context={"applicant_flagged": False}
        )
    )
    assert len(d.rule_ids) >= 4


def test_rate_limit_per_run(policy: AgentPolicy) -> None:
    clock = FakeClock()
    engine = PolicyEngine(policy, InMemoryRateLimiter(clock))
    c = call("fetch_bureau_score", application_id="APP-0001", pan="ABCDE1234F")
    assert engine.evaluate(c).allowed
    assert engine.evaluate(c).allowed
    third = engine.evaluate(c)
    assert third.rule_ids == ("rate_limit",)
    assert 141 in third.raai_paras
    # Another run has its own budget.
    assert engine.evaluate(
        call("fetch_bureau_score", run_id="run-2", application_id="APP-0001", pan="ABCDE1234F")
    ).allowed
    # Window slides.
    clock.advance(301)
    assert engine.evaluate(c).allowed


def test_rate_limit_agent_scope(make_policy: Any) -> None:
    def agent_scope(d: dict[str, Any]) -> None:
        d["tools"]["check_policy_rules"]["rate_limit"] = {
            "max_calls": 1,
            "per_seconds": 60,
            "scope": "agent",
        }

    engine = PolicyEngine(make_policy(agent_scope))
    assert engine.evaluate(call("check_policy_rules", application_id="APP-0001")).allowed
    d = engine.evaluate(call("check_policy_rules", run_id="run-9", application_id="APP-0001"))
    assert d.rule_ids == ("rate_limit",)


def test_denied_calls_do_not_consume_rate_limit(engine: PolicyEngine) -> None:
    bad = call("fetch_bureau_score", application_id="APP-0001", pan="bad")
    for _ in range(5):
        assert not engine.evaluate(bad).allowed
    assert engine.evaluate(
        call("fetch_bureau_score", application_id="APP-0001", pan="ABCDE1234F")
    ).allowed


def test_approval_attempts_count_against_rate_limit(engine: PolicyEngine) -> None:
    ctx = {"applicant_flagged": False}
    assert engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=ctx)).verdict is (
        Verdict.NEEDS_APPROVAL
    )
    assert engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=ctx)).rule_ids == (
        "rate_limit",
    )


def test_internal_error_fails_closed(engine: PolicyEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: Any) -> Any:
        raise RuntimeError("bug")

    monkeypatch.setattr(engine, "_evaluate", boom)
    d = engine.evaluate(call("compute_foir"))
    assert d.verdict is Verdict.DENY
    assert d.rule_ids == ("engine.error",)


def test_non_mapping_args_denied(engine: PolicyEngine) -> None:
    from sutraguard.policy.engine import ToolCall

    d = engine.evaluate(ToolCall("loansathi", "compute_foir", ["x"], "r"))  # type: ignore[arg-type]
    assert d.verdict is Verdict.DENY


# --------------------------------------------------------------- condition operators


@pytest.mark.parametrize(
    ("cond", "value", "forbidden"),
    [
        ({"op": "ne", "value": "A"}, "B", True),
        ({"op": "ne", "value": "A"}, "A", False),
        ({"op": "gte", "value": 5}, 5, True),
        ({"op": "lt", "value": 5}, 4.5, True),
        ({"op": "lte", "value": 5}, 6, False),
        ({"op": "in", "value": ["X", "Y"]}, "Y", True),
        ({"op": "not_in", "value": ["X", "Y"]}, "Y", False),
        ({"op": "in", "value": [1, 2]}, True, False),  # bool is not int here
        ({"op": "gt", "value": "M"}, "Z", True),
    ],
)
def test_condition_operators(
    make_policy: Any, cond: dict[str, Any], value: Any, forbidden: bool
) -> None:
    def put(d: dict[str, Any]) -> None:
        d["tools"]["check_policy_rules"]["forbid_when"] = [{"context": "v", **cond}]

    engine = PolicyEngine(make_policy(put))
    d = engine.evaluate(call("check_policy_rules", application_id="APP-0001", context={"v": value}))
    assert (d.verdict is Verdict.DENY) is forbidden


def test_ordering_on_bool_is_unevaluable(make_policy: Any) -> None:
    def put(d: dict[str, Any]) -> None:
        d["tools"]["check_policy_rules"]["forbid_when"] = [
            {"context": "v", "op": "gt", "value": True}
        ]

    engine = PolicyEngine(make_policy(put))
    d = engine.evaluate(call("check_policy_rules", application_id="APP-0001", context={"v": False}))
    assert d.rule_ids == ("forbid_when[0].unevaluable",)


def test_unevaluable_escalation_takes_senior_route(make_policy: Any) -> None:
    def put(d: dict[str, Any]) -> None:
        d["tools"]["approve_loan"]["escalations"] = [
            {
                "when": [{"context": "segment", "op": "eq", "value": "new_to_credit"}],
                "approver_role": "senior_credit_officer",
            }
        ]

    engine = PolicyEngine(make_policy(put))
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context={"applicant_flagged": False}))
    assert d.approver_role == "senior_credit_officer"
    assert "unevaluable" in d.reasons[1]
