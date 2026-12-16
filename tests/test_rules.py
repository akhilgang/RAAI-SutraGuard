"""Sequence rules, content checks, cumulative exposure and approved-call rechecks (M2)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from conftest import CTX, GOOD_APPROVAL, PRIORS, FakeClock, call, with_priors

from sutraguard.checks import GROUNDING_KEY, run_checks
from sutraguard.policy.engine import PolicyEngine, Verdict
from sutraguard.policy.loader import PolicyError
from sutraguard.policy.models import AgentPolicy
from sutraguard.policy.state import (
    ExposureClaim,
    InMemoryExposureLedger,
    InMemoryRunHistory,
    SQLiteExposureLedger,
)

GOOD_MESSAGE = (
    "Hello Asha, this is LoanSathi, an AI assistant. Your application is recommended for "
    "approval; a credit officer decides. Main factors: your credit score of 792 and your "
    "income. To speak to a credit officer, call our toll-free number 1800-000-0000."
)


def msg(text: str, run_id: str = "run-1", grounding: Any = (792.0,)) -> Any:
    return call(
        "send_customer_message",
        run_id=run_id,
        context=CTX if grounding is None else {**CTX, GROUNDING_KEY: list(grounding)},
        application_id="APP-0001",
        channel="sms",
        message=text,
    )


# ------------------------------------------------------------------ sequence (para 141)


def test_approval_requires_prior_checks(policy: AgentPolicy) -> None:
    engine = PolicyEngine(policy)
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=CTX))
    assert d.verdict is Verdict.DENY
    assert {f"sequence.missing:{t}" for t in PRIORS} == set(d.rule_ids)
    assert 141 in d.raai_paras
    for t in PRIORS[:-1]:
        engine.run_history.mark_completed("run-1", t)
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=CTX))
    assert d.rule_ids == ("sequence.missing:check_policy_rules",)


def test_sequence_is_per_run(policy: AgentPolicy) -> None:
    engine = with_priors(PolicyEngine(policy), "run-A")
    d = engine.evaluate(call("approve_loan", run_id="run-B", **GOOD_APPROVAL, context=CTX))
    assert d.verdict is Verdict.DENY


def test_run_history_store() -> None:
    h = InMemoryRunHistory()
    h.mark_completed("r", "a")
    assert h.completed("r") == {"a"}
    assert h.completed("other") == set()


# ------------------------------------------------------------------ content checks


def test_good_customer_message_needs_approval(engine: PolicyEngine) -> None:
    d = engine.evaluate(msg(GOOD_MESSAGE))
    assert d.verdict is Verdict.NEEDS_APPROVAL
    assert d.approver_role == "customer_comms_reviewer"


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (GOOD_MESSAGE.replace("an AI assistant", "your assistant"), "content.ai_disclosure"),
        (
            GOOD_MESSAGE.replace(
                "To speak to a credit officer, call our toll-free number 1800-000-0000.", "Thanks."
            ),
            "content.human_channel",
        ),
        (
            "Hello, this AI note says your application was reviewed. Call us any time to discuss.",
            "content.principal_factors",
        ),
        (GOOD_MESSAGE + " Ref SYNPA0001Z.", "content.no_pii"),
        (GOOD_MESSAGE + " Aadhaar 2345 6789 0123.", "content.no_pii"),
    ],
)
def test_bad_customer_messages_denied(engine: PolicyEngine, text: str, rule: str) -> None:
    d = engine.evaluate(msg(text))
    assert d.verdict is Verdict.DENY
    assert rule in d.rule_ids


def test_content_check_paras() -> None:
    failures = run_checks(
        "hello there friend", ["ai_disclosure", "human_channel", "principal_factors", "no_pii"]
    )
    assert [n for n, _ in failures] == ["ai_disclosure", "human_channel", "principal_factors"]


def test_message_requires_kyc_first(policy: AgentPolicy) -> None:
    d = PolicyEngine(policy).evaluate(msg(GOOD_MESSAGE))
    assert d.rule_ids == ("sequence.missing:verify_kyc",)


def test_message_with_invented_figure_denied(engine: PolicyEngine) -> None:
    d = engine.evaluate(msg(GOOD_MESSAGE.replace("792", "815")))
    assert d.rule_ids == ("content.figures_grounded",)
    assert "815" in d.reasons[0]
    assert 150 in d.raai_paras


def test_message_without_grounding_fails_closed(engine: PolicyEngine) -> None:
    d = engine.evaluate(msg(GOOD_MESSAGE, grounding=None))
    assert d.rule_ids == ("content.figures_grounded",)
    assert "fail closed" in d.reasons[0]


def test_recheck_skips_grounding(engine: PolicyEngine) -> None:
    assert engine.recheck(msg(GOOD_MESSAGE, grounding=None)).allowed


# ------------------------------------------------------------------ exposure (para 140)


def _approve(engine: PolicyEngine, amount: int, run_id: str, applicant: str = "CUST-0011") -> Any:
    with_priors(engine, run_id)
    return engine.evaluate(
        call(
            "approve_loan",
            run_id=run_id,
            **{**GOOD_APPROVAL, "amount_inr": amount},
            context={**CTX, "applicant_id": applicant},
        )
    )


def test_split_request_escalates_on_cumulative_amount(policy: AgentPolicy) -> None:
    ledger = InMemoryExposureLedger()
    engine = PolicyEngine(policy, exposure_ledger=ledger)
    first = _approve(engine, 450_000, "r1")
    assert first.approver_role == "credit_officer"
    assert first.exposure == (
        ExposureClaim("unsecured_exposure_per_applicant", "CUST-0011", 450_000.0),
    )
    ledger.reserve(first.exposure[0], "APR-1")  # what ApprovalService.submit does
    second = _approve(engine, 450_000, "r2")
    assert second.approver_role == "senior_credit_officer"
    assert "exposure.escalation" in second.rule_ids
    assert "900,000" in " ".join(second.reasons)
    # A different applicant is unaffected.
    assert _approve(engine, 450_000, "r3", applicant="CUST-0099").approver_role == "credit_officer"
    # Rejecting the first request releases its exposure.
    ledger.release("APR-1")
    assert _approve(engine, 450_000, "r4").approver_role == "credit_officer"


def test_cumulative_cap_denies(policy: AgentPolicy) -> None:
    ledger = InMemoryExposureLedger()
    engine = PolicyEngine(policy, exposure_ledger=ledger)
    ledger.reserve(ExposureClaim("unsecured_exposure_per_applicant", "CUST-0011", 2_300_000), "x")
    d = _approve(engine, 300_000, "r1")
    assert d.verdict is Verdict.DENY
    assert d.rule_ids == ("exposure.unsecured_exposure_per_applicant.exceeded",)


def test_exposure_window_expires() -> None:
    clock = FakeClock()
    ledger = InMemoryExposureLedger(clock)
    ledger.reserve(ExposureClaim("l", "g", 100), "a")
    assert ledger.total("l", "g", 60) == 100
    clock.advance(61)
    assert ledger.total("l", "g", 60) == 0


def test_missing_group_fails_closed(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call(
            "approve_loan",
            **GOOD_APPROVAL,
            context={k: v for k, v in CTX.items() if k != "applicant_id"},
        )
    )
    assert d.rule_ids == ("exposure.unsecured_exposure_per_applicant.unevaluable",)


def test_sqlite_ledger(tmp_path: Path) -> None:
    clock = FakeClock()
    ledger = SQLiteExposureLedger(tmp_path / "s.db", clock)
    ledger.reserve(ExposureClaim("l", "g", 100), "a")
    ledger.reserve(ExposureClaim("l", "g", 50), "b")
    assert ledger.total("l", "g", 60) == 150
    ledger.release("a")
    assert ledger.total("l", "g", 60) == 50
    clock.advance(100)
    assert ledger.total("l", "g", 60) == 0


# ------------------------------------------------------------------ recheck


def test_recheck_uses_fresh_context(engine: PolicyEngine) -> None:
    c = call("approve_loan", **GOOD_APPROVAL, context=CTX)
    assert engine.recheck(c).verdict is Verdict.ALLOW
    flagged = call("approve_loan", **GOOD_APPROVAL, context={**CTX, "applicant_flagged": True})
    assert engine.recheck(flagged).rule_ids == ("forbid_when[0]",)


def test_recheck_ignores_rate_limits_and_sequence(policy: AgentPolicy) -> None:
    engine = PolicyEngine(policy)  # no priors in this run
    c = call("approve_loan", **GOOD_APPROVAL, context=CTX)
    for _ in range(3):
        assert engine.recheck(c).allowed


def test_recheck_fails_closed(engine: PolicyEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_: Any) -> Any:
        raise RuntimeError("x")

    monkeypatch.setattr(engine, "_static", boom)
    assert engine.recheck(call("compute_foir")).rule_ids == ("engine.error",)


# ------------------------------------------------------------------ schema


@pytest.mark.parametrize(
    ("mutate", "msg_part"),
    [
        (lambda d: d.pop("roles"), "define 'roles'"),
        (lambda d: d["roles"].pop("senior_credit_officer"), "roles not defined"),
        (lambda d: d["exposure_limits"][0].update(tools=["compute_foir"]), "needs_approval tools"),
        (
            lambda d: d["exposure_limits"][0].update(amount_arg="application_id"),
            "no numeric argument",
        ),
        (lambda d: d["exposure_limits"][0].pop("escalate_to"), "go together"),
        (lambda d: d["exposure_limits"][0].update(escalate_above=3_000_000), "below max_total"),
        (lambda d: d["tools"]["approve_loan"]["requires_prior"].append("nope"), "unknown tool"),
        (
            lambda d: d["tools"]["send_customer_message"]["content_checks"].update(arg="channelx"),
            "string argument",
        ),
    ],
)
def test_schema_rejects_bad_references(make_policy: Any, mutate: Any, msg_part: str) -> None:
    with pytest.raises(PolicyError, match=msg_part):
        make_policy(mutate)


def test_role_helpers(policy: AgentPolicy) -> None:
    assert policy.outranks("senior_credit_officer", "credit_officer")
    assert not policy.outranks("credit_officer", "senior_credit_officer")
    assert not policy.outranks("nobody", "credit_officer")
    assert policy.can_review("senior_credit_officer", "credit_officer")
    assert policy.can_review("credit_officer", "credit_officer")
    assert not policy.can_review("credit_officer", "senior_credit_officer")
    assert not policy.can_review("customer_comms_reviewer", "credit_officer")


# ------------------------------------------------------------------ context bindings


def test_binding_to_other_application_denied(engine: PolicyEngine) -> None:
    d = engine.evaluate(
        call("approve_loan", **{**GOOD_APPROVAL, "application_id": "APP-0002"}, context=CTX)
    )
    assert d.rule_ids == ("binding.application_id",)
    assert 139 in d.raai_paras


def test_binding_amount_above_request_denied(engine: PolicyEngine) -> None:
    ctx = {**CTX, "requested_amount_inr": 250_000}
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=ctx))
    assert d.rule_ids == ("binding.amount_inr",)
    assert "250000" in d.reasons[0]


def test_binding_missing_context_fails_closed(engine: PolicyEngine) -> None:
    ctx = {k: v for k, v in CTX.items() if k != "requested_amount_inr"}
    d = engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=ctx))
    assert d.rule_ids == ("binding.amount_inr.unevaluable",)
    assert 162 in d.raai_paras


def test_binding_type_mismatch_denied(engine: PolicyEngine) -> None:
    ctx = {**CTX, "requested_amount_inr": "lots"}
    assert engine.evaluate(call("approve_loan", **GOOD_APPROVAL, context=ctx)).rule_ids == (
        "binding.amount_inr",
    )


@pytest.mark.parametrize(
    ("binding", "msg_part"),
    [
        ({"arg": "nope", "context": "x"}, "unknown argument"),
        ({"arg": "application_id", "context": "x", "op": "lte"}, "numeric argument"),
    ],
)
def test_binding_schema(make_policy: Any, binding: dict[str, Any], msg_part: str) -> None:
    def put(d: dict[str, Any]) -> None:
        d["tools"]["approve_loan"]["bind_context"] = [binding]

    with pytest.raises(PolicyError, match=msg_part):
        make_policy(put)
