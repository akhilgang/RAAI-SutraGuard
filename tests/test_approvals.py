from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from conftest import CTX, GOOD_APPROVAL, call, with_priors
from moto import mock_aws

from gateway.stores import (
    DynamoDBApprovalStore,
    DynamoDBAuditStore,
    DynamoDBExposureLedger,
    create_tables,
)
from sutraguard.approvals import (
    ApprovalError,
    ApprovalService,
    ApprovalStatus,
    ApprovalStore,
    InMemoryApprovalStore,
    SQLiteApprovalStore,
    args_hash,
)
from sutraguard.audit.chain import AuditLog, verify
from sutraguard.audit.store import AuditStore, InMemoryAuditStore
from sutraguard.guard import Guard
from sutraguard.killswitch import InMemoryKillSwitch
from sutraguard.policy.engine import PolicyEngine, Verdict
from sutraguard.policy.models import AgentPolicy
from sutraguard.policy.state import ExposureLedger, InMemoryExposureLedger


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 17, 10, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture(params=["memory", "sqlite", "dynamodb"])
def env(
    request: pytest.FixtureRequest,
    policy: AgentPolicy,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[dict[str, Any]]:
    if request.param == "dynamodb":
        for k, v in (
            ("AWS_ACCESS_KEY_ID", "t"),
            ("AWS_SECRET_ACCESS_KEY", "t"),
            ("AWS_DEFAULT_REGION", "ap-south-1"),
        ):
            monkeypatch.setenv(k, v)
        with mock_aws():
            client = boto3.client("dynamodb", region_name="ap-south-1")
            create_tables(client, audit="audit", state="state")
            yield _env(
                policy,
                DynamoDBApprovalStore("state", client),
                DynamoDBAuditStore("audit", client),
                DynamoDBExposureLedger("state", client),
            )
        return
    store: ApprovalStore = (
        InMemoryApprovalStore()
        if request.param == "memory"
        else SQLiteApprovalStore(tmp_path / "state.db")
    )
    yield _env(policy, store, InMemoryAuditStore(), InMemoryExposureLedger())


def _env(
    policy: AgentPolicy, store: ApprovalStore, audit: AuditStore, ledger: ExposureLedger
) -> dict[str, Any]:
    ks = InMemoryKillSwitch()
    engine = with_priors(PolicyEngine(policy, exposure_ledger=ledger))
    guard = Guard(engine, AuditLog(audit), kill_switch=ks)
    clock = Clock()
    svc = ApprovalService(store, guard, ttl=timedelta(hours=72), clock=clock)
    return {
        "svc": svc,
        "guard": guard,
        "audit": audit,
        "ledger": ledger,
        "ks": ks,
        "clock": clock,
        "store": store,
    }


def submit(env: dict[str, Any], amount: int = 300_000, run_id: str = "run-1") -> Any:
    guard: Guard = env["guard"]
    with_priors(guard.engine, run_id)
    c = call("approve_loan", run_id=run_id, **{**GOOD_APPROVAL, "amount_inr": amount}, context=CTX)
    res = guard.check(c)
    assert res.decision.verdict is Verdict.NEEDS_APPROVAL
    return env["svc"].submit(
        c,
        res.decision,
        agent_reasoning="All rules pass.",
        evidence={"fetch_bureau_score": {"score": 792}},
    )


def test_happy_path(env: dict[str, Any]) -> None:
    svc: ApprovalService = env["svc"]
    req = submit(env)
    assert req.status is ApprovalStatus.PENDING
    assert req.args_hash == args_hash(req.args)
    assert "credit_officer" in req.explanation
    assert "score" in req.explanation
    assert env["ledger"].total("unsecured_exposure_per_applicant", "CUST-0001", 3600) == 300_000

    decided = svc.decide(
        req.id,
        reviewer_id="priya.k",
        reviewer_role="credit_officer",
        approve=True,
        rationale="Score and FOIR within policy.",
    )
    assert decided.status is ApprovalStatus.APPROVED
    ran: list[dict[str, Any]] = []

    def tool(a: dict[str, Any]) -> dict[str, str]:
        ran.append(a)
        return {"recorded": "approved"}

    done = svc.execute(req.id, tool, CTX)
    assert done.status is ApprovalStatus.EXECUTED
    assert ran == [req.args]
    actions = [
        r["data"].get("action")
        for r in env["audit"].iter_records()
        if r["event_type"] == "approval"
    ]
    assert actions == ["submitted", "approved", "executed"]
    assert verify(env["audit"]).ok


def test_role_and_identity_rules(env: dict[str, Any]) -> None:
    svc: ApprovalService = env["svc"]
    req = submit(env, amount=800_000)  # escalated
    assert req.approver_role == "senior_credit_officer"
    with pytest.raises(ApprovalError, match="needs 'senior_credit_officer'"):
        svc.decide(
            req.id,
            reviewer_id="ravi",
            reviewer_role="credit_officer",
            approve=True,
            rationale="Looks fine to me, approving.",
        )
    with pytest.raises(ApprovalError, match="own actions"):
        svc.decide(
            req.id,
            reviewer_id="agent:loansathi",
            reviewer_role="senior_credit_officer",
            approve=True,
            rationale="Approving my own recommendation.",
        )
    with pytest.raises(ApprovalError, match="at least"):
        svc.decide(
            req.id,
            reviewer_id="anita",
            reviewer_role="senior_credit_officer",
            approve=True,
            rationale="ok",
        )
    svc.decide(
        req.id,
        reviewer_id="anita",
        reviewer_role="senior_credit_officer",
        approve=True,
        rationale="Strong profile, verified documents.",
    )
    with pytest.raises(ApprovalError, match="not pending"):
        svc.decide(
            req.id,
            reviewer_id="anita",
            reviewer_role="senior_credit_officer",
            approve=False,
            rationale="Changed my mind about this.",
        )


def test_reject_releases_exposure(env: dict[str, Any]) -> None:
    req = submit(env)
    env["svc"].decide(
        req.id,
        reviewer_id="priya",
        reviewer_role="credit_officer",
        approve=False,
        rationale="Income documents inconsistent.",
    )
    assert env["ledger"].total("unsecured_exposure_per_applicant", "CUST-0001", 3600) == 0
    with pytest.raises(ApprovalError, match="not approved"):
        env["svc"].execute(req.id, lambda a: None, CTX)


def test_expiry(env: dict[str, Any]) -> None:
    svc: ApprovalService = env["svc"]
    req = submit(env)
    env["clock"].now += timedelta(hours=73)
    with pytest.raises(ApprovalError, match="expired"):
        svc.decide(
            req.id,
            reviewer_id="priya",
            reviewer_role="credit_officer",
            approve=True,
            rationale="Late approval attempt here.",
        )
    stored = svc.store.get(req.id)
    assert stored is not None
    assert stored.status is ApprovalStatus.EXPIRED
    req2 = submit(env, run_id="run-2")
    env["clock"].now += timedelta(hours=73)
    assert [r.id for r in svc.expire_due()] == [req2.id]
    assert env["ledger"].total("unsecured_exposure_per_applicant", "CUST-0001", 10**9) == 0


def _approved(env: dict[str, Any]) -> Any:
    req = submit(env)
    return env["svc"].decide(
        req.id,
        reviewer_id="priya",
        reviewer_role="credit_officer",
        approve=True,
        rationale="Within policy on all rules.",
    )


def test_kill_switch_blocks_execution(env: dict[str, Any]) -> None:
    req = _approved(env)
    env["ks"].suspend("loansathi", "incident", "risk.head")
    ran: list[Any] = []
    done = env["svc"].execute(req.id, ran.append, CTX)
    assert done.status is ApprovalStatus.FAILED
    assert "suspended" in (done.result_summary or "")
    assert ran == []
    assert env["ledger"].total("unsecured_exposure_per_applicant", "CUST-0001", 3600) == 0


def test_flag_raised_after_approval_blocks_execution(env: dict[str, Any]) -> None:
    req = _approved(env)
    done = env["svc"].execute(req.id, lambda a: None, {**CTX, "applicant_flagged": True})
    assert done.status is ApprovalStatus.FAILED
    assert "forbidden" in (done.result_summary or "")


def test_tampered_args_not_executed(env: dict[str, Any]) -> None:
    req = _approved(env)
    tampered = req.model_copy(update={"args": {**req.args, "amount_inr": 2_000_000}})
    assert env["store"].transition(tampered, ApprovalStatus.APPROVED)
    with pytest.raises(ApprovalError, match="hash"):
        env["svc"].execute(req.id, lambda a: None, CTX)


def test_tool_failure_marks_failed(env: dict[str, Any]) -> None:
    req = _approved(env)

    def boom(_: dict[str, Any]) -> Any:
        raise RuntimeError("LOS down")

    done = env["svc"].execute(req.id, boom, CTX)
    assert done.status is ApprovalStatus.FAILED
    results = [r for r in env["audit"].iter_records() if r["event_type"] == "tool_result"]
    assert results[-1]["data"]["ok"] is False


def test_submit_requires_needs_approval(env: dict[str, Any]) -> None:
    guard: Guard = env["guard"]
    c = call("compute_foir", monthly_income_inr=1, existing_emi_inr=0, proposed_emi_inr=0)
    with pytest.raises(ApprovalError, match="only needs_approval"):
        env["svc"].submit(c, guard.engine.evaluate(c))


def test_unknown_id_and_duplicates(env: dict[str, Any]) -> None:
    with pytest.raises(ApprovalError, match="no approval"):
        env["svc"].decide(
            "APR-NOPE",
            reviewer_id="x",
            reviewer_role="credit_officer",
            approve=True,
            rationale="whatever whatever",
        )
    req = submit(env)
    with pytest.raises(ApprovalError, match="duplicate"):
        env["store"].create(req)
    assert [r.id for r in env["store"].list()] == [req.id]
    assert env["store"].list(ApprovalStatus.APPROVED) == []


def test_remote_claim_and_report(env: dict[str, Any]) -> None:
    svc: ApprovalService = env["svc"]
    req = _approved(env)
    with pytest.raises(ApprovalError, match="not the ones"):
        svc.claim(req.id, {**req.args, "amount_inr": 2_000_000}, CTX)
    with pytest.raises(ApprovalError, match="not executing"):
        svc.report(req.id, ok=True)
    claimed = svc.claim(req.id, req.args, CTX)
    assert claimed.status is ApprovalStatus.EXECUTING
    with pytest.raises(ApprovalError, match="executing, not approved"):
        svc.claim(req.id, req.args, CTX)  # can't be claimed twice
    done = svc.report(req.id, ok=True, output={"loan": "sanctioned"})
    assert done.status is ApprovalStatus.EXECUTED
    actions = [
        r["data"].get("action")
        for r in env["audit"].iter_records()
        if r["event_type"] == "approval"
    ]
    assert actions == ["submitted", "approved", "claimed", "executed"]

    failed = _approved_second(env)
    svc.claim(failed.id, failed.args, CTX)
    out = svc.report(failed.id, ok=False, error="LOS timeout")
    assert out.status is ApprovalStatus.FAILED
    assert "LOS timeout" in (out.result_summary or "")


def _approved_second(env: dict[str, Any]) -> Any:
    req = submit(env, amount=100_000, run_id="run-2")
    return env["svc"].decide(
        req.id,
        reviewer_id="priya",
        reviewer_role="credit_officer",
        approve=True,
        rationale="Within policy on all rules.",
    )


def test_remote_claim_blocked_by_kill_switch(env: dict[str, Any]) -> None:
    req = _approved(env)
    env["ks"].suspend("loansathi", "incident", "risk.head")
    out = env["svc"].claim(req.id, req.args, CTX)
    assert out.status is ApprovalStatus.FAILED
    assert "suspended" in (out.result_summary or "")
