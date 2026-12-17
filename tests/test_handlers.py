"""End-to-end tests of the Lambda handlers against moto (DynamoDB, S3, SSM).

Tokens are signed locally with a throwaway RSA key standing in for the Cognito user pool.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from moto import mock_aws

from gateway import handlers as h
from gateway.auth import TokenVerifier
from gateway.backends import Backends
from gateway.config import Settings
from gateway.dynamodb import DynamoDBKillSwitchAdmin, create_control_table
from gateway.stores import create_tables

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_test"
CLIENT = "client-123"
AGENT_ROLE = "arn:aws:sts::123456789012:assumed-role/acme-agent/session-1"
BUCKET = "sg-artifacts"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _Jwks:
    class _K:
        key = KEY.public_key()

    def get_signing_key_from_jwt(self, token: str) -> Any:
        return self._K()


def token(user: str, *groups: str, **over: Any) -> str:
    now = int(time.time())
    claims = {
        "sub": f"sub-{user}",
        "username": user,
        "iss": ISSUER,
        "token_use": "access",
        "client_id": CLIENT,
        "exp": now + 600,
        "iat": now,
        "cognito:groups": list(groups),
    }
    claims.update(over)
    return jwt.encode(claims, KEY, algorithm="RS256")


def event(
    method: str,
    path: str,
    body: Any = None,
    *,
    tok: str | None = None,
    caller: str | None = None,
    query: dict[str, str] | None = None,
) -> dict[str, Any]:
    e: dict[str, Any] = {
        "rawPath": path,
        "headers": {"authorization": f"Bearer {tok}"} if tok else {},
        "queryStringParameters": query,
        "requestContext": {"http": {"method": method}},
        "body": None if body is None else json.dumps(body),
    }
    if caller:
        e["requestContext"]["authorizer"] = {"iam": {"userArn": caller}}
    return e


def ok(resp: dict[str, Any], status: int = 200) -> Any:
    assert resp["statusCode"] == status, resp["body"]
    return json.loads(resp["body"]) if resp["body"] else None


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Backends]:
    for k, v in (
        ("AWS_ACCESS_KEY_ID", "t"),
        ("AWS_SECRET_ACCESS_KEY", "t"),
        ("AWS_DEFAULT_REGION", "ap-south-1"),
    ):
        monkeypatch.setenv(k, v)
    with mock_aws():
        session = boto3.session.Session(region_name="ap-south-1")
        ddb = session.client("dynamodb")
        create_control_table(ddb, "control")
        create_tables(ddb, audit="audit", state="state")
        s3 = session.client("s3")
        s3.create_bucket(
            Bucket=BUCKET,
            ObjectLockEnabledForBucket=True,
            CreateBucketConfiguration={"LocationConstraint": "ap-south-1"},
        )
        monkeypatch.setenv("SG_ANCHOR_RETENTION", "1")
        acme = (ROOT / "policies" / "loansathi.yaml").read_text(encoding="utf-8")
        s3.put_object(
            Bucket=BUCKET,
            Key="policies/acme.yaml",
            Body=acme.replace("id: loansathi", "id: acme", 1).encode(),
        )
        ssm = session.client("ssm")
        ssm.put_parameter(Name="/sg/pii", Value="k" * 32, Type="SecureString")
        ssm.put_parameter(Name="/sg/groq", Value="unset", Type="SecureString")
        settings = Settings(
            region="ap-south-1",
            audit_table="audit",
            state_table="state",
            control_table="control",
            artifact_bucket=BUCKET,
            pii_key_param="/sg/pii",
            llm_key_params={"GROQ_API_KEY": "/sg/groq"},
            cognito_issuer=ISSUER,
            cognito_client_id=CLIENT,
            agent_function="agent-fn",
            allowed_origin="https://d1.cloudfront.net",
            scratch_dir=str(tmp_path / "scratch"),
            agent_callers={"acme": ["arn:aws:sts::123456789012:assumed-role/acme-agent/*"]},
        )
        b = Backends(settings, session=session)
        for agent in ("loansathi", "acme"):
            DynamoDBKillSwitchAdmin("control", ddb).set(
                agent, suspended=False, reason="provisioned", set_by="admin"
            )
        h.set_backends(b)
        h._verifier = TokenVerifier(ISSUER, CLIENT, jwks_client=_Jwks())
        yield b
        h.set_backends(None)


CTX = {
    "applicant_flagged": False,
    "applicant_id": "CUST-0001",
    "application_id": "APP-0001",
    "requested_amount_inr": 500_000,
}


def check(tool: str, run: str = "run-1", **args: Any) -> dict[str, Any]:
    return event(
        "POST",
        "/v1/check",
        {
            "agent_id": "acme",
            "tool": tool,
            "run_id": run,
            "args": args,
            "context": CTX,
            "reasoning": "all rules pass",
        },
        caller=AGENT_ROLE,
    )


def done(tool: str, run: str = "run-1", **args: Any) -> None:
    ok(
        h.gateway_handler(
            event(
                "POST",
                "/v1/result",
                {
                    "agent_id": "acme",
                    "tool": tool,
                    "run_id": run,
                    "args": args,
                    "context": CTX,
                    "ok": True,
                    "output": {"ok": True},
                },
                caller=AGENT_ROLE,
            )
        )
    )


APPROVE = {
    "application_id": "APP-0001",
    "amount_inr": 300_000,
    "tenure_months": 36,
    "rate_pct": 14.5,
}
PRIORS = {
    "verify_kyc": {"application_id": "APP-0001", "pan": "ABCDE1234F", "aadhaar_last4": "1234"},
    "fetch_bureau_score": {"application_id": "APP-0001", "pan": "ABCDE1234F"},
    "compute_foir": {
        "monthly_income_inr": 90_000,
        "existing_emi_inr": 5_000,
        "proposed_emi_inr": 10_000,
    },
    "check_policy_rules": {"application_id": "APP-0001"},
}


def _priors(run: str = "run-1") -> None:
    for tool, args in PRIORS.items():
        r = ok(h.gateway_handler(check(tool, run, **args)))
        assert r["verdict"] == "allow", r
        done(tool, run, **args)


def test_gateway_flow_with_remote_execution(aws: Backends) -> None:
    # unregistered caller, unknown route, bad JSON
    assert (
        h.gateway_handler(check("verify_kyc") | {"requestContext": {"http": {"method": "POST"}}})[
            "statusCode"
        ]
        == 403
    )
    assert ok(h.gateway_handler(event("GET", "/nope", caller=AGENT_ROLE)), 404)
    bad = event("POST", "/v1/check", caller=AGENT_ROLE)
    bad["body"] = "{"
    assert ok(h.gateway_handler(bad), 400)["error"].startswith("body is not valid JSON")

    _priors()
    r = ok(h.gateway_handler(check("approve_loan", **APPROVE)))
    assert r["verdict"] == "needs_approval"
    apr_id = r["approval_id"]
    assert r["approver_role"] == "credit_officer"
    st = ok(
        h.gateway_handler(
            event("GET", f"/v1/approvals/{apr_id}", caller=AGENT_ROLE, query={"agent_id": "acme"})
        )
    )
    assert st["status"] == "pending"

    # a person decides in the console; the agent then claims and runs the tool itself
    reviewer = token("priya", "credit_officer")
    assert ok(
        h.console_handler(
            event(
                "POST",
                f"/approvals/{apr_id}/decide",
                {"role": "senior_credit_officer", "approve": True, "rationale": "x" * 20},
                tok=reviewer,
            )
        ),
        403,
    )
    d = ok(
        h.console_handler(
            event(
                "POST",
                f"/approvals/{apr_id}/decide",
                {
                    "role": "credit_officer",
                    "approve": True,
                    "rationale": "Within policy on every rule.",
                },
                tok=reviewer,
            )
        )
    )
    assert d["status"] == "approved"
    assert d["reviewer_id"] == "priya"
    assert "context" not in d

    claim = event(
        "POST",
        f"/v1/approvals/{apr_id}/claim",
        {"agent_id": "acme", "args": {**APPROVE, "amount_inr": 900_000}, "context": CTX},
        caller=AGENT_ROLE,
    )
    assert ok(h.gateway_handler(claim), 409)["error"].startswith("these arguments")
    claim["body"] = json.dumps({"agent_id": "acme", "args": APPROVE, "context": CTX})
    assert ok(h.gateway_handler(claim))["go"] is True
    rep = ok(
        h.gateway_handler(
            event(
                "POST",
                f"/v1/approvals/{apr_id}/report",
                {"agent_id": "acme", "ok": True, "output": "sanctioned"},
                caller=AGENT_ROLE,
            )
        )
    )
    assert rep["status"] == "executed"
    ks = ok(h.gateway_handler(event("GET", "/v1/killswitch/acme", caller=AGENT_ROLE)))
    assert ks["suspended"] is False


def test_console_requires_cognito_groups(aws: Backends) -> None:
    assert ok(h.console_handler(event("GET", "/me")), 401)["error"] == "missing bearer token"
    assert ok(h.console_handler(event("GET", "/me", tok=token("x"))), 403)
    assert ok(h.console_handler(event("GET", "/me", tok=token("x", "admin", token_use="id"))), 401)
    assert ok(
        h.console_handler(event("GET", "/me", tok=token("x", "admin", client_id="other"))), 401
    )
    expired = token("x", "admin", exp=int(time.time()) - 10)
    assert "expired" in ok(h.console_handler(event("GET", "/me", tok=expired)), 401)["error"]
    me = ok(h.console_handler(event("GET", "/me", tok=token("asha", "admin"))))
    assert me == {"username": "asha", "groups": ["admin"], "admin": True}
    resp = h.console_handler(event("OPTIONS", "/me"))
    assert resp["statusCode"] == 204
    assert resp["headers"]["access-control-allow-origin"] == "https://d1.cloudfront.net"


def test_console_views_and_loansathi_execution(
    aws: Backends, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = h.agent_handler({"application_id": "APP-0001", "mode": "scripted", "run_id": "run-demo"})
    assert out["status"] == "completed"
    assert out["approvals"]
    tok = token("anita", "credit_officer", "senior_credit_officer", "customer_comms_reviewer")
    pending = ok(h.console_handler(event("GET", "/approvals", tok=tok)))
    assert {p["tool"] for p in pending} >= {"approve_loan", "send_customer_message"}
    apr = next(p for p in pending if p["tool"] == "approve_loan")
    d = ok(
        h.console_handler(
            event(
                "POST",
                f"/approvals/{apr['id']}/decide",
                {
                    "role": apr["approver_role"],
                    "approve": True,
                    "rationale": "Strong profile, documents verified.",
                },
                tok=tok,
            )
        )
    )
    assert d["status"] == "executed"  # demo agent's mocked tool ran on approval
    assert ok(
        h.console_handler(event("GET", "/approvals", tok=tok, query={"status": "bogus"})), 400
    )

    agents = ok(h.console_handler(event("GET", "/agents", tok=tok)))
    assert {a["agent_id"] for a in agents} >= {"loansathi", "acme"}
    tail = ok(
        h.console_handler(
            event("GET", "/audit", tok=tok, query={"limit": "500", "run_id": "run-demo"})
        )
    )
    assert tail
    assert all(r["run_id"] == "run-demo" for r in tail)
    v = ok(h.console_handler(event("GET", "/verify", tok=tok)))
    assert v["ok"]
    assert v["records"] > 10
    card = ok(h.console_handler(event("GET", "/agents/loansathi/inventory", tok=tok)))
    assert card["risk_classification"]["risk_tier"] == "high"
    m = ok(h.console_handler(event("GET", "/agents/loansathi/metrics", tok=tok)))
    assert m["summary"]["tool_decisions"] > 0
    assert m["integrity"]["verified"]
    ev = ok(h.console_handler(event("POST", "/agents/loansathi/evidence", {}, tok=tok)))
    assert ev["verified"]
    assert ev["key"].startswith("evidence/loansathi/")
    body = aws.s3.get_object(Bucket=BUCKET, Key=ev["key"])["Body"].read().decode()
    assert "Evidence pack: LoanSathi" in body
    assert ok(
        h.console_handler(
            event(
                "POST",
                "/agents/loansathi/evidence",
                {"from": "2026-12-10", "to": "2026-12-01"},
                tok=tok,
            )
        ),
        400,
    )
    assert ok(h.console_handler(event("GET", "/agents/nobody/inventory", tok=tok)), 404)
    apps = ok(h.console_handler(event("GET", "/applications", tok=tok)))
    assert len(apps) == 40

    invoked: list[dict[str, Any]] = []

    class _Lambda:
        def invoke(self, **kw: Any) -> None:
            invoked.append(kw)

    real_client = aws._session.client
    monkeypatch.setattr(
        aws._session,
        "client",
        lambda name, **kw: _Lambda() if name == "lambda" else real_client(name),
    )
    r = ok(h.console_handler(event("POST", "/runs", {"application_id": "APP-0002"}, tok=tok)))
    assert r["status"] == "started"
    assert invoked[0]["InvocationType"] == "Event"
    assert ok(
        h.console_handler(
            event("POST", "/runs", {"application_id": "APP-0002", "mode": "evil"}, tok=tok)
        ),
        400,
    )


def test_admin_kill_switch_drill_and_incidents(aws: Backends) -> None:
    reviewer = token("priya", "credit_officer")
    admin = token("asha", "admin")
    body = {"agent_id": "acme", "suspended": True, "reason": "incident INC-1"}
    assert ok(h.admin_handler(event("POST", "/killswitch", body, tok=reviewer)), 403)
    assert ok(
        h.admin_handler(event("POST", "/killswitch", {**body, "reason": "x"}, tok=admin)), 400
    )
    ks = ok(h.admin_handler(event("POST", "/killswitch", body, tok=admin)))
    assert ks["suspended"] is True
    r = ok(h.gateway_handler(check("verify_kyc", **PRIORS["verify_kyc"])))
    assert r["rule_ids"] == ["kill_switch.suspended"]
    ok(h.admin_handler(event("POST", "/killswitch", {**body, "suspended": False}, tok=admin)))
    tool = {
        "agent_id": "acme",
        "suspended": True,
        "reason": "bad wording",
        "tool": "send_customer_message",
    }
    ks = ok(h.admin_handler(event("POST", "/killswitch", tool, tok=admin)))
    assert ks["suspended_tools"] == ["send_customer_message"]
    assert ok(
        h.admin_handler(event("POST", "/killswitch", {**tool, "tool": "nope"}, tok=admin)), 400
    )
    ok(
        h.admin_handler(
            event(
                "POST",
                "/killswitch",
                {"agent_id": "loansathi", "suspended": True, "reason": "demo suspend"},
                tok=admin,
            )
        )
    )
    ok(
        h.admin_handler(
            event(
                "POST",
                "/killswitch",
                {"agent_id": "loansathi", "suspended": False, "reason": "demo resume"},
                tok=admin,
            )
        )
    )

    res = ok(h.admin_handler(event("POST", "/drill", {}, tok=admin)))
    assert res["passed"], res
    sched = h.admin_handler({"job": "drill"})
    assert sched["passed"]

    inc = ok(
        h.admin_handler(
            event(
                "POST",
                "/agents/acme/incidents",
                {"action": "open", "title": "Odd denials", "severity": "sev3"},
                tok=admin,
            )
        )
    )
    assert inc["status"] == "open"
    assert ok(
        h.admin_handler(
            event(
                "POST",
                "/agents/acme/incidents",
                {"action": "resolve", "id": inc["id"], "rca": {"root_cause": "short"}},
                tok=admin,
            )
        ),
        400,
    )
    fixed = ok(
        h.admin_handler(
            event(
                "POST",
                "/agents/acme/incidents",
                {
                    "action": "resolve",
                    "id": inc["id"],
                    "rca": {
                        "root_cause": "Rate limit set too low after a config change.",
                        "impact": "Ten calls denied, no customer impact.",
                        "corrective_actions": ["Raise limit", "Add CI check"],
                    },
                },
                tok=admin,
            )
        )
    )
    assert fixed["status"] == "resolved"
    assert ok(
        h.admin_handler(
            event(
                "POST",
                "/agents/acme/incidents",
                {"action": "update", "id": inc["id"], "note": "late"},
                tok=admin,
            )
        ),
        409,
    )
    lst = ok(h.console_handler(event("GET", "/agents/acme/incidents", tok=reviewer)))
    assert [i["status"] for i in lst] == ["resolved"]


def test_agent_live_mode_needs_key(aws: Backends) -> None:
    out = h.agent_handler({"application_id": "APP-0001", "mode": "live"})
    assert out == {"error": "no LLM API key configured in SSM"}


def test_export_and_anchor(aws: Backends) -> None:
    h.agent_handler({"application_id": "APP-0003", "mode": "scripted"})
    first = h.jobs_handler({"job": "export"})
    assert first["exported"] > 0
    assert first["verified"]
    assert h.jobs_handler({"job": "export"})["exported"] == 0
    keys = [o["Key"] for o in aws.s3.list_objects_v2(Bucket=BUCKET)["Contents"]]
    assert any(k.startswith("anchors/") for k in keys)
    assert any(k.startswith("audit-export/") for k in keys)
    assert h.jobs_handler({"job": "expire"}) == {"expired": 0}
    with pytest.raises(ValueError, match="unknown job"):
        h.jobs_handler({"job": "nope"})

    # truncating the log back past the anchored head is caught against the S3 anchor
    anchor = h._latest_anchor()
    assert anchor is not None
    store = aws.audit_store()
    for rec in list(store.records_after(anchor.seq - 1)):
        aws.ddb.delete_item(
            TableName="audit", Key={"pk": {"S": "CHAIN#main"}, "sk": {"N": str(rec["seq"])}}
        )
    tampered = h.jobs_handler({"job": "export"})
    assert tampered["verified"] is False
    v = ok(h.console_handler(event("GET", "/verify", tok=token("a", "admin"))))
    assert v["ok"] is False
    assert v["anchor_checked"]


def test_sdk_remote_guard_through_gateway(aws: Backends) -> None:
    from test_sdk import remote_via_handler

    from sutraguard.sdk import ApprovalPending, RemoteGuard, ToolDenied

    rg = RemoteGuard(
        "https://gw.lambda-url.ap-south-1.on.aws", "acme", transport=remote_via_handler(AGENT_ROLE)
    )
    with rg.run(context=CTX, run_id="run-sdk") as run:
        for tool, args in PRIORS.items():
            run.call(tool, lambda **kw: {"ok": True}, **args)
        with pytest.raises(ToolDenied):
            run.call(
                "disburse_funds", lambda **kw: None, application_id="APP-0001", amount_inr=100_000
            )
        with pytest.raises(ApprovalPending) as p:
            run.call("approve_loan", lambda **kw: None, **APPROVE)
    ok(
        h.console_handler(
            event(
                "POST",
                f"/approvals/{p.value.approval_id}/decide",
                {
                    "role": "credit_officer",
                    "approve": True,
                    "rationale": "Within policy on every rule.",
                },
                tok=token("priya", "credit_officer"),
            )
        )
    )
    out = rg.execute_approved(p.value.approval_id, lambda **kw: "sanctioned", APPROVE, CTX)
    assert out == "sanctioned"
    with pytest.raises(Exception, match="409"):
        rg.execute_approved(p.value.approval_id, lambda **kw: "again", APPROVE, CTX)


def test_anchors_are_object_locked(aws: Backends) -> None:
    h.agent_handler({"application_id": "APP-0001", "mode": "scripted"})
    h.jobs_handler({"job": "export"})
    key = next(
        o["Key"] for o in aws.s3.list_objects_v2(Bucket=BUCKET, Prefix="anchors/")["Contents"]
    )
    head = aws.s3.head_object(Bucket=BUCKET, Key=key)
    assert head["ObjectLockMode"] == "GOVERNANCE"


def test_iam_selftest_is_harmless(aws: Backends, capsys: pytest.CaptureFixture[str]) -> None:
    before = aws.kill_reader().state("loansathi")
    # moto doesn't enforce IAM, so every write reaches the impossible condition and fails there
    for handler in (
        h.gateway_handler,
        h.console_handler,
        h.admin_handler,
        h.agent_handler,
        h.jobs_handler,
    ):
        res = handler({"selftest": "iam"})
        assert res["writes"] == dict.fromkeys(
            ("PutItem", "UpdateItem", "DeleteItem"), "ALLOWED by IAM"
        )
        assert res["read"] == "allowed"
    assert aws.kill_reader().state("loansathi") == before  # nothing was written
    assert '"sutraguard": "iam_selftest"' in capsys.readouterr().out
    # a Function URL event can't trigger it: the body is not the event
    resp = h.console_handler(event("GET", "/me", {"selftest": "iam"}))
    assert resp["statusCode"] == 401


def test_agent_run_logs_denials(aws: Backends, capsys: pytest.CaptureFixture[str]) -> None:
    h.agent_handler({"application_id": "APP-0007", "mode": "compromised"})
    lines = [json.loads(x) for x in capsys.readouterr().out.splitlines() if x.startswith("{")]
    assert any(x["sutraguard"] == "decision" and x["verdict"] == "deny" for x in lines)
