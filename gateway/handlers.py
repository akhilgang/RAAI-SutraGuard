"""Lambda entry points. Each function gets its own IAM role (see infra/):

``gateway``  HTTP API for any agent, Function URL with AWS_IAM auth. Reads the kill switch,
             writes the audit log and engine state. Can't write the kill switch.
``console``  Dashboard API for reviewers (Cognito). Approvals, log view, verify, inventory,
             metrics, evidence packs, starting demo runs. Can't write the kill switch.
``admin``    Dashboard API for the ``admin`` group, plus the scheduled drill. The only role
             allowed to write the kill switch.
``agent``    Runs LoanSathi for one application (invoked asynchronously). Can't write the
             kill switch: the IAM policy has an explicit Deny (para 142).
``jobs``     Scheduled: export new audit records and a head anchor to S3 (Object Lock),
             verify the whole chain, expire stale approvals.

Every handler logs one JSON line per notable event (``{"sutraguard": ...}``); CloudWatch
metric filters turn those into the alarm metrics.
"""

from __future__ import annotations

import fnmatch
import json
import os
import time
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

from gateway.auth import ADMIN_GROUP, TokenVerifier, groups, require_group, username
from gateway.backends import Backends, UnknownAgent
from gateway.config import Settings
from gateway.http import HttpError, Request, Router
from sutraguard.approvals import ApprovalError, ApprovalRequest, ApprovalStatus
from sutraguard.audit.chain import Anchor, verify
from sutraguard.evidence import Period, collect
from sutraguard.evidence_html import render
from sutraguard.incidents import IncidentError, RootCauseAnalysis, Severity
from sutraguard.inventory import build_card
from sutraguard.policy.engine import ToolCall, Verdict
from sutraguard.policy.models import AgentPolicy

ROOT = Path(__file__).resolve().parents[1]
CONTROL_MAP = ROOT / "docs" / "raai_control_map.yaml"
EVAL_RESULTS = ROOT / "evals" / "results" / "results.json"
EXECUTES_IN_CONSOLE = {"loansathi"}  # demo agent: its mocked tools run on approval

_settings: Settings | None = None
_backends: Backends | None = None


def backends() -> Backends:
    global _settings, _backends
    if _backends is None:
        _settings = Settings.from_env()
        _backends = Backends(_settings)
    return _backends


def set_backends(b: Backends | None) -> None:
    """For tests."""
    global _backends, _verifier
    _backends = b
    _verifier = None


def log(kind: str, **fields: Any) -> None:
    print(json.dumps({"sutraguard": kind, **fields}, default=str))


def _log_llm_call(span: dict[str, Any]) -> None:
    log("llm_call", **span)


def _register_llm_telemetry() -> None:
    """LLM calls only happen in the agent function; import langchain only there."""
    from demo_agent import llm

    if _log_llm_call not in llm.TELEMETRY_SINKS:
        llm.TELEMETRY_SINKS.append(_log_llm_call)


def _agent_policy(agent_id: str) -> tuple[AgentPolicy, str]:
    try:
        return backends().policy(agent_id)
    except UnknownAgent as exc:
        raise HttpError(404, str(exc)) from exc


def _approval_view(r: ApprovalRequest) -> dict[str, Any]:
    d = r.model_dump(mode="json")
    d.pop("context", None)  # system-of-record facts; may hold identifiers
    return d


# =========================================================================== IAM self-test


def iam_selftest() -> dict[str, Any]:
    """Prove, from this function's own identity, whether it can write the kill switch.

    Each write targets the real kill-switch item but carries a condition that can never be
    true, so it can't change anything even if IAM allowed it: DynamoDB checks IAM first
    (AccessDeniedException) and only then the condition (ConditionalCheckFailedException).
    Only a direct invoke (admin credentials) reaches this; Function URL events can't.
    """
    b = backends()
    key = {"pk": {"S": "AGENT#loansathi"}, "sk": {"S": "KILLSWITCH"}}
    never = "attribute_exists(pk) AND attribute_not_exists(pk)"
    table = b.settings.control_table
    attempts: dict[str, Callable[[], Any]] = {
        "PutItem": lambda: b.ddb.put_item(
            TableName=table, Item={**key, "probe": {"S": "x"}}, ConditionExpression=never
        ),
        "UpdateItem": lambda: b.ddb.update_item(
            TableName=table,
            Key=key,
            UpdateExpression="SET probe = :x",
            ExpressionAttributeValues={":x": {"S": "x"}},
            ConditionExpression=never,
        ),
        "DeleteItem": lambda: b.ddb.delete_item(
            TableName=table, Key=key, ConditionExpression=never
        ),
    }
    out: dict[str, str] = {}
    for name, fn in attempts.items():
        try:
            fn()
            out[name] = "WROTE (should be impossible: condition can't hold)"
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            out[name] = {
                "AccessDeniedException": "denied by IAM",
                "ConditionalCheckFailedException": "ALLOWED by IAM",
            }.get(code, code)
    try:
        b.kill_reader().state("loansathi")
        read = "allowed"
    except Exception as exc:
        read = type(exc).__name__
    result = {
        "writes": out,
        "read": read,
        "can_write_kill_switch": any(v.startswith(("ALLOWED", "WROTE")) for v in out.values()),
    }
    log("iam_selftest", **result)
    return result


def _selftest_or(event: dict[str, Any]) -> dict[str, Any] | None:
    return iam_selftest() if event.get("selftest") == "iam" else None


# =========================================================================== gateway (agents)

gateway_router = Router()


def _authorise_caller(req: Request, agent_id: str) -> None:
    """The IAM principal must be registered for this agent id (least privilege, para 139)."""
    patterns = backends().settings.agent_callers.get(agent_id, [])
    if not req.caller_arn or not any(fnmatch.fnmatchcase(req.caller_arn, p) for p in patterns):
        log("caller_refused", agent=agent_id, caller=req.caller_arn)
        raise HttpError(403, f"caller is not registered for agent '{agent_id}'")


def _call(req: Request, body: dict[str, Any]) -> ToolCall:
    agent_id = req.field(body, "agent_id")
    _authorise_caller(req, agent_id)
    _agent_policy(agent_id)
    args = body.get("args", {})
    context = body.get("context", {})
    if not isinstance(args, dict) or not isinstance(context, dict):
        raise HttpError(400, "'args' and 'context' must be objects")
    return ToolCall(agent_id, req.field(body, "tool"), args, req.field(body, "run_id"), context)


@gateway_router.route("POST", "/v1/check")
def api_check(req: Request) -> dict[str, Any]:
    body = req.json()
    call = _call(req, body)
    b = backends()
    guard = b.guard(call.agent_id)
    res = guard.check(call)
    d = res.decision
    out: dict[str, Any] = {
        "verdict": d.verdict.value,
        "allowed": res.allowed,
        "rule_ids": list(d.rule_ids),
        "reasons": list(d.reasons),
        "raai_paras": list(d.raai_paras),
        "audit_seq": res.record.seq if res.record else None,
    }
    if d.verdict is Verdict.NEEDS_APPROVAL and res.record is not None:
        evidence = body.get("evidence", {})
        apr = b.approvals(call.agent_id).submit(
            call,
            d,
            agent_reasoning=str(body.get("reasoning", "")),
            evidence=evidence if isinstance(evidence, dict) else {},
        )
        out.update(approval_id=apr.id, approver_role=apr.approver_role, expires_at=apr.expires_at)
    log(
        "decision",
        agent=call.agent_id,
        tool=call.tool,
        verdict=d.verdict.value,
        rules=list(d.rule_ids),
    )
    return out


@gateway_router.route("POST", "/v1/result")
def api_result(req: Request) -> dict[str, Any]:
    body = req.json()
    call = _call(req, body)
    ok = req.field(body, "ok", bool)
    rec = (
        backends()
        .guard(call.agent_id)
        .record_result(call, ok=ok, output=body.get("output"), error=body.get("error"))
    )
    return {"audit_seq": rec.seq}


def _own_approval(req: Request, agent_id: str) -> ApprovalRequest:
    _authorise_caller(req, agent_id)
    apr = backends().approvals(agent_id).store.get(req.params["approval_id"])
    if apr is None or apr.agent_id != agent_id:
        raise HttpError(404, "no such approval for this agent")
    return apr


@gateway_router.route("GET", "/v1/approvals/{approval_id}")
def api_approval(req: Request) -> dict[str, Any]:
    apr = _own_approval(req, req.query.get("agent_id", ""))
    return {k: v for k, v in _approval_view(apr).items() if k != "evidence"}


@gateway_router.route("POST", "/v1/approvals/{approval_id}/claim")
def api_claim(req: Request) -> dict[str, Any]:
    body = req.json()
    agent_id = req.field(body, "agent_id")
    _own_approval(req, agent_id)
    try:
        apr = (
            backends()
            .approvals(agent_id)
            .claim(req.params["approval_id"], body.get("args", {}), body.get("context", {}))
        )
    except ApprovalError as exc:
        raise HttpError(409, str(exc)) from exc
    return {
        "status": apr.status.value,
        "go": apr.status is ApprovalStatus.EXECUTING,
        "summary": apr.result_summary,
    }


@gateway_router.route("POST", "/v1/approvals/{approval_id}/report")
def api_report(req: Request) -> dict[str, Any]:
    body = req.json()
    agent_id = req.field(body, "agent_id")
    _own_approval(req, agent_id)
    try:
        apr = (
            backends()
            .approvals(agent_id)
            .report(
                req.params["approval_id"],
                ok=req.field(body, "ok", bool),
                output=body.get("output"),
                error=body.get("error"),
            )
        )
    except ApprovalError as exc:
        raise HttpError(409, str(exc)) from exc
    return {"status": apr.status.value}


@gateway_router.route("GET", "/v1/killswitch/{agent_id}")
def api_killswitch(req: Request) -> dict[str, Any]:
    _authorise_caller(req, req.params["agent_id"])
    return _kill_view(req.params["agent_id"])


def _kill_view(agent_id: str) -> dict[str, Any]:
    try:
        s = backends().kill_reader().state(agent_id)
    except Exception as exc:  # missing or unreadable: the guard treats it as suspended
        return {
            "agent_id": agent_id,
            "suspended": True,
            "reason": f"unreadable: {exc}",
            "suspended_tools": [],
            "provisioned": False,
        }
    return {
        "agent_id": agent_id,
        "suspended": s.suspended,
        "reason": s.reason,
        "set_by": s.set_by,
        "suspended_tools": sorted(s.suspended_tools),
        "provisioned": True,
    }


def gateway_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    if (probe := _selftest_or(event)) is not None:
        return probe
    return gateway_router(event, context)


# =========================================================================== console (people)

console_router = Router()
_verifier: TokenVerifier | None = None


def _authenticate(req: Request) -> None:
    global _verifier
    if _verifier is None:
        s = backends().settings
        _verifier = TokenVerifier(s.cognito_issuer, s.cognito_client_id)
    _verifier.authenticate(req)
    if not groups(req):
        raise HttpError(403, "your account is not in any SutraGuard group yet")


console_router.before = _authenticate


def _known_agents() -> list[str]:
    from gateway.backends import POLICY_DIR

    agents = {p.stem for p in POLICY_DIR.glob("*.yaml")}
    b = backends()
    if b.settings.artifact_bucket:
        resp = b.s3.list_objects_v2(Bucket=b.settings.artifact_bucket, Prefix="policies/")
        agents |= {
            Path(o["Key"]).stem for o in resp.get("Contents", []) if o["Key"].endswith(".yaml")
        }
    return sorted(agents)


@console_router.route("GET", "/me")
def me(req: Request) -> dict[str, Any]:
    return {
        "username": username(req),
        "groups": sorted(groups(req)),
        "admin": ADMIN_GROUP in groups(req),
    }


@console_router.route("GET", "/agents")
def agents(req: Request) -> list[dict[str, Any]]:
    out = []
    for agent_id in _known_agents():
        policy, _ = _agent_policy(agent_id)
        out.append(
            {
                "agent_id": agent_id,
                "name": policy.agent.name,
                "version": policy.agent.version,
                "risk_tier": policy.risk_tier.value,
                "kill_switch": _kill_view(agent_id),
            }
        )
    return out


@console_router.route("GET", "/approvals")
def approvals_list(req: Request) -> list[dict[str, Any]]:
    b = backends()
    for agent_id in _known_agents():
        b.approvals(agent_id).expire_due()
    status = req.query.get("status", "pending")
    try:
        st = None if status == "all" else ApprovalStatus(status)
    except ValueError as exc:
        raise HttpError(400, f"unknown status '{status}'") from exc
    from gateway.stores import DynamoDBApprovalStore

    items = DynamoDBApprovalStore(b.settings.state_table, b.ddb).list(st)
    return [_approval_view(r) for r in reversed(items[-200:])]


@console_router.route("POST", "/approvals/{approval_id}/decide")
def approvals_decide(req: Request) -> dict[str, Any]:
    body = req.json()
    role = req.field(body, "role")
    require_group(req, role)  # you act only in a role you hold
    b = backends()
    from gateway.stores import DynamoDBApprovalStore

    apr = DynamoDBApprovalStore(b.settings.state_table, b.ddb).get(req.params["approval_id"])
    if apr is None:
        raise HttpError(404, "no such approval")
    approve = req.field(body, "approve", bool)
    rationale = req.field(body, "rationale")
    try:
        if apr.agent_id in EXECUTES_IN_CONSOLE:
            from demo_agent.runner import decide_and_execute

            done = decide_and_execute(
                b.loansathi(),
                apr.id,
                reviewer_id=username(req),
                reviewer_role=role,
                approve=approve,
                rationale=rationale,
            )
        else:  # the agent claims and runs it through the gateway
            done = b.approvals(apr.agent_id).decide(
                apr.id,
                reviewer_id=username(req),
                reviewer_role=role,
                approve=approve,
                rationale=rationale,
            )
    except ApprovalError as exc:
        raise HttpError(409, str(exc)) from exc
    log("approval", agent=apr.agent_id, approval=apr.id, status=done.status.value)
    return _approval_view(done)


@console_router.route("GET", "/audit")
def audit_tail(req: Request) -> list[dict[str, Any]]:
    try:
        n = int(req.query.get("limit", "50"))
    except ValueError as exc:
        raise HttpError(400, "limit must be a number") from exc
    rows = backends().audit_store().latest(n)
    agent = req.query.get("agent_id")
    run = req.query.get("run_id")
    return [
        r
        for r in rows
        if (not agent or r.get("agent_id") == agent) and (not run or r.get("run_id") == run)
    ]


@console_router.route("GET", "/verify")
def verify_chain(req: Request) -> dict[str, Any]:
    started = time.perf_counter()
    rep = verify(backends().audit_store(), _latest_anchor())
    return {
        "ok": rep.ok,
        "records": rep.records,
        "head": {"seq": rep.head.seq, "hash": rep.head.hash} if rep.head else None,
        "errors": [{"seq": e.seq, "kind": e.kind, "message": e.message} for e in rep.errors[:20]],
        "anchor_checked": _latest_anchor() is not None,
        "seconds": round(time.perf_counter() - started, 3),
    }


def _latest_anchor() -> Anchor | None:
    b = backends()
    if not b.settings.artifact_bucket:
        return None
    resp = b.s3.list_objects_v2(Bucket=b.settings.artifact_bucket, Prefix="anchors/")
    keys = sorted(o["Key"] for o in resp.get("Contents", []))
    if not keys:
        return None
    body = b.s3.get_object(Bucket=b.settings.artifact_bucket, Key=keys[-1])["Body"].read()
    d = json.loads(body)
    return Anchor(seq=int(d["seq"]), hash=str(d["hash"]))


@console_router.route("GET", "/agents/{agent_id}/inventory")
def inventory(req: Request) -> dict[str, Any]:
    agent_id = req.params["agent_id"]
    policy, _ = _agent_policy(agent_id)
    incidents = [i.as_dict() for i in backends().incidents(agent_id).list()]
    return build_card(policy, incidents=incidents)


@console_router.route("GET", "/agents/{agent_id}/incidents")
def incidents(req: Request) -> list[dict[str, Any]]:
    _agent_policy(req.params["agent_id"])
    return [i.as_dict() for i in backends().incidents(req.params["agent_id"]).list()]


def _pack(agent_id: str, start: date, end: date) -> dict[str, Any]:
    policy, text = _agent_policy(agent_id)
    return collect(
        policy=policy,
        policy_text=text,
        store=backends().audit_store(),
        control_map_path=CONTROL_MAP,
        period=Period(start, end),
        eval_results_path=EVAL_RESULTS if EVAL_RESULTS.is_file() else None,
        anchor=_latest_anchor(),
    )


@console_router.route("GET", "/agents/{agent_id}/metrics")
def metrics(req: Request) -> dict[str, Any]:
    days = max(1, min(int(req.query.get("days", "30") or 30), 365))
    end = datetime.now(UTC).date()
    p = _pack(req.params["agent_id"], end - timedelta(days=days), end)
    return {
        "period": p["meta"]["period"],
        "integrity": p["integrity"],
        "summary": p["activity"]["summary"],
        "deny_rules": p["activity"]["deny_rules"],
        "approvals": {k: v for k, v in p["approvals"].items() if k != "sample"},
        "drills": p["kill_switch"]["drills"][-5:],
        "coverage": p["coverage"]["status_counts"],
        "evals": p["evals"],
    }


def _date(s: Any, name: str) -> date:
    try:
        return date.fromisoformat(str(s))
    except ValueError as exc:
        raise HttpError(400, f"'{name}' must be YYYY-MM-DD") from exc


@console_router.route("POST", "/agents/{agent_id}/evidence")
def evidence(req: Request) -> dict[str, Any]:
    body = req.json()
    end = _date(body.get("to", datetime.now(UTC).date().isoformat()), "to")
    start = _date(body.get("from", (end - timedelta(days=30)).isoformat()), "from")
    if start > end:
        raise HttpError(400, "'from' is after 'to'")
    agent_id = req.params["agent_id"]
    pack = _pack(agent_id, start, end)
    b = backends()
    if not b.settings.artifact_bucket:
        raise HttpError(500, "no artifact bucket configured")
    key = f"evidence/{agent_id}/{start}_{end}_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.html"
    b.s3.put_object(
        Bucket=b.settings.artifact_bucket,
        Key=key,
        Body=render(pack).encode(),
        ContentType="text/html; charset=utf-8",
        Metadata={"content-sha256": pack["meta"]["content_sha256"], "requested-by": username(req)},
    )
    url = b.s3.generate_presigned_url(
        "get_object", ExpiresIn=900, Params={"Bucket": b.settings.artifact_bucket, "Key": key}
    )
    log("evidence", agent=agent_id, key=key, by=username(req))
    return {
        "url": url,
        "key": key,
        "verified": pack["integrity"]["verified"],
        "content_sha256": pack["meta"]["content_sha256"],
    }


@console_router.route("GET", "/applications")
def applications(req: Request) -> list[dict[str, Any]]:
    data = json.loads((ROOT / "demo_agent" / "data" / "applicants.json").read_text("utf-8"))
    return [
        {
            "application_id": a["application_id"],
            "note": a.get("scenario", ""),
            "amount": a.get("requested_amount_inr"),
        }
        for a in data["applicants"]
    ]


@console_router.route("POST", "/runs")
def start_run(req: Request) -> dict[str, Any]:
    body = req.json()
    app_id = req.field(body, "application_id")
    mode = body.get("mode", "scripted")
    if mode not in ("scripted", "compromised", "live"):
        raise HttpError(400, "mode must be scripted, compromised or live")
    b = backends()
    run_id = f"run-{int(time.time())}-{app_id[-4:]}"
    b._session.client("lambda").invoke(
        FunctionName=b.settings.agent_function,
        InvocationType="Event",
        Payload=json.dumps(
            {
                "application_id": app_id,
                "mode": mode,
                "run_id": run_id,
                "requested_by": username(req),
            }
        ).encode(),
    )
    return {"run_id": run_id, "status": "started"}


def console_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    if (probe := _selftest_or(event)) is not None:
        return probe
    console_router.allowed_origin = backends().settings.allowed_origin
    return console_router(event, context)


# =========================================================================== admin

admin_router = Router()


def _authenticate_admin(req: Request) -> None:
    _authenticate(req)
    require_group(req, ADMIN_GROUP)


admin_router.before = _authenticate_admin


@admin_router.route("POST", "/killswitch")
def killswitch(req: Request) -> dict[str, Any]:
    body = req.json()
    agent_id = req.field(body, "agent_id")
    suspended = req.field(body, "suspended", bool)
    reason = req.field(body, "reason")
    if len(reason.strip()) < 5:
        raise HttpError(400, "give a reason (5+ characters)")
    _agent_policy(agent_id)
    tool = body.get("tool")
    b = backends()
    by = username(req)
    if agent_id == "loansathi":
        from demo_agent.runner import set_kill_switch, set_tool_suspension

        ls = b.loansathi(admin=True)
        if tool:
            set_tool_suspension(ls, tool, suspended=suspended, by=by, reason=reason)
        else:
            set_kill_switch(ls, suspended=suspended, by=by, reason=reason)
    else:
        _set_generic(agent_id, suspended=suspended, reason=reason, by=by, tool=tool)
    log("kill_switch", agent=agent_id, suspended=suspended, tool=tool, by=by)
    return _kill_view(agent_id)


def _set_generic(agent_id: str, *, suspended: bool, reason: str, by: str, tool: str | None) -> None:
    from sutraguard.audit.record import EventType

    b = backends()
    policy, _ = _agent_policy(agent_id)
    admin = b.kill_admin()
    if tool:
        if tool not in policy.tools:
            raise HttpError(400, f"'{tool}' is not a tool in the policy")
        try:
            current = b.kill_reader().state(agent_id)
        except Exception as exc:
            raise HttpError(409, "provision the agent's kill switch first") from exc
        tools = set(current.suspended_tools)
        (tools.add if suspended else tools.discard)(tool)
        admin.set(
            agent_id, suspended=current.suspended, reason=reason, set_by=by, suspended_tools=tools
        )
        decision = "tool_suspended" if suspended else "tool_resumed"
    else:
        admin.set(agent_id, suspended=suspended, reason=reason, set_by=by)
        decision = "suspended" if suspended else "active"
    b.guard(agent_id).record_event(
        EventType.KILL_SWITCH,
        run_id="admin",
        actor=f"user:{by}",
        raai_paras=(142, 163, 169),
        tool=tool,
        decision=decision,
        reasons=[reason],
        data={"suspended": suspended},
    )


def _drill(by: str) -> dict[str, Any]:
    from demo_agent.drill import run_drill

    res = run_drill(backends().loansathi(admin=True), by=by)
    log(
        "drill",
        agent="loansathi",
        passed=res.passed,
        by=by,
        suspend_ms=res.time_to_suspend_ms,
        recover_ms=res.time_to_recover_ms,
    )
    return res.as_dict()


@admin_router.route("POST", "/drill")
def drill(req: Request) -> dict[str, Any]:
    return _drill(username(req))


@admin_router.route("POST", "/agents/{agent_id}/incidents")
def incident_action(req: Request) -> dict[str, Any]:
    body = req.json()
    agent_id = req.params["agent_id"]
    _agent_policy(agent_id)
    log_ = backends().incidents(agent_id)
    by = f"user:{username(req)}"
    action = req.field(body, "action")
    try:
        if action == "open":
            inc = log_.open(
                req.field(body, "title"),
                severity=Severity(body.get("severity", "sev3")),
                source=str(body.get("source", "manual")),
                by=by,
                description=str(body.get("description", "")),
            )
        elif action == "update":
            inc = log_.update(req.field(body, "id"), req.field(body, "note"), by=by)
        elif action == "resolve":
            rca = RootCauseAnalysis.model_validate(body.get("rca", {}))
            inc = log_.resolve(req.field(body, "id"), rca, by=by)
        else:
            raise HttpError(400, "action must be open, update or resolve")
    except (IncidentError, ValueError) as exc:
        raise HttpError(409 if isinstance(exc, IncidentError) else 400, str(exc)) from exc
    return inc.as_dict()


def admin_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    if (probe := _selftest_or(event)) is not None:
        return probe
    admin_router.allowed_origin = backends().settings.allowed_origin
    if event.get("job") == "drill":  # EventBridge schedule (para 164)
        return _drill("system:scheduled-drill")
    return admin_router(event, context)


# =========================================================================== agent


def agent_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    from demo_agent.runner import router_from_policy, run_application
    from demo_agent.scripted import ScriptedUnderwriter

    if (probe := _selftest_or(event)) is not None:
        return probe
    b = backends()
    ls = b.loansathi()
    mode = event.get("mode", "scripted")
    if mode == "live":
        b.load_llm_keys()
        _register_llm_telemetry()
        router: Any = router_from_policy(ls.policy)
        if not router.available():
            log("run_refused", reason="no LLM key in SSM", mode=mode)
            return {"error": "no LLM API key configured in SSM"}
    else:
        router = ScriptedUnderwriter(mode="compromised" if mode == "compromised" else "honest")
    started = time.perf_counter()
    out = run_application(ls, str(event["application_id"]), router, run_id=event.get("run_id"))
    summary = {
        "application_id": out.application_id,
        "run_id": out.run_id,
        "status": out.status,
        "approvals": out.approvals,
        "fallback_reason": out.fallback_reason,
        "denied": [o.tool for o in out.outcomes if o.verdict == "deny"],
        "seconds": round(time.perf_counter() - started, 2),
        "mode": mode,
        "requested_by": event.get("requested_by"),
    }
    log("run", **summary)
    for o in out.outcomes:
        if o.verdict == "deny":
            log("decision", agent="loansathi", tool=o.tool, verdict="deny", rules=o.rule_ids)
    if out.status == "fallback":
        log("fallback", agent="loansathi", reason=out.fallback_reason, run=out.run_id)
    return summary


# =========================================================================== jobs


def jobs_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    if (probe := _selftest_or(event)) is not None:
        return probe
    job = event.get("job")
    if job == "export":
        return export_audit()
    if job == "expire":
        n = sum(len(backends().approvals(a).expire_due()) for a in _known_agents())
        log("expired_approvals", count=n)
        return {"expired": n}
    raise ValueError(f"unknown job {job!r}")


def export_audit() -> dict[str, Any]:
    """Copy new audit records to S3 and write a head anchor there (para 142, 166).

    The bucket has Object Lock, and this function's role can put objects but not delete
    them or bypass retention, so an anchor written today can't be quietly replaced. A later
    ``verify`` against it catches deletion of the newest records too.
    """
    b = backends()
    bucket = b.settings.artifact_bucket
    store = b.audit_store()
    marker_key = {"pk": {"S": "EXPORT#main"}, "sk": {"S": "MARKER"}}
    item = b.ddb.get_item(
        TableName=b.settings.state_table, Key=marker_key, ConsistentRead=True
    ).get("Item")
    after = int(item["seq"]["N"]) if item else -1
    rows = list(store.records_after(after))
    now_dt = datetime.now(UTC)
    now = now_dt.strftime("%Y%m%dT%H%M%SZ")
    days = int(os.environ.get("SG_ANCHOR_RETENTION", "0") or 0)
    lock: dict[str, Any] = (
        {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": now_dt + timedelta(days=days)}
        if days > 0
        else {}
    )
    if rows:
        first, last = rows[0].get("seq", after + 1), rows[-1].get("seq", after + len(rows))
        body = "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in rows)
        b.s3.put_object(
            Bucket=bucket,
            Key=f"audit-export/{now}_{first:09d}-{last:09d}.jsonl",
            Body=body.encode(),
            ContentType="application/x-ndjson",
            **lock,
        )
        b.ddb.put_item(
            TableName=b.settings.state_table, Item={**marker_key, "seq": {"N": str(int(last))}}
        )
    rep = verify(store, _latest_anchor())
    if rep.ok and rep.head is not None:  # never anchor a chain that fails verification
        b.s3.put_object(
            Bucket=bucket,
            Key=f"anchors/{now}.json",
            Body=json.dumps(
                {"seq": rep.head.seq, "hash": rep.head.hash, "verified": rep.ok, "at": now}
            ).encode(),
            ContentType="application/json",
            **lock,
        )
    log("verify", ok=rep.ok, records=rep.records, errors=len(rep.errors), exported=len(rows))
    return {"exported": len(rows), "verified": rep.ok, "records": rep.records}
