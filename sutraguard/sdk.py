"""Put any Python agent behind SutraGuard, locally or through a deployed gateway.

    from sutraguard.sdk import LocalGuard, ToolDenied, ApprovalPending

    sg = LocalGuard.open("policies/support-bot.yaml")          # SQLite under .sutraguard/
    # sg = RemoteGuard(url, "support-bot", signer=sigv4_signer("ap-south-1"))   # AWS gateway

    with sg.run(context={"customer_id": "C-1"}) as run:
        record = run.call("lookup_record", lookup_record, record_id="R-123")
        try:
            run.call("send_customer_message", send_message, message=text)
        except ApprovalPending as p:
            ...  # tell the user a person will review it; p.approval_id
        except ToolDenied as d:
            ...  # d.rule_ids says why

    # Later, once a reviewer has approved it (dashboard, or `ApprovalService.decide` locally):
    sg.execute_approved(approval_id, send_message, args, context)

Every call is checked against the policy before the tool runs and recorded in the hash-chained
audit log, whichever backend you use. ``context`` holds facts from your system of record (who
the customer is, what they asked for); pass them from your code, never from the model.

This module has no AWS dependency. :func:`sigv4_signer` imports botocore only when called.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from sutraguard.approvals import ApprovalService, SQLiteApprovalStore
from sutraguard.audit.chain import AuditLog
from sutraguard.audit.store import SQLiteAuditStore
from sutraguard.guard import Guard
from sutraguard.killswitch import SQLiteKillSwitch
from sutraguard.policy.engine import PolicyEngine, ToolCall, Verdict
from sutraguard.policy.loader import load_policy
from sutraguard.policy.state import SQLiteExposureLedger

Tool = Callable[..., Any]


@dataclass(frozen=True)
class CheckResult:
    verdict: str
    rule_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    approval_id: str | None = None
    approver_role: str | None = None

    @property
    def allowed(self) -> bool:
        return self.verdict == Verdict.ALLOW.value


class ToolDenied(Exception):
    def __init__(self, tool: str, result: CheckResult) -> None:
        super().__init__(f"{tool} denied: {'; '.join(result.reasons) or result.verdict}")
        self.tool = tool
        self.result = result
        self.rule_ids = result.rule_ids


class ApprovalPending(Exception):
    def __init__(self, tool: str, result: CheckResult) -> None:
        super().__init__(f"{tool} needs approval by {result.approver_role} ({result.approval_id})")
        self.tool = tool
        self.approval_id = result.approval_id
        self.approver_role = result.approver_role


class Backend(Protocol):
    agent_id: str

    def check(self, call: ToolCall, reasoning: str, evidence: Mapping[str, Any]) -> CheckResult: ...

    def result(self, call: ToolCall, ok: bool, output: Any, error: str | None) -> None: ...

    def claim(
        self, approval_id: str, args: Mapping[str, Any], context: Mapping[str, Any]
    ) -> tuple[bool, str]: ...

    def report(self, approval_id: str, ok: bool, output: Any, error: str | None) -> None: ...


@dataclass
class Run:
    guard: _Client
    run_id: str
    context: dict[str, Any]
    evidence: dict[str, Any] = field(default_factory=dict)

    def call(self, tool: str, fn: Tool, /, *, reasoning: str = "", **args: Any) -> Any:
        """Check, run if allowed, record the outcome. Raises ToolDenied / ApprovalPending."""
        call = ToolCall(self.guard.backend.agent_id, tool, args, self.run_id, self.context)
        res = self.guard.backend.check(call, reasoning, self.evidence)
        if res.verdict == Verdict.NEEDS_APPROVAL.value and res.approval_id:
            raise ApprovalPending(tool, res)
        if not res.allowed:
            raise ToolDenied(tool, res)
        try:
            output = fn(**args)
        except Exception as exc:
            self.guard.backend.result(call, False, None, f"{type(exc).__name__}: {exc}")
            raise
        self.guard.backend.result(call, True, output, None)
        self.evidence[tool] = output
        return output


class _Client:
    backend: Backend

    @contextmanager
    def run(
        self, *, context: Mapping[str, Any] | None = None, run_id: str | None = None
    ) -> Iterator[Run]:
        yield Run(self, run_id or f"run-{uuid.uuid4().hex[:12]}", dict(context or {}))

    def execute_approved(
        self,
        approval_id: str,
        fn: Tool,
        args: Mapping[str, Any],
        context: Mapping[str, Any] | None = None,
    ) -> Any:
        """Run an action a reviewer approved, with exactly the approved arguments."""
        go, summary = self.backend.claim(approval_id, args, context or {})
        if not go:
            raise ToolDenied(
                approval_id, CheckResult("deny", ("approval.not_executable",), (summary,))
            )
        try:
            output = fn(**args)
        except Exception as exc:
            self.backend.report(approval_id, False, None, f"{type(exc).__name__}: {exc}")
            raise
        self.backend.report(approval_id, True, output, None)
        return output


# --------------------------------------------------------------------------- local


class _LocalBackend:
    def __init__(self, guard: Guard, approvals: ApprovalService) -> None:
        self.guard = guard
        self.approvals = approvals
        self.agent_id = guard.agent_id

    def check(self, call: ToolCall, reasoning: str, evidence: Mapping[str, Any]) -> CheckResult:
        res = self.guard.check(call)
        d = res.decision
        approval_id = role = None
        if d.verdict is Verdict.NEEDS_APPROVAL and res.record is not None:
            apr = self.approvals.submit(call, d, agent_reasoning=reasoning, evidence=dict(evidence))
            approval_id, role = apr.id, apr.approver_role
        verdict = d.verdict.value if res.record is not None else Verdict.DENY.value
        return CheckResult(verdict, d.rule_ids, d.reasons, approval_id, role)

    def result(self, call: ToolCall, ok: bool, output: Any, error: str | None) -> None:
        self.guard.record_result(call, ok=ok, output=output, error=error)

    def claim(
        self, approval_id: str, args: Mapping[str, Any], context: Mapping[str, Any]
    ) -> tuple[bool, str]:
        apr = self.approvals.claim(approval_id, args, context)
        return apr.status.value == "executing", apr.result_summary or ""

    def report(self, approval_id: str, ok: bool, output: Any, error: str | None) -> None:
        self.approvals.report(approval_id, ok=ok, output=output, error=error)


class LocalGuard(_Client):
    """SutraGuard in-process, with SQLite stores under ``home``."""

    def __init__(self, guard: Guard, approvals: ApprovalService) -> None:
        self.backend = _LocalBackend(guard, approvals)
        self.guard = guard
        self.approvals = approvals

    @classmethod
    def open(
        cls, policy_file: str | Path, home: str | Path = ".sutraguard", pii_key: bytes | None = None
    ) -> LocalGuard:
        """The kill switch is read from ``home/control.db``; until it's provisioned with
        ``sutraguard killswitch resume`` the agent counts as suspended (fail closed)."""
        h = Path(home)
        h.mkdir(parents=True, exist_ok=True)
        policy = load_policy(policy_file)
        engine = PolicyEngine(policy, exposure_ledger=SQLiteExposureLedger(h / "state.db"))
        guard = Guard(
            engine,
            AuditLog(SQLiteAuditStore(h / "audit.db")),
            kill_switch=SQLiteKillSwitch(h / "control.db"),
            pii_key=pii_key,
        )
        return cls(guard, ApprovalService(SQLiteApprovalStore(h / "state.db"), guard))


# --------------------------------------------------------------------------- remote

Signer = Callable[[str, str, bytes, dict[str, str]], dict[str, str]]
Transport = Callable[[str, str, bytes, dict[str, str]], tuple[int, bytes]]


class GatewayError(RuntimeError):
    pass


def _urllib_transport(
    method: str, url: str, body: bytes, headers: dict[str, str]
) -> tuple[int, bytes]:
    if not url.startswith("https://"):
        raise GatewayError("the gateway URL must use https")
    req = urllib.request.Request(url, data=body or None, method=method, headers=headers)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310 - https checked above
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read()


def sigv4_signer(region: str, credentials: Any = None) -> Signer:
    """Sign gateway requests with AWS SigV4 (the gateway URL uses AWS_IAM auth)."""
    import botocore.session
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    creds = credentials or botocore.session.Session().get_credentials()
    if creds is None:
        raise GatewayError("no AWS credentials found to sign gateway requests")

    def sign(method: str, url: str, body: bytes, headers: dict[str, str]) -> dict[str, str]:
        req = AWSRequest(method=method, url=url, data=body, headers=headers)
        SigV4Auth(creds, "lambda", region).add_auth(req)
        return dict(req.headers.items())

    return sign


class _RemoteBackend:
    def __init__(
        self, url: str, agent_id: str, signer: Signer | None, transport: Transport
    ) -> None:
        self.url = url.rstrip("/")
        self.agent_id = agent_id
        self._sign = signer
        self._send = transport

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload, default=str).encode()
        headers = {"content-type": "application/json"}
        url = f"{self.url}{path}"
        if self._sign is not None:
            headers = self._sign("POST", url, body, headers)
        status, raw = self._send("POST", url, body, headers)
        data: dict[str, Any] = json.loads(raw or b"{}")
        if status >= 400:
            raise GatewayError(f"gateway {status}: {data.get('error', raw[:200])}")
        return data

    def check(self, call: ToolCall, reasoning: str, evidence: Mapping[str, Any]) -> CheckResult:
        d = self._post(
            "/v1/check",
            {
                "agent_id": call.agent_id,
                "tool": call.tool,
                "args": dict(call.args),
                "run_id": call.run_id,
                "context": dict(call.context),
                "reasoning": reasoning,
                "evidence": dict(evidence),
            },
        )
        verdict = d["verdict"] if d.get("allowed") or d["verdict"] != "allow" else "deny"
        return CheckResult(
            verdict,
            tuple(d.get("rule_ids", [])),
            tuple(d.get("reasons", [])),
            d.get("approval_id"),
            d.get("approver_role"),
        )

    def result(self, call: ToolCall, ok: bool, output: Any, error: str | None) -> None:
        self._post(
            "/v1/result",
            {
                "agent_id": call.agent_id,
                "tool": call.tool,
                "args": dict(call.args),
                "run_id": call.run_id,
                "context": dict(call.context),
                "ok": ok,
                "output": output,
                "error": error,
            },
        )

    def claim(
        self, approval_id: str, args: Mapping[str, Any], context: Mapping[str, Any]
    ) -> tuple[bool, str]:
        d = self._post(
            f"/v1/approvals/{approval_id}/claim",
            {"agent_id": self.agent_id, "args": dict(args), "context": dict(context)},
        )
        return bool(d.get("go")), str(d.get("summary") or d.get("status", ""))

    def report(self, approval_id: str, ok: bool, output: Any, error: str | None) -> None:
        self._post(
            f"/v1/approvals/{approval_id}/report",
            {"agent_id": self.agent_id, "ok": ok, "output": output, "error": error},
        )


class RemoteGuard(_Client):
    """SutraGuard as a service: the deployed gateway's Function URL (see infra/)."""

    def __init__(
        self,
        url: str,
        agent_id: str,
        *,
        signer: Signer | None = None,
        transport: Transport = _urllib_transport,
    ) -> None:
        self.backend = _RemoteBackend(url, agent_id, signer, transport)
