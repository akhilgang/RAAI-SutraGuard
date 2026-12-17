from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sutraguard.audit.chain import verify
from sutraguard.cli import main
from sutraguard.killswitch import SQLiteKillSwitchAdmin
from sutraguard.sdk import (
    ApprovalPending,
    GatewayError,
    LocalGuard,
    RemoteGuard,
    ToolDenied,
    sigv4_signer,
)

GOOD = "Hello, this reply was drafted by an AI assistant. Call 1800-000-0000 to talk to a person."


@pytest.fixture
def sg(tmp_path: Path) -> LocalGuard:
    assert main(["init", "support-bot", "--dir", str(tmp_path / "policies")]) == 0
    home = tmp_path / "home"
    guard = LocalGuard.open(tmp_path / "policies" / "support-bot.yaml", home=home)
    SQLiteKillSwitchAdmin(home / "control.db").set(
        "support-bot", suspended=False, reason="provisioned", set_by="admin"
    )
    return guard


def test_local_guard_end_to_end(sg: LocalGuard) -> None:
    sent: list[str] = []
    with sg.run(context={"customer_id": "C-1"}) as run:
        assert run.call(
            "lookup_record", lambda record_id: {"id": record_id}, record_id="R-123"
        ) == {"id": "R-123"}
        with pytest.raises(ToolDenied) as denied:
            run.call("lookup_record", lambda record_id: None, record_id="bad id!")
        assert denied.value.rule_ids
        with pytest.raises(ToolDenied):
            run.call("move_money", lambda amount_inr: None, amount_inr=5)
        with pytest.raises(ToolDenied):
            run.call("not_in_policy", lambda: None)
        with pytest.raises(ApprovalPending) as pending:
            run.call(
                "send_customer_message",
                sent.append,
                message=GOOD,
                reasoning="customer asked for an update",
            )
        with pytest.raises(RuntimeError):
            run.call("lookup_record", _boom, record_id="R-124")
    assert sent == []
    apr_id = pending.value.approval_id
    assert pending.value.approver_role == "reviewer"
    with pytest.raises(Exception, match="not approved"):
        sg.execute_approved(apr_id, sent.append, {"message": GOOD})
    sg.approvals.decide(
        apr_id,
        reviewer_id="meena",
        reviewer_role="reviewer",
        approve=True,
        rationale="Disclosure and human channel present.",
    )
    sg.execute_approved(apr_id, lambda message: sent.append(message), {"message": GOOD})
    assert sent == [GOOD]
    assert verify(sg.guard.audit.store).ok


def _boom(record_id: str) -> None:
    raise RuntimeError("backend down")


def test_unprovisioned_kill_switch_fails_closed(tmp_path: Path) -> None:
    main(["init", "bot", "--dir", str(tmp_path)])
    sg = LocalGuard.open(tmp_path / "bot.yaml", home=tmp_path / "h")
    with sg.run() as run, pytest.raises(ToolDenied) as d:
        run.call("lookup_record", lambda record_id: 1, record_id="R-1")
    assert d.value.rule_ids[0].startswith("kill_switch.")


def test_init_refuses_bad_ids_and_overwrite(tmp_path: Path) -> None:
    assert main(["init", "1bad", "--dir", str(tmp_path)]) == 1
    assert main(["init", "ok-bot", "--dir", str(tmp_path)]) == 0
    assert main(["init", "ok-bot", "--dir", str(tmp_path)]) == 1
    assert main(["init", "ok-bot", "--dir", str(tmp_path), "--force"]) == 0


def test_remote_guard_errors_and_signing() -> None:
    calls: list[tuple[str, str, dict[str, str]]] = []

    def transport(method: str, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        calls.append((method, url, headers))
        return 403, b'{"error": "caller is not registered"}'

    rg = RemoteGuard("https://x.lambda-url.ap-south-1.on.aws/", "bot", transport=transport)
    with rg.run() as run, pytest.raises(GatewayError, match="403"):
        run.call("lookup_record", lambda record_id: 1, record_id="R-1")
    assert calls[0][1] == "https://x.lambda-url.ap-south-1.on.aws/v1/check"

    from botocore.credentials import Credentials

    sign = sigv4_signer("ap-south-1", Credentials("AKIDEXAMPLE", "secret"))
    signed = sign(
        "POST",
        "https://x.lambda-url.ap-south-1.on.aws/v1/check",
        b"{}",
        {"content-type": "application/json"},
    )
    assert signed["Authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
    assert "/ap-south-1/lambda/aws4_request" in signed["Authorization"]

    from sutraguard.sdk import _urllib_transport

    with pytest.raises(GatewayError, match="https"):
        _urllib_transport("POST", "http://insecure", b"", {})


def remote_via_handler(caller: str) -> Any:
    """A transport that delivers requests to the gateway Lambda handler in-process."""
    import json

    from gateway import handlers as h

    def transport(method: str, url: str, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        path = "/" + url.split("/", 3)[3]
        resp = h.gateway_handler(
            {
                "rawPath": path,
                "headers": headers,
                "requestContext": {
                    "http": {"method": method},
                    "authorizer": {"iam": {"userArn": caller}},
                },
                "body": body.decode(),
            }
        )
        return resp["statusCode"], resp["body"].encode()

    _ = json
    return transport


def test_stores_create_their_folder(tmp_path: Path) -> None:
    """A new user's first `killswitch resume` must not fail because .sutraguard/ is missing."""
    from sutraguard.killswitch import SQLiteKillSwitchAdmin

    target = tmp_path / "fresh" / ".sutraguard" / "control.db"
    SQLiteKillSwitchAdmin(target)
    assert target.exists()
