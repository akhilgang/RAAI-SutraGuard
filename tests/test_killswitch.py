from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import pytest
from conftest import call
from moto import mock_aws

from gateway.dynamodb import DynamoDBKillSwitch, DynamoDBKillSwitchAdmin, create_control_table
from sutraguard.audit.chain import AuditLog
from sutraguard.audit.store import InMemoryAuditStore
from sutraguard.guard import Guard
from sutraguard.killswitch import (
    KillSwitchNotProvisioned,
    SQLiteKillSwitch,
    SQLiteKillSwitchAdmin,
)
from sutraguard.policy.engine import PolicyEngine
from sutraguard.policy.models import AgentPolicy


def test_sqlite_missing_store_and_row(tmp_path: Path) -> None:
    db = tmp_path / "control.db"
    with pytest.raises(KillSwitchNotProvisioned):
        SQLiteKillSwitch(db).state("loansathi")
    SQLiteKillSwitchAdmin(db)
    with pytest.raises(KillSwitchNotProvisioned):
        SQLiteKillSwitch(db).state("loansathi")


def test_sqlite_admin_sets_and_reader_sees(tmp_path: Path) -> None:
    db = tmp_path / "control.db"
    admin = SQLiteKillSwitchAdmin(db)
    reader = SQLiteKillSwitch(db)
    admin.set("loansathi", suspended=False, reason="provisioned", set_by="admin")
    assert not reader.state("loansathi").suspended
    admin.set("loansathi", suspended=True, reason="drill", set_by="risk.head")
    s = reader.state("loansathi")
    assert s.suspended
    assert (s.reason, s.set_by) == ("drill", "risk.head")
    assert [h["suspended"] for h in admin.history("loansathi")] == [False, True]
    with pytest.raises(ValueError, match="set_by"):
        admin.set("loansathi", suspended=False, reason="x", set_by="")


def test_reader_connection_cannot_write(tmp_path: Path) -> None:
    db = tmp_path / "control.db"
    SQLiteKillSwitchAdmin(db).set("loansathi", suspended=True, reason="r", set_by="a")
    conn = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        conn.execute("UPDATE kill_switch SET suspended=0")
    conn.close()


def test_guard_treats_unprovisioned_as_suspended(policy: AgentPolicy, tmp_path: Path) -> None:
    g = Guard(
        PolicyEngine(policy),
        AuditLog(InMemoryAuditStore()),
        kill_switch=SQLiteKillSwitch(tmp_path / "missing.db"),
    )
    r = g.check(call("check_policy_rules", application_id="APP-0001"))
    assert r.decision.rule_ids == ("kill_switch.unreadable",)


# ------------------------------------------------------------------ DynamoDB (moto)


@pytest.fixture
def ddb(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "ap-south-1")
    with mock_aws():
        client = boto3.client("dynamodb", region_name="ap-south-1")
        create_control_table(client, "sutraguard-control")
        yield client


def test_dynamodb_kill_switch(ddb: Any, policy: AgentPolicy) -> None:
    reader = DynamoDBKillSwitch("sutraguard-control", ddb)
    admin = DynamoDBKillSwitchAdmin("sutraguard-control", ddb)
    with pytest.raises(KillSwitchNotProvisioned):
        reader.state("loansathi")
    admin.set("loansathi", suspended=False, reason="provisioned", set_by="admin")
    assert not reader.state("loansathi").suspended

    guard = Guard(PolicyEngine(policy), AuditLog(InMemoryAuditStore()), kill_switch=reader)
    assert guard.check(call("check_policy_rules", application_id="APP-0001")).allowed
    admin.set("loansathi", suspended=True, reason="incident INC-7", set_by="risk.head")
    r = guard.check(call("check_policy_rules", run_id="run-2", application_id="APP-0001"))
    assert r.decision.rule_ids == ("kill_switch.suspended",)
    assert "INC-7" in r.decision.reasons[0]

    items = ddb.query(
        TableName="sutraguard-control",
        KeyConditionExpression="pk = :pk AND begins_with(sk, :h)",
        ExpressionAttributeValues={
            ":pk": {"S": "AGENT#loansathi"},
            ":h": {"S": "KILLSWITCH#HISTORY#"},
        },
    )["Items"]
    assert len(items) == 2
    with pytest.raises(ValueError, match="set_by"):
        admin.set("loansathi", suspended=False, reason="x", set_by="")
