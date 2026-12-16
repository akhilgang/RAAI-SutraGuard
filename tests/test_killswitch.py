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
    InMemoryKillSwitch,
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


# ------------------------------------------------------------------ per-tool suspension


def test_sqlite_tool_suspension(tmp_path: Path, policy: AgentPolicy) -> None:
    db = tmp_path / "control.db"
    admin = SQLiteKillSwitchAdmin(db)
    admin.set("loansathi", suspended=False, reason="p", set_by="a")
    admin.set(
        "loansathi",
        suspended=False,
        reason="isolate",
        set_by="risk.head",
        suspended_tools=["send_customer_message"],
    )
    admin.set("loansathi", suspended=True, reason="all", set_by="risk.head")  # keeps tools
    s = SQLiteKillSwitch(db).state("loansathi")
    assert s.suspended_tools == frozenset({"send_customer_message"})
    assert admin.history("loansathi")[-1]["suspended_tools"] == ["send_customer_message"]

    admin.set("loansathi", suspended=False, reason="r", set_by="risk.head")
    g = Guard(
        PolicyEngine(policy), AuditLog(InMemoryAuditStore()), kill_switch=SQLiteKillSwitch(db)
    )
    assert g.kill_switch_decision("loansathi") is None
    d = g.kill_switch_decision("loansathi", "send_customer_message")
    assert d is not None
    assert d.rule_ids == ("kill_switch.tool_suspended",)
    assert 169 in d.raai_paras


def test_old_sqlite_store_is_migrated(tmp_path: Path) -> None:
    db = tmp_path / "control.db"
    with sqlite3.connect(db) as c:
        c.execute(
            "CREATE TABLE kill_switch (agent_id TEXT PRIMARY KEY, suspended INTEGER, "
            "reason TEXT, set_by TEXT, updated_at TEXT)"
        )
        c.execute(
            "CREATE TABLE kill_switch_history (id INTEGER PRIMARY KEY, agent_id TEXT, "
            "suspended INTEGER, reason TEXT, set_by TEXT, updated_at TEXT)"
        )
        c.execute("INSERT INTO kill_switch VALUES ('loansathi', 0, 'old', 'a', 'then')")
    c.close()
    with pytest.raises(sqlite3.OperationalError):  # reader on an unmigrated store fails...
        SQLiteKillSwitch(db).state("loansathi")
    SQLiteKillSwitchAdmin(db)  # ...until an admin opens it
    assert SQLiteKillSwitch(db).state("loansathi").suspended_tools == frozenset()


def test_in_memory_tool_suspension() -> None:
    ks = InMemoryKillSwitch()
    ks.set_tools("a", ["x", ""], "r", "u")
    assert ks.state("a").suspended_tools == frozenset({"x"})


def test_dynamodb_tool_suspension(ddb: Any) -> None:
    reader = DynamoDBKillSwitch("sutraguard-control", ddb)
    admin = DynamoDBKillSwitchAdmin("sutraguard-control", ddb)
    admin.set(
        "loansathi", suspended=False, reason="p", set_by="a", suspended_tools=["approve_loan"]
    )
    admin.set("loansathi", suspended=True, reason="all", set_by="a")  # keeps tools
    s = reader.state("loansathi")
    assert s.suspended
    assert s.suspended_tools == frozenset({"approve_loan"})
