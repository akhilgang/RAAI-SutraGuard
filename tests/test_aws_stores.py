from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import boto3
import pytest
from conftest import FakeClock
from moto import mock_aws

from gateway.stores import (
    DynamoDBAuditStore,
    DynamoDBExposureLedger,
    DynamoDBRateLimiter,
    DynamoDBRunHistory,
    create_tables,
)
from sutraguard.audit.chain import AuditLog, verify
from sutraguard.audit.record import AuditEvent, EventType
from sutraguard.audit.store import SeqConflict
from sutraguard.policy.models import RateLimit
from sutraguard.policy.state import ExposureClaim


@pytest.fixture
def ddb(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    for k, v in (
        ("AWS_ACCESS_KEY_ID", "t"),
        ("AWS_SECRET_ACCESS_KEY", "t"),
        ("AWS_DEFAULT_REGION", "ap-south-1"),
    ):
        monkeypatch.setenv(k, v)
    with mock_aws():
        client = boto3.client("dynamodb", region_name="ap-south-1")
        create_tables(client, audit="audit", state="state")
        yield client


def ev(i: int) -> AuditEvent:
    return AuditEvent(
        event_type=EventType.CONFIG_CHANGE,
        agent_id="a",
        agent_version="1",
        run_id=f"r{i}",
        actor="admin",
        decision="note",
        raai_paras=[100],
        data={"i": i, "x": 0.1},
    )


def test_chain_on_dynamodb(ddb: Any) -> None:
    store = DynamoDBAuditStore("audit", ddb)
    log = AuditLog(store)
    assert store.last() is None
    for i in range(30):
        log.append(ev(i))
    rep = verify(store)
    assert rep.ok
    assert rep.records == 30
    assert [r["seq"] for r in store.records_after(27)] == [28, 29]
    assert log.records()[5].data == {"i": 5, "x": 0.1}  # floats survive exactly
    with pytest.raises(SeqConflict):
        store.put({**store.last(), "seq": 3})  # type: ignore[dict-item]
    other = DynamoDBAuditStore("audit", ddb, chain="other")
    assert other.last() is None  # chains are separate partitions


def test_tampering_is_detected(ddb: Any) -> None:
    store = DynamoDBAuditStore("audit", ddb)
    log = AuditLog(store)
    for i in range(5):
        log.append(ev(i))
    item = ddb.get_item(TableName="audit", Key={"pk": {"S": "CHAIN#main"}, "sk": {"N": "2"}})
    body = item["Item"]["body"]["S"].replace('"i":2', '"i":7')
    ddb.update_item(
        TableName="audit",
        Key={"pk": {"S": "CHAIN#main"}, "sk": {"N": "2"}},
        UpdateExpression="SET body = :b",
        ExpressionAttributeValues={":b": {"S": body}},
    )
    ddb.put_item(
        TableName="audit",
        Item={"pk": {"S": "CHAIN#main"}, "sk": {"N": "9"}, "body": {"S": "not json"}},
    )
    ddb.put_item(
        TableName="audit",
        Item={"pk": {"S": "CHAIN#main"}, "sk": {"N": "10"}, "body": {"S": '{"seq": 4}'}},
    )
    rep = verify(store)
    assert not rep.ok
    kinds = {e.kind for e in rep.errors}
    assert "hash_mismatch" in kinds
    assert len(kinds) >= 2


def test_run_history_and_rate_limit(ddb: Any) -> None:
    clock = FakeClock(1_000_000.0)
    rh = DynamoDBRunHistory("state", ddb, clock)
    rh.mark_completed("run-1", "verify_kyc")
    rh.mark_completed("run-1", "compute_foir")
    assert rh.completed("run-1") == {"verify_kyc", "compute_foir"}
    assert rh.completed("run-2") == set()

    rl = DynamoDBRateLimiter("state", ddb, clock)
    lim = RateLimit(max_calls=3, per_seconds=60)
    assert [rl.try_acquire("k", lim) for _ in range(4)] == [True, True, True, False]
    assert rl.try_acquire("other", lim)
    clock.advance(60)
    assert rl.try_acquire("k", lim)


def test_exposure_ledger(ddb: Any) -> None:
    clock = FakeClock(1_000_000.0)
    led = DynamoDBExposureLedger("state", ddb, clock)
    led.reserve(ExposureClaim("cap", "CUST-1", 450_000.0), "APR-1")
    led.reserve(ExposureClaim("esc", "CUST-1", 450_000.0), "APR-1")
    led.reserve(ExposureClaim("cap", "CUST-1", 300_000.5), "APR-2")
    assert led.total("cap", "CUST-1", 3600) == pytest.approx(750_000.5)
    led.release("APR-1")
    assert led.total("cap", "CUST-1", 3600) == pytest.approx(300_000.5)
    assert led.total("esc", "CUST-1", 3600) == 0
    clock.advance(7200)
    assert led.total("cap", "CUST-1", 3600) == 0
    led.release("APR-missing")  # no-op
