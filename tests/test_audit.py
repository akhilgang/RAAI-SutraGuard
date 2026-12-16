from __future__ import annotations

import itertools
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from sutraguard.audit.chain import Anchor, AuditLog, AuditWriteError, verify
from sutraguard.audit.record import AuditEvent, EventType
from sutraguard.audit.store import InMemoryAuditStore, SeqConflict, SQLiteAuditStore
from sutraguard.canonical import GENESIS_HASH


def ev(i: int = 0, **kw: Any) -> AuditEvent:
    base: dict[str, Any] = {
        "event_type": EventType.TOOL_DECISION,
        "agent_id": "loansathi",
        "agent_version": "0.1.0",
        "run_id": f"run-{i}",
        "actor": "agent:loansathi",
        "tool": "compute_foir",
        "args": {"monthly_income_inr": 80000 + i},
        "decision": "allow",
        "raai_paras": [142],
    }
    base.update(kw)
    return AuditEvent(**base)


@pytest.fixture
def db(tmp_path: Path) -> Path:
    return tmp_path / "audit.db"


@pytest.fixture
def sqlite_log(db: Path) -> AuditLog:
    log = AuditLog(SQLiteAuditStore(db))
    for i in range(5):
        log.append(ev(i))
    return log


def raw_exec(db: Path, *sql: str) -> None:
    """Simulate an attacker with direct database access (bypassing the app's triggers)."""
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_delete")
    for s in sql:
        conn.execute(s)
    conn.commit()
    conn.close()


def body(db: Path, seq: int) -> dict[str, Any]:
    conn = sqlite3.connect(db)
    row = conn.execute("SELECT body FROM audit_log WHERE seq=?", (seq,)).fetchone()
    conn.close()
    result: dict[str, Any] = json.loads(row[0])
    return result


def set_body(db: Path, seq: int, data: dict[str, Any]) -> None:
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER IF EXISTS audit_log_no_update")
    conn.execute("UPDATE audit_log SET body=? WHERE seq=?", (json.dumps(data), seq))
    conn.commit()
    conn.close()


# ------------------------------------------------------------------ writing


def test_chain_links(sqlite_log: AuditLog) -> None:
    recs = sqlite_log.records()
    assert [r.seq for r in recs] == [0, 1, 2, 3, 4]
    assert recs[0].prev_hash == GENESIS_HASH
    for a, b in itertools.pairwise(recs):
        assert b.prev_hash == a.hash
    head = sqlite_log.head()
    assert head is not None
    assert head == Anchor(4, recs[-1].hash)


def test_empty_log(db: Path) -> None:
    log = AuditLog(SQLiteAuditStore(db))
    assert log.head() is None
    report = verify(log.store)
    assert report.ok
    assert report.records == 0


def test_clean_chain_verifies(sqlite_log: AuditLog) -> None:
    report = verify(sqlite_log.store, sqlite_log.head())
    assert report.ok, report.errors
    assert report.records == 5


def test_sqlite_triggers_block_application_edits(db: Path, sqlite_log: AuditLog) -> None:
    conn = sqlite3.connect(db)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET body='{}' WHERE seq=1")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log WHERE seq=1")
    conn.close()


# ------------------------------------------------------------------ tampering


def test_detects_modified_field(db: Path, sqlite_log: AuditLog) -> None:
    rec = body(db, 2)
    rec["decision"] = "deny"  # attacker rewrites history
    set_body(db, 2, rec)
    report = verify(sqlite_log.store)
    assert not report.ok
    assert [(e.seq, e.kind) for e in report.errors] == [(2, "hash_mismatch")]


def test_detects_modified_field_with_recomputed_hash(db: Path, sqlite_log: AuditLog) -> None:
    from sutraguard.audit.record import compute_hash

    rec = body(db, 2)
    rec["args"] = {"monthly_income_inr": 1}
    rec["hash"] = compute_hash(rec)  # smarter attacker fixes this record's hash
    set_body(db, 2, rec)
    report = verify(sqlite_log.store)
    assert [(e.seq, e.kind) for e in report.errors] == [(3, "prev_hash_mismatch")]


def test_detects_deleted_middle_record(db: Path, sqlite_log: AuditLog) -> None:
    raw_exec(db, "DELETE FROM audit_log WHERE seq=2")
    kinds = {(e.seq, e.kind) for e in verify(sqlite_log.store).errors}
    assert (3, "seq_gap") in kinds
    assert (3, "prev_hash_mismatch") in kinds


def test_detects_tail_truncation_only_with_anchor(db: Path, sqlite_log: AuditLog) -> None:
    anchor = sqlite_log.head()
    raw_exec(db, "DELETE FROM audit_log WHERE seq=4")
    assert verify(sqlite_log.store).ok  # without an anchor this is undetectable
    report = verify(sqlite_log.store, anchor)
    assert [e.kind for e in report.errors] == ["truncated"]


def test_detects_full_rewrite_with_anchor(db: Path, sqlite_log: AuditLog) -> None:
    anchor = sqlite_log.head()
    raw_exec(db, "DELETE FROM audit_log")
    forged = AuditLog(SQLiteAuditStore(db))
    for i in range(5):
        forged.append(ev(i, decision="deny"))
    assert verify(forged.store).ok  # internally consistent forgery
    report = verify(forged.store, anchor)
    assert [e.kind for e in report.errors] == ["anchor_mismatch"]


def test_detects_reordered_records(db: Path, sqlite_log: AuditLog) -> None:
    a, b = body(db, 1), body(db, 2)
    set_body(db, 1, b)
    set_body(db, 2, a)
    kinds = {e.kind for e in verify(sqlite_log.store).errors}
    assert "seq_mismatch" in kinds


def test_detects_malformed_rows(db: Path, sqlite_log: AuditLog) -> None:
    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_log_no_update")
    conn.execute("UPDATE audit_log SET body='not json' WHERE seq=1")
    conn.execute("UPDATE audit_log SET body='[1,2]' WHERE seq=2")
    conn.commit()
    conn.close()
    rec3 = body(db, 3)
    del rec3["agent_id"]
    set_body(db, 3, rec3)
    report = verify(sqlite_log.store)
    kinds = [e.kind for e in report.errors]
    assert kinds.count("malformed") == 3
    # records() skips unparseable rows instead of crashing
    assert len(sqlite_log.records()) == 2


# ------------------------------------------------------------------ concurrency


def test_concurrent_writers_produce_one_linear_chain(db: Path) -> None:
    SQLiteAuditStore(db)  # create schema first
    errors: list[BaseException] = []

    def writer(n: int) -> None:
        try:
            log = AuditLog(SQLiteAuditStore(db), max_retries=200)
            for i in range(10):
                log.append(ev(n * 100 + i))
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    report = verify(SQLiteAuditStore(db))
    assert report.ok, report.errors
    assert report.records == 40


def test_in_memory_store_conflict_and_retry_exhaustion() -> None:
    store = InMemoryAuditStore()
    log = AuditLog(store)
    log.append(ev())
    with pytest.raises(SeqConflict):
        store.put({"seq": 0})

    class AlwaysConflict(InMemoryAuditStore):
        def put(self, record: dict[str, Any]) -> None:
            raise SeqConflict(record["seq"])

    with pytest.raises(AuditWriteError):
        AuditLog(AlwaysConflict(), max_retries=3).append(ev())


def test_in_memory_tamper_detected() -> None:
    store = InMemoryAuditStore()
    log = AuditLog(store)
    for i in range(3):
        log.append(ev(i))
    store.rows[1]["tool"] = "approve_loan"
    assert [e.kind for e in verify(store).errors] == ["hash_mismatch"]


def test_anchor_roundtrip(tmp_path: Path) -> None:
    p = tmp_path / "anchor.json"
    p.write_text(Anchor(3, "a" * 64).to_json(), encoding="utf-8")
    assert Anchor.from_file(p) == Anchor(3, "a" * 64)
