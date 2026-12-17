"""Storage backends for the audit chain.

Stores hold raw record dicts. They do not validate or hash; that's the chain's job, so a
tampered or malformed row still reaches ``verify`` and gets reported instead of crashing.

``put`` must be a conditional insert: if a record with that ``seq`` already exists it raises
:class:`SeqConflict`, and the log retries with the new head. That gives a single linear
chain under concurrent writers, on SQLite here and on DynamoDB (``attribute_not_exists``)
later.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Protocol

from sutraguard._fs import ensure_parent as _ensure_parent
from sutraguard.canonical import canonical_json


class SeqConflict(Exception):
    """Another writer already appended a record with this sequence number."""


class AuditStore(Protocol):
    def last(self) -> dict[str, Any] | None: ...

    def put(self, record: dict[str, Any]) -> None: ...

    def iter_records(self) -> Iterator[dict[str, Any]]: ...


class InMemoryAuditStore:
    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def last(self) -> dict[str, Any] | None:
        with self._lock:
            return dict(self.rows[-1]) if self.rows else None

    def put(self, record: dict[str, Any]) -> None:
        with self._lock:
            if record["seq"] != len(self.rows):
                raise SeqConflict(record["seq"])
            self.rows.append(dict(record))

    def iter_records(self) -> Iterator[dict[str, Any]]:
        with self._lock:
            snapshot = [dict(r) for r in self.rows]
        yield from snapshot


_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq        INTEGER PRIMARY KEY,
    agent_id   TEXT NOT NULL,
    run_id     TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp  TEXT NOT NULL,
    body       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_agent_time ON audit_log(agent_id, timestamp);
CREATE INDEX IF NOT EXISTS ix_audit_run ON audit_log(run_id);
-- Append-only at the database level too. The hash chain is what proves integrity; these
-- triggers just stop accidental edits by the application.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


class SQLiteAuditStore:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        _ensure_parent(self.path)
        self._local = threading.local()
        with self._conn() as conn:
            conn.executescript(_SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def close(self) -> None:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None

    def last(self) -> dict[str, Any] | None:
        row = (
            self._conn().execute("SELECT body FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        )
        return _decode(row[0]) if row else None

    def put(self, record: dict[str, Any]) -> None:
        try:
            self._conn().execute(
                "INSERT INTO audit_log(seq, agent_id, run_id, event_type, timestamp, body) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    record["seq"],
                    record["agent_id"],
                    record["run_id"],
                    record["event_type"],
                    record["timestamp"],
                    canonical_json(record).decode("utf-8"),
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise SeqConflict(record["seq"]) from exc

    def iter_records(self) -> Iterator[dict[str, Any]]:
        cur = self._conn().execute("SELECT seq, body FROM audit_log ORDER BY seq ASC")
        for seq, body in cur:
            rec = _decode(body)
            # The indexed column is authoritative for ordering; surface any mismatch.
            if rec.get("seq") != seq:
                rec = {**rec, "_row_seq": seq}
            yield rec


def _decode(body: str) -> dict[str, Any]:
    try:
        val = json.loads(body)
    except json.JSONDecodeError:
        return {"_malformed": body}
    return val if isinstance(val, dict) else {"_malformed": body}
