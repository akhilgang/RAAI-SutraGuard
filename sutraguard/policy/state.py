"""State the engine reads to enforce rules that span more than one call.

* :class:`RunHistory` - which tools completed successfully in a run (sequence rules, para 141).
* :class:`ExposureLedger` - amounts pending or approved per group (anti-splitting, para 140).

Both sit behind protocols so the Lambda gateway can back them with DynamoDB.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from sutraguard._fs import ensure_parent as _ensure_parent


class RunHistory(Protocol):
    def completed(self, run_id: str) -> set[str]: ...

    def mark_completed(self, run_id: str, tool: str) -> None: ...


class InMemoryRunHistory:
    def __init__(self) -> None:
        self._runs: dict[str, set[str]] = {}
        self._lock = threading.Lock()

    def completed(self, run_id: str) -> set[str]:
        with self._lock:
            return set(self._runs.get(run_id, set()))

    def mark_completed(self, run_id: str, tool: str) -> None:
        with self._lock:
            self._runs.setdefault(run_id, set()).add(tool)


@dataclass(frozen=True)
class ExposureClaim:
    """An amount counted against a limit for a group, created when an action is submitted."""

    limit_id: str
    group: str
    amount: float


class ExposureLedger(Protocol):
    def total(self, limit_id: str, group: str, window_seconds: int) -> float: ...

    def reserve(self, claim: ExposureClaim, ref: str) -> None: ...

    def release(self, ref: str) -> None: ...


class InMemoryExposureLedger:
    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._entries: dict[str, list[tuple[ExposureClaim, float]]] = {}
        self._lock = threading.Lock()

    def total(self, limit_id: str, group: str, window_seconds: int) -> float:
        since = self._clock() - window_seconds
        with self._lock:
            return sum(
                c.amount
                for entries in self._entries.values()
                for c, at in entries
                if c.limit_id == limit_id and c.group == group and at >= since
            )

    def reserve(self, claim: ExposureClaim, ref: str) -> None:
        with self._lock:
            self._entries.setdefault(ref, []).append((claim, self._clock()))

    def release(self, ref: str) -> None:
        with self._lock:
            self._entries.pop(ref, None)


class SQLiteExposureLedger:
    """Shared across processes on one machine (agent run and reviewer CLI)."""

    def __init__(self, path: str | Path, clock: Callable[[], float] = time.time) -> None:
        self.path = str(path)
        _ensure_parent(self.path)
        self._clock = clock
        with self._conn() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS exposure (ref TEXT NOT NULL, limit_id TEXT NOT NULL,"
                " grp TEXT NOT NULL, amount REAL NOT NULL, at REAL NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS ix_exposure ON exposure(limit_id, grp, at)")

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        try:
            with conn:  # commits on success, rolls back on error
                yield conn
        finally:
            conn.close()

    def total(self, limit_id: str, group: str, window_seconds: int) -> float:
        since = self._clock() - window_seconds
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(amount), 0) FROM exposure "
                "WHERE limit_id=? AND grp=? AND at>=?",
                (limit_id, group, since),
            ).fetchone()
        return float(row[0])

    def reserve(self, claim: ExposureClaim, ref: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO exposure(ref, limit_id, grp, amount, at) VALUES (?,?,?,?,?)",
                (ref, claim.limit_id, claim.group, claim.amount, self._clock()),
            )

    def release(self, ref: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM exposure WHERE ref=?", (ref,))
