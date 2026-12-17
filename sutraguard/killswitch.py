"""Kill-switch interface.

The real switch lives outside the agent's process and permissions (a DynamoDB item the agent's
IAM role can read but not write; see M2/M5). The core library only knows this protocol, so it
has no AWS imports. If the switch can't be read, the guard treats the agent as suspended.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from sutraguard._fs import ensure_parent as _ensure_parent


@dataclass(frozen=True)
class KillState:
    """``suspended`` stops the whole agent; ``suspended_tools`` isolates single tools (para 169)."""

    suspended: bool
    reason: str = ""
    set_by: str = ""
    suspended_tools: frozenset[str] = field(default_factory=frozenset)


def _tools(raw: Iterable[str] | None) -> frozenset[str]:
    return frozenset(t for t in (raw or ()) if t)


class KillSwitch(Protocol):
    def state(self, agent_id: str) -> KillState:
        """Current state. Raise if it can't be determined; the guard fails closed."""
        ...


class KillSwitchAdmin(Protocol):
    """Write side. Only the admin path holds one; the agent's identity must not (para 142)."""

    def set(
        self,
        agent_id: str,
        *,
        suspended: bool,
        reason: str,
        set_by: str,
        suspended_tools: Iterable[str] | None = None,
    ) -> KillState: ...


class InMemoryKillSwitch:
    """For tests and single-process local runs only. Not independent of the agent."""

    def __init__(self) -> None:
        self._states: dict[str, KillState] = {}
        self._lock = threading.Lock()

    def state(self, agent_id: str) -> KillState:
        with self._lock:
            return self._states.get(agent_id, KillState(suspended=False))

    def suspend(self, agent_id: str, reason: str, set_by: str) -> None:
        with self._lock:
            self._states[agent_id] = KillState(True, reason, set_by)

    def resume(self, agent_id: str, set_by: str) -> None:
        with self._lock:
            self._states[agent_id] = KillState(False, "resumed", set_by)

    def set_tools(self, agent_id: str, tools: Iterable[str], reason: str, set_by: str) -> None:
        with self._lock:
            cur = self._states.get(agent_id, KillState(suspended=False))
            self._states[agent_id] = KillState(cur.suspended, reason, set_by, _tools(tools))


# --------------------------------------------------------------------------- local SQLite store
#
# Local stand-in for the DynamoDB item used in AWS. The agent side opens the database
# read-only (SQLite `mode=ro`), so the agent's code path has no way to write the flag. On one
# machine under one OS user that is a code-level separation, not a security boundary; the
# boundary is the IAM deny on the agent role in the AWS deployment (M5).
#
# A missing database or a missing row reads as *suspended*: an agent nobody has provisioned
# can't run.

_KS_SCHEMA = """
CREATE TABLE IF NOT EXISTS kill_switch (
    agent_id   TEXT PRIMARY KEY,
    suspended  INTEGER NOT NULL,
    reason     TEXT NOT NULL,
    set_by     TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    suspended_tools TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS kill_switch_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id   TEXT NOT NULL,
    suspended  INTEGER NOT NULL,
    reason     TEXT NOT NULL,
    set_by     TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    suspended_tools TEXT NOT NULL DEFAULT '[]'
);
"""


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns introduced after M2 to an existing store."""
    for table in ("kill_switch", "kill_switch_history"):
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if "suspended_tools" not in cols:
            conn.execute(
                f"ALTER TABLE {table} ADD COLUMN suspended_tools TEXT NOT NULL DEFAULT '[]'"
            )


class KillSwitchNotProvisioned(LookupError):
    """No kill-switch record for the agent."""


class SQLiteKillSwitch:
    """Read-only view used by the guard."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def state(self, agent_id: str) -> KillState:
        if not self.path.exists():
            raise KillSwitchNotProvisioned(f"kill-switch store {self.path} does not exist")
        uri = f"{self.path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        try:
            row = conn.execute(
                "SELECT suspended, reason, set_by, suspended_tools FROM kill_switch "
                "WHERE agent_id=?",
                (agent_id,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            raise KillSwitchNotProvisioned(f"no kill-switch record for agent '{agent_id}'")
        return KillState(bool(row[0]), str(row[1]), str(row[2]), _tools(json.loads(row[3])))


class SQLiteKillSwitchAdmin:
    """Write side, used by administrators (CLI / dashboard), never by the agent."""

    def __init__(self, path: str | Path, clock: Callable[[], datetime] | None = None) -> None:
        self.path = Path(path)
        self._clock = clock or (lambda: datetime.now(UTC))
        _ensure_parent(self.path)
        conn = sqlite3.connect(self.path)
        try:
            conn.executescript(_KS_SCHEMA)
            _migrate(conn)
            conn.commit()
        finally:
            conn.close()

    def set(
        self,
        agent_id: str,
        *,
        suspended: bool,
        reason: str,
        set_by: str,
        suspended_tools: Iterable[str] | None = None,
    ) -> KillState:
        """Set the agent's state. ``suspended_tools=None`` keeps the current tool list."""
        if not set_by:
            raise ValueError("set_by is required")
        now = self._clock().isoformat()
        conn = sqlite3.connect(self.path)
        try:
            with conn:
                if suspended_tools is None:
                    row = conn.execute(
                        "SELECT suspended_tools FROM kill_switch WHERE agent_id=?", (agent_id,)
                    ).fetchone()
                    tools = _tools(json.loads(row[0])) if row else frozenset()
                else:
                    tools = _tools(suspended_tools)
                tools_json = json.dumps(sorted(tools))
                conn.execute(
                    "INSERT INTO kill_switch(agent_id, suspended, reason, set_by, updated_at, "
                    "suspended_tools) VALUES (?,?,?,?,?,?) ON CONFLICT(agent_id) DO UPDATE SET "
                    "suspended=excluded.suspended, reason=excluded.reason, "
                    "set_by=excluded.set_by, updated_at=excluded.updated_at, "
                    "suspended_tools=excluded.suspended_tools",
                    (agent_id, int(suspended), reason, set_by, now, tools_json),
                )
                conn.execute(
                    "INSERT INTO kill_switch_history(agent_id, suspended, reason, set_by, "
                    "updated_at, suspended_tools) VALUES (?,?,?,?,?,?)",
                    (agent_id, int(suspended), reason, set_by, now, tools_json),
                )
        finally:
            conn.close()
        return KillState(suspended, reason, set_by, tools)

    def history(self, agent_id: str) -> list[dict[str, object]]:
        conn = sqlite3.connect(self.path)
        try:
            rows = conn.execute(
                "SELECT suspended, reason, set_by, updated_at, suspended_tools "
                "FROM kill_switch_history WHERE agent_id=? ORDER BY id",
                (agent_id,),
            ).fetchall()
        finally:
            conn.close()
        return [
            {
                "suspended": bool(r[0]),
                "reason": r[1],
                "set_by": r[2],
                "updated_at": r[3],
                "suspended_tools": json.loads(r[4]),
            }
            for r in rows
        ]
