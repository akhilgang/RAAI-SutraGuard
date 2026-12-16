"""Kill-switch interface.

The real switch lives outside the agent's process and permissions (a DynamoDB item the agent's
IAM role can read but not write; see M2/M5). The core library only knows this protocol, so it
has no AWS imports. If the switch can't be read, the guard treats the agent as suspended.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class KillState:
    suspended: bool
    reason: str = ""
    set_by: str = ""


class KillSwitch(Protocol):
    def state(self, agent_id: str) -> KillState:
        """Current state. Raise if it can't be determined; the guard fails closed."""
        ...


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
