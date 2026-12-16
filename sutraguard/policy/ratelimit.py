"""Rate limiting behind a small interface so the gateway can swap in a DynamoDB counter later."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Protocol

from sutraguard.policy.models import RateLimit


class RateLimiter(Protocol):
    def try_acquire(self, key: str, limit: RateLimit) -> bool:
        """Atomically check the window and, if under the limit, record one call."""
        ...


class InMemoryRateLimiter:
    """Sliding-window limiter. Process-local; fine for local runs and tests."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def try_acquire(self, key: str, limit: RateLimit) -> bool:
        now = self._clock()
        with self._lock:
            window = self._hits.setdefault(key, deque())
            while window and now - window[0] >= limit.per_seconds:
                window.popleft()
            if len(window) >= limit.max_calls:
                return False
            window.append(now)
            return True
