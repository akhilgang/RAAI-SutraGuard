"""Small filesystem helpers shared by the SQLite stores."""

from __future__ import annotations

from pathlib import Path


def ensure_parent(path: str | Path) -> None:
    """Create the folder a SQLite file will live in (``:memory:`` and URIs are left alone)."""
    p = str(path)
    if p == ":memory:" or p.startswith("file:"):
        return
    Path(p).parent.mkdir(parents=True, exist_ok=True)
