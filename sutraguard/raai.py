"""RAAI paragraph citations attached to enforcement decisions.

Each decision carries the RAAI paragraphs that motivated it, so every audit record is
evidence for a specific paragraph. Numbers are verified against RBI/2026-27/327 (see
docs/raai_control_map.yaml); a test checks that every paragraph cited here appears there.
"""

from __future__ import annotations

from typing import Final

# Scope of autonomy and least-privilege tool permissions; boundaries defined up front.
UNLISTED_TOOL: Final = (139, 76)
# Argument outside the operating boundary defined for the tool.
ARG_VIOLATION: Final = (139, 76)
# Clear line between autonomous actions and those that need human approval.
NEEDS_APPROVAL: Final = (140, 40)
FORBIDDEN: Final = (140, 137)
# Higher-consequence actions get more senior human control.
ESCALATION: Final = (140, 43)
# Compounded errors across tools / attempts to push beyond boundaries.
RATE_LIMIT: Final = (141, 158)
# Sequence rules: compounded errors across tools.
SEQUENCE: Final = (141,)
# Arguments bound to system-of-record facts: least privilege, compounded errors.
BINDING: Final = (139, 141)
# Cumulative exposure: more human control for higher consequence; bypass by splitting.
EXPOSURE: Final = (140, 158)
# Independent means to intervene, suspend or terminate; kill switch.
KILL_SWITCH: Final = (142, 163)
# Fail safely when a dependency (including the policy engine itself) misbehaves.
FAIL_CLOSED: Final = (162,)
# Every decision is recorded so actions can be reconstructed.
TRACEABILITY: Final = (142, 100, 166)

ALL_CITED: Final = frozenset(
    UNLISTED_TOOL
    + ARG_VIOLATION
    + NEEDS_APPROVAL
    + FORBIDDEN
    + ESCALATION
    + RATE_LIMIT
    + SEQUENCE
    + BINDING
    + EXPOSURE
    + (135, 149, 150, 151, 156)  # content checks, see sutraguard.checks.PARAS
    + KILL_SWITCH
    + FAIL_CLOSED
    + TRACEABILITY
)


def merge(*groups: tuple[int, ...] | list[int]) -> tuple[int, ...]:
    """Union of paragraph groups, sorted, without duplicates."""
    out: set[int] = set()
    for g in groups:
        out.update(g)
    return tuple(sorted(out))
