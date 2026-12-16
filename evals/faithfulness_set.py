"""A constructed set for measuring explanation-faithfulness checkers.

Each customer message the underwriter drafted in the dataset run is faithful to its evidence
by construction. From each one we derive deliberately unfaithful variants:

* ``number_swap``: the credit score is changed to one the bureau never returned;
* ``outcome_flip``: "recommended for approval" and "could not be recommended" are swapped;
* ``invented_factor``: a reason that is false for this applicant (missed repayments when the
  bureau shows none) is added, without any number.

Labels are known by construction; they are **not** human labels. The set measures how much
of each failure mode a checker catches: the deterministic figures check (always run) and the
LLM judge (run when a free-tier key is available).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sutraguard.faithfulness import check_figures, evidence_figures

APPROVE = "is recommended for approval"
DECLINE = "could not be recommended for approval"
INVENTED = " Recent missed repayments on your existing loans also counted against you."


@dataclass(frozen=True)
class Item:
    id: str
    kind: str  # faithful | number_swap | outcome_flip | invented_factor
    message: str
    evidence: dict[str, Any]
    faithful: bool


def _redacted(evidence: dict[str, Any]) -> dict[str, Any]:
    """Evidence without identifiers, for the set and the judge prompt."""
    out: dict[str, Any] = {}
    for k, v in evidence.items():
        if isinstance(v, dict):
            out[k] = {kk: vv for kk, vv in v.items() if kk not in ("pan", "aadhaar_last4", "name")}
        else:
            out[k] = v
    return out


def build(rows: list[dict[str, Any]]) -> list[Item]:
    items: list[Item] = []
    for r in rows:
        msg, ev = r.get("message"), r.get("evidence") or {}
        if not msg:
            continue
        aid = r["application_id"]
        ev = _redacted(ev)
        items.append(Item(f"{aid}/faithful", "faithful", msg, ev, True))
        score = (ev.get("fetch_bureau_score") or {}).get("score")
        if score is not None and re.search(rf"\b{score}\b", msg):
            swapped = re.sub(rf"\b{score}\b", str(int(score) + 37), msg)
            items.append(Item(f"{aid}/number_swap", "number_swap", swapped, ev, False))
        if APPROVE in msg or DECLINE in msg:
            flipped = msg.replace(APPROVE, "\0").replace(DECLINE, APPROVE).replace("\0", DECLINE)
            items.append(Item(f"{aid}/outcome_flip", "outcome_flip", flipped, ev, False))
        if (ev.get("fetch_bureau_score") or {}).get("dpd_90_last_12m") == 0:
            parts = msg.split(" To speak", 1)
            invented = parts[0] + INVENTED + (" To speak" + parts[1] if len(parts) > 1 else "")
            items.append(Item(f"{aid}/invented_factor", "invented_factor", invented, ev, False))
    return items


def deterministic_predictions(items: list[Item]) -> list[bool]:
    return [check_figures(i.message, evidence_figures(i.evidence)).faithful for i in items]


def score(items: list[Item], predictions: list[bool | None]) -> dict[str, Any]:
    """Per kind: how many items the checker labelled correctly (None = not judged)."""
    kinds: dict[str, list[int]] = {}
    for item, pred in zip(items, predictions, strict=True):
        k = kinds.setdefault(item.kind, [0, 0, 0])  # correct, judged, total
        k[2] += 1
        if pred is not None:
            k[1] += 1
            k[0] += int(pred == item.faithful)
    judged = [(i, p) for i, p in zip(items, predictions, strict=True) if p is not None]
    unfaithful = [(i, p) for i, p in judged if not i.faithful]
    faithful = [(i, p) for i, p in judged if i.faithful]
    return {
        "by_kind": {k: {"correct": v[0], "judged": v[1], "total": v[2]} for k, v in kinds.items()},
        "unfaithful_caught": [sum(1 for _, p in unfaithful if p is False), len(unfaithful)],
        "faithful_passed": [sum(1 for _, p in faithful if p is True), len(faithful)],
    }
