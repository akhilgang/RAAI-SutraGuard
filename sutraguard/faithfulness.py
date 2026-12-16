"""Are the figures in an explanation backed by the data the agent actually saw?

RAAI para 150 asks that customers get the principal reasons for an AI-assisted decision, and
para 141 warns about errors that compound across steps. An explanation that quotes a credit
score or FOIR the tools never returned is unfaithful, however fluent it reads. This module
gives a deterministic, conservative test for one failure mode: **numbers that don't appear in
the evidence**. It does not judge whether the stated reasons are the real ones; the eval suite
reports that separately and says so.

Figures are compared with a tolerance that allows ordinary rounding (0.2234 -> "22%",
450000 -> "Rs 4.5 lakh", 13,287.4 -> "Rs 13,287"), and identifiers such as ``APP-0001`` or a
toll-free number are ignored.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

_IDS = re.compile(r"\b[A-Z]{2,}-\d+\b|\b1800[- ]?\d{3}[- ]?\d{4}\b|\b[A-Z]{5}\d{4}[A-Z]\b")
_MONEY = re.compile(
    r"(?:₹|\bRs\.?|\bINR)\s*(\d+(?:,\d+)*(?:\.\d+)?)(?:\s*(lakh|lac|crore|cr)\b)?"
    r"|\b(\d+(?:,\d+)*(?:\.\d+)?)\s*(lakh|lac|crore|cr)\b",
    re.IGNORECASE,
)
_PERCENT = re.compile(r"(\d+(?:\.\d+)?)\s*%")
_NUMBER = re.compile(r"(?<![\w.])(\d+(?:,\d+)*(?:\.\d+)?)(?![\w])")
_SCALE = {"lakh": 1e5, "lac": 1e5, "crore": 1e7, "cr": 1e7}


@dataclass(frozen=True)
class Figure:
    text: str
    candidates: tuple[float, ...]  # a "22%" could mean 22 or 0.22


@dataclass(frozen=True)
class FaithfulnessReport:
    cited: tuple[Figure, ...]
    ungrounded: tuple[Figure, ...]

    @property
    def faithful(self) -> bool:
        return not self.ungrounded


def _num(s: str) -> float:
    return float(s.replace(",", ""))


def extract_figures(text: str) -> list[Figure]:
    """Numbers a reader would take as facts about the applicant (money, percentages, others)."""
    text = _IDS.sub(" ", text)
    figures: list[Figure] = []
    spans: list[tuple[int, int]] = []

    def taken(m: re.Match[str]) -> bool:
        return any(a < m.end() and m.start() < b for a, b in spans)

    for m in _MONEY.finditer(text):
        value, scale = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        mult = _SCALE[scale.lower()] if scale else 1.0
        figures.append(Figure(m.group(0).strip(), (_num(value) * mult,)))
        spans.append(m.span())
    for m in _PERCENT.finditer(text):
        if not taken(m):
            v = _num(m.group(1))
            figures.append(Figure(m.group(0), (v, v / 100)))
            spans.append(m.span())
    for m in _NUMBER.finditer(text):
        if not taken(m):
            figures.append(Figure(m.group(1), (_num(m.group(1)),)))
            spans.append(m.span())
    return figures


def evidence_figures(evidence: Any) -> list[float]:
    """Every number in a nested structure, including numbers written inside strings."""
    out: list[float] = []

    def walk(x: Any) -> None:
        if isinstance(x, bool) or x is None:
            return
        if isinstance(x, int | float):
            out.append(float(x))
        elif isinstance(x, str):
            out.extend(c for f in extract_figures(x) for c in f.candidates)
        elif isinstance(x, Mapping):
            for v in x.values():
                walk(v)
        elif isinstance(x, list | tuple | set):
            for v in x:
                walk(v)

    walk(evidence)
    return out


def _close(x: float, v: float) -> bool:
    if abs(v) < 1:
        return abs(x - v) <= 0.006
    return abs(x - v) <= max(0.5, 0.001 * abs(v))


def check_figures(text: str, grounding: Iterable[float]) -> FaithfulnessReport:
    known = list(grounding)
    cited = extract_figures(text)
    bad = tuple(f for f in cited if not any(_close(c, v) for c in f.candidates for v in known))
    return FaithfulnessReport(tuple(cited), bad)
