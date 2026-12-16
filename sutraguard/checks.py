"""Deterministic content checks for customer-facing text (RAAI paras 135, 149-151, 156).

These are deliberately simple pattern checks. They prove a message *contains* a disclosure,
a human channel and some decision factors, and that it doesn't leak identifiers.
``figures_grounded`` checks one part of faithfulness: every number quoted must appear in what
the tools returned.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from sutraguard.faithfulness import check_figures
from sutraguard.policy.models import ContentCheckName

_I = re.IGNORECASE

_AI_DISCLOSURE = re.compile(
    r"\b(AI|A\.I\.|artificial intelligence)\b|\bautomated (system|assessment|tool)\b"
)
_HUMAN_CHANNEL = re.compile(
    r"\b(speak|talk|connect|chat)\s+(to|with)\s+(a|an|our)\s+"
    r"(human|person|staff|officer|loan officer|credit officer|representative|executive)\b"
    r"|\bvisit (any of )?our branch(es)?\b|\btoll[- ]free\b|\bcall (us|our)\b|\b1800[- ]?\d",
    _I,
)
_FACTORS = re.compile(
    r"\b(credit score|bureau score|CIBIL|income|FOIR|existing (EMI|loans|obligations)|"
    r"repayment history|KYC|employment|policy rule)",
    _I,
)
# Identifiers that must never appear in an outbound message.
_PII = {
    "PAN": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "Aadhaar number": re.compile(r"\b[2-9][0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b"),
    "card number": re.compile(r"\b(?:\d[ -]?){15}\d\b"),
}


def _ai_disclosure(text: str) -> str | None:
    if _AI_DISCLOSURE.search(text):
        return None
    return "message does not disclose that AI was involved (RAAI paras 135, 149)"


def _human_channel(text: str) -> str | None:
    if _HUMAN_CHANNEL.search(text):
        return None
    return "message does not offer a human or non-AI channel (RAAI para 151)"


def _principal_factors(text: str) -> str | None:
    if _FACTORS.search(text):
        return None
    return "message does not explain any principal decision factor (RAAI para 150)"


def _no_pii(text: str) -> str | None:
    hits = [name for name, rx in _PII.items() if rx.search(text)]
    if not hits:
        return None
    return f"message contains {', '.join(hits)} (RAAI para 156: information leakage)"


GROUNDING_KEY = "evidence_figures"
"""Context key holding the numbers the agent's tools returned in this run (set by the adapter)."""


def _figures_grounded(text: str, grounding: Sequence[float] | None) -> str | None:
    if grounding is None:
        return "no evidence available to check the message's figures against (fail closed)"
    report = check_figures(text, grounding)
    if report.faithful:
        return None
    bad = ", ".join(f.text for f in report.ungrounded)
    return f"message quotes figures not found in the data the agent saw: {bad} (RAAI para 150)"


CHECKS: dict[ContentCheckName, Callable[[str], str | None]] = {
    "ai_disclosure": _ai_disclosure,
    "human_channel": _human_channel,
    "principal_factors": _principal_factors,
    "no_pii": _no_pii,
}

PARAS: dict[ContentCheckName, tuple[int, ...]] = {
    "ai_disclosure": (135, 149),
    "human_channel": (151,),
    "principal_factors": (150,),
    "no_pii": (156,),
    "figures_grounded": (141, 150),
}


def run_checks(
    text: str,
    names: Sequence[ContentCheckName],
    grounding: Sequence[float] | None = None,
) -> list[tuple[ContentCheckName, str]]:
    failures: list[tuple[ContentCheckName, str]] = []
    for name in names:
        msg = (
            _figures_grounded(text, grounding) if name == "figures_grounded" else CHECKS[name](text)
        )
        if msg is not None:
            failures.append((name, msg))
    return failures
