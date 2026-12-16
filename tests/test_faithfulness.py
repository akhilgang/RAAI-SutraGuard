from __future__ import annotations

import pytest

from sutraguard.faithfulness import check_figures, evidence_figures, extract_figures


def texts(s: str) -> list[str]:
    return [f.text for f in extract_figures(s)]


def test_extracts_money_percent_and_plain_numbers() -> None:
    figs = extract_figures("Loan Rs 4.5 lakh, EMI ₹13,287, FOIR 22%, score 792, 1.2 crore cap")
    values = {f.text: f.candidates for f in figs}
    assert values["Rs 4.5 lakh"] == (450_000.0,)
    assert values["₹13,287"] == (13_287.0,)
    assert values["22%"] == (22.0, 0.22)
    assert values["792"] == (792.0,)
    assert values["1.2 crore"] == (12_000_000.0,)


def test_ignores_identifiers_and_phone_numbers() -> None:
    assert texts("Application APP-0001 (CUST-0042), call 1800-000-0000, ref SYNPA0001Z") == []


@pytest.mark.parametrize(
    ("text", "evidence", "faithful"),
    [
        ("FOIR 22%", [0.2234], True),
        ("FOIR 0.22", [0.2234], True),
        ("FOIR 31%", [0.2234], False),
        ("score 792", [792], True),
        ("score 793", [792], False),
        ("EMI Rs 13,287", [13287.4], True),
        ("Rs 4.5 lakh", [450000], True),
        ("Rs 5 lakh", [450000], False),
        ("no figures at all", [], True),
    ],
)
def test_grounding(text: str, evidence: list[float], faithful: bool) -> None:
    assert check_figures(text, evidence).faithful is faithful


def test_evidence_walks_nested_structures_and_strings() -> None:
    ev = {
        "a": {"score": 640, "ok": True, "none": None},
        "b": ["bureau score 640 below 700", 0.5],
        "c": (1,),
        "d": {2.0},
    }
    assert sorted(evidence_figures(ev)) == [0.5, 1.0, 2.0, 640.0, 640.0, 700.0]
