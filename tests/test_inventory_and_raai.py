from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from conftest import ROOT

from sutraguard import raai
from sutraguard.inventory import PARA_107_FIELDS, build_card, render_markdown
from sutraguard.policy.models import AgentPolicy

CONTROL_MAP = ROOT / "docs" / "raai_control_map.yaml"


def _map() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(Path(CONTROL_MAP).read_text(encoding="utf-8"))
    return data


def _mapped_paras() -> set[int]:
    return {c["para"] for c in _map()["controls"] if isinstance(c["para"], int)}


def test_inventory_has_every_para_107_field(policy: AgentPolicy) -> None:
    card = build_card(policy)
    for key in PARA_107_FIELDS.values():
        assert key in card, key
    assert card["risk_classification"]["risk_tier"] == "high"
    tiers = card["autonomy_and_human_involvement"]["tools_by_tier"]
    assert "approve_loan" in tiers["needs_approval"]
    assert card["autonomy_and_human_involvement"]["approver_roles"]["approve_loan"] == [
        "credit_officer",
        "senior_credit_officer",
    ]


def test_inventory_runtime_fields(policy: AgentPolicy) -> None:
    card = build_card(policy, incidents=[{"id": "INC-1"}], monitoring={"deny_rate": 0.1})
    assert card["incidents_and_monitoring"]["incidents"] == [{"id": "INC-1"}]


def test_markdown_render(policy: AgentPolicy) -> None:
    md = render_markdown(build_card(policy))
    assert md.startswith("# AI inventory card: LoanSathi")
    assert "para 107" in md
    assert "senior_credit_officer" in md
    assert "Mock credit bureau" in md


def test_every_cited_paragraph_is_in_the_control_map(policy: AgentPolicy) -> None:
    mapped = _mapped_paras()
    missing = raai.ALL_CITED - mapped
    assert not missing, f"cited in code but not mapped: {sorted(missing)}"
    for name, rule in policy.tools.items():
        assert set(rule.raai) <= mapped, name


def test_control_map_paragraphs_are_valid_and_disjoint() -> None:
    m = _map()
    assert m["source"]["paragraphs"] == 175
    mapped = _mapped_paras()
    not_ev = {p for group in m["not_evidenceable"] for p in group["paras"]}
    assert all(1 <= p <= 175 for p in mapped | not_ev)
    assert not mapped & not_ev, f"claimed and disclaimed: {sorted(mapped & not_ev)}"
    for c in m["controls"]:
        assert c["target"] in {"met", "partial", "not_evidenceable"}


def test_merge_helper() -> None:
    assert raai.merge((3, 1), [2, 3]) == (1, 2, 3)
