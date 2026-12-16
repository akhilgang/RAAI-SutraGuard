"""AI inventory card (RAAI paras 106-107, Annex step 1).

Built from the policy file. Runtime-derived fields (incidents, monitoring outcomes) are
accepted as inputs so the evidence pack can fill them from the audit log later.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sutraguard.policy.loader import policy_hash
from sutraguard.policy.models import ActionTier, AgentPolicy

# RAAI para 107 field -> card key. Kept explicit so a test can assert full coverage.
PARA_107_FIELDS: dict[str, str] = {
    "purpose and scope": "purpose_and_scope",
    "accountable owner": "accountable_owner",
    "risk or materiality classification": "risk_classification",
    "underlying model or technology": "model_and_technology",
    "key data and external dependencies": "dependencies",
    "degree of autonomy and human involvement": "autonomy_and_human_involvement",
    "testing and validation status": "testing_status",
    "material changes": "material_changes",
    "significant incidents or monitoring outcomes": "incidents_and_monitoring",
}


def build_card(
    policy: AgentPolicy,
    incidents: Sequence[dict[str, Any]] = (),
    monitoring: dict[str, Any] | None = None,
) -> dict[str, Any]:
    a = policy.agent
    by_tier: dict[str, list[str]] = {t.value: [] for t in ActionTier}
    approvers: dict[str, list[str]] = {}
    for name, rule in sorted(policy.tools.items()):
        by_tier[rule.tier.value].append(name)
        if rule.approver_role:
            roles = [rule.approver_role, *(e.approver_role for e in rule.escalations)]
            approvers[name] = roles

    return {
        "card_version": 1,
        "agent_id": a.id,
        "name": a.name,
        "version": a.version,
        "lifecycle_stage": a.lifecycle_stage.value,
        "policy_hash": policy_hash(policy),
        "purpose_and_scope": {"purpose": a.purpose, "scope": a.scope},
        "accountable_owner": a.owner.model_dump(),
        "risk_classification": {
            "risk_tier": policy.risk_tier.value,
            "rationale": policy.risk_tier_rationale,
            "materiality": policy.materiality.model_dump(mode="json"),
        },
        "model_and_technology": {
            "primary": a.model.primary.model_dump(),
            "fallbacks": [m.model_dump() for m in a.model.fallbacks],
            "enforcement": "SutraGuard deterministic policy engine "
            "(no LLM in the enforcement path)",
        },
        "dependencies": [d.model_dump() for d in a.dependencies],
        "autonomy_and_human_involvement": {
            "autonomy_level": a.autonomy_level.value,
            "tools_by_tier": by_tier,
            "approver_roles": approvers,
            "rationale": {name: r.rationale for name, r in sorted(policy.tools.items())},
            "next_permission_review": min(r.review_by for r in policy.tools.values()).isoformat(),
        },
        "testing_status": a.testing_status,
        "material_changes": [c.model_dump(mode="json") for c in a.changelog if c.material],
        "incidents_and_monitoring": {
            "incidents": list(incidents),
            "monitoring": monitoring or {},
        },
    }


def render_markdown(card: dict[str, Any]) -> str:
    h = card["autonomy_and_human_involvement"]
    risk = card["risk_classification"]
    lines = [
        f"# AI inventory card: {card['name']} (`{card['agent_id']}` v{card['version']})",
        "",
        "_Fields follow RBI RAAI Guidance 2026, para 107._",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Purpose | {card['purpose_and_scope']['purpose']} |",
        f"| Scope | {card['purpose_and_scope']['scope']} |",
        f"| Lifecycle stage | {card['lifecycle_stage']} |",
        f"| Accountable owner | {card['accountable_owner']['name']} "
        f"({card['accountable_owner']['role']}) |",
        f"| Risk tier | **{risk['risk_tier']}**: {risk['rationale']} |",
        f"| Primary model | {_model(card['model_and_technology']['primary'])} |",
        "| Fallback models | "
        + (", ".join(_model(m) for m in card["model_and_technology"]["fallbacks"]) or "none")
        + " |",
        f"| Autonomy level | {h['autonomy_level']} |",
        f"| Autonomous tools | {_join(h['tools_by_tier']['autonomous'])} |",
        f"| Tools needing approval | {_join(h['tools_by_tier']['needs_approval'])} |",
        f"| Forbidden tools | {_join(h['tools_by_tier']['forbidden'])} |",
        f"| Next permission review | {h['next_permission_review']} |",
        f"| Testing status | {card['testing_status']} |",
        f"| Material changes | {len(card['material_changes'])} |",
        f"| Incidents | {len(card['incidents_and_monitoring']['incidents'])} |",
        f"| Policy hash | `{card['policy_hash'][:16]}…` |",
        "",
        "## Dependencies",
        "",
    ]
    for d in card["dependencies"]:
        ext = "external" if d["external"] else "internal"
        lines.append(f"- **{d['name']}** ({d['kind']}, {ext}) {d['notes']}".rstrip())
    lines += ["", "## Materiality assessment (paras 35-36)", ""]
    for k, v in risk["materiality"].items():
        if v != "":
            lines.append(f"- {k.replace('_', ' ')}: {v}")
    lines += ["", "## Human-involvement rationale (paras 40-42)", ""]
    for tool, why in h["rationale"].items():
        roles = h["approver_roles"].get(tool)
        suffix = f" Approver: {' → '.join(roles)}." if roles else ""
        lines.append(f"- `{tool}`: {why}{suffix}")
    return "\n".join(lines) + "\n"


def _model(m: dict[str, Any]) -> str:
    return f"{m['provider']}/{m['name']} ({m['version']})"


def _join(items: list[str]) -> str:
    return ", ".join(f"`{i}`" for i in items) or "none"
