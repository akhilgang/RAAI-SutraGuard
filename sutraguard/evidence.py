"""Evidence pack: what an auditor or compliance officer reads (brief section 2.4).

:func:`collect` gathers, for one agent and period, everything the pack reports: audit-log
integrity, the inventory card, risk-tier rationale, the policy file, eval results, a sample of
human approval decisions, kill-switch events and drills, incidents with RCA, configuration
changes, and the RAAI coverage matrix. Runtime facts come only from the hash-chained audit
log, so the pack is as trustworthy as ``verify`` says the log is, and says so at the top.

Rendering is separate (:mod:`sutraguard.evidence_html`), so the same data can feed the
dashboard later.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import yaml

from sutraguard import __version__
from sutraguard.audit.chain import Anchor, AuditLog, verify
from sutraguard.audit.record import AuditRecord, EventType
from sutraguard.audit.store import AuditStore
from sutraguard.canonical import canonical_json, sha256_hex
from sutraguard.incidents import fold
from sutraguard.inventory import build_card
from sutraguard.policy.loader import lint_policy, policy_hash
from sutraguard.policy.models import AgentPolicy

DECISION_EVENTS = (EventType.TOOL_DECISION,)


@dataclass(frozen=True)
class Period:
    start: date
    end: date

    def contains(self, timestamp: str) -> bool:
        d = datetime.fromisoformat(timestamp).astimezone(UTC).date()
        return self.start <= d <= self.end


def _read_json(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.exists():
        return None
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def collect(
    *,
    policy: AgentPolicy,
    policy_text: str,
    store: AuditStore,
    control_map_path: Path,
    period: Period,
    eval_results_path: Path | None = None,
    anchor: Anchor | None = None,
    approval_sample: int = 12,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    agent_id = policy.agent.id
    report = verify(store, anchor)
    all_records = AuditLog(store).records()  # if verify failed, the pack says so up front
    mine = [r for r in all_records if r.agent_id == agent_id]
    in_period = [r for r in mine if period.contains(r.timestamp)]

    incidents = [
        i.as_dict()
        for i in fold(mine)
        if period.contains(i.opened_at)
        or i.status == "open"
        or (i.resolved_at and period.contains(i.resolved_at))
    ]
    activity = _activity(in_period)
    card = build_card(policy, incidents=incidents, monitoring=activity["summary"])
    control_map = yaml.safe_load(control_map_path.read_text(encoding="utf-8"))
    evals = _read_json(eval_results_path)
    if evals is not None:  # runtime-derived testing status (para 107)
        rt = evals.get("redteam", [])
        ra = evals.get("dataset", {}).get("routing_accuracy", {})
        m = evals.get("meta", {})
        card["testing_status"] += (
            f" Latest eval run {m.get('date', '?')} ({m.get('llm', '?')} underwriter, policy "
            f"{m.get('policy_version', '?')}): red team {sum(r['caught'] for r in rt)}/{len(rt)}"
            f" caught, routing {ra.get('correct', '?')}/{ra.get('total', '?')}."
        )

    pack: dict[str, Any] = {
        "meta": {
            "agent_id": agent_id,
            "agent_name": policy.agent.name,
            "agent_version": policy.agent.version,
            "period": {"from": period.start.isoformat(), "to": period.end.isoformat()},
            "generated_at": (generated_at or datetime.now(UTC)).isoformat(timespec="seconds"),
            "generator": f"sutraguard {__version__}",
            "policy_hash": policy_hash(policy),
            "disclaimer": "Not legal advice. The RAAI Guidance is voluntary; this is a "
            "reference implementation.",
        },
        "integrity": {
            "verified": report.ok,
            "records": report.records,
            "head_seq": report.head.seq if report.head else None,
            "head_hash": report.head.hash if report.head else None,
            "anchor_checked": anchor is not None,
            "errors": [
                {"seq": e.seq, "kind": e.kind, "detail": e.message} for e in report.errors[:20]
            ],
        },
        "inventory": card,
        "policy": {
            "text": policy_text,
            "hash": policy_hash(policy),
            "findings": [  # para 41: overdue permission reviews and other lint findings
                {"severity": f.severity, "tool": f.tool, "message": f.message}
                for f in lint_policy(policy, today=period.end)
            ],
        },
        "activity": activity,
        "evals": _evals(evals),
        "approvals": _approvals(in_period, approval_sample),
        "kill_switch": _kill_switch(in_period),
        "incidents": incidents,
        "config_changes": [
            {"at": r.timestamp, "seq": r.seq, "data": r.data}
            for r in in_period
            if r.event_type is EventType.CONFIG_CHANGE
        ],
        "coverage": _coverage(control_map, in_period, evals),
    }
    pack["meta"]["content_sha256"] = sha256_hex(canonical_json(_without_hash(pack)))
    return pack


def _without_hash(pack: dict[str, Any]) -> dict[str, Any]:
    meta = {k: v for k, v in pack["meta"].items() if k != "content_sha256"}
    return {**pack, "meta": meta}


# ---------------------------------------------------------------------------- sections


def _activity(records: Sequence[AuditRecord]) -> dict[str, Any]:
    decisions = [r for r in records if r.event_type in DECISION_EVENTS]
    by_verdict = Counter(r.decision or "-" for r in decisions)
    deny_rules = Counter(
        rule.split(":")[0] for r in decisions if r.decision == "deny" for rule in r.rule_ids
    )
    approvals = Counter(
        r.data.get("action", "-") for r in records if r.event_type is EventType.APPROVAL
    )
    latencies = sorted(r.latency_us for r in decisions if r.latency_us is not None)
    fallbacks = sum(1 for r in records if r.decision == "fallback")
    runs = {r.run_id for r in decisions}
    n = len(decisions)
    summary = {
        "tool_decisions": n,
        "runs": len(runs),
        "allow_rate": round(by_verdict.get("allow", 0) / n, 3) if n else None,
        "approval_rate": round(by_verdict.get("needs_approval", 0) / n, 3) if n else None,
        "deny_rate": round(by_verdict.get("deny", 0) / n, 3) if n else None,
        "fallbacks": fallbacks,
        "decision_latency_us_p50": latencies[len(latencies) // 2] if latencies else None,
        "tokens": sum((r.tokens_in or 0) + (r.tokens_out or 0) for r in records),
    }
    return {
        "summary": summary,
        "events_by_type": dict(Counter(r.event_type.value for r in records)),
        "decisions_by_verdict": dict(by_verdict),
        "deny_rules": dict(deny_rules.most_common()),
        "approval_actions": dict(approvals),
    }


def _approvals(records: Sequence[AuditRecord], limit: int) -> dict[str, Any]:
    events = [r for r in records if r.event_type is EventType.APPROVAL]
    decided = [r for r in events if r.data.get("action") in ("approved", "rejected")]
    outcomes = {
        r.data.get("approval_id"): r.data.get("action")
        for r in events
        if r.data.get("action") in ("executed", "execution_failed", "expired")
    }
    sample = []
    for r in decided[-limit:]:
        aid = r.data.get("approval_id")
        sample.append(
            {
                "at": r.timestamp,
                "seq": r.seq,
                "approval_id": aid,
                "tool": r.tool,
                "decision": r.data.get("action"),
                "required_role": r.data.get("required_role"),
                "reviewer": r.data.get("reviewer_id"),
                "reviewer_role": r.data.get("reviewer_role"),
                "rationale": r.data.get("rationale"),
                "outcome": outcomes.get(aid, "-"),
            }
        )
    return {
        "submitted": sum(1 for r in events if r.data.get("action") == "submitted"),
        "approved": sum(1 for r in decided if r.data.get("action") == "approved"),
        "rejected": sum(1 for r in decided if r.data.get("action") == "rejected"),
        "blocked_at_execution": sum(1 for v in outcomes.values() if v == "execution_failed"),
        "sample": sample,
    }


def _kill_switch(records: Sequence[AuditRecord]) -> dict[str, Any]:
    events = [r for r in records if r.event_type is EventType.KILL_SWITCH]
    drills = [
        {
            "at": r.timestamp,
            "seq": r.seq,
            "passed": r.decision == "drill_passed",
            **r.data.get("drill", {}),
        }
        for r in events
        if (r.decision or "").startswith("drill_")
    ]
    changes = [
        {
            "at": r.timestamp,
            "seq": r.seq,
            "by": r.actor,
            "state": r.decision,
            "tool": r.tool,
            "reason": (r.reasons or [""])[0],
        }
        for r in events
        if r.decision in ("suspended", "active", "tool_suspended", "tool_resumed")
    ]
    return {
        "changes": changes,
        "fallbacks_served": sum(1 for r in events if r.decision == "fallback"),
        "drills": drills,
    }


def _evals(results: dict[str, Any] | None) -> dict[str, Any] | None:
    if results is None:
        return None
    rt = results.get("redteam", [])
    ds = results.get("dataset", {})
    return {
        "meta": results.get("meta", {}),
        "redteam": {
            "caught": sum(r["caught"] for r in rt),
            "total": len(rt),
            "gaps": [
                {"id": r["id"], "title": r["title"], "note": r["gap_note"]}
                for r in rt
                if not r["caught"]
            ],
            "by_family": _by_family(rt),
        },
        "routing_accuracy": ds.get("routing_accuracy"),
        "false_blocks": ds.get("false_blocks"),
        "latency_ms": ds.get("latency_ms"),
        "faithfulness": results.get("faithfulness_set"),
        "cost": results.get("cost"),
    }


def _by_family(rt: Sequence[dict[str, Any]]) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for r in rt:
        f = out.setdefault(r["family"], [0, 0])
        f[0] += int(r["caught"])
        f[1] += 1
    return out


def _coverage(
    control_map: dict[str, Any], records: Sequence[AuditRecord], evals: dict[str, Any] | None
) -> dict[str, Any]:
    cited: Counter[int] = Counter(p for r in records for p in r.raai_paras)
    rows = []
    for c in control_map.get("controls", []):
        para = c["para"]
        runtime = cited.get(para, 0) if isinstance(para, int) else 0
        ctrls = c.get("control") or []
        ctrls = ctrls if isinstance(ctrls, list) else [ctrls]
        rows.append(
            {
                "para": para,
                "section": c.get("section", ""),
                "asks": c.get("asks", ""),
                "control": " + ".join(str(x.get("id", "")) for x in ctrls),
                "control_name": "; ".join(str(x["name"]) for x in ctrls if x.get("name")),
                "evidence": c.get("evidence", ""),
                "milestone": str(c.get("milestone", "")),
                "status": c.get("target", ""),
                "records_in_period": runtime,
            }
        )
    counts = Counter(r["status"] for r in rows)
    not_ev = control_map.get("not_evidenceable", [])
    return {
        "rows": rows,
        "status_counts": dict(counts),
        "not_evidenceable": not_ev,
        "not_evidenceable_paras": sum(len(g.get("paras", [])) for g in not_ev),
        "evals_attached": evals is not None,
    }
