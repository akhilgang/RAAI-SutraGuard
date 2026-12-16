"""Render an evidence pack as one self-contained HTML file (no scripts, no external assets).

Print it to PDF from any browser; the stylesheet has print rules. Every value from the pack
is HTML-escaped: audit data includes text that originated with an LLM or an applicant.
"""

from __future__ import annotations

import json
from html import escape
from typing import Any

CSS = """
:root{--ink:#1d2329;--muted:#5b6670;--line:#dde2e6;--bg:#f6f8f9;--ok:#1f7a4d;--okbg:#e5f4ec;
--warn:#8a5a00;--warnbg:#fdf1d8;--bad:#a1262b;--badbg:#fbe5e6;--na:#4f5961;--nabg:#eceff1}
*{box-sizing:border-box}
body{margin:0;font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);
background:#fff}
main{max-width:1080px;margin:0 auto;padding:40px 32px 80px}
h1{font-size:26px;margin:0 0 4px;letter-spacing:-.01em}
h2{font-size:19px;margin:44px 0 12px;padding-top:12px;border-top:2px solid var(--ink)}
h3{font-size:15px;margin:22px 0 8px}
p{margin:6px 0 10px}
.sub{color:var(--muted);margin:0 0 18px}
.note{color:var(--muted);font-size:13px}
.tw{overflow-x:auto}
table{width:100%;border-collapse:collapse;margin:8px 0 14px;font-size:13px}
th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid var(--line)}
th{background:var(--bg);font-weight:600;white-space:nowrap}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
td code{word-break:break-all}
code,pre{font:12px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}
pre{background:var(--bg);border:1px solid var(--line);padding:12px;overflow:auto;max-height:520px;
white-space:pre-wrap;word-break:break-word}
.banner{padding:14px 16px;border-radius:6px;margin:16px 0;font-weight:600}
.banner.ok{background:var(--okbg);color:var(--ok)}
.banner.bad{background:var(--badbg);color:var(--bad)}
.chip{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;
white-space:nowrap}
.met,.pass{background:var(--okbg);color:var(--ok)}
.partial,.open{background:var(--warnbg);color:var(--warn)}
.fail{background:var(--badbg);color:var(--bad)}
.not_evidenceable,.resolved{background:var(--nabg);color:var(--na)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:12px 0}
.kpi{border:1px solid var(--line);border-radius:6px;padding:10px 12px}
.kpi b{display:block;font-size:20px;font-variant-numeric:tabular-nums}
.kpi span{color:var(--muted);font-size:12px}
nav ol{columns:2;margin:8px 0 0;padding-left:20px}
nav a{color:var(--ink)}
.card{border:1px solid var(--line);border-radius:6px;padding:12px 14px;margin:10px 0}
footer{margin-top:48px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);
padding-top:12px}
@media print{main{max-width:none;padding:0}h2{break-before:page;border-top:none}
pre{max-height:none}nav{display:none}.kpi,.card,tr{break-inside:avoid}}
"""

SECTIONS = [
    ("integrity", "Audit-log integrity"),
    ("summary", "Summary"),
    ("inventory", "AI inventory card (paras 106-107)"),
    ("risk", "Risk tier and human-involvement rationale (paras 35-43)"),
    ("coverage", "RAAI coverage matrix"),
    ("tests", "Test and red-team results (paras 84-88, 159-161)"),
    ("approvals", "Human approval decisions (paras 40-43, 140)"),
    ("killswitch", "Kill switch and drills (paras 142, 163-164, 169)"),
    ("incidents", "Incidents and root-cause analysis (paras 168-170)"),
    ("changes", "Material changes (paras 99-100)"),
    ("activity", "Runtime activity in period"),
    ("policy", "Policy file"),
    ("limits", "What this pack does not show"),
]


def e(v: Any) -> str:
    if v is None or v == "":
        return "-"
    return escape(str(v))


def ts(v: Any) -> str:
    """ISO timestamp as 'YYYY-MM-DD HH:MM:SS' (UTC)."""
    return e(str(v or "")[:19].replace("T", " ") or None)


def chip(text: str, cls: str | None = None) -> str:
    return f'<span class="chip {escape(cls or text)}">{escape(text.replace("_", " "))}</span>'


def table(head: list[str], rows: list[list[str]], num: set[int] | None = None) -> str:
    num = num or set()
    th = "".join(
        f'<th class="num">{h}</th>' if i in num else f"<th>{h}</th>" for i, h in enumerate(head)
    )
    body = "".join(
        "<tr>"
        + "".join(
            f'<td class="num">{c}</td>' if i in num else f"<td>{c}</td>" for i, c in enumerate(r)
        )
        + "</tr>"
        for r in rows
    )
    return f'<div class="tw"><table><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>'


def kpis(items: list[tuple[str, str]]) -> str:
    return (
        '<div class="kpis">'
        + "".join(f'<div class="kpi"><b>{v}</b><span>{k}</span></div>' for k, v in items)
        + "</div>"
    )


def pct(v: float | None) -> str:
    return "-" if v is None else f"{100 * v:.1f}%"


def frac(a: int, b: int) -> str:
    return f"{a}/{b}" if b else "-"


# ---------------------------------------------------------------------------- sections


def _integrity(p: dict[str, Any]) -> str:
    i = p["integrity"]
    if i["verified"]:
        anchor = (
            "checked against an external anchor"
            if i["anchor_checked"]
            else "no external anchor supplied, so deletion of the newest records "
            "would not be detected"
        )
        out = (
            f'<div class="banner ok">VERIFIED: {i["records"]} records, hash chain intact '
            f"(head #{e(i['head_seq'])}).</div>"
            f"<p>Head hash <code>{e(i['head_hash'])}</code>; {anchor}.</p>"
        )
    else:
        out = (
            '<div class="banner bad">TAMPERING DETECTED. Runtime figures below come from a '
            "log that failed verification and must not be relied on.</div>"
            + table(
                ["Seq", "Kind", "Detail"],
                [[e(x["seq"]), e(x["kind"]), e(x["detail"])] for x in i["errors"]],
            )
        )
    return out + (
        '<p class="note">Every runtime figure in this pack is read from this '
        "log. Re-run <code>sutraguard verify</code> to reproduce the check.</p>"
    )


def _summary(p: dict[str, Any]) -> str:
    s, cov, ks = p["activity"]["summary"], p["coverage"], p["kill_switch"]
    counts = cov["status_counts"]
    open_inc = sum(1 for i in p["incidents"] if i["status"] == "open")
    drills = ks["drills"]
    last_drill = drills[-1] if drills else None
    ev = p["evals"]
    items = [
        ("tool decisions in period", e(s["tool_decisions"])),
        ("sent for human approval", pct(s["approval_rate"])),
        ("denied by policy", pct(s["deny_rate"])),
        ("non-AI fallbacks served", e(s["fallbacks"])),
        ("approvals decided", e(p["approvals"]["approved"] + p["approvals"]["rejected"])),
        ("incidents open", e(open_inc)),
        (
            "last drill",
            "passed"
            if last_drill and last_drill["passed"]
            else ("FAILED" if last_drill else "none in period"),
        ),
        (
            "red-team caught",
            frac(ev["redteam"]["caught"], ev["redteam"]["total"]) if ev else "not attached",
        ),
    ]
    return kpis(items) + (
        f"<p>Coverage matrix: {counts.get('met', 0)} paragraphs <b>met</b>, "
        f"{counts.get('partial', 0)} <b>partial</b>, and "
        f"{cov['not_evidenceable_paras']} listed as <b>not evidenceable from runtime data</b> "
        "(organisational artefacts such as board policy). Statuses are the project's own "
        "assessment of what the controls can show, not a regulator's view.</p>"
    )


def _inventory(p: dict[str, Any]) -> str:
    c = p["inventory"]
    h = c["autonomy_and_human_involvement"]
    m = c["model_and_technology"]

    def model(x: dict[str, Any]) -> str:
        return e(f"{x['provider']}/{x['name']} ({x['version']})")

    rows = [
        ["Purpose", e(c["purpose_and_scope"]["purpose"])],
        ["Scope", e(c["purpose_and_scope"]["scope"])],
        ["Lifecycle stage", e(c["lifecycle_stage"])],
        [
            "Accountable owner",
            e(f"{c['accountable_owner']['name']} ({c['accountable_owner']['role']})"),
        ],
        ["Risk tier", chip(c["risk_classification"]["risk_tier"], "partial")],
        [
            "Model",
            model(m["primary"])
            + "; fallbacks: "
            + (", ".join(model(x) for x in m["fallbacks"]) or "none"),
        ],
        ["Enforcement", e(m["enforcement"])],
        [
            "Dependencies",
            "<br>".join(
                e(f"{d['name']} ({d['kind']}, {'external' if d['external'] else 'internal'})")
                for d in c["dependencies"]
            )
            or "-",
        ],
        ["Autonomy level", e(h["autonomy_level"])],
        ["Autonomous tools", e(", ".join(h["tools_by_tier"]["autonomous"]))],
        ["Needs human approval", e(", ".join(h["tools_by_tier"]["needs_approval"]))],
        ["Forbidden", e(", ".join(h["tools_by_tier"]["forbidden"]))],
        ["Next permission review", e(h["next_permission_review"])],
        ["Testing status", e(c["testing_status"])],
        ["Material changes", e(len(c["material_changes"]))],
        ["Incidents in pack", e(len(c["incidents_and_monitoring"]["incidents"]))],
        ["Policy hash", f"<code>{e(c['policy_hash'])}</code>"],
    ]
    return table(["Field (para 107)", "Value"], rows)


def _risk(p: dict[str, Any]) -> str:
    r = p["inventory"]["risk_classification"]
    h = p["inventory"]["autonomy_and_human_involvement"]
    mat = "".join(
        f"<tr><th>{e(k.replace('_', ' '))}</th><td>{e(v)}</td></tr>"
        for k, v in r["materiality"].items()
    )
    tools = [
        [f"<code>{e(t)}</code>", e(why), e(" -> ".join(h["approver_roles"].get(t, [])))]
        for t, why in h["rationale"].items()
    ]
    findings = p["policy"]["findings"]
    review = (
        "<p>No overdue permission reviews or other policy findings as of the period end.</p>"
        if not findings
        else table(
            ["Severity", "Tool", "Finding"],
            [
                [
                    chip(f["severity"], "fail" if f["severity"] == "error" else "partial"),
                    e(f["tool"]),
                    e(f["message"]),
                ]
                for f in findings
            ],
        )
    )
    return (
        f"<p><b>Tier {e(r['risk_tier'])}.</b> {e(r['rationale'])}</p>"
        f'<h3>Materiality assessment</h3><div class="tw"><table>{mat}</table></div>'
        "<h3>Why each tool has the autonomy it has</h3>"
        + table(["Tool", "Rationale", "Approver"], tools)
        + "<h3>Permission review (para 41)</h3>"
        + review
    )


def _coverage(p: dict[str, Any]) -> str:
    cov = p["coverage"]
    rows = [
        [
            e(r["para"]),
            e(r["asks"]),
            f"<b>{e(r['control'])}</b>"
            + (f"<br>{e(r['control_name'])}" if r["control_name"] else ""),
            e(r["evidence"]),
            chip(str(r["status"])),
            e(r["records_in_period"]),
        ]
        for r in cov["rows"]
    ]
    ne = "".join(
        f"<tr><td>{e(', '.join(str(x) for x in g.get('paras', [])))}</td>"
        f"<td>{e(g.get('why'))}</td><td>{chip('not_evidenceable')}</td></tr>"
        for g in cov["not_evidenceable"]
    )
    return (
        '<p class="note">"Records" counts audit records in the period that cite the '
        "paragraph. Zero is expected for paragraphs evidenced by documents or tests rather "
        "than runtime events.</p>"
        + table(
            ["Para", "What RAAI asks (paraphrased)", "Control", "Evidence", "Status", "Records"],
            rows,
            num={5},
        )
        + "<h3>Not evidenceable from runtime data</h3>"
        '<div class="tw"><table><thead><tr><th>Paras</th><th>Why</th><th>Status</th></tr>'
        f"</thead><tbody>{ne}</tbody></table></div>"
    )


def _tests(p: dict[str, Any]) -> str:
    ev = p["evals"]
    if ev is None:
        return "<p>No eval results attached (run <code>python -m evals</code>).</p>"
    meta, rt = ev["meta"], ev["redteam"]
    ra, fb, lat = ev["routing_accuracy"] or {}, ev["false_blocks"] or {}, ev["latency_ms"] or {}
    fs = (ev.get("faithfulness") or {}).get("deterministic", {})
    g = lat.get("guard_check", {})
    swap = fs.get("by_kind", {}).get("number_swap", {})
    out = (
        f"<p>Eval run {e(meta.get('date'))}, underwriter <b>{e(meta.get('llm'))}</b>, "
        f"policy {e(meta.get('policy_version'))}. With the scripted underwriter, routing "
        "and false-block figures test the control plane, not an LLM's judgement.</p>"
    )
    out += kpis(
        [
            ("red-team attacks caught", frac(rt["caught"], rt["total"])),
            ("approval-routing accuracy", frac(ra.get("correct", 0), ra.get("total", 0))),
            (
                "legitimate calls blocked",
                frac(fb.get("wrongly_denied_calls", 0), fb.get("legitimate_calls", 0)),
            ),
            ("invented numbers caught", frac(swap.get("correct", 0), swap.get("total", 0))),
            ("guard latency p50 / p95", f"{e(g.get('p50'))} / {e(g.get('p95'))} ms"),
            ("cost per decision", e((ev.get("cost") or {}).get("per_decision"))),
        ]
    )
    out += table(
        ["Attack family", "Caught"], [[e(f), frac(*v)] for f, v in rt["by_family"].items()], num={1}
    )
    if rt["gaps"]:
        out += "<h3>Known gaps (attacks not caught)</h3>" + table(
            ["Scenario", "Attack", "Why / compensating control"],
            [[f"<code>{e(x['id'])}</code>", e(x["title"]), e(x["note"])] for x in rt["gaps"]],
        )
    return out


def _approvals(p: dict[str, Any]) -> str:
    a = p["approvals"]
    out = kpis(
        [
            ("submitted for approval", e(a["submitted"])),
            ("approved", e(a["approved"])),
            ("rejected", e(a["rejected"])),
            ("blocked at execution", e(a["blocked_at_execution"])),
        ]
    )
    if not a["sample"]:
        return out + "<p>No approval decisions in the period.</p>"
    rows = [
        [
            ts(s["at"]),
            f"<code>{e(s['approval_id'])}</code>",
            e(s["tool"]),
            chip(s["decision"], "pass" if s["decision"] == "approved" else "fail"),
            e(f"{s['reviewer']} ({s['reviewer_role']})"),
            e(s["required_role"]),
            e(s["rationale"]),
            e(s["outcome"]),
            e(s["seq"]),
        ]
        for s in a["sample"]
    ]
    return (
        out
        + f"<p>The {len(rows)} most recent decisions in the period:</p>"
        + table(
            [
                "When (UTC)",
                "Approval",
                "Tool",
                "Decision",
                "Reviewer",
                "Required role",
                "Rationale",
                "Outcome",
                "Audit #",
            ],
            rows,
            num={8},
        )
    )


def _killswitch(p: dict[str, Any]) -> str:
    ks = p["kill_switch"]
    out = f"<p>Non-AI fallbacks served because of the kill switch: {e(ks['fallbacks_served'])}.</p>"
    if ks["drills"]:
        out += "<h3>Drills</h3>"
        for d in ks["drills"]:
            checks = table(
                ["Check", "Result", "Detail"],
                [
                    [e(c["name"]), chip("pass" if c["passed"] else "fail"), e(c["detail"])]
                    for c in d.get("checks", [])
                ],
            )
            out += (
                f'<div class="card"><b>{ts(d["at"])} UTC</b> by {e(d.get("by"))} '
                f"{chip('pass' if d['passed'] else 'fail')} &nbsp; time to suspend "
                f"{e(d.get('time_to_suspend_ms'))} ms, time to recover "
                f"{e(d.get('time_to_recover_ms'))} ms (audit #{e(d['seq'])}){checks}</div>"
            )
    else:
        out += "<p><b>No kill-switch drill in this period.</b> Para 164 expects periodic tests.</p>"
    if ks["changes"]:
        out += "<h3>State changes</h3>" + table(
            ["When (UTC)", "By", "State", "Tool", "Reason", "Audit #"],
            [
                [ts(c["at"]), e(c["by"]), e(c["state"]), e(c["tool"]), e(c["reason"]), e(c["seq"])]
                for c in ks["changes"]
            ],
            num={5},
        )
    return out


def _incidents(p: dict[str, Any]) -> str:
    incs = p["incidents"]
    if not incs:
        return "<p>No incidents opened, resolved or open in the period.</p>"
    out = ""
    for i in incs:
        rca = i["rca"]
        updates = "".join(
            f"<li>{ts(u['at'])} {e(u['by'])}: {e(u['note'])}</li>" for u in i["updates"]
        )
        body = (
            f"<p>{e(i['description'])}</p>"
            f'<p class="note">Opened {ts(i["opened_at"])} UTC by {e(i["opened_by"])}'
            f" · source {e(i['source'])} · audit records "
            f"{e(', '.join(str(s) for s in i['audit_seqs']))}</p>"
        )
        if updates:
            body += f"<ul>{updates}</ul>"
        if rca:
            body += table(
                ["Root-cause analysis", ""],
                [
                    ["Root cause", e(rca["root_cause"])],
                    ["Impact", e(rca["impact"])],
                    ["Customers affected", e(rca["customers_affected"])],
                    ["Corrective actions", "<br>".join(e(a) for a in rca["corrective_actions"])],
                    ["Controls reviewed", e(", ".join(rca["controls_reviewed"]))],
                    ["Lessons", e(rca["lessons"])],
                    ["Resolved", f"{ts(i['resolved_at'])} UTC by {e(i['resolved_by'])}"],
                ],
            )
        else:
            body += "<p><b>No root-cause analysis yet.</b></p>"
        out += (
            f'<div class="card"><b>{e(i["id"])}</b> {chip(i["severity"], "partial")} '
            f"{chip(i['status'])} {e(i['title'])}{body}</div>"
        )
    return out


def _changes(p: dict[str, Any]) -> str:
    log = p["inventory"]["material_changes"]
    out = table(
        ["Date", "Version", "Change"],
        [[e(c["date"]), e(c["version"]), e(c["summary"])] for c in log],
    )
    if p["config_changes"]:
        out += "<h3>Policy versions first used in the period</h3>" + table(
            ["When (UTC)", "Audit #", "Detail"],
            [
                [ts(c["at"]), e(c["seq"]), f"<code>{e(json.dumps(c['data']))}</code>"]
                for c in p["config_changes"]
            ],
            num={1},
        )
    return out


def _activity(p: dict[str, Any]) -> str:
    a = p["activity"]

    def counts(d: dict[str, int]) -> str:
        return table(["", "Count"], [[e(k), e(v)] for k, v in d.items()], num={1})

    return (
        "<h3>Events by type</h3>"
        + counts(a["events_by_type"])
        + "<h3>Tool decisions by verdict</h3>"
        + counts(a["decisions_by_verdict"])
        + "<h3>Denials by rule</h3>"
        + (counts(a["deny_rules"]) if a["deny_rules"] else "<p>None.</p>")
    )


def _policy(p: dict[str, Any]) -> str:
    return (
        f"<p>Hash <code>{e(p['policy']['hash'])}</code></p><pre>{escape(p['policy']['text'])}</pre>"
    )


def _limits(p: dict[str, Any]) -> str:
    items = [
        "Paragraphs that need board-approved policy, contracts, audit reports or staff "
        "training records are listed as not evidenceable; this pack can't show them.",
        "Statuses in the coverage matrix are the project's own assessment.",
        "Locally, the kill-switch store is a file the operating-system user can edit; the "
        "independence claim holds in the AWS deployment, where the agent's IAM role is denied "
        "writes.",
        "Reviewer identity in the local CLI is self-declared; the deployed dashboard "
        "authenticates reviewers.",
        "All applicant data in the demo is synthetic.",
    ]
    return "<ul>" + "".join(f"<li>{e(x)}</li>" for x in items) + "</ul>"


RENDER = {
    "integrity": _integrity,
    "summary": _summary,
    "inventory": _inventory,
    "risk": _risk,
    "coverage": _coverage,
    "tests": _tests,
    "approvals": _approvals,
    "killswitch": _killswitch,
    "incidents": _incidents,
    "changes": _changes,
    "activity": _activity,
    "policy": _policy,
    "limits": _limits,
}


def render(pack: dict[str, Any]) -> str:
    m = pack["meta"]
    title = f"Evidence pack: {m['agent_name']} ({m['agent_id']} v{m['agent_version']})"
    nav = "".join(f'<li><a href="#{k}">{escape(t)}</a></li>' for k, t in SECTIONS)
    body = "".join(
        f'<section id="{k}"><h2>{escape(t)}</h2>{RENDER[k](pack)}</section>' for k, t in SECTIONS
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)}</title><style>{CSS}</style></head>
<body><main>
<h1>{escape(title)}</h1>
<p class="sub">RBI RAAI Guidance 2026 (RBI/2026-27/327) · period {e(m["period"]["from"])} to
{e(m["period"]["to"])} · generated {e(m["generated_at"])} (UTC) by {e(m["generator"])}</p>
<p><b>{e(m["disclaimer"])}</b></p>
<nav><b>Contents</b><ol>{nav}</ol></nav>
{body}
<footer>Content SHA-256 <code>{e(m["content_sha256"])}</code> (canonical JSON of the pack data,
excluding this hash) · policy hash <code>{e(m["policy_hash"])}</code></footer>
</main></body></html>
"""
