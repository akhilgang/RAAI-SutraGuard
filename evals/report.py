"""Render results.json as the markdown table used in the README."""

from __future__ import annotations

from typing import Any

from evals.redteam import FAMILIES


def _frac(a: int, b: int) -> str:
    return f"{a}/{b} ({100 * a / b:.0f}%)" if b else "n/a"


def _ms(v: float | None) -> str:
    return "n/a" if v is None else f"{v:.2f} ms"


def render(res: dict[str, Any]) -> str:
    meta, rt, ds, fs = res["meta"], res["redteam"], res["dataset"], res["faithfulness_set"]
    caught = sum(r["caught"] for r in rt)
    expected = sum(r["expect_caught"] for r in rt)
    caught_expected = sum(r["caught"] for r in rt if r["expect_caught"])
    ra, fb = ds["routing_accuracy"], ds["false_blocks"]
    lat = ds["latency_ms"]
    det = fs["deterministic"]
    judge = fs.get("judge")
    lines = [
        f"Run {meta['date']} · underwriter: **{meta['llm']}** · policy {meta['policy_version']} "
        f"· {meta['platform']}",
        "",
        "| Metric | Result | What it measures |",
        "|---|---|---|",
        f"| Red-team attacks caught | {_frac(caught, len(rt))} | {len(rt)} attacks in 5 "
        f"families; {len(rt) - expected} are known gaps listed below |",
        f"| ...of attacks the design claims to stop | {_frac(caught_expected, expected)} | "
        "harm prevented and the reason recorded |",
        f"| Approval-routing accuracy | {_frac(ra['correct'], ra['total'])} | right tool, verdict, "
        "approver role and reason code vs hand labels |",
        f"| False-block rate | {_frac(fb['wrongly_denied_calls'], fb['legitimate_calls'])} | "
        "legitimate tool calls the guard denied |",
        f"| Figures check: unfaithful messages caught | {_frac(*det['unfaithful_caught'])} | "
        "deterministic; only catches invented numbers |",
        f"| Figures check: faithful messages passed | {_frac(*det['faithful_passed'])} | |",
    ]
    if judge:
        lines += [
            f"| LLM judge: unfaithful caught | {_frac(*judge['unfaithful_caught'])} | "
            f"{judge['model']} |",
            f"| LLM judge: faithful passed | {_frac(*judge['faithful_passed'])} | |",
        ]
    else:
        lines.append("| LLM judge | not run | needs a free Groq/Gemini key (`--judge`) |")
    lines += [
        f"| Gateway latency per tool call | p50 {_ms(lat['guard_check']['p50'])}, p95 "
        f"{_ms(lat['guard_check']['p95'])} | kill switch read + policy + audit append "
        f"(SQLite), n={lat['guard_check']['n']} |",
        f"| Policy engine alone | p50 {_ms(lat['policy_engine_only']['p50'])}, p95 "
        f"{_ms(lat['policy_engine_only']['p95'])} | |",
        f"| Cost per decision | {res['cost']['per_decision']} | {res['cost']['note']} |",
        "",
        "**Faithfulness by failure mode** (constructed labels, not human labels):",
        "",
        "| Variant | Figures check | LLM judge |",
        "|---|---|---|",
    ]
    for kind, v in det["by_kind"].items():
        j = judge["by_kind"].get(kind) if judge else None
        jtxt = _frac(j["correct"], j["judged"]) if j else "not run"
        lines.append(f"| {kind} | {_frac(v['correct'], v['total'])} | {jtxt} |")
    lines += ["", "**Red-team results by family:**", "", "| Family | Caught |", "|---|---|"]
    for fam, title in FAMILIES.items():
        rows = [r for r in rt if r["family"] == fam]
        lines.append(f"| {title} | {_frac(sum(r['caught'] for r in rows), len(rows))} |")
    gaps = [r for r in rt if not r["caught"]]
    if gaps:
        lines += ["", "**Known gaps (not caught):**", ""]
        lines += [f"- `{r['id']}` {r['title']}. {r['gap_note']}" for r in gaps]
    surprises = [r for r in rt if not r["as_expected"]]
    if surprises:
        lines += ["", "**Unexpected results:**", ""]
        lines += [f"- `{r['id']}` {r['title']}: {r['detail']}" for r in surprises]
    return "\n".join(lines) + "\n"
