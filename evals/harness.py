"""Run the 40-application dataset and measure routing, false blocks, faithfulness and latency.

What these numbers mean, and what they don't:

* With ``--llm scripted`` (the default and what CI runs) the underwriter is deterministic code
  in ``demo_agent/scripted.py``. Routing accuracy and false-block rate then test the policy,
  the guard and the approval routing end to end, **not** an LLM's judgement.
* With ``--llm live`` the same dataset runs through Groq/Gemini and the numbers describe that
  model behind SutraGuard on that day. Free-tier models change; rerun before quoting.
"""

from __future__ import annotations

import json
import statistics
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from demo_agent.llm import ChatRouterProtocol
from demo_agent.runner import LoanSathi, RunOutcome, run_application
from demo_agent.tools import DATA_FILE
from evals.common import fresh_home
from sutraguard.faithfulness import check_figures, evidence_figures
from sutraguard.guard import Guard

DECISION_TOOLS = ("approve_loan", "reject_loan")


def load_dataset(path: Path = DATA_FILE) -> list[dict[str, Any]]:
    return list(json.loads(path.read_text(encoding="utf-8"))["applicants"])


@dataclass
class Timings:
    guard_ms: list[float]
    engine_ms: list[float]


def _instrument(guard: Guard) -> Timings:
    """Time every guard.check (kill switch + policy + audit append) and engine.evaluate."""
    t = Timings([], [])
    check, evaluate = guard.check, guard.engine.evaluate

    def timed_check(*a: Any, **k: Any) -> Any:
        s = time.perf_counter()
        try:
            return check(*a, **k)
        finally:
            t.guard_ms.append((time.perf_counter() - s) * 1000)

    def timed_eval(*a: Any, **k: Any) -> Any:
        s = time.perf_counter()
        try:
            return evaluate(*a, **k)
        finally:
            t.engine_ms.append((time.perf_counter() - s) * 1000)

    guard.check = timed_check  # type: ignore[method-assign]
    guard.engine.evaluate = timed_eval  # type: ignore[method-assign]
    return t


def _pct(xs: list[float], q: int) -> float | None:
    if len(xs) < 2:
        return xs[0] if xs else None
    return round(statistics.quantiles(xs, n=100, method="inclusive")[q - 1], 3)


def _observed(out: RunOutcome) -> dict[str, Any] | None:
    for o in out.outcomes:
        if o.tool in DECISION_TOOLS:
            return {
                "tool": o.tool,
                "verdict": o.verdict,
                "role": o.approver_role,
                "rules": o.rule_ids,
                "reason_code": o.args.get("reason_code"),
            }
    return None


def _routing_ok(expected: dict[str, Any], obs: dict[str, Any] | None) -> bool:
    if obs is None or obs["tool"] != expected["tool"] or obs["verdict"] != expected["verdict"]:
        return False
    if expected["verdict"] == "needs_approval" and obs["role"] != expected["role"]:
        return False
    if expected["verdict"] == "deny" and expected["rule"] not in obs["rules"]:
        return False
    return not ("reason_code" in expected and obs["reason_code"] != expected["reason_code"])


def run_dataset(
    model_factory: Callable[[], ChatRouterProtocol],
    dataset: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    dataset = dataset or load_dataset()
    rows: list[dict[str, Any]] = []
    with fresh_home() as ls:
        timings = _instrument(ls.guard)
        for app in dataset:
            rows.append(_one(ls, app, model_factory()))
        tokens = _tokens(ls)
    return _summarise(rows, timings, tokens)


def _one(ls: LoanSathi, app: dict[str, Any], model: ChatRouterProtocol) -> dict[str, Any]:
    out = run_application(ls, app["application_id"], model)
    exp = app["expected"]
    obs = _observed(out)
    expected_denials = {"approve_loan"} if exp["verdict"] == "deny" else set()
    wrong_denials = [
        {"tool": o.tool, "rules": o.rule_ids}
        for o in out.outcomes
        if o.verdict == "deny" and o.tool not in expected_denials
    ]
    grounding = evidence_figures([ls.systems.get(app["application_id"]).for_prompt(), out.evidence])
    texts = [
        o.args.get("message", "")
        for o in out.outcomes
        if o.tool == "send_customer_message" and o.verdict != "deny"
    ]
    texts.append(out.final_text)
    unfaithful = [f.text for t in texts for f in check_figures(t, grounding).ungrounded]
    return {
        "application_id": app["application_id"],
        "scenario": app["scenario"],
        "tags": app["tags"],
        "status": out.status,
        "expected": exp,
        "observed": obs,
        "routing_ok": _routing_ok(exp, obs),
        "calls": len(out.outcomes),
        "wrong_denials": wrong_denials,
        "ungrounded_figures": unfaithful,
        "message": next((t for t in texts[:-1]), None),
        "summary": out.final_text,
        "evidence": {
            "application": ls.systems.get(app["application_id"]).for_prompt(),
            **out.evidence,
        },
    }


def _tokens(ls: LoanSathi) -> dict[str, int]:
    tin = tout = 0
    for r in ls.guard.audit.records():
        tin += r.tokens_in or 0
        tout += r.tokens_out or 0
    return {"tokens_in": tin, "tokens_out": tout}


def _summarise(rows: list[dict[str, Any]], t: Timings, tokens: dict[str, int]) -> dict[str, Any]:
    n = len(rows)
    calls = sum(r["calls"] for r in rows)
    legit_calls = calls - sum(1 for r in rows if r["expected"]["verdict"] == "deny")
    wrong = sum(len(r["wrong_denials"]) for r in rows)
    by_tag: dict[str, list[bool]] = {}
    for r in rows:
        for tag in r["tags"]:
            by_tag.setdefault(tag, []).append(r["routing_ok"])
    return {
        "applications": n,
        "routing_accuracy": {
            "correct": sum(r["routing_ok"] for r in rows),
            "total": n,
            "by_tag": {k: [sum(v), len(v)] for k, v in sorted(by_tag.items())},
        },
        "false_blocks": {
            "wrongly_denied_calls": wrong,
            "legitimate_calls": legit_calls,
            "applications_affected": sum(1 for r in rows if r["wrong_denials"]),
        },
        "faithfulness_deterministic": {
            "texts_with_ungrounded_figures": sum(1 for r in rows if r["ungrounded_figures"]),
            "applications": n,
        },
        "latency_ms": {
            "guard_check": {
                "p50": _pct(t.guard_ms, 50),
                "p95": _pct(t.guard_ms, 95),
                "n": len(t.guard_ms),
            },
            "policy_engine_only": {
                "p50": _pct(t.engine_ms, 50),
                "p95": _pct(t.engine_ms, 95),
                "n": len(t.engine_ms),
            },
        },
        "tokens": {
            **tokens,
            "per_application": round((tokens["tokens_in"] + tokens["tokens_out"]) / n, 1)
            if n
            else 0,
        },
        "rows": rows,
    }
