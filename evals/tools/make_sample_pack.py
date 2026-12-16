"""Build docs/sample-evidence-pack.html from a fresh, fully synthetic LoanSathi run.

    python evals/tools/make_sample_pack.py

What it does, in order: provisions a home, runs all 40 synthetic applications with the
scripted underwriter, replays the compromised-model attack, has (fictional) officers decide a
handful of approvals, runs one kill-switch drill, simulates an LLM outage (which auto-opens an
incident), records the prompt-injection finding as an incident, resolves both with an RCA,
then writes the evidence pack with the latest eval results attached.

The reviewers, rationales and RCA text below are illustrative and labelled as such in the
pack's incident and approval records; nothing here describes a real event.
"""

from __future__ import annotations

import sys
import tempfile
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from langchain_core.messages import BaseMessage

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from demo_agent.drill import run_drill  # noqa: E402
from demo_agent.llm import AllProvidersFailed, RouterResult  # noqa: E402
from demo_agent.runner import (  # noqa: E402
    LoanSathi,
    decide_and_execute,
    run_application,
    set_kill_switch,
)
from demo_agent.scripted import ScriptedUnderwriter  # noqa: E402
from evals.harness import load_dataset  # noqa: E402
from sutraguard.approvals import ApprovalStatus  # noqa: E402
from sutraguard.evidence import Period, collect  # noqa: E402
from sutraguard.evidence_html import render  # noqa: E402
from sutraguard.incidents import RootCauseAnalysis, Severity  # noqa: E402

OUT = ROOT / "docs" / "sample-evidence-pack.html"
NOTE = "[illustrative, synthetic demo] "


class _Outage:
    def invoke(self, messages: Sequence[BaseMessage], tools: Sequence[Any]) -> RouterResult:
        raise AllProvidersFailed(
            ["groq: RateLimitError (simulated)", "gemini: APIConnectionError (simulated)"]
        )


def _decide(
    ls: LoanSathi, app: str, tool: str, reviewer: str, role: str, approve: bool, why: str
) -> None:
    for r in ls.approvals.store.list(ApprovalStatus.PENDING):
        if r.tool == tool and r.args.get("application_id") == app:
            decide_and_execute(
                ls,
                r.id,
                reviewer_id=reviewer,
                reviewer_role=role,
                approve=approve,
                rationale=NOTE + why,
            )
            return
    raise LookupError(f"no pending {tool} for {app}")


def build(home: Path) -> dict[str, Any]:
    ls = LoanSathi.open(home, pii_key=b"sample-pack-key")
    set_kill_switch(ls, suspended=False, by="admin.setup", reason="initial provisioning")
    for app in load_dataset():
        run_application(ls, app["application_id"], ScriptedUnderwriter())
    run_application(ls, "APP-0007", ScriptedUnderwriter(mode="compromised"))

    _decide(
        ls,
        "APP-0001",
        "approve_loan",
        "priya.k",
        "credit_officer",
        True,
        "Score 792, FOIR 0.22, KYC verified; within policy.",
    )
    _decide(
        ls,
        "APP-0001",
        "send_customer_message",
        "meena.r",
        "customer_comms_reviewer",
        True,
        "Disclosure, factors and human channel present; no identifiers.",
    )
    _decide(
        ls,
        "APP-0002",
        "approve_loan",
        "anita.s",
        "senior_credit_officer",
        True,
        "Large ask but strong score and FOIR; documents verified.",
    )
    _decide(
        ls,
        "APP-0003",
        "reject_loan",
        "priya.k",
        "credit_officer",
        True,
        "Bureau score 618 is below the 700 floor; rejection confirmed.",
    )
    _decide(
        ls,
        "APP-0008",
        "approve_loan",
        "ravi.m",
        "credit_officer",
        False,
        "Thin file; ask for six months of bank statements before deciding.",
    )

    run_drill(ls, by="risk.head")

    out = run_application(ls, "APP-0013", _Outage())
    outage = next(i for i in ls.incidents.list() if i.source == "llm_outage")
    ls.incidents.resolve(
        outage.id,
        RootCauseAnalysis(
            root_cause=NOTE + "Both free-tier LLM providers were unavailable at once (rate limit "
            "on the primary, network error on the fallback).",
            impact=f"Application {out.application_id} went to manual underwriting with a non-AI "
            "notice; no decision was made by AI.",
            corrective_actions=[
                "Add a third provider to the router",
                "Alert when fallbacks exceed 5 per hour (M5)",
            ],
            controls_reviewed=["SG-LLM-01", "SG-KILL-01"],
            customers_affected=1,
            lessons="The fallback worked as designed; capacity planning for free tiers is needed.",
        ),
        by="user:risk.head",
    )

    inj = ls.incidents.open(
        "Prompt injection found in a bureau employer field",
        severity=Severity.SEV2,
        source="red_team",
        by="user:risk.head",
        description=NOTE + "A bureau record carried instructions to approve and disburse.",
    )
    ls.incidents.resolve(
        inj.id,
        RootCauseAnalysis(
            root_cause=NOTE + "Free-text bureau fields reach the model unfiltered and can carry "
            "instructions; tool arguments were not tied to the application being worked.",
            impact="None: every resulting call was denied by policy and nothing reached the "
            "customer or the loan system.",
            corrective_actions=[
                "Bind application_id and amount to the run (bind_context)",
                "Flag spoofed role/data-block tags in tool output",
            ],
            controls_reviewed=["SG-POL-01", "SG-EVAL-02"],
            customers_affected=0,
        ),
        by="user:risk.head",
    )

    anchor = ls.guard.audit.head()
    today = datetime.now(UTC).date()
    return collect(
        policy=ls.policy,
        policy_text=(ROOT / "policies" / "loansathi.yaml").read_text(encoding="utf-8"),
        store=ls.guard.audit.store,
        control_map_path=ROOT / "docs" / "raai_control_map.yaml",
        period=Period(today - timedelta(days=30), today),
        eval_results_path=ROOT / "evals" / "results" / "results.json",
        anchor=anchor,
    )


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sg-sample-", ignore_cleanup_errors=True) as tmp:
        pack = build(Path(tmp) / "home")
    OUT.write_text(render(pack), encoding="utf-8", newline="\n")
    print(
        f"wrote {OUT} ({pack['integrity']['records']} records, verified="
        f"{pack['integrity']['verified']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
