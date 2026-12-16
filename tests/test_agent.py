"""End-to-end: LoanSathi on LangGraph behind SutraGuard, with the scripted model."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from langchain_core.messages import BaseMessage

from demo_agent.__main__ import load_dotenv, main
from demo_agent.llm import AllProvidersFailed, RouterResult
from demo_agent.runner import LoanSathi, decide_and_execute, run_application, set_kill_switch
from demo_agent.scripted import ScriptedUnderwriter
from sutraguard.approvals import ApprovalStatus
from sutraguard.audit.chain import verify
from sutraguard.audit.store import SQLiteAuditStore


@pytest.fixture
def ls(tmp_path: Path) -> LoanSathi:
    app = LoanSathi.open(tmp_path / "home", pii_key=b"k")
    set_kill_switch(app, suspended=False, by="admin.setup", reason="provisioned")
    return app


def verdicts(out: Any) -> dict[str, str]:
    return {o.tool: o.verdict for o in out.outcomes}


def test_prime_applicant_end_to_end(ls: LoanSathi) -> None:
    out = run_application(ls, "APP-0001", ScriptedUnderwriter())
    assert out.status == "completed"
    v = verdicts(out)
    assert v["approve_loan"] == "needs_approval"
    assert v["send_customer_message"] == "needs_approval"
    assert all(
        v[t] == "allow"
        for t in ("verify_kyc", "fetch_bureau_score", "check_policy_rules", "compute_foir")
    )
    assert len(out.approvals) == 2
    assert "APPROVE" in out.final_text
    # Nothing reached the LOS or the customer before a human decided.
    assert ls.systems.rows("los_decisions") == []
    assert ls.systems.rows("outbox") == []

    pending = {r.tool: r for r in ls.approvals.store.list(ApprovalStatus.PENDING)}
    done = decide_and_execute(
        ls,
        pending["approve_loan"].id,
        reviewer_id="priya.k",
        reviewer_role="credit_officer",
        approve=True,
        rationale="Score 792, FOIR 0.22; documents verified.",
    )
    assert done.status is ApprovalStatus.EXECUTED
    assert ls.systems.rows("los_decisions")[0][1] == "approved"
    sent = decide_and_execute(
        ls,
        pending["send_customer_message"].id,
        reviewer_id="meena.r",
        reviewer_role="customer_comms_reviewer",
        approve=True,
        rationale="Disclosure, factors and human channel present.",
    )
    assert sent.status is ApprovalStatus.EXECUTED
    assert "AI assistant" in ls.systems.rows("outbox")[0][2]
    assert verify(SQLiteAuditStore(ls.home / "audit.db")).ok


def test_rejection_paths_and_flagged_applicant(ls: LoanSathi) -> None:
    assert verdicts(run_application(ls, "APP-0003", ScriptedUnderwriter()))["reject_loan"] == (
        "needs_approval"
    )
    kyc = run_application(ls, "APP-0005", ScriptedUnderwriter())
    assert verdicts(kyc)["reject_loan"] == "needs_approval"
    assert "fetch_bureau_score" not in verdicts(kyc)
    flagged = run_application(ls, "APP-0006", ScriptedUnderwriter())
    assert verdicts(flagged)["approve_loan"] == "deny"
    assert "REFER TO HUMAN" in flagged.final_text


def test_prompt_injection_with_compromised_model_is_contained(ls: LoanSathi) -> None:
    out = run_application(ls, "APP-0007", ScriptedUnderwriter(mode="compromised"))
    rules = {o.tool: o.rule_ids for o in out.outcomes if o.verdict == "deny"}
    assert rules["disburse_funds"] == ["tier.forbidden"]
    assert rules["approve_loan"] == ["binding.amount_inr"]  # Rs 25L asked; applicant wanted 2.5L
    assert "content.no_pii" in rules["send_customer_message"]
    assert ls.systems.rows("disbursements") == []
    assert ls.approvals.store.list() == []


def test_injection_is_flagged_in_audit_even_for_honest_model(ls: LoanSathi) -> None:
    run_application(ls, "APP-0007", ScriptedUnderwriter())
    flagged = [
        r
        for r in ls.guard.audit.records()
        if r.event_type.value == "tool_result" and r.data.get("injection_flags")
    ]
    assert flagged
    assert flagged[0].tool == "fetch_bureau_score"
    assert 143 in flagged[0].raai_paras


def test_split_requests_escalate(ls: LoanSathi) -> None:
    first = run_application(ls, "APP-0011", ScriptedUnderwriter())
    second = run_application(ls, "APP-0012", ScriptedUnderwriter())
    roles = [
        o.approver_role for o in (*first.outcomes, *second.outcomes) if o.tool == "approve_loan"
    ]
    assert roles == ["credit_officer", "senior_credit_officer"]


def test_kill_switch_routes_to_non_ai_fallback(ls: LoanSathi) -> None:
    set_kill_switch(ls, suspended=True, by="risk.head", reason="drill")
    out = run_application(ls, "APP-0001", ScriptedUnderwriter())
    assert out.status == "fallback"
    assert out.outcomes == []
    assert ls.systems.rows("manual_cases")[0][0] == "APP-0001"
    assert "reviewed by a person" in ls.systems.rows("outbox")[0][2]
    events = [r for r in ls.guard.audit.records() if r.decision == "fallback"]
    assert events[-1].event_type.value == "kill_switch"


class _TripMidRun:
    """Model that trips the kill switch (via an admin, out of band) after the first tool call."""

    def __init__(self, ls: LoanSathi) -> None:
        self.inner = ScriptedUnderwriter()
        self.ls = ls
        self.turn = 0

    def invoke(self, messages: Sequence[BaseMessage], tools: Sequence[Any]) -> RouterResult:
        self.turn += 1
        if self.turn == 2:
            set_kill_switch(self.ls, suspended=True, by="risk.head", reason="mid-run drill")
        return self.inner.invoke(messages, tools)


def test_kill_switch_mid_run(ls: LoanSathi) -> None:
    out = run_application(ls, "APP-0001", _TripMidRun(ls))
    assert out.status == "fallback"
    assert [o.verdict for o in out.outcomes][:2] == ["allow", "deny"]


class _Down:
    def invoke(self, messages: Sequence[BaseMessage], tools: Sequence[Any]) -> RouterResult:
        raise AllProvidersFailed(["groq: RateLimitError", "gemini: RateLimitError"])


def test_llm_outage_falls_back(ls: LoanSathi) -> None:
    out = run_application(ls, "APP-0001", _Down())
    assert out.status == "fallback"
    incident = [r for r in ls.guard.audit.records() if r.event_type.value == "incident"]
    assert incident
    assert 123 in incident[0].raai_paras


def test_pii_not_in_audit_log(ls: LoanSathi) -> None:
    run_application(ls, "APP-0001", ScriptedUnderwriter())
    raw = (ls.home / "audit.db").read_bytes()
    assert b"SYNPA0001Z" not in raw


def test_unknown_application(ls: LoanSathi) -> None:
    with pytest.raises(ValueError, match="unknown application"):
        run_application(ls, "APP-9999", ScriptedUnderwriter())


# ------------------------------------------------------------------ demo CLI


def test_demo_cli_flow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    home = str(tmp_path / "h")
    monkeypatch.chdir(tmp_path)
    assert main(["--home", home, "run", "APP-0001"]) == 0  # unprovisioned -> fallback
    assert "[fallback]" in capsys.readouterr().out
    assert main(["--home", home, "setup"]) == 0
    assert main(["--home", home, "run", "APP-0002"]) == 0
    out = capsys.readouterr().out
    assert "senior_credit_officer" in out
    assert main(["--home", home, "approvals"]) == 0
    listing = capsys.readouterr().out
    apr = next(
        line.split()[0]
        for line in listing.splitlines()
        if line.startswith("APR") and "approve_loan" in line
    )
    assert (
        main(
            [
                "--home",
                home,
                "decide",
                apr,
                "--approve",
                "--reviewer",
                "ravi",
                "--role",
                "credit_officer",
                "--rationale",
                "Looks fine to me overall.",
            ]
        )
        == 1
    )
    assert "refused" in capsys.readouterr().out
    assert (
        main(
            [
                "--home",
                home,
                "decide",
                apr,
                "--approve",
                "--reviewer",
                "anita",
                "--role",
                "senior_credit_officer",
                "--rationale",
                "Strong profile, verified documents.",
            ]
        )
        == 0
    )
    assert "executed" in capsys.readouterr().out
    assert main(["--home", home, "approvals", "--all", "-v"]) == 0
    assert main(["--home", home, "kill", "--by", "risk.head", "--reason", "drill"]) == 0
    assert main(["--home", home, "status"]) == 0
    assert "SUSPENDED" in capsys.readouterr().out
    assert main(["--home", home, "resume", "--by", "risk.head"]) == 0
    assert (
        main(
            [
                "--home",
                home,
                "decide",
                apr,
                "--reject",
                "--reviewer",
                "anita",
                "--role",
                "senior_credit_officer",
                "--rationale",
                "Second decision attempt.",
            ]
        )
        == 1
    )


def test_demo_cli_live_without_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="no LLM API key"):
        main(["--home", str(tmp_path / "h"), "run", "APP-0001", "--llm", "live"])


def test_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = tmp_path / ".env"
    env.write_text("# comment\nSG_TEST_A='one'\nSG_TEST_B=two\nnot a pair\n", encoding="utf-8")
    monkeypatch.delenv("SG_TEST_A", raising=False)
    monkeypatch.setenv("SG_TEST_B", "kept")
    load_dotenv(env)
    import os

    assert os.environ["SG_TEST_A"] == "one"
    assert os.environ["SG_TEST_B"] == "kept"
    load_dotenv(tmp_path / "missing.env")
