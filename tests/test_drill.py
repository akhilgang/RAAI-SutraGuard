from __future__ import annotations

from pathlib import Path

import pytest

from demo_agent.__main__ import main as demo_main
from demo_agent.drill import run_drill
from demo_agent.llm import AllProvidersFailed, RouterResult
from demo_agent.runner import LoanSathi, run_application, set_kill_switch, set_tool_suspension
from demo_agent.scripted import ScriptedUnderwriter
from sutraguard.approvals import ApprovalStatus
from sutraguard.audit.chain import verify
from sutraguard.killswitch import SQLiteKillSwitch


@pytest.fixture
def ls(tmp_path: Path) -> LoanSathi:
    s = LoanSathi.open(tmp_path / "home", pii_key=b"k")
    set_kill_switch(s, suspended=False, by="admin", reason="provisioned")
    return s


def test_drill_passes_and_is_recorded(ls: LoanSathi) -> None:
    res = run_drill(ls, by="risk.head")
    assert res.passed, res.as_dict()
    assert len(res.checks) >= 5
    assert res.time_to_suspend_ms is not None
    assert res.time_to_recover_ms is not None
    state = SQLiteKillSwitch(ls.home / "control.db").state("loansathi")
    assert not state.suspended
    assert state.suspended_tools == frozenset()
    assert not [
        r for r in ls.approvals.store.list(ApprovalStatus.PENDING) if "drill" in (r.run_id or "")
    ]
    rec = ls.guard.audit.records()[-1]
    assert rec.decision == "drill_passed"
    assert 164 in rec.raai_paras
    assert verify(ls.guard.audit.store).ok


def test_drill_refuses_when_already_suspended(ls: LoanSathi) -> None:
    set_kill_switch(ls, suspended=True, by="risk.head", reason="real incident")
    res = run_drill(ls, by="risk.head")
    assert not res.passed
    assert SQLiteKillSwitch(ls.home / "control.db").state("loansathi").suspended  # untouched


def test_tool_suspension_denies_only_that_tool(ls: LoanSathi) -> None:
    set_tool_suspension(
        ls, "send_customer_message", suspended=True, by="risk.head", reason="bad wording"
    )
    out = run_application(ls, "APP-0001", ScriptedUnderwriter())
    by_tool = {o.tool: o for o in out.outcomes}
    assert "kill_switch.tool_suspended" in by_tool["send_customer_message"].rule_ids
    assert by_tool["verify_kyc"].verdict == "allow"
    assert out.approvals  # approve_loan still queued for a human
    set_tool_suspension(
        ls, "send_customer_message", suspended=False, by="risk.head", reason="fixed"
    )
    assert (
        SQLiteKillSwitch(ls.home / "control.db").state("loansathi").suspended_tools == frozenset()
    )


class _Outage:
    def invoke(self, messages: object, tools: object) -> RouterResult:
        raise AllProvidersFailed(["groq: 429", "gemini: down"])


def test_outage_opens_one_incident(ls: LoanSathi) -> None:
    run_application(ls, "APP-0001", _Outage())  # type: ignore[arg-type]
    run_application(ls, "APP-0002", _Outage())  # type: ignore[arg-type]
    incs = ls.incidents.list()
    assert [i.source for i in incs] == ["llm_outage"]
    assert len(incs[0].related_runs) == 2


def test_unreadable_kill_switch_opens_incident(ls: LoanSathi) -> None:
    (ls.home / "control.db").unlink()
    run_application(ls, "APP-0001", ScriptedUnderwriter())
    assert [i.source for i in ls.incidents.list()] == ["kill_switch_unreadable"]


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = str(tmp_path / "h")
    assert demo_main(["--home", home, "setup"]) == 0
    assert (
        demo_main(["--home", home, "kill", "--by", "r", "--reason", "x", "--tool", "approve_loan"])
        == 0
    )
    assert demo_main(["--home", home, "status"]) == 0
    assert "approve_loan" in capsys.readouterr().out
    assert (
        demo_main(
            ["--home", home, "resume", "--by", "r", "--reason", "x", "--tool", "approve_loan"]
        )
        == 0
    )
    assert demo_main(["--home", home, "drill", "--by", "risk.head"]) == 0
    assert "PASSED" in capsys.readouterr().out.upper()
