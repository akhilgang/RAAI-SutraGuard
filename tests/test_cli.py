from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from conftest import POLICY_PATH

from sutraguard.cli import main

P = str(POLICY_PATH)
CLI_CTX = (
    '{"applicant_flagged": false, "applicant_id": "CUST-1", "application_id": "APP-0001", '
    '"requested_amount_inr": 2500000}'
)
APPROVE = json.dumps(
    {"application_id": "APP-0001", "amount_inr": 800000, "tenure_months": 36, "rate_pct": 14.5}
)


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out + out.err


def test_policy_check(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(capsys, "policy", "check", P)
    assert code == 0
    assert "OK: loansathi" in out
    assert "policy hash:" in out


def test_policy_check_invalid(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("agent: {}\n", encoding="utf-8")
    assert run(capsys, "policy", "check", str(bad))[0] == 1
    assert run(capsys, "inventory", str(bad))[0] == 1
    assert run(capsys, "evaluate", str(bad), "--tool", "x")[0] == 1


def test_inventory(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, out = run(capsys, "inventory", P)
    assert code == 0
    assert "AI inventory card" in out
    out_file = tmp_path / "card.json"
    assert run(capsys, "inventory", P, "--format", "json", "--out", str(out_file))[0] == 0
    assert json.loads(out_file.read_text(encoding="utf-8"))["agent_id"] == "loansathi"


def test_evaluate_without_db(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(
        capsys,
        "evaluate",
        P,
        "--tool",
        "approve_loan",
        "--args",
        APPROVE,
        "--context",
        CLI_CTX,
        "--completed",
        "verify_kyc,fetch_bureau_score,compute_foir,check_policy_rules",
    )
    assert code == 0
    payload = json.loads(out)
    assert payload["verdict"] == "needs_approval"
    assert payload["approver_role"] == "senior_credit_officer"
    assert payload["audit_seq"] is None


def test_evaluate_bad_json(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit, match="not valid JSON"):
        main(["evaluate", P, "--tool", "x", "--args", "{"])
    with pytest.raises(SystemExit, match="JSON object"):
        main(["evaluate", P, "--tool", "x", "--args", "[1]"])


def test_full_flow_and_tamper_detection(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    db = str(tmp_path / "audit.db")
    anchor = str(tmp_path / "anchor.json")
    for tool, args in [
        ("check_policy_rules", '{"application_id": "APP-0001"}'),
        ("approve_loan", APPROVE),
        ("disburse_funds", '{"application_id": "APP-0001", "amount_inr": 10000}'),
    ]:
        code, out = run(
            capsys,
            "evaluate",
            P,
            "--tool",
            tool,
            "--args",
            args,
            "--context",
            CLI_CTX,
            "--completed",
            "verify_kyc,fetch_bureau_score,compute_foir,check_policy_rules",
            "--db",
            db,
            "--run-id",
            "run-cli",
        )
        assert code == 0
        assert json.loads(out)["audit_seq"] is not None

    code, out = run(capsys, "log", "--db", db, "--run-id", "run-cli")
    assert code == 0
    assert "disburse_funds" in out
    assert "senior_credit_officer" in out

    assert run(capsys, "anchor", "--db", db, "--out", anchor)[0] == 0
    code, out = run(capsys, "verify", "--db", db, "--anchor", anchor)
    assert code == 0
    assert "VERIFIED: 4 records" in out

    conn = sqlite3.connect(db)
    conn.execute("DROP TRIGGER audit_log_no_update")
    body = json.loads(conn.execute("SELECT body FROM audit_log WHERE seq=2").fetchone()[0])
    body["decision"] = "allow"
    conn.execute("UPDATE audit_log SET body=? WHERE seq=2", (json.dumps(body),))
    conn.commit()
    conn.close()

    code, out = run(capsys, "verify", "--db", db)
    assert code == 2
    assert "TAMPERING DETECTED" in out
    assert "hash_mismatch" in out
    assert "no --anchor" in out

    code, out = run(capsys, "verify", "--db", db, "--json")
    assert code == 2
    assert json.loads(out)["errors"][0]["kind"] == "hash_mismatch"

    assert run(capsys, "anchor", "--db", db, "--out", anchor)[0] == 2


def test_missing_db_and_empty_anchor(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="not found"):
        main(["verify", "--db", str(tmp_path / "nope.db")])
    from sutraguard.audit.store import SQLiteAuditStore

    db = tmp_path / "empty.db"
    SQLiteAuditStore(db).close()
    assert run(capsys, "anchor", "--db", str(db), "--out", str(tmp_path / "a.json"))[0] == 1
    code, out = run(capsys, "verify", "--db", str(db))
    assert code == 0
    assert "empty" in out


def test_killswitch_and_approvals_commands(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    control = str(tmp_path / "control.db")
    audit = str(tmp_path / "audit.db")
    code, out = run(capsys, "killswitch", "status", "--agent", "loansathi", "--control-db", control)
    assert "not provisioned" in out
    assert (
        run(capsys, "killswitch", "suspend", "--agent", "loansathi", "--control-db", control)[0]
        == 1
    )  # --by required
    code, out = run(
        capsys,
        "killswitch",
        "suspend",
        "--agent",
        "loansathi",
        "--control-db",
        control,
        "--by",
        "risk.head",
        "--reason",
        "drill",
        "--db",
        audit,
    )
    assert code == 0
    assert "SUSPENDED" in out
    code, out = run(capsys, "killswitch", "status", "--agent", "loansathi", "--control-db", control)
    assert "SUSPENDED (set by risk.head: drill)" in out
    run(
        capsys,
        "killswitch",
        "resume",
        "--agent",
        "loansathi",
        "--control-db",
        control,
        "--by",
        "risk.head",
    )
    assert (
        "active"
        in run(capsys, "killswitch", "status", "--agent", "loansathi", "--control-db", control)[1]
    )
    assert "VERIFIED: 1 records" in run(capsys, "verify", "--db", audit)[1]

    from demo_agent.runner import LoanSathi, run_application, set_kill_switch
    from demo_agent.scripted import ScriptedUnderwriter

    ls = LoanSathi.open(tmp_path / "home")
    set_kill_switch(ls, suspended=False, by="admin", reason="provisioned")
    run_application(ls, "APP-0001", ScriptedUnderwriter())
    code, out = run(capsys, "approvals", "--state-db", str(tmp_path / "home" / "state.db"))
    assert code == 0
    assert out.count("pending") == 2
    assert (
        run(
            capsys,
            "approvals",
            "--state-db",
            str(tmp_path / "home" / "state.db"),
            "--status",
            "executed",
        )[1]
        == ""
    )
