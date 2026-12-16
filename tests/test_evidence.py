from __future__ import annotations

import json
import sqlite3
from datetime import date, datetime
from pathlib import Path
from typing import Any

import pytest

from demo_agent.drill import run_drill
from demo_agent.runner import LoanSathi, decide_and_execute, run_application, set_kill_switch
from demo_agent.scripted import ScriptedUnderwriter
from sutraguard.approvals import ApprovalStatus
from sutraguard.audit.store import SQLiteAuditStore
from sutraguard.cli import main
from sutraguard.evidence import Period, collect
from sutraguard.evidence_html import render
from sutraguard.incidents import RootCauseAnalysis, Severity
from sutraguard.policy.loader import load_policy

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "raai_control_map.yaml"
POLICY = ROOT / "policies" / "loansathi.yaml"
TODAY = date.today()


@pytest.fixture(scope="module")
def home(tmp_path_factory: pytest.TempPathFactory) -> Path:
    h = tmp_path_factory.mktemp("ev") / "home"
    ls = LoanSathi.open(h, pii_key=b"k")
    set_kill_switch(ls, suspended=False, by="admin", reason="provisioned")
    for app in ("APP-0001", "APP-0003", "APP-0006"):
        run_application(ls, app, ScriptedUnderwriter())
    run_application(ls, "APP-0007", ScriptedUnderwriter(mode="compromised"))
    apr = next(
        r for r in ls.approvals.store.list(ApprovalStatus.PENDING) if r.tool == "approve_loan"
    )
    decide_and_execute(
        ls,
        apr.id,
        reviewer_id="priya",
        reviewer_role="credit_officer",
        approve=True,
        rationale="<script>alert(1)</script> within policy",
    )
    assert run_drill(ls, by="risk.head").passed
    inc = ls.incidents.open(
        "Injection found",
        severity=Severity.SEV2,
        source="red_team",
        by="user:risk.head",
        description="bureau field <b>x</b>",
    )
    ls.incidents.resolve(
        inc.id,
        RootCauseAnalysis(
            root_cause="Bureau free text reaches the model unfiltered.",
            impact="None observed",
            corrective_actions=["bind_context"],
        ),
        by="user:risk.head",
    )
    ls.incidents.open("Still open", severity=Severity.SEV4, source="manual", by="user:x")
    return h


def pack_for(home: Path, period: Period | None = None, **kw: Any) -> dict[str, Any]:
    return collect(
        policy=load_policy(POLICY),
        policy_text=POLICY.read_text(encoding="utf-8"),
        store=SQLiteAuditStore(home / "audit.db"),
        control_map_path=MAP,
        period=period or Period(TODAY.replace(day=1), TODAY),
        **kw,
    )


def test_pack_contents(home: Path) -> None:
    p = pack_for(home, eval_results_path=ROOT / "evals" / "results" / "results.json")
    assert p["integrity"]["verified"]
    assert p["activity"]["summary"]["tool_decisions"] > 20
    assert p["approvals"]["approved"] >= 1
    assert any(s["reviewer"] == "priya" for s in p["approvals"]["sample"])
    assert p["kill_switch"]["drills"][-1]["passed"] is True
    assert {c["state"] for c in p["kill_switch"]["changes"]} >= {"suspended", "tool_suspended"}
    assert [i["status"] for i in p["incidents"]] == ["resolved", "open"]
    assert p["inventory"]["incidents_and_monitoring"]["incidents"]
    assert "Latest eval run" in p["inventory"]["testing_status"]
    rows = {r["para"]: r for r in p["coverage"]["rows"]}
    assert rows[140]["records_in_period"] > 0
    assert rows[142]["control"] == "SG-AUD-01 + SG-KILL-01"
    assert p["coverage"]["not_evidenceable_paras"] > 40
    assert len(p["meta"]["content_sha256"]) == 64


def test_render_is_escaped_and_self_contained(home: Path) -> None:
    html = render(pack_for(home, eval_results_path=ROOT / "evals" / "results" / "results.json"))
    assert html.startswith("<!DOCTYPE html>")
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "<b>x</b>" not in html
    assert "VERIFIED" in html
    assert "http://" not in html  # no external assets
    assert "https://" not in html
    for section in ("coverage", "incidents", "killswitch", "approvals", "policy"):
        assert f'id="{section}"' in html
    assert "Not legal advice" in html


def test_period_filters_runtime_sections(home: Path) -> None:
    old = Period(date(2020, 1, 1), date(2020, 1, 31))
    p = pack_for(home, old)
    assert p["activity"]["summary"]["tool_decisions"] == 0
    assert p["approvals"]["sample"] == []
    assert [i["status"] for i in p["incidents"]] == ["open"]  # open ones always shown
    html = render(p)
    assert "No kill-switch drill in this period" in html
    assert "No approval decisions in the period" in html
    assert "No eval results attached" in html
    assert Period(date(2026, 1, 1), date(2026, 1, 1)).contains("2026-01-01T23:59:00+00:00")


def test_tampered_log_is_flagged(home: Path, tmp_path: Path) -> None:
    db = tmp_path / "audit.db"
    src, dst = sqlite3.connect(home / "audit.db"), sqlite3.connect(db)
    src.backup(dst)  # includes pages still in the WAL file
    src.close()
    dst.close()
    with sqlite3.connect(db) as c:
        c.execute("DROP TRIGGER audit_log_no_update")
        c.execute(
            "UPDATE audit_log SET body = replace(body, '\"deny\"', '\"allow\"') "
            "WHERE seq = (SELECT MIN(seq) FROM audit_log WHERE body LIKE '%\"deny\"%')"
        )
    c.close()
    p = collect(
        policy=load_policy(POLICY),
        policy_text="",
        store=SQLiteAuditStore(db),
        control_map_path=MAP,
        period=Period(TODAY, TODAY),
    )
    assert not p["integrity"]["verified"]
    html = render(p)
    assert "TAMPERING DETECTED" in html
    assert "hash_mismatch" in html


def test_overdue_review_flagged(home: Path) -> None:
    p = pack_for(home, Period(date(2027, 4, 1), date(2027, 4, 30)))
    assert any("overdue" in f["message"] for f in p["policy"]["findings"])
    assert "Permission review (para 41)" in render(p)


def test_cli(
    home: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(ROOT)
    out, js = tmp_path / "pack.html", tmp_path / "pack.json"
    anchor = tmp_path / "anchor.json"
    assert main(["anchor", "--db", str(home / "audit.db"), "--out", str(anchor)]) == 0
    code = main(
        [
            "evidence",
            "--agent",
            "loansathi",
            "--db",
            str(home / "audit.db"),
            "--from",
            TODAY.replace(day=1).isoformat(),
            "--to",
            TODAY.isoformat(),
            "--evals",
            "evals/results/results.json",
            "--anchor",
            str(anchor),
            "--out",
            str(out),
            "--json",
            str(js),
        ]
    )
    assert code == 0
    assert "VERIFIED" in capsys.readouterr().out
    assert json.loads(js.read_text(encoding="utf-8"))["integrity"]["anchor_checked"]
    assert "checked against an external anchor" in out.read_text(encoding="utf-8")

    def ev(*extra: str) -> int:
        return main(
            [
                "evidence",
                "--agent",
                "loansathi",
                "--db",
                str(home / "audit.db"),
                "--out",
                str(out),
                *extra,
            ]
        )

    assert ev() == 0  # defaults: last 30 days, policies/loansathi.yaml
    for bad, msg in [
        (["--from", "2026-13-01"], "not a date"),
        (["--from", "2026-12-10", "--to", "2026-12-01"], "after"),
        (["--evals", "nope.json"], "not found"),
        (["--policy", "nope.yaml"], "can't load"),
    ]:
        with pytest.raises(SystemExit, match=msg):
            ev(*bad)
    with pytest.raises(SystemExit, match="not 'other'"):
        main(
            [
                "evidence",
                "--agent",
                "other",
                "--policy",
                str(POLICY),
                "--db",
                str(home / "audit.db"),
            ]
        )
    with pytest.raises(SystemExit, match="not found"):
        main(["evidence", "--agent", "loansathi", "--db", str(tmp_path / "missing.db")])


def test_generated_at_is_stable_input(home: Path) -> None:
    when = datetime(2026, 12, 17, 9, 0)
    a = pack_for(home, generated_at=when)
    b = pack_for(home, generated_at=when)
    assert a["meta"]["content_sha256"] == b["meta"]["content_sha256"]
