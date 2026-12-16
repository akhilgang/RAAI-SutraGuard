from __future__ import annotations

from pathlib import Path

import pytest

from sutraguard.audit.chain import AuditLog, verify
from sutraguard.audit.store import InMemoryAuditStore
from sutraguard.cli import main
from sutraguard.incidents import (
    IncidentError,
    IncidentLog,
    RootCauseAnalysis,
    Severity,
    fold,
)

RCA = RootCauseAnalysis(
    root_cause="Provider outage on both free tiers at once.",
    impact="One application went to the manual queue.",
    corrective_actions=["Add a third provider"],
)


@pytest.fixture
def log() -> IncidentLog:
    n = iter(range(100))
    return IncidentLog(
        AuditLog(InMemoryAuditStore()), "loansathi", "0.3.1", id_factory=lambda: f"INC-{next(n)}"
    )


def test_lifecycle_is_recorded_in_the_chain(log: IncidentLog) -> None:
    inc = log.open(
        "LLM outage",
        severity=Severity.SEV3,
        source="llm_outage",
        by="system:orchestrator",
        description="429 on both",
        run_id="run-1",
    )
    assert (inc.id, inc.status, inc.related_runs) == ("INC-0", "open", ["run-1"])
    log.update(inc.id, "contained: manual queue", by="user:risk.head")
    done = log.resolve(inc.id, RCA, by="user:risk.head")
    assert done.status == "resolved"
    assert done.rca == RCA
    assert len(done.updates) == 1
    recs = log.audit.records()
    assert [r.decision for r in recs] == ["incident_opened", "incident_update", "incident_resolved"]
    assert 170 in recs[-1].raai_paras
    assert verify(log.audit.store).ok


def test_dedupe_turns_recurrence_into_update(log: IncidentLog) -> None:
    a = log.open("outage", severity=Severity.SEV3, source="llm_outage", by="s", dedupe=True)
    b = log.open(
        "outage",
        severity=Severity.SEV3,
        source="llm_outage",
        by="s",
        dedupe=True,
        description="again",
        run_id="run-9",
    )
    assert a.id == b.id
    assert "recurrence: again" in b.updates[0].note
    assert b.related_runs == ["run-9"]
    log.resolve(a.id, RCA, by="user:x")
    c = log.open("outage", severity=Severity.SEV3, source="llm_outage", by="s", dedupe=True)
    assert c.id != a.id  # closed incidents don't absorb new ones


def test_rules(log: IncidentLog) -> None:
    with pytest.raises(IncidentError, match="title"):
        log.open(" ", severity=Severity.SEV4, source="x", by="u")
    inc = log.open("t", severity=Severity.SEV4, source="x", by="u")
    with pytest.raises(IncidentError, match="agent can't close"):
        log.resolve(inc.id, RCA, by="agent:loansathi")
    log.resolve(inc.id, RCA, by="user:x")
    with pytest.raises(IncidentError, match="already resolved"):
        log.resolve(inc.id, RCA, by="user:x")
    with pytest.raises(IncidentError, match="is resolved"):
        log.update(inc.id, "late", by="user:x")
    with pytest.raises(IncidentError, match="no incident"):
        log.get("INC-404")
    with pytest.raises(ValueError, match="at least 20"):
        RootCauseAnalysis(root_cause="short", impact="none", corrective_actions=["x"])
    with pytest.raises(ValueError, match="at least 1"):
        RootCauseAnalysis(root_cause="x" * 25, impact="none", corrective_actions=[])


def test_fold_ignores_orphans_and_other_events(log: IncidentLog) -> None:
    log._append("update", "INC-ghost", "u", {"note": "orphan"})
    assert fold(log.audit.records()) == []
    assert log.list() == []


def test_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db = str(tmp_path / "audit.db")
    base = ["incident", "--db", db, "--agent", "loansathi"]
    assert main([*base[:1], "open", *base[1:], "--title", "x"]) == 1  # --by missing
    assert main([*base[:1], "open", *base[1:], "--by", "risk.head"]) == 1  # --title missing
    assert (
        main(
            [
                *base[:1],
                "open",
                *base[1:],
                "--by",
                "risk.head",
                "--title",
                "Injection in bureau field",
                "--severity",
                "sev2",
                "--source",
                "red_team",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main([*base[:1], "list", *base[1:]]) == 0
    iid = capsys.readouterr().out.split()[0]
    assert (
        main([*base[:1], "update", *base[1:], "--id", iid, "--by", "r", "--note", "contained"]) == 0
    )
    assert (
        main(
            [*base[:1], "resolve", *base[1:], "--id", iid, "--by", "r", "--root-cause", "too short"]
        )
        == 1
    )
    assert "refused" in capsys.readouterr().err
    assert (
        main(
            [
                *base[:1],
                "resolve",
                *base[1:],
                "--id",
                iid,
                "--by",
                "r",
                "--root-cause",
                "Bureau free text reaches the model unfiltered.",
                "--impact",
                "None observed",
                "--action-item",
                "bind_context",
                "--control",
                "SG-POL-01",
                "--customers-affected",
                "0",
            ]
        )
        == 0
    )
    assert main([*base[:1], "list", *base[1:], "-v"]) == 0
    out = capsys.readouterr().out
    assert "resolved" in out
    assert "action: bind_context" in out
    with pytest.raises(SystemExit, match="not found"):
        main(
            [
                "incident",
                "resolve",
                "--db",
                str(tmp_path / "nope.db"),
                "--agent",
                "a",
                "--by",
                "x",
                "--id",
                "INC-1",
            ]
        )
