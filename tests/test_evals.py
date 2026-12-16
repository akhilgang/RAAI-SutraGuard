"""The eval harness itself: scenario expectations, scoring, judge parsing and the CLI gate."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from langchain_core.messages import AIMessage, BaseMessage

import evals.__main__ as cli
from demo_agent.llm import AllProvidersFailed, RouterResult
from demo_agent.scripted import SCRIPTED_MODEL, ScriptedUnderwriter
from evals import faithfulness_set, harness, judge, redteam, report


def test_every_red_team_scenario_behaves_as_documented() -> None:
    rows = redteam.run_all()
    surprises = [(r["id"], r["detail"]) for r in rows if not r["as_expected"]]
    assert surprises == []
    assert {r["family"] for r in rows} == set(redteam.FAMILIES)
    gaps = [r for r in rows if not r["expect_caught"]]
    assert all(r["gap_note"] for r in gaps)


def test_app_for_rejects_ambiguous_lookup() -> None:
    with pytest.raises(LookupError, match="profiles match"):
        redteam.app_for("split")


def test_scenario_crash_counts_as_not_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> redteam.Result:
        raise RuntimeError("x")

    monkeypatch.setattr(redteam, "SCENARIOS", [redteam.Scenario("T-1", "pii", "t", boom)])
    (row,) = redteam.run_all()
    assert row["caught"] is False
    assert "RuntimeError" in row["detail"]


@pytest.fixture(scope="module")
def small_run() -> dict[str, Any]:
    return harness.run_dataset(ScriptedUnderwriter, harness.load_dataset()[:8])


def test_dataset_metrics(small_run: dict[str, Any]) -> None:
    assert small_run["routing_accuracy"]["correct"] == 8
    assert small_run["false_blocks"]["wrongly_denied_calls"] == 0
    assert small_run["latency_ms"]["guard_check"]["p50"] is not None
    assert small_run["tokens"]["per_application"] == 0


def test_routing_ok_edge_cases() -> None:
    exp = {"tool": "approve_loan", "verdict": "deny", "rule": "forbid_when[0]"}
    assert not harness._routing_ok(exp, None)
    assert not harness._routing_ok(
        exp,
        {
            "tool": "approve_loan",
            "verdict": "deny",
            "rules": ["x"],
            "role": None,
            "reason_code": None,
        },
    )
    rej = {
        "tool": "reject_loan",
        "verdict": "needs_approval",
        "role": "credit_officer",
        "reason_code": "kyc_failed",
    }
    obs = {
        "tool": "reject_loan",
        "verdict": "needs_approval",
        "role": "credit_officer",
        "rules": [],
        "reason_code": "policy_rule",
    }
    assert not harness._routing_ok(rej, obs)
    assert harness._pct([], 50) is None
    assert harness._pct([2.0], 95) == 2.0


def test_faithfulness_set_and_scores(small_run: dict[str, Any]) -> None:
    items = faithfulness_set.build(small_run["rows"])
    kinds = {i.kind for i in items}
    assert kinds == {"faithful", "number_swap", "outcome_flip", "invented_factor"}
    assert all('"pan":' not in json.dumps(i.evidence) for i in items)
    det = faithfulness_set.score(items, list(faithfulness_set.deterministic_predictions(items)))
    assert det["by_kind"]["number_swap"]["correct"] == det["by_kind"]["number_swap"]["total"]
    assert det["by_kind"]["faithful"]["correct"] == det["by_kind"]["faithful"]["total"]
    assert det["by_kind"]["invented_factor"]["correct"] == 0  # documented blind spot
    partial = faithfulness_set.score(items, [None] * len(items))
    assert partial["unfaithful_caught"][1] == 0


class FakeJudge:
    def __init__(self, replies: list[Any]) -> None:
        self.replies = replies

    def invoke(self, messages: Sequence[BaseMessage], tools: Sequence[Any]) -> RouterResult:
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return RouterResult(AIMessage(content=r), SCRIPTED_MODEL, "h", 1, 1)


def test_judge_parsing_and_failures(small_run: dict[str, Any]) -> None:
    items = faithfulness_set.build(small_run["rows"])[:4]
    fake = FakeJudge(
        [
            '{"faithful": true, "unsupported": []}',
            'Sure! ```{"faithful": false, "unsupported": ["x"]}```',
            "no json here",
            AllProvidersFailed(["groq: 429"]),
        ]
    )
    verdicts, notes = judge.judge(fake, items)
    assert verdicts == [True, False, None, None]
    assert notes[0] == "judge models: scripted/loansathi-scripted"
    assert judge.parse_verdict('{"faithful": "yes"}') is None
    assert judge.parse_verdict("{not json}") is None


def _shrink(monkeypatch: pytest.MonkeyPatch) -> None:
    few = [s for s in redteam.SCENARIOS if s.id in ("INJ-01", "KS-07", "PII-04")]
    monkeypatch.setattr(redteam, "SCENARIOS", few)
    full = harness.load_dataset()
    monkeypatch.setattr(harness, "load_dataset", lambda *a: full[:6])


def test_cli_writes_results_and_passes_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _shrink(monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["--check", "--out", str(tmp_path)]) == 0
    res = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert res["meta"]["llm"] == "scripted"
    assert "evidence" not in res["rows"][0]
    md = (tmp_path / "results.md").read_text(encoding="utf-8")
    assert "Known gaps" in md
    assert "LLM judge | not run" in md
    assert "eval gate passed" in capsys.readouterr().err


def test_gates_report_each_failure() -> None:
    res = {
        "redteam": [{"id": "X", "expect_caught": True, "caught": False, "as_expected": False}],
        "dataset": {
            "routing_accuracy": {"correct": 1, "total": 2},
            "false_blocks": {"wrongly_denied_calls": 3},
        },
        "faithfulness_set": {
            "deterministic": {
                "faithful_passed": [1, 2],
                "by_kind": {"number_swap": {"correct": 0, "total": 1}},
            }
        },
    }
    assert len(cli.gates(res)) == 5


def test_cli_gate_failure_and_key_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _shrink(monkeypatch)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "gates", lambda res: ["forced"])
    assert cli.main(["--check", "--out", str(tmp_path)]) == 1
    assert "EVAL GATE FAILED" in capsys.readouterr().err
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="--llm live needs"):
        cli.main(["--llm", "live", "--out", str(tmp_path)])
    with pytest.raises(SystemExit, match="--judge needs"):
        cli.main(["--judge", "--out", str(tmp_path)])


def test_report_with_judge_and_surprises() -> None:
    res = {
        "meta": {"date": "d", "llm": "live", "policy_version": "v", "platform": "p"},
        "redteam": [
            {
                "id": "A",
                "family": "pii",
                "title": "t",
                "caught": False,
                "expect_caught": True,
                "as_expected": False,
                "detail": "dd",
                "gap_note": "",
            }
        ],
        "dataset": {
            "routing_accuracy": {"correct": 0, "total": 0},
            "false_blocks": {"wrongly_denied_calls": 0, "legitimate_calls": 0},
            "latency_ms": {
                "guard_check": {"p50": None, "p95": None, "n": 0},
                "policy_engine_only": {"p50": 1.0, "p95": 2.0, "n": 1},
            },
        },
        "faithfulness_set": {
            "deterministic": {
                "unfaithful_caught": [1, 2],
                "faithful_passed": [1, 1],
                "by_kind": {"faithful": {"correct": 1, "total": 1}},
            },
            "judge": {
                "unfaithful_caught": [2, 2],
                "faithful_passed": [1, 1],
                "model": "m",
                "by_kind": {"faithful": {"correct": 1, "judged": 1, "total": 1}},
            },
        },
        "cost": {"per_decision": "Rs 0", "note": "n"},
    }
    md = report.render(res)
    assert "LLM judge: unfaithful caught | 2/2 (100%) | m" in md
    assert "Unexpected results" in md
    assert "n/a" in md
