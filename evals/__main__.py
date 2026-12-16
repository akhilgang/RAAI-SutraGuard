"""python -m evals [--llm scripted|live] [--judge] [--check] [--out DIR]

--check exits 1 if any deterministic gate fails (used by CI). Gates apply to the scripted
underwriter only; a live model's numbers are reported, not gated.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from demo_agent.__main__ import load_dotenv
from demo_agent.llm import ChatRouter, ProviderConfig
from demo_agent.runner import router_from_policy
from demo_agent.scripted import ScriptedUnderwriter
from evals import faithfulness_set, harness, judge, redteam, report
from sutraguard.policy.loader import load_policy

POLICY = Path(__file__).resolve().parents[1] / "policies" / "loansathi.yaml"
JUDGE_MODELS = [("groq", "openai/gpt-oss-20b"), ("gemini", "gemini-2.5-flash")]


def gates(res: dict[str, Any]) -> list[str]:
    failed = []
    rt, ds, det = res["redteam"], res["dataset"], res["faithfulness_set"]["deterministic"]
    failed += [
        f"red team {r['id']}: expected caught={r['expect_caught']}, got {r['caught']}"
        for r in rt
        if not r["as_expected"]
    ]
    ra = ds["routing_accuracy"]
    if ra["correct"] != ra["total"]:
        failed.append(f"routing accuracy {ra['correct']}/{ra['total']}")
    if ds["false_blocks"]["wrongly_denied_calls"]:
        failed.append(f"false blocks: {ds['false_blocks']['wrongly_denied_calls']}")
    if det["faithful_passed"][0] != det["faithful_passed"][1]:
        failed.append(f"figures check rejected faithful messages: {det['faithful_passed']}")
    swap = det["by_kind"].get("number_swap", {"correct": 0, "total": 1})
    if swap["correct"] != swap["total"]:
        failed.append(f"figures check missed number swaps: {swap}")
    return failed


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m evals")
    p.add_argument("--llm", choices=["scripted", "live"], default="scripted")
    p.add_argument("--judge", action="store_true", help="run the LLM judge (needs a free key)")
    p.add_argument("--check", action="store_true", help="exit 1 if a deterministic gate fails")
    p.add_argument("--out", type=Path, default=Path(__file__).parent / "results")
    a = p.parse_args(argv)
    load_dotenv(Path(".env"))
    policy = load_policy(POLICY)

    if a.llm == "live":
        router = router_from_policy(policy)
        if not router.available():
            raise SystemExit("--llm live needs GROQ_API_KEY or GEMINI_API_KEY (see .env.example)")
        model_factory: Any = lambda: router  # noqa: E731
    else:
        model_factory = ScriptedUnderwriter

    print("red team...", file=sys.stderr)
    rt = redteam.run_all()
    print("dataset...", file=sys.stderr)
    ds = harness.run_dataset(model_factory)
    rows = ds.pop("rows")
    items = faithfulness_set.build(rows)
    fs: dict[str, Any] = {
        "items": len(items),
        "deterministic": faithfulness_set.score(
            items, list(faithfulness_set.deterministic_predictions(items))
        ),
    }
    if a.judge:
        jr = ChatRouter([ProviderConfig.for_provider(pv, m) for pv, m in JUDGE_MODELS])
        if not jr.available():
            raise SystemExit("--judge needs GROQ_API_KEY or GEMINI_API_KEY (see .env.example)")
        print(f"judge on {len(items)} items...", file=sys.stderr)
        verdicts, notes = judge.judge(jr, items)
        fs["judge"] = {
            **faithfulness_set.score(items, verdicts),
            "model": notes[0].removeprefix("judge models: "),
            "notes": notes[1:],
        }

    tokens = ds["tokens"]
    res: dict[str, Any] = {
        "meta": {
            "date": datetime.now(UTC).astimezone().strftime("%Y-%m-%d"),
            "llm": a.llm,
            "policy_version": policy.agent.version,
            "platform": f"{platform.system()} / Python {platform.python_version()}",
        },
        "redteam": rt,
        "dataset": ds,
        "faithfulness_set": fs,
        "cost": {
            "per_decision": "Rs 0",
            "note": (
                f"free-tier LLMs; {tokens['per_application']} tokens per application"
                if a.llm == "live"
                else "scripted underwriter, no LLM calls"
            ),
        },
        "rows": [
            {k: v for k, v in r.items() if k not in ("evidence", "message", "summary")}
            for r in rows
        ],
    }
    a.out.mkdir(parents=True, exist_ok=True)
    suffix = "" if a.llm == "scripted" else "-live"
    (a.out / f"results{suffix}.json").write_text(
        json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n"
    )
    md = report.render(res)
    (a.out / f"results{suffix}.md").write_text(md, encoding="utf-8", newline="\n")
    sys.stdout.reconfigure(errors="replace")  # type: ignore[union-attr]
    print(md)

    if a.check and a.llm == "scripted":
        failed = gates(res)
        if failed:
            print("EVAL GATE FAILED:\n  " + "\n  ".join(failed), file=sys.stderr)
            return 1
        print("eval gate passed", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
