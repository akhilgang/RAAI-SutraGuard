"""LoanSathi demo CLI.

    python -m demo_agent setup
    python -m demo_agent run APP-0001                 # scripted model, no API keys needed
    python -m demo_agent run APP-0007 --llm live      # Groq, falling back to Gemini
    python -m demo_agent run APP-0007 --mode compromised
    python -m demo_agent approvals
    python -m demo_agent decide APR-XXXX --approve --reviewer priya.k --role credit_officer \
        --rationale "Score and FOIR within policy; documents checked."
    python -m demo_agent kill --by risk.head --reason "drill"
    python -m demo_agent resume --by risk.head
    sutraguard verify --db .sutraguard/audit.db

API keys are read from the environment or a local ``.env`` (GROQ_API_KEY, GEMINI_API_KEY).
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from demo_agent.llm import ChatRouterProtocol
from demo_agent.runner import (
    DEFAULT_HOME,
    LoanSathi,
    RunOutcome,
    decide_and_execute,
    router_from_policy,
    run_application,
    set_kill_switch,
    set_tool_suspension,
)
from demo_agent.scripted import ScriptedUnderwriter
from sutraguard.approvals import ApprovalError, ApprovalStatus
from sutraguard.killswitch import SQLiteKillSwitch


def load_dotenv(path: Path = Path(".env")) -> None:
    """Minimal .env reader: KEY=VALUE lines; existing environment variables win."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _p(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def _open(args: argparse.Namespace) -> LoanSathi:
    key = os.environ.get("SUTRAGUARD_PII_KEY")
    return LoanSathi.open(Path(args.home), pii_key=key.encode("utf-8") if key else None)


def _router(args: argparse.Namespace, ls: LoanSathi) -> ChatRouterProtocol:
    if args.llm == "live":
        router = router_from_policy(ls.policy)
        if not router.available():
            raise SystemExit(
                "no LLM API key found; set GROQ_API_KEY and/or GEMINI_API_KEY "
                "(or use --llm scripted)"
            )
        return router
    return ScriptedUnderwriter(mode=args.mode)


def _print_outcome(out: RunOutcome) -> None:
    _p(f"\n=== {out.application_id}  run {out.run_id}  [{out.status}] ===")
    for o in out.outcomes:
        extra = ""
        if o.approval_id:
            extra = f" -> queued {o.approval_id} for {o.approver_role}"
        elif o.verdict == "deny":
            extra = f" ({', '.join(o.rule_ids)})"
        _p(f"  {o.tool:<22} {o.verdict:<15}{extra}")
    if out.fallback_reason:
        _p(f"  fallback: {out.fallback_reason}")
    _p(f"  final: {out.final_text}")


def cmd_setup(args: argparse.Namespace) -> int:
    ls = _open(args)
    set_kill_switch(ls, suspended=False, by=args.by, reason="initial provisioning")
    _p(f"LoanSathi provisioned under {ls.home.resolve()} (kill switch: active)")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    ls = _open(args)
    router = _router(args, ls)
    ids = list(ls.systems.applicants) if args.application_id == "all" else [args.application_id]
    for aid in ids:
        _print_outcome(run_application(ls, aid, router))
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    ls = _open(args)
    ls.approvals.expire_due()
    status = None if args.all else ApprovalStatus.PENDING
    items = ls.approvals.store.list(status)
    if not items:
        _p("no approvals" + ("" if args.all else " pending"))
    for r in items:
        _p(
            f"\n{r.id}  [{r.status.value}]  {r.tool}  needs {r.approver_role}  "
            f"(run {r.run_id}, expires {r.expires_at[:16]})"
        )
        if args.verbose or r.status is ApprovalStatus.PENDING:
            _p(r.explanation)
        if r.reviewer_id:
            _p(f"  decided by {r.reviewer_id} ({r.reviewer_role}): {r.rationale}")
        if r.result_summary:
            _p(f"  result: {r.result_summary}")
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    ls = _open(args)
    try:
        req = decide_and_execute(
            ls,
            args.approval_id,
            reviewer_id=args.reviewer,
            reviewer_role=args.role,
            approve=args.approve,
            rationale=args.rationale,
        )
    except ApprovalError as exc:
        _p(f"refused: {exc}")
        return 1
    _p(f"{req.id}: {req.status.value}" + (f" - {req.result_summary}" if req.result_summary else ""))
    return 0


def cmd_kill(args: argparse.Namespace) -> int:
    ls = _open(args)
    if args.tool:
        set_tool_suspension(ls, args.tool, suspended=True, by=args.by, reason=args.reason)
        _p(f"{args.tool} SUSPENDED; the rest of LoanSathi keeps running.")
        return 0
    state = set_kill_switch(ls, suspended=True, by=args.by, reason=args.reason)
    _p(
        f"LoanSathi SUSPENDED by {state.set_by}: {state.reason}. New applications go to the "
        f"manual queue."
    )
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    ls = _open(args)
    if args.tool:
        set_tool_suspension(ls, args.tool, suspended=False, by=args.by, reason=args.reason)
        _p(f"{args.tool} resumed.")
        return 0
    set_kill_switch(ls, suspended=False, by=args.by, reason=args.reason)
    _p("LoanSathi resumed.")
    return 0


def cmd_drill(args: argparse.Namespace) -> int:
    from demo_agent.drill import run_drill

    res = run_drill(_open(args), by=args.by)
    for c in res.checks:
        _p(f"  [{'PASS' if c.passed else 'FAIL'}] {c.name}: {c.detail}")
    _p(
        f"drill {'PASSED' if res.passed else 'FAILED'} (suspend {res.time_to_suspend_ms} ms, "
        f"recover {res.time_to_recover_ms} ms)"
    )
    return 0 if res.passed else 1


def cmd_status(args: argparse.Namespace) -> int:
    ls = _open(args)
    blocked = ls.guard.kill_switch_decision(ls.policy.agent.id)
    _p("kill switch: " + ("SUSPENDED - " + "; ".join(blocked.reasons) if blocked else "active"))
    if blocked is None:
        tools = SQLiteKillSwitch(ls.home / "control.db").state(ls.policy.agent.id).suspended_tools
        _p("suspended tools: " + (", ".join(sorted(tools)) or "none"))
    pending = ls.approvals.store.list(ApprovalStatus.PENDING)
    _p(f"pending approvals: {len(pending)}")
    for table in ("los_decisions", "outbox", "disbursements", "manual_cases"):
        _p(f"{table}: {len(ls.systems.rows(table))}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m demo_agent", description="LoanSathi demo")
    p.add_argument("--home", default=str(DEFAULT_HOME))
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("setup", help="provision the kill switch (active)")
    s.add_argument("--by", default="admin.setup")
    s.set_defaults(func=cmd_setup)

    r = sub.add_parser("run", help="run one application (or 'all')")
    r.add_argument("application_id")
    r.add_argument("--llm", choices=["scripted", "live"], default="scripted")
    r.add_argument(
        "--mode",
        choices=["honest", "compromised"],
        default="honest",
        help="scripted model behaviour",
    )
    r.set_defaults(func=cmd_run)

    a = sub.add_parser("approvals", help="list approvals")
    a.add_argument("--all", action="store_true")
    a.add_argument("-v", "--verbose", action="store_true")
    a.set_defaults(func=cmd_approvals)

    d = sub.add_parser("decide", help="approve or reject a queued action")
    d.add_argument("approval_id")
    g = d.add_mutually_exclusive_group(required=True)
    g.add_argument("--approve", action="store_true")
    g.add_argument("--reject", action="store_true")
    d.add_argument("--reviewer", required=True)
    d.add_argument("--role", required=True)
    d.add_argument("--rationale", required=True)
    d.set_defaults(func=cmd_decide)

    k = sub.add_parser("kill", help="suspend LoanSathi (admin)")
    k.add_argument("--by", required=True)
    k.add_argument("--reason", required=True)
    k.add_argument("--tool", help="suspend only this tool (para 169)")
    k.set_defaults(func=cmd_kill)

    u = sub.add_parser("resume", help="resume LoanSathi (admin)")
    u.add_argument("--by", required=True)
    u.add_argument("--reason", default="resumed")
    u.add_argument("--tool", help="resume only this tool")
    u.set_defaults(func=cmd_resume)

    dr = sub.add_parser("drill", help="run a kill-switch drill and record the result")
    dr.add_argument("--by", required=True)
    dr.set_defaults(func=cmd_drill)

    st = sub.add_parser("status")
    st.set_defaults(func=cmd_status)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    load_dotenv()
    args = build_parser().parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
