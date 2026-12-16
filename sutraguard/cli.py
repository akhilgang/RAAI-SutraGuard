"""``sutraguard`` command line.

    sutraguard policy check policies/loansathi.yaml
    sutraguard inventory policies/loansathi.yaml --format md
    sutraguard evaluate policies/loansathi.yaml --tool approve_loan \
        --args '{"application_id": "APP-0001", "amount_inr": 300000}' --db audit.db
    sutraguard log --db audit.db
    sutraguard anchor --db audit.db --out anchor.json
    sutraguard verify --db audit.db --anchor anchor.json

Exit codes: 0 ok, 1 usage/policy error, 2 verification failed (tampering detected).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from sutraguard.approvals import ApprovalStatus, SQLiteApprovalStore
from sutraguard.audit.chain import Anchor, AuditLog, verify
from sutraguard.audit.record import AuditEvent, EventType
from sutraguard.audit.store import SQLiteAuditStore
from sutraguard.guard import Guard
from sutraguard.inventory import build_card, render_markdown
from sutraguard.killswitch import (
    KillSwitchNotProvisioned,
    SQLiteKillSwitch,
    SQLiteKillSwitchAdmin,
)
from sutraguard.policy.engine import PolicyEngine, ToolCall
from sutraguard.policy.loader import PolicyError, lint_policy, load_policy, policy_hash

PII_KEY_ENV = "SUTRAGUARD_PII_KEY"


def _out(text: str) -> None:
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(text if text.endswith("\n") else text + "\n")


def _json_arg(raw: str, name: str) -> dict[str, Any]:
    try:
        val = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--{name} is not valid JSON: {exc}") from exc
    if not isinstance(val, dict):
        raise SystemExit(f"--{name} must be a JSON object")
    return val


def _existing_db(path: str) -> SQLiteAuditStore:
    if not Path(path).exists():
        raise SystemExit(f"audit database not found: {path}")
    return SQLiteAuditStore(path)


# --------------------------------------------------------------------------- commands


def cmd_policy_check(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.file)
    except PolicyError as exc:
        _err(f"INVALID: {exc}")
        return 1
    _out(
        f"OK: {policy.agent.id} v{policy.agent.version}, {len(policy.tools)} tools, "
        f"risk tier {policy.risk_tier.value}"
    )
    _out(f"policy hash: {policy_hash(policy)}")
    for f in lint_policy(policy):
        where = f" [{f.tool}]" if f.tool else ""
        _out(f"{f.severity.upper()}{where}: {f.message}")
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.file)
    except PolicyError as exc:
        _err(f"INVALID: {exc}")
        return 1
    card = build_card(policy)
    text = (
        json.dumps(card, indent=2, ensure_ascii=False)
        if args.format == "json"
        else (render_markdown(card))
    )
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        _out(f"wrote {args.out}")
    else:
        _out(text)
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.file)
    except PolicyError as exc:
        _err(f"INVALID: {exc}")
        return 1
    call = ToolCall(
        agent_id=args.agent or policy.agent.id,
        tool=args.tool,
        args=_json_arg(args.args, "args"),
        run_id=args.run_id or f"cli-{uuid.uuid4().hex[:8]}",
        context=_json_arg(args.context, "context"),
    )
    engine = PolicyEngine(policy)
    for tool in filter(None, (t.strip() for t in args.completed.split(","))):
        engine.run_history.mark_completed(call.run_id, tool)
    if args.db:
        key = os.environ.get(PII_KEY_ENV)
        guard = Guard(
            engine,
            AuditLog(SQLiteAuditStore(args.db)),
            pii_key=key.encode("utf-8") if key else None,
        )
        result = guard.check(call)
        decision = result.decision
        seq = result.record.seq if result.record else None
    else:
        decision, seq = engine.evaluate(call), None
    payload = {
        "verdict": decision.verdict.value,
        "approver_role": decision.approver_role,
        "rule_ids": list(decision.rule_ids),
        "reasons": list(decision.reasons),
        "raai_paras": list(decision.raai_paras),
        "audit_seq": seq,
    }
    _out(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    store = _existing_db(args.db)
    anchor = Anchor.from_file(args.anchor) if args.anchor else None
    report = verify(store, anchor)
    if args.json:
        _out(
            json.dumps(
                {
                    "ok": report.ok,
                    "records": report.records,
                    "head": vars(report.head) if report.head else None,
                    "errors": [vars(e) for e in report.errors],
                },
                indent=2,
            )
        )
    else:
        head = f"head seq {report.head.seq} {report.head.hash[:16]}..." if report.head else "empty"
        status = "VERIFIED" if report.ok else "TAMPERING DETECTED"
        _out(f"{status}: {report.records} records, {head}")
        if anchor is None:
            _out("note: no --anchor given, so deletion of trailing records can't be detected")
        for e in report.errors:
            where = f"seq {e.seq}" if e.seq is not None else "unknown seq"
            _out(f"  - [{e.kind}] {where}: {e.message}")
    return 0 if report.ok else 2


def cmd_anchor(args: argparse.Namespace) -> int:
    store = _existing_db(args.db)
    report = verify(store)
    if not report.ok:
        _err("refusing to anchor a chain that does not verify; run `sutraguard verify`")
        return 2
    if report.head is None:
        _err("log is empty; nothing to anchor")
        return 1
    Path(args.out).write_text(report.head.to_json(), encoding="utf-8")
    _out(f"anchored seq {report.head.seq} -> {args.out}")
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    log = AuditLog(_existing_db(args.db))
    rows = [r for r in log.records() if not args.run_id or r.run_id == args.run_id]
    for r in rows[-args.limit :]:
        paras = ",".join(str(p) for p in r.raai_paras)
        role = f" -> {r.approver_role}" if r.approver_role else ""
        _out(
            f"#{r.seq:<5} {r.timestamp[:19]} {r.run_id:<14} {r.tool or r.event_type.value:<24} "
            f"{(r.decision or '-'):<15}{role}  RAAI {paras}  {r.hash[:12]}"
        )
    return 0


def cmd_killswitch(args: argparse.Namespace) -> int:
    if args.action == "status":
        try:
            state = SQLiteKillSwitch(args.control_db).state(args.agent)
        except KillSwitchNotProvisioned as exc:
            _out(f"{args.agent}: SUSPENDED (not provisioned: {exc})")
            return 0
        label = "SUSPENDED" if state.suspended else "active"
        _out(f"{args.agent}: {label} (set by {state.set_by or '-'}: {state.reason or '-'})")
        return 0
    if not args.by:
        _err("--by is required to change the kill switch")
        return 1
    suspended = args.action == "suspend"
    reason = args.reason or ("suspended" if suspended else "resumed")
    SQLiteKillSwitchAdmin(args.control_db).set(
        args.agent, suspended=suspended, reason=reason, set_by=args.by
    )
    if args.db:
        AuditLog(SQLiteAuditStore(args.db)).append(
            AuditEvent(
                event_type=EventType.KILL_SWITCH,
                agent_id=args.agent,
                agent_version="n/a",
                run_id="admin",
                actor=f"user:{args.by}",
                decision="suspended" if suspended else "active",
                reasons=[reason],
                raai_paras=[100, 142, 163, 166, 169],
                data={"suspended": suspended},
            )
        )
    _out(f"{args.agent}: {'SUSPENDED' if suspended else 'active'} (set by {args.by})")
    return 0


def cmd_approvals(args: argparse.Namespace) -> int:
    store = SQLiteApprovalStore(args.state_db)
    status = None if args.status == "all" else ApprovalStatus(args.status)
    for r in store.list(status):
        _out(
            f"{r.id}  {r.status.value:<9} {r.tool:<22} needs {r.approver_role:<24} "
            f"run {r.run_id}  created {r.created_at[:19]}"
        )
    return 0


# --------------------------------------------------------------------------- parser


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sutraguard", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="command", required=True)

    pol = sub.add_parser("policy", help="policy file commands")
    pol_sub = pol.add_subparsers(dest="policy_command", required=True)
    chk = pol_sub.add_parser("check", help="validate and lint a policy file")
    chk.add_argument("file")
    chk.set_defaults(func=cmd_policy_check)

    inv = sub.add_parser("inventory", help="render the AI inventory card")
    inv.add_argument("file")
    inv.add_argument("--format", choices=["md", "json"], default="md")
    inv.add_argument("--out")
    inv.set_defaults(func=cmd_inventory)

    ev = sub.add_parser("evaluate", help="evaluate one tool call (and record it with --db)")
    ev.add_argument("file")
    ev.add_argument("--tool", required=True)
    ev.add_argument("--args", default="{}")
    ev.add_argument("--context", default="{}")
    ev.add_argument("--run-id")
    ev.add_argument("--agent", help="override agent id (to test mismatch handling)")
    ev.add_argument("--db", help="SQLite audit database to append the decision to")
    ev.add_argument(
        "--completed",
        default="",
        help="comma-separated tools to treat as already completed in this run",
    )
    ev.set_defaults(func=cmd_evaluate)

    ver = sub.add_parser("verify", help="verify the audit hash chain")
    ver.add_argument("--db", required=True)
    ver.add_argument("--anchor", help="anchor file from `sutraguard anchor`")
    ver.add_argument("--json", action="store_true")
    ver.set_defaults(func=cmd_verify)

    anc = sub.add_parser("anchor", help="write the current verified head to a file")
    anc.add_argument("--db", required=True)
    anc.add_argument("--out", required=True)
    anc.set_defaults(func=cmd_anchor)

    ks = sub.add_parser("killswitch", help="read or set the kill switch (local SQLite store)")
    ks.add_argument("action", choices=["status", "suspend", "resume"])
    ks.add_argument("--agent", required=True)
    ks.add_argument("--control-db", required=True)
    ks.add_argument("--by", help="who is making the change (required to change it)")
    ks.add_argument("--reason")
    ks.add_argument("--db", help="audit database to record the change in")
    ks.set_defaults(func=cmd_killswitch)

    ap = sub.add_parser("approvals", help="list approval requests")
    ap.add_argument("--state-db", required=True)
    ap.add_argument(
        "--status", default="pending", choices=["all", *[s.value for s in ApprovalStatus]]
    )
    ap.set_defaults(func=cmd_approvals)

    lg = sub.add_parser("log", help="print audit records")
    lg.add_argument("--db", required=True)
    lg.add_argument("--run-id")
    lg.add_argument("--limit", type=int, default=50)
    lg.set_defaults(func=cmd_log)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # Windows consoles default to a legacy code page
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
