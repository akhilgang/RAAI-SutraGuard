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
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from sutraguard.approvals import ApprovalStatus, SQLiteApprovalStore
from sutraguard.audit.chain import Anchor, AuditLog, verify
from sutraguard.audit.record import AuditEvent, EventType
from sutraguard.audit.store import SQLiteAuditStore
from sutraguard.guard import Guard
from sutraguard.incidents import (
    IncidentError,
    IncidentLog,
    RootCauseAnalysis,
    Severity,
)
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


TEMPLATE = Path(__file__).parent / "templates" / "starter_policy.yaml"


def cmd_init(args: argparse.Namespace) -> int:
    agent_id = args.agent
    if not agent_id.replace("-", "").replace("_", "").isalnum() or not agent_id[0].isalpha():
        _err("agent id: letters, digits, '-' and '_' only, starting with a letter")
        return 1
    out = Path(args.dir) / f"{agent_id}.yaml"
    if out.exists() and not args.force:
        _err(f"{out} exists; pass --force to overwrite")
        return 1
    today = date.today()
    text = TEMPLATE.read_text(encoding="utf-8").format(
        agent_id=agent_id,
        agent_name=args.name or agent_id.replace("-", " ").replace("_", " ").title(),
        today=today.isoformat(),
        review_by=(today + timedelta(days=90)).isoformat(),
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="\n")
    load_policy(out)  # the template must always produce a valid policy
    home = Path(args.home)
    print(f"wrote {out}")
    print("\nnext steps:")
    print(f"  1. edit the TODOs and the tools in {out}, then: sutraguard policy check {out}")
    print(
        f"  2. provision the kill switch (until then the agent counts as suspended):\n"
        f"     sutraguard killswitch resume --agent {agent_id} --control-db "
        f"{home / 'control.db'} --db {home / 'audit.db'} --by <you> --reason provisioned"
    )
    print(
        "  3. wrap your tools:\n"
        "     from sutraguard.sdk import LocalGuard\n"
        f'     sg = LocalGuard.open("{out.as_posix()}", home="{home.as_posix()}")\n'
        '     with sg.run(context={...}) as run: run.call("lookup_record", fn, record_id=...)'
    )
    return 0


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
        if state.suspended_tools:
            _out("suspended tools: " + ", ".join(sorted(state.suspended_tools)))
        return 0
    if not args.by:
        _err("--by is required to change the kill switch")
        return 1
    suspended = args.action == "suspend"
    reason = args.reason or ("suspended" if suspended else "resumed")
    admin = SQLiteKillSwitchAdmin(args.control_db)
    if args.tool:
        try:
            current = SQLiteKillSwitch(args.control_db).state(args.agent)
        except KillSwitchNotProvisioned as exc:
            _err(f"provision the agent before suspending a tool: {exc}")
            return 1
        tools = set(current.suspended_tools)
        (tools.add if suspended else tools.discard)(args.tool)
        admin.set(
            args.agent,
            suspended=current.suspended,
            reason=reason,
            set_by=args.by,
            suspended_tools=tools,
        )
    else:
        admin.set(args.agent, suspended=suspended, reason=reason, set_by=args.by)
    if args.db:
        AuditLog(SQLiteAuditStore(args.db)).append(
            AuditEvent(
                event_type=EventType.KILL_SWITCH,
                agent_id=args.agent,
                agent_version="n/a",
                run_id="admin",
                actor=f"user:{args.by}",
                tool=args.tool,
                decision=("tool_" if args.tool else "")
                + ("suspended" if suspended else ("resumed" if args.tool else "active")),
                reasons=[reason],
                raai_paras=[100, 142, 163, 166, 169],
                data={"suspended": suspended},
            )
        )
    target = f"{args.agent}/{args.tool}" if args.tool else args.agent
    _out(f"{target}: {'SUSPENDED' if suspended else 'active'} (set by {args.by})")
    return 0


def cmd_incident(args: argparse.Namespace) -> int:
    if args.action in ("list", "update", "resolve") and not os.path.exists(args.db):
        raise SystemExit(f"audit database {args.db} not found")
    log = IncidentLog(AuditLog(SQLiteAuditStore(args.db)), args.agent)
    try:
        if args.action == "list":
            for inc in log.list():
                _out(
                    f"{inc.id}  {inc.severity.value}  {inc.status:<8} {inc.opened_at[:19]}  "
                    f"{inc.title}" + (f"  ({len(inc.updates)} updates)" if inc.updates else "")
                )
                if args.verbose and inc.rca:
                    _out(f"    root cause: {inc.rca.root_cause}")
                    for a in inc.rca.corrective_actions:
                        _out(f"    action: {a}")
            return 0
        if not args.by:
            _err("--by is required")
            return 1
        by = f"user:{args.by}"
        if args.action == "open":
            if not args.title:
                _err("--title is required")
                return 1
            inc = log.open(
                args.title,
                severity=Severity(args.severity),
                source=args.source,
                by=by,
                description=args.description or "",
            )
        elif args.action == "update":
            inc = log.update(args.id, args.note or "", by=by)
        else:
            rca = RootCauseAnalysis(
                root_cause=args.root_cause or "",
                impact=args.impact or "",
                corrective_actions=args.action_item or [],
                controls_reviewed=args.control or [],
                lessons=args.lessons or "",
                customers_affected=args.customers_affected,
            )
            inc = log.resolve(args.id, rca, by=by)
    except (IncidentError, ValueError) as exc:  # pydantic ValidationError is a ValueError
        _err(f"refused: {exc}")
        return 1
    _out(f"{inc.id}: {inc.status} ({inc.severity.value}) {inc.title}")
    return 0


def _date(s: str) -> date:
    try:
        return date.fromisoformat(s)
    except ValueError as exc:
        raise SystemExit(f"not a date (YYYY-MM-DD): {s}") from exc


def cmd_evidence(args: argparse.Namespace) -> int:
    from sutraguard.evidence import Period, collect
    from sutraguard.evidence_html import render

    policy_path = Path(args.policy or f"policies/{args.agent}.yaml")
    try:
        policy = load_policy(policy_path)
    except (PolicyError, OSError) as exc:
        raise SystemExit(f"can't load {policy_path}: {exc}") from exc
    if policy.agent.id != args.agent:
        raise SystemExit(f"{policy_path} is the policy for '{policy.agent.id}', not '{args.agent}'")
    store = _existing_db(args.db)
    until = _date(args.to) if args.to else date.today()
    since = _date(args.since) if args.since else until - timedelta(days=30)
    if since > until:
        raise SystemExit("--from is after --to")
    evals = Path(args.evals) if args.evals else None
    if evals is not None and not evals.exists():
        raise SystemExit(f"eval results {evals} not found")
    pack = collect(
        policy=policy,
        policy_text=policy_path.read_text(encoding="utf-8"),
        store=store,
        control_map_path=Path(args.control_map),
        period=Period(since, until),
        eval_results_path=evals,
        anchor=Anchor.from_file(args.anchor) if args.anchor else None,
    )
    out = Path(args.out or f"evidence-{args.agent}-{since}-{until}.html")
    out.write_text(render(pack), encoding="utf-8", newline="\n")
    if args.json:
        Path(args.json).write_text(
            json.dumps(pack, indent=1) + "\n", encoding="utf-8", newline="\n"
        )
    status = "VERIFIED" if pack["integrity"]["verified"] else "TAMPERING DETECTED"
    _out(
        f"wrote {out} ({status}; {pack['integrity']['records']} audit records; "
        f"sha256 {pack['meta']['content_sha256'][:16]}...)"
    )
    return 0 if pack["integrity"]["verified"] else 2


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

    ini = sub.add_parser("init", help="write a starter policy for a new agent")
    ini.add_argument("agent", help="agent id, e.g. support-bot")
    ini.add_argument("--name", help="display name")
    ini.add_argument("--dir", default="policies", help="where to write <agent>.yaml")
    ini.add_argument("--home", default=".sutraguard", help="local SutraGuard data folder")
    ini.add_argument("--force", action="store_true")
    ini.set_defaults(func=cmd_init)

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
    ks.add_argument("--tool", help="suspend or resume only this tool (para 169)")
    ks.set_defaults(func=cmd_killswitch)

    evp = sub.add_parser("evidence", help="build the RAAI evidence pack (self-contained HTML)")
    evp.add_argument("--agent", required=True)
    evp.add_argument("--from", dest="since", help="first day, YYYY-MM-DD (default: 30 days back)")
    evp.add_argument("--to", help="last day, YYYY-MM-DD (default: today)")
    evp.add_argument("--policy", help="policy file (default: policies/<agent>.yaml)")
    evp.add_argument("--db", default=".sutraguard/audit.db", help="audit database")
    evp.add_argument("--control-map", default="docs/raai_control_map.yaml")
    evp.add_argument("--evals", help="eval results JSON, e.g. evals/results/results.json")
    evp.add_argument("--anchor", help="anchor file, to detect deleted trailing records")
    evp.add_argument("--out", help="HTML output path")
    evp.add_argument("--json", help="also write the pack data as JSON")
    evp.set_defaults(func=cmd_evidence)

    inc = sub.add_parser("incident", help="list, open, update or resolve AI incidents")
    inc.add_argument("action", choices=["list", "open", "update", "resolve"])
    inc.add_argument("--db", required=True, help="audit database (incidents live in the chain)")
    inc.add_argument("--agent", required=True)
    inc.add_argument("--id", help="incident id (update/resolve)")
    inc.add_argument("--by")
    inc.add_argument("--title")
    inc.add_argument("--severity", default="sev3", choices=[s.value for s in Severity])
    inc.add_argument("--source", default="manual")
    inc.add_argument("--description")
    inc.add_argument("--note")
    inc.add_argument("--root-cause")
    inc.add_argument("--impact")
    inc.add_argument("--action-item", action="append", help="corrective action (repeatable)")
    inc.add_argument("--control", action="append", help="control reviewed (repeatable)")
    inc.add_argument("--lessons")
    inc.add_argument("--customers-affected", type=int)
    inc.add_argument("-v", "--verbose", action="store_true")
    inc.set_defaults(func=cmd_incident)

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
