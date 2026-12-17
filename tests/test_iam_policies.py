"""Offline proof of the IAM design (para 142): render the Terraform policy templates and
evaluate them with a small IAM evaluator (explicit Deny wins, then Allow, else implicit
deny). `python infra/deploy.py prove-iam` repeats the check against the live roles."""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

import pytest

POLICIES = Path(__file__).resolve().parents[1] / "infra" / "policies"
ACCT = "123456789012"
DDB = f"arn:aws:dynamodb:ap-south-1:{ACCT}:table"
CONTROL, AUDIT, STATE = f"{DDB}/sg-control", f"{DDB}/sg-audit", f"{DDB}/sg-state"
BUCKET = "arn:aws:s3:::sg-artifacts"
AGENT_FN = f"arn:aws:lambda:ap-south-1:{ACCT}:function:sg-agent"
ROLES = ["gateway", "agent", "console", "admin", "jobs"]
NON_ADMIN = [r for r in ROLES if r != "admin"]


def _render(name: str, vars_: dict[str, str]) -> str:
    text = (POLICIES / name).read_text(encoding="utf-8")
    return re.sub(r"\$\{(\w+)\}", lambda m: vars_[m.group(1)], text)


def policy(role: str) -> dict[str, Any]:
    v = {
        "log_group_arn": f"arn:aws:logs:ap-south-1:{ACCT}:log-group:/aws/lambda/sg-{role}",
        "audit_arn": AUDIT,
        "state_arn": STATE,
        "control_arn": CONTROL,
        "bucket_arn": BUCKET,
        "region": "ap-south-1",
        "agent_fn_arn": AGENT_FN,
        "ssm_params": json.dumps([f"arn:aws:ssm:ap-south-1:{ACCT}:parameter/sg/pii"]),
    }
    v["common"] = _render("_common.json.tftpl", v)
    v["deny_killswitch"] = _render("_deny_killswitch.json.tftpl", v)
    doc: dict[str, Any] = json.loads(_render(f"{role}.json.tftpl", v))
    return doc


def _match(patterns: str | list[str], value: str) -> bool:
    pats = [patterns] if isinstance(patterns, str) else patterns
    return any(fnmatch.fnmatchcase(value.lower(), p.lower()) for p in pats)


def decide(role: str, action: str, resource: str) -> str:
    allowed = False
    for st in policy(role)["Statement"]:
        if "Action" in st:
            hit = _match(st["Action"], action)
        else:
            hit = not _match(st["NotAction"], action)
        if not hit or not _match(st["Resource"], resource):
            continue
        if st["Effect"] == "Deny":
            return "explicit_deny"
        allowed = True
    return "allow" if allowed else "implicit_deny"


WRITES = [
    "dynamodb:PutItem",
    "dynamodb:UpdateItem",
    "dynamodb:DeleteItem",
    "dynamodb:BatchWriteItem",
    "dynamodb:PartiQLUpdate",
    "dynamodb:DeleteTable",
    "dynamodb:UpdateTable",
    "dynamodb:RestoreTableFromBackup",
]


@pytest.mark.parametrize("role", NON_ADMIN)
def test_only_admin_can_write_the_kill_switch(role: str) -> None:
    assert decide(role, "dynamodb:GetItem", CONTROL) == "allow"
    for action in WRITES:
        assert decide(role, action, CONTROL) == "explicit_deny", (role, action)


def test_admin_writes_items_but_cannot_drop_the_table() -> None:
    assert decide("admin", "dynamodb:PutItem", CONTROL) == "allow"
    for action in ("dynamodb:DeleteItem", "dynamodb:UpdateItem", "dynamodb:DeleteTable"):
        assert decide("admin", action, CONTROL) == "explicit_deny"


@pytest.mark.parametrize("role", ROLES)
def test_audit_log_is_append_only_for_everyone(role: str) -> None:
    assert decide(role, "dynamodb:PutItem", AUDIT) == "allow"
    assert decide(role, "dynamodb:Query", AUDIT) == "allow"
    for action in (
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem",
        "dynamodb:DeleteTable",
        "dynamodb:PartiQLDelete",
    ):
        assert decide(role, action, AUDIT) == "explicit_deny", (role, action)


def test_anchors_cannot_be_undone_by_the_writer() -> None:
    anchor = f"{BUCKET}/anchors/2026.json"
    assert decide("jobs", "s3:PutObject", anchor) == "allow"
    for action in ("s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"):
        assert decide("jobs", action, anchor) == "explicit_deny"
    for role in ("gateway", "agent", "console", "admin"):
        assert decide(role, "s3:PutObject", anchor) == "implicit_deny", role


def test_least_privilege_elsewhere() -> None:
    assert decide("console", "lambda:InvokeFunction", AGENT_FN) == "allow"
    for role in ("gateway", "agent", "admin", "jobs"):
        assert decide(role, "lambda:InvokeFunction", AGENT_FN) == "implicit_deny"
    assert decide("agent", "s3:PutObject", f"{BUCKET}/evidence/x.html") == "implicit_deny"
    assert decide("console", "s3:PutObject", f"{BUCKET}/policies/x.yaml") == "implicit_deny"
    assert decide("gateway", "iam:PassRole", "*") == "implicit_deny"
    assert decide("agent", "dynamodb:Scan", STATE) == "implicit_deny"
    # every role must be able to list policies/ (S3 hides "no such key" from roles that can't),
    # but none can delete them
    for role in ROLES:
        assert decide(role, "s3:ListBucket", BUCKET) == "allow", role
        assert decide(role, "s3:DeleteObject", f"{BUCKET}/policies/x.yaml") != "allow", role


def test_every_template_is_valid_json_with_sids() -> None:
    for role in ROLES:
        sids = [s.get("Sid") for s in policy(role)["Statement"]]
        assert all(sids)
        assert len(sids) == len(set(sids)), role


def test_monitoring_stays_inside_cloudwatch_free_tier() -> None:
    """docs/cost.md assumes at most 10 custom metrics and 10 alarms (always free)."""
    tf = (POLICIES.parent / "monitoring.tf").read_text(encoding="utf-8")
    metrics = set(re.findall(r'metric = "(\w+)"', tf))
    alarm_block = tf.split("alarms = {", 1)[1].split("\n  }\n", 1)[0]
    alarms = len(re.findall(r"^    [\w-]+\s+= \{", alarm_block, flags=re.M))
    error_alarms = len(re.findall(r'"(\w+)"', re.search(r"toset\(\[(.*?)\]\)", tf).group(1)))  # type: ignore[union-attr]
    assert len(metrics) <= 10, metrics
    assert alarms + error_alarms <= 10, (alarms, error_alarms)
    assert (len(metrics), alarms + error_alarms) == (5, 7)  # what docs/cost.md states
