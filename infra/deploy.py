"""One command to deploy, check and remove SutraGuard on AWS.

    python infra/deploy.py plan        # build the Lambda zip, terraform plan (nothing changes)
    python infra/deploy.py apply       # apply the saved plan, provision the kill switch
    python infra/deploy.py prove-iam   # live proof that only the admin role can flip it
    python infra/deploy.py smoke       # one scripted run + audit export + verification
    python infra/deploy.py user EMAIL GROUP...   # create a dashboard user (Cognito emails them)
    python infra/deploy.py destroy     # empty the buckets and remove everything

Uses your AWS CLI credentials (the admin path). `make deploy` / `make destroy` call this.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
INFRA = ROOT / "infra"
sys.path.insert(0, str(ROOT))


def tf(*args: str, capture: bool = False) -> str:
    exe = shutil.which("terraform")
    if exe is None:
        raise SystemExit("terraform not found on PATH")
    res = subprocess.run(
        [exe, *args],
        cwd=INFRA,
        check=False,
        capture_output=capture,
        text=True,
    )
    if res.returncode != 0:
        raise SystemExit(f"terraform {args[0]} failed" + (f":\n{res.stderr}" if capture else ""))
    return res.stdout if capture else ""


def outputs() -> dict[str, Any]:
    raw = json.loads(tf("output", "-json", capture=True))
    if not raw:
        raise SystemExit("no Terraform outputs: run `deploy.py apply` first")
    return {k: v["value"] for k, v in raw.items()}


def session() -> Any:
    import boto3

    raw = json.loads(tf("output", "-json", capture=True) or "{}")
    region = raw.get("region", {}).get("value") or "ap-south-1"
    return boto3.session.Session(region_name=region)


def _build() -> None:
    from infra.build import build

    build()


def cmd_plan(_: argparse.Namespace) -> None:
    if not (INFRA / "terraform.tfvars").exists():
        raise SystemExit(
            "copy infra/terraform.tfvars.example to infra/terraform.tfvars and "
            "set alert_email first"
        )
    _build()
    tf("init", "-input=false")
    tf("plan", "-input=false", "-out=tfplan")
    print("\nplan saved to infra/tfplan; review it, then: python infra/deploy.py apply")


def cmd_apply(_: argparse.Namespace) -> None:
    if not (INFRA / "tfplan").exists():
        raise SystemExit("no saved plan: run `python infra/deploy.py plan` first")
    tf("apply", "-input=false", "tfplan")
    (INFRA / "tfplan").unlink()
    cmd_provision(argparse.Namespace())
    o = outputs()
    print(f"\ndashboard: {o['dashboard_url']}\ngateway:   {o['gateway_url']}")
    print("next: confirm the SNS email, create a user (deploy.py user), run deploy.py prove-iam")


def _backends() -> Any:
    from gateway.backends import Backends
    from gateway.config import Settings

    o = outputs()
    fn = o["function_names"]["console"]
    env = session().client("lambda").get_function_configuration(FunctionName=fn)
    return Backends(
        Settings.from_env(env["Environment"]["Variables"] | {"AWS_REGION": session().region_name}),
        session=session(),
    )


def cmd_provision(_: argparse.Namespace) -> None:
    """Create LoanSathi's kill-switch item (active) and record that in the audit log."""
    from demo_agent.runner import set_kill_switch

    b = _backends()
    try:
        state = b.kill_reader().state("loansathi")
        print(f"kill switch already provisioned (suspended={state.suspended})")
        return
    except Exception:  # noqa: S110 - not provisioned yet
        pass
    import getpass

    by = f"deploy:{getpass.getuser()}"
    set_kill_switch(b.loansathi(admin=True), suspended=False, by=by, reason="provisioned")
    print("kill switch provisioned: loansathi active")


def cmd_prove_iam(_: argparse.Namespace) -> None:
    """Ask every function, under its own role, to try writing the kill switch."""
    o = outputs()
    lam = session().client("lambda")
    failures = []
    for name, fn in sorted(o["function_names"].items()):
        resp = lam.invoke(FunctionName=fn, Payload=json.dumps({"selftest": "iam"}).encode())
        res = json.loads(resp["Payload"].read())
        if "writes" not in res:
            failures.append(f"{name}: {res}")
            continue
        expect_write = name == "admin"
        ok = res["can_write_kill_switch"] == expect_write
        mark = "ok " if ok else "BAD"
        print(
            f"[{mark}] {name:<8} read={res['read']:<8} "
            + ", ".join(f"{k}: {v}" for k, v in res["writes"].items())
        )
        if not ok:
            failures.append(name)
    if failures:
        raise SystemExit(f"IAM proof FAILED for: {', '.join(map(str, failures))}")
    print("\nonly the admin role can write the kill switch (RAAI para 142)")


def cmd_smoke(_: argparse.Namespace) -> None:
    o = outputs()
    lam = session().client("lambda")

    def call(fn: str, payload: dict[str, Any]) -> Any:
        r = lam.invoke(FunctionName=o["function_names"][fn], Payload=json.dumps(payload).encode())
        body = json.loads(r["Payload"].read())
        if "FunctionError" in r:
            raise SystemExit(f"{fn} failed: {body}")
        return body

    print("agent:", call("agent", {"application_id": "APP-0001", "mode": "scripted"}))
    print("jobs: ", call("jobs", {"job": "export"}))


def cmd_user(a: argparse.Namespace) -> None:
    o = outputs()
    cog = session().client("cognito-idp")
    cog.admin_create_user(
        UserPoolId=o["user_pool_id"],
        Username=a.email,
        UserAttributes=[
            {"Name": "email", "Value": a.email},
            {"Name": "email_verified", "Value": "true"},
        ],
        DesiredDeliveryMediums=["EMAIL"],
    )
    for g in a.groups:
        cog.admin_add_user_to_group(UserPoolId=o["user_pool_id"], Username=a.email, GroupName=g)
    print(f"created {a.email} in {', '.join(a.groups)}; Cognito emailed a temporary password")


def cmd_destroy(a: argparse.Namespace) -> None:
    if not a.yes:
        raise SystemExit(
            "this deletes every SutraGuard resource and the audit data; re-run with --yes"
        )
    try:
        bucket = outputs()["artifact_bucket"]
    except SystemExit:
        bucket = None
    if bucket:
        s3 = session().client("s3")
        n = 0
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(
                    Bucket=bucket,
                    Key=v["Key"],
                    VersionId=v["VersionId"],
                    BypassGovernanceRetention=True,
                )
                n += 1
        print(f"emptied {bucket} ({n} object versions, governance retention bypassed)")
    tf("destroy", "-input=false", "-auto-approve")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").set_defaults(func=lambda _: _build())
    sub.add_parser("plan").set_defaults(func=cmd_plan)
    sub.add_parser("apply").set_defaults(func=cmd_apply)
    sub.add_parser("provision").set_defaults(func=cmd_provision)
    sub.add_parser("prove-iam").set_defaults(func=cmd_prove_iam)
    sub.add_parser("smoke").set_defaults(func=cmd_smoke)
    u = sub.add_parser("user")
    u.add_argument("email")
    u.add_argument(
        "groups",
        nargs="+",
        choices=["admin", "credit_officer", "senior_credit_officer", "customer_comms_reviewer"],
    )
    u.set_defaults(func=cmd_user)
    d = sub.add_parser("destroy")
    d.add_argument("--yes", action="store_true")
    d.set_defaults(func=cmd_destroy)
    sub.add_parser("outputs").set_defaults(func=lambda _: print(json.dumps(outputs(), indent=2)))
    a = ap.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
