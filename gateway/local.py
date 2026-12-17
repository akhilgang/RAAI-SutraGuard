"""Run the whole AWS stack on your machine: no AWS account, no Docker.

    python -m gateway.local            # then open http://127.0.0.1:8787

DynamoDB, S3 and SSM are emulated in-process by moto, the dashboard is served from
``dashboard/``, and requests go to the same Lambda handlers that run in AWS. Sign-in is
replaced by a local dev token for an ``admin`` user in every reviewer group; that code path
exists only in this module, which is never deployed. Everything is in memory and is lost
when you stop the server.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD = ROOT / "dashboard"
DEV_TOKEN = "local-dev-token"  # noqa: S105 - not a secret; only accepted by this local server
DEV_GROUPS = ["admin", "credit_officer", "senior_credit_officer", "customer_comms_reviewer"]
STATIC = {
    "/": "index.html",
    "/index.html": "index.html",
    "/app.js": "app.js",
    "/style.css": "style.css",
}
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}


class _DevVerifier:
    def authenticate(self, req: Any) -> None:
        from gateway.http import HttpError

        if req.headers.get("authorization", "") != f"Bearer {DEV_TOKEN}":
            raise HttpError(401, "missing bearer token")
        req.claims = {"username": "local.admin", "cognito:groups": DEV_GROUPS}


def build(seed: bool = True) -> Any:
    """Start moto, create the tables and bucket, wire the handlers. Returns the handlers module."""
    for k, v in (
        ("AWS_ACCESS_KEY_ID", "local"),
        ("AWS_SECRET_ACCESS_KEY", "local"),
        ("AWS_DEFAULT_REGION", "ap-south-1"),
    ):
        os.environ.setdefault(k, v)
    from moto import mock_aws

    mock = mock_aws()
    mock.start()
    import boto3

    from gateway import handlers as h
    from gateway.backends import Backends
    from gateway.config import Settings
    from gateway.dynamodb import DynamoDBKillSwitchAdmin, create_control_table
    from gateway.stores import create_tables

    session = boto3.session.Session(region_name="ap-south-1")
    ddb = session.client("dynamodb")
    create_control_table(ddb, "sg-control")
    create_tables(ddb, audit="sg-audit", state="sg-state")
    session.client("s3").create_bucket(
        Bucket="sg-local", CreateBucketConfiguration={"LocationConstraint": "ap-south-1"}
    )
    session.client("ssm").put_parameter(
        Name="/sg/pii", Value=os.urandom(16).hex(), Type="SecureString"
    )
    settings = Settings(
        region="ap-south-1",
        audit_table="sg-audit",
        state_table="sg-state",
        control_table="sg-control",
        artifact_bucket="sg-local",
        pii_key_param="/sg/pii",
        agent_function="local-agent",
        scratch_dir=str(ROOT / ".sutraguard" / "local-scratch"),
    )
    backends = Backends(settings, session=session)
    real_client = session.client

    class _LocalLambda:  # /runs invokes the agent asynchronously; do it on a thread here
        def invoke(self, FunctionName: str, InvocationType: str, Payload: bytes) -> None:
            threading.Thread(
                target=h.agent_handler, args=(json.loads(Payload),), daemon=True
            ).start()

    backends._session.client = (  # type: ignore[method-assign]
        lambda name, **kw: _LocalLambda() if name == "lambda" else real_client(name, **kw)
    )
    # presigned S3 links can't reach moto from a browser; serve stored files from /files/ instead
    backends.s3.generate_presigned_url = lambda op, ExpiresIn, Params: f"/files/{Params['Key']}"
    h.set_backends(backends)
    h._verifier = _DevVerifier()  # type: ignore[assignment]
    DynamoDBKillSwitchAdmin("sg-control", ddb).set(
        "loansathi", suspended=False, reason="provisioned (local)", set_by="local.admin"
    )
    if seed:
        for app_id, mode in (
            ("APP-0001", "scripted"),
            ("APP-0002", "scripted"),
            ("APP-0003", "scripted"),
            ("APP-0007", "compromised"),
        ):
            h.agent_handler({"application_id": app_id, "mode": mode})
    return h


def serve(port: int = 8787, seed: bool = True) -> None:
    h = build(seed)
    base = f"http://127.0.0.1:{port}"
    config_js = (
        "window.SG_CONFIG = "
        + json.dumps(
            {
                "consoleUrl": "/console",
                "adminUrl": "/admin",
                "devToken": DEV_TOKEN,
            }
        )
        + ";\n"
    ).encode()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, ctype: str, headers: Any = None) -> None:
            self.send_response(status)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(body)))
            for k, v in (headers or {}).items():
                if k.lower() not in ("content-type", "content-length"):
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _api(self, method: str) -> None:
            prefix, _, rest = self.path.partition("?")[0].lstrip("/").partition("/")
            query = self.path.partition("?")[2]
            n = int(self.headers.get("content-length") or 0)
            event = {
                "rawPath": "/" + rest,
                "headers": dict(self.headers.items()),
                "queryStringParameters": dict(p.split("=", 1) for p in query.split("&") if "=" in p)
                or None,
                "requestContext": {"http": {"method": method}},
                "body": self.rfile.read(n).decode() if n else None,
            }
            fn = h.console_handler if prefix == "console" else h.admin_handler
            resp = fn(event)
            self._send(
                resp["statusCode"], resp["body"].encode(), "application/json", resp["headers"]
            )

        def do_GET(self) -> None:
            path = self.path.partition("?")[0]
            if path.startswith(("/console/", "/admin/")):
                return self._api("GET")
            if path.startswith("/files/evidence/"):
                b = h.backends()
                obj = b.s3.get_object(Bucket=b.settings.artifact_bucket, Key=path[len("/files/") :])
                return self._send(200, obj["Body"].read(), TYPES[".html"])
            if path == "/config.js":
                return self._send(200, config_js, TYPES[".js"])
            name = STATIC.get(path)
            if name is None:
                return self._send(404, b"not found", "text/plain")
            f = DASHBOARD / name
            return self._send(200, f.read_bytes(), TYPES[f.suffix])

        def do_POST(self) -> None:
            if self.path.startswith(("/console/", "/admin/")):
                return self._api("POST")
            return self._send(404, b"not found", "text/plain")

        def do_OPTIONS(self) -> None:
            self._send(204, b"", "text/plain")

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"SutraGuard local console: {base}  (Ctrl+C to stop; data is in memory)")
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--no-seed", action="store_true", help="start with an empty log")
    a = ap.parse_args()
    serve(a.port, seed=not a.no_seed)


if __name__ == "__main__":
    main()
