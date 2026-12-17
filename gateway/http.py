"""A very small router for Lambda Function URL events (payload format 2.0).

No framework: the handlers are a dozen routes, and every dependency adds cold-start time
and package size.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Request:
    method: str
    path: str
    headers: dict[str, str]
    query: dict[str, str]
    raw_body: str
    params: dict[str, str] = field(default_factory=dict)
    claims: dict[str, Any] = field(default_factory=dict)  # verified Cognito claims
    caller_arn: str = ""  # IAM principal, when the URL uses AWS_IAM auth

    @classmethod
    def from_event(cls, event: dict[str, Any]) -> Request:
        ctx = event.get("requestContext", {})
        body = event.get("body") or ""
        if event.get("isBase64Encoded"):
            body = base64.b64decode(body).decode("utf-8")
        iam = (ctx.get("authorizer") or {}).get("iam") or {}
        return cls(
            method=ctx.get("http", {}).get("method", "GET").upper(),
            path=event.get("rawPath", "/"),
            headers={k.lower(): v for k, v in (event.get("headers") or {}).items()},
            query=dict(event.get("queryStringParameters") or {}),
            raw_body=body,
            caller_arn=str(iam.get("userArn", "")),
        )

    def json(self) -> dict[str, Any]:
        if not self.raw_body:
            return {}
        try:
            val = json.loads(self.raw_body)
        except json.JSONDecodeError as exc:
            raise HttpError(400, f"body is not valid JSON: {exc.msg}") from exc
        if not isinstance(val, dict):
            raise HttpError(400, "body must be a JSON object")
        return val

    def field(self, body: dict[str, Any], name: str, kind: type = str) -> Any:
        if name not in body:
            raise HttpError(400, f"'{name}' is required")
        if not isinstance(body[name], kind) or (kind is int and isinstance(body[name], bool)):
            raise HttpError(400, f"'{name}' must be {kind.__name__}")
        return body[name]


Handler = Callable[[Request], Any]


class Router:
    def __init__(self, allowed_origin: str = "*") -> None:
        self._routes: list[tuple[str, re.Pattern[str], Handler]] = []
        self.allowed_origin = allowed_origin
        self.before: Callable[[Request], None] | None = None

    def route(self, method: str, pattern: str) -> Callable[[Handler], Handler]:
        regex = re.compile("^" + re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", pattern) + "/?$")

        def deco(fn: Handler) -> Handler:
            self._routes.append((method.upper(), regex, fn))
            return fn

        return deco

    def __call__(self, event: dict[str, Any], context: Any = None) -> dict[str, Any]:
        req = Request.from_event(event)
        if req.method == "OPTIONS":
            return self._response(204, None)
        try:
            for method, regex, fn in self._routes:
                m = regex.match(req.path)
                if m and method == req.method:
                    req.params = m.groupdict()
                    if self.before is not None:
                        self.before(req)
                    return self._response(200, fn(req))
            if any(regex.match(req.path) for _, regex, _ in self._routes):
                raise HttpError(405, "method not allowed")
            raise HttpError(404, f"no route for {req.path}")
        except HttpError as exc:
            return self._response(exc.status, {"error": exc.message})

    def _response(self, status: int, body: Any) -> dict[str, Any]:
        headers = {
            "content-type": "application/json",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
            "access-control-allow-origin": self.allowed_origin,
            "access-control-allow-headers": "authorization,content-type",
            "access-control-allow-methods": "GET,POST,OPTIONS",
        }
        return {
            "statusCode": status,
            "headers": headers,
            "body": "" if body is None else json.dumps(body, default=str),
        }
