"""Cognito access-token checks for the dashboard APIs.

The Function URLs for the console and admin APIs are public (auth type NONE) so a browser
can call them; every request must carry a Cognito access token, verified here: RS256
signature against the user pool's JWKS, issuer, ``token_use == "access"``, client id and
expiry. Group membership (``cognito:groups``) decides what the user may do.

Groups: ``admin`` plus one group per reviewer role in the policy (``credit_officer``,
``senior_credit_officer``, ``customer_comms_reviewer``). A reviewer acts in a role only if
they are in that group.
"""

from __future__ import annotations

from typing import Any

import jwt

from gateway.http import HttpError, Request

ADMIN_GROUP = "admin"


class TokenVerifier:
    def __init__(self, issuer: str, client_id: str, jwks_client: Any = None) -> None:
        if not issuer or not client_id:
            raise ValueError("Cognito issuer and client id are required")
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self._jwks = jwks_client or jwt.PyJWKClient(
            f"{self.issuer}/.well-known/jwks.json", cache_keys=True, lifespan=3600
        )

    def verify(self, token: str) -> dict[str, Any]:
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                issuer=self.issuer,
                options={"require": ["exp", "iss", "sub", "token_use", "client_id"]},
            )
        except jwt.PyJWTError as exc:
            raise HttpError(401, f"invalid token: {exc}") from exc
        if claims.get("token_use") != "access":
            raise HttpError(401, "an access token is required")
        if claims.get("client_id") != self.client_id:
            raise HttpError(401, "token was issued to a different client")
        return claims

    def authenticate(self, req: Request) -> None:
        header = req.headers.get("authorization", "")
        if not header.lower().startswith("bearer "):
            raise HttpError(401, "missing bearer token")
        req.claims = self.verify(header[7:].strip())


def groups(req: Request) -> set[str]:
    return set(req.claims.get("cognito:groups", []))


def username(req: Request) -> str:
    return str(req.claims.get("username") or req.claims.get("sub", "unknown"))


def require_group(req: Request, *allowed: str) -> None:
    if not groups(req) & set(allowed):
        raise HttpError(403, f"needs one of: {', '.join(sorted(allowed))}")
