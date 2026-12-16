"""Keep personal data out of the audit log while keeping records correlatable.

* Arguments the policy marks ``pii: true`` are replaced by a keyed HMAC-SHA256 digest, so the
  same PAN maps to the same token within one deployment but can't be brute-forced from the
  log alone (a plain SHA-256 of a PAN can: the PAN space is small).
* Arguments the policy doesn't describe at all (unlisted tools, unexpected keys) are treated
  as untrusted: digest plus type and length, never the raw value.
* Without a key, digests are replaced by a fixed marker.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from sutraguard.canonical import canonical_json, hmac_hex
from sutraguard.policy.models import ToolRule

REDACTED = "[REDACTED]"


def _token(value: Any, key: bytes | None) -> str:
    if key is None:
        return REDACTED
    try:
        material = canonical_json(value).decode("utf-8")
    except (TypeError, ValueError):
        material = repr(value)
    return "hmac:" + hmac_hex(key, material)[:32]


def _shape(value: Any) -> str:
    size = len(value) if isinstance(value, str | bytes | list | dict) else None
    return type(value).__name__ + (f"[{size}]" if size is not None else "")


def redact_args(
    args: Mapping[str, Any], rule: ToolRule | None, key: bytes | None
) -> dict[str, Any]:
    if not isinstance(args, Mapping):
        return {"_unparseable_args": _shape(args)}
    out: dict[str, Any] = {}
    for name, value in args.items():
        spec = rule.args.get(name) if rule is not None else None
        if spec is None:
            out[str(name)] = {"untrusted": _token(value, key), "shape": _shape(value)}
        elif spec.pii:
            out[str(name)] = _token(value, key)
        else:
            try:
                canonical_json(value)
            except (TypeError, ValueError):
                out[str(name)] = {"unserialisable": _shape(value)}
            else:
                out[str(name)] = value
    return out
