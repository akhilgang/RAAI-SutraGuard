"""Canonical JSON + hashing helpers shared by the policy loader and the audit log.

Hashes must be reproducible across machines and Python versions, so serialisation is pinned:
sorted keys, no whitespace, UTF-8, and floats rejected in favour of integers/strings where we
control the schema. (Floats from callers are allowed but serialised with repr-stable json.)
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data: str) -> str:
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).hexdigest()
