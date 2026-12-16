"""Append-only, SHA-256 hash-chained audit log and its verifier.

Threat model, stated plainly:

* Editing, inserting, reordering or deleting a record anywhere but the tail breaks the chain
  and ``verify`` reports exactly where.
* Deleting records from the tail, or rewriting the *whole* chain consistently, can only be
  caught against an anchor (a head ``seq`` + ``hash``) kept somewhere the writer can't change:
  a separate file here, a write-once S3 export in the AWS deployment.
* The chain proves integrity, not truth: a writer that lies at write time writes a valid chain.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sutraguard.audit.record import AuditEvent, AuditRecord, compute_hash
from sutraguard.audit.store import AuditStore, SeqConflict
from sutraguard.canonical import GENESIS_HASH


class AuditWriteError(RuntimeError):
    """The record could not be appended. Callers must treat the action as not permitted."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AuditLog:
    def __init__(
        self,
        store: AuditStore,
        clock: Callable[[], datetime] = _utcnow,
        id_factory: Callable[[], str] = lambda: str(uuid.uuid4()),
        max_retries: int = 20,
    ) -> None:
        self.store = store
        self._clock = clock
        self._new_id = id_factory
        self._max_retries = max_retries

    def append(self, event: AuditEvent) -> AuditRecord:
        for _ in range(self._max_retries):
            last = self.store.last()
            if last is None:
                seq, prev = 0, GENESIS_HASH
            else:
                seq, prev = int(last["seq"]) + 1, str(last["hash"])
            fields: dict[str, Any] = {
                **event.model_dump(mode="json"),
                "seq": seq,
                "record_id": self._new_id(),
                "timestamp": self._clock().isoformat(timespec="microseconds"),
                "prev_hash": prev,
            }
            fields["hash"] = compute_hash(fields)
            record = AuditRecord.model_validate(fields)
            try:
                self.store.put(record.body())
            except SeqConflict:
                continue
            return record
        raise AuditWriteError(f"could not append after {self._max_retries} attempts")

    def head(self) -> Anchor | None:
        last = self.store.last()
        if last is None:
            return None
        return Anchor(seq=int(last["seq"]), hash=str(last["hash"]))

    def records(self) -> list[AuditRecord]:
        """All records that parse. Use :func:`verify` before trusting them."""
        out = []
        for raw in self.store.iter_records():
            try:
                out.append(AuditRecord.model_validate(_strip_private(raw)))
            except ValidationError:
                continue
        return out


# --------------------------------------------------------------------------- anchors


@dataclass(frozen=True)
class Anchor:
    seq: int
    hash: str

    def to_json(self) -> str:
        return json.dumps(
            {"seq": self.seq, "hash": self.hash, "created_at": _utcnow().isoformat()}, indent=2
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Anchor:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(seq=int(data["seq"]), hash=str(data["hash"]))


# --------------------------------------------------------------------------- verification


@dataclass(frozen=True)
class VerifyError:
    seq: int | None
    kind: str
    message: str


@dataclass
class VerifyReport:
    records: int = 0
    head: Anchor | None = None
    errors: list[VerifyError] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def _strip_private(raw: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def verify(store: AuditStore, anchor: Anchor | None = None) -> VerifyReport:
    """Walk the chain from genesis and report every inconsistency found."""
    report = VerifyReport()
    expected_seq = 0
    prev_hash = GENESIS_HASH
    seen: dict[int, str] = {}

    for raw in store.iter_records():
        report.records += 1
        if "_malformed" in raw:
            report.errors.append(VerifyError(None, "malformed", "row is not a JSON object"))
            continue
        if "_row_seq" in raw:
            report.errors.append(
                VerifyError(
                    int(raw["_row_seq"]),
                    "seq_mismatch",
                    f"row key {raw['_row_seq']} holds a record claiming seq {raw.get('seq')}",
                )
            )
        clean = _strip_private(raw)
        try:
            rec = AuditRecord.model_validate(clean)
        except ValidationError as exc:
            seq = clean.get("seq") if isinstance(clean.get("seq"), int) else None
            report.errors.append(
                VerifyError(seq, "malformed", f"record fails schema: {exc.error_count()} error(s)")
            )
            continue

        if rec.seq != expected_seq:
            report.errors.append(
                VerifyError(rec.seq, "seq_gap", f"expected seq {expected_seq}, found {rec.seq}")
            )
        if rec.prev_hash != prev_hash:
            report.errors.append(
                VerifyError(
                    rec.seq,
                    "prev_hash_mismatch",
                    "prev_hash does not match the previous record's hash "
                    "(record inserted, deleted or reordered before this point)",
                )
            )
        recomputed = compute_hash(clean)
        if recomputed != rec.hash:
            report.errors.append(
                VerifyError(
                    rec.seq,
                    "hash_mismatch",
                    "stored hash does not match record contents (record was modified)",
                )
            )

        seen[rec.seq] = rec.hash
        # Continue from what is stored so one bad record yields one error, not a cascade.
        prev_hash = rec.hash
        expected_seq = rec.seq + 1
        report.head = Anchor(rec.seq, rec.hash)

    if anchor is not None:
        if anchor.seq not in seen:
            report.errors.append(
                VerifyError(
                    anchor.seq,
                    "truncated",
                    f"anchored record seq {anchor.seq} is missing (log truncated or replaced)",
                )
            )
        elif seen[anchor.seq] != anchor.hash:
            report.errors.append(
                VerifyError(
                    anchor.seq,
                    "anchor_mismatch",
                    "record at the anchored seq has a different hash (chain was rewritten)",
                )
            )
    return report
