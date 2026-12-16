"""AI incident records with root-cause analysis (RAAI paras 168-170).

Incidents are not kept in a separate table: every step (opened, update, resolved) is an
``incident`` event in the same hash-chained audit log as the decisions it concerns, so the
incident history is as tamper-evident as the rest of the evidence. :class:`IncidentLog`
folds those events into :class:`Incident` objects.

Auto-opened incidents (LLM outage, unreadable control store) are de-duplicated by
``source``: while one is open, a recurrence is added as an update instead of a new incident.
The root-cause analysis itself is written by a person; the log only insists that it exists
and names a cause, the impact and at least one corrective action before an incident closes.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from sutraguard import raai
from sutraguard.audit.chain import AuditLog
from sutraguard.audit.record import AuditEvent, AuditRecord, EventType


class Severity(StrEnum):
    SEV1 = "sev1"  # customer harm or regulatory breach
    SEV2 = "sev2"  # a control failed or was unavailable
    SEV3 = "sev3"  # degraded service, fallback served
    SEV4 = "sev4"  # near miss, no impact


class IncidentError(ValueError):
    pass


class RootCauseAnalysis(BaseModel):
    """Para 170: root cause, control review and what changes as a result."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    root_cause: str = Field(min_length=20)
    impact: str = Field(min_length=5)
    corrective_actions: list[str] = Field(min_length=1)
    controls_reviewed: list[str] = Field(default_factory=list)
    customers_affected: int | None = Field(default=None, ge=0)
    lessons: str = ""


@dataclass
class IncidentUpdate:
    at: str
    by: str
    note: str
    seq: int


@dataclass
class Incident:
    id: str
    title: str
    severity: Severity
    source: str
    opened_at: str
    opened_by: str
    description: str
    status: str = "open"
    related_runs: list[str] = field(default_factory=list)
    updates: list[IncidentUpdate] = field(default_factory=list)
    resolved_at: str | None = None
    resolved_by: str | None = None
    rca: RootCauseAnalysis | None = None
    audit_seqs: list[int] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "source": self.source,
            "status": self.status,
            "opened_at": self.opened_at,
            "opened_by": self.opened_by,
            "description": self.description,
            "related_runs": self.related_runs,
            "updates": [u.__dict__ for u in self.updates],
            "resolved_at": self.resolved_at,
            "resolved_by": self.resolved_by,
            "rca": self.rca.model_dump() if self.rca else None,
            "audit_seqs": self.audit_seqs,
        }


PARAS = {"opened": (168,), "update": (168, 169), "resolved": (170,)}


class IncidentLog:
    def __init__(
        self,
        audit: AuditLog,
        agent_id: str,
        agent_version: str = "n/a",
        id_factory: Callable[[], str] | None = None,
    ) -> None:
        self.audit = audit
        self.agent_id = agent_id
        self.agent_version = agent_version
        self._new_id = id_factory or (lambda: "INC-" + secrets.token_hex(4).upper())

    # ------------------------------------------------------------------ writing

    def _append(
        self,
        action: str,
        incident_id: str,
        by: str,
        data: dict[str, Any],
        run_id: str = "incident",
        paras: Iterable[int] = (),
    ) -> AuditRecord:
        return self.audit.append(
            AuditEvent(
                event_type=EventType.INCIDENT,
                agent_id=self.agent_id,
                agent_version=self.agent_version,
                run_id=run_id,
                actor=by,
                decision=f"incident_{action}",
                raai_paras=list(raai.merge(PARAS[action], tuple(paras), raai.TRACEABILITY)),
                data={"incident_id": incident_id, "action": action, **data},
            )
        )

    def open(
        self,
        title: str,
        *,
        severity: Severity,
        source: str,
        by: str,
        description: str = "",
        run_id: str | None = None,
        dedupe: bool = False,
        paras: Iterable[int] = (),
    ) -> Incident:
        """Open an incident. With ``dedupe``, a recurrence of an open one becomes an update.

        ``paras`` adds RAAI paragraphs specific to the cause (e.g. 123 for a provider outage).
        """
        if not title.strip():
            raise IncidentError("an incident needs a title")
        if dedupe:
            for inc in self.list():
                if inc.status == "open" and inc.source == source:
                    return self.update(
                        inc.id,
                        f"recurrence: {description or title}",
                        by=by,
                        run_id=run_id,
                        paras=paras,
                    )
        iid = self._new_id()
        self._append(
            "opened",
            iid,
            by,
            {
                "title": title,
                "severity": Severity(severity).value,
                "source": source,
                "description": description,
                "related_run": run_id,
            },
            run_id=run_id or "incident",
            paras=paras,
        )
        return self.get(iid)

    def update(
        self,
        incident_id: str,
        note: str,
        *,
        by: str,
        run_id: str | None = None,
        paras: Iterable[int] = (),
    ) -> Incident:
        inc = self.get(incident_id)
        if inc.status != "open":
            raise IncidentError(f"{incident_id} is {inc.status}")
        self._append(
            "update",
            incident_id,
            by,
            {"note": note, "related_run": run_id},
            run_id=run_id or "incident",
            paras=paras,
        )
        return self.get(incident_id)

    def resolve(self, incident_id: str, rca: RootCauseAnalysis, *, by: str) -> Incident:
        inc = self.get(incident_id)
        if inc.status != "open":
            raise IncidentError(f"{incident_id} is already {inc.status}")
        if by.startswith("agent:"):
            raise IncidentError("an agent can't close an incident about itself")
        self._append("resolved", incident_id, by, {"rca": rca.model_dump()})
        return self.get(incident_id)

    # ------------------------------------------------------------------ reading

    def get(self, incident_id: str) -> Incident:
        for inc in self.list():
            if inc.id == incident_id:
                return inc
        raise IncidentError(f"no incident {incident_id}")

    def list(self, records: Sequence[AuditRecord] | None = None) -> list[Incident]:
        return fold(self.audit.records() if records is None else records)


def fold(records: Iterable[AuditRecord]) -> list[Incident]:
    """Incidents from audit records, in the order they were opened."""
    incidents: dict[str, Incident] = {}
    for r in records:
        if r.event_type is not EventType.INCIDENT or "incident_id" not in r.data:
            continue
        d, iid = r.data, str(r.data["incident_id"])
        action = d.get("action")
        if action == "opened":
            incidents[iid] = Incident(
                iid,
                str(d.get("title", "")),
                Severity(d.get("severity", "sev3")),
                str(d.get("source", "")),
                r.timestamp,
                r.actor,
                str(d.get("description", "")),
            )
            inc = incidents[iid]
        elif iid in incidents:
            inc = incidents[iid]
            if action == "update":
                inc.updates.append(
                    IncidentUpdate(r.timestamp, r.actor, str(d.get("note", "")), r.seq)
                )
            elif action == "resolved":
                inc.status = "resolved"
                inc.resolved_at, inc.resolved_by = r.timestamp, r.actor
                inc.rca = RootCauseAnalysis.model_validate(d["rca"])
        else:
            continue
        inc.audit_seqs.append(r.seq)
        run = d.get("related_run")
        if run and run not in inc.related_runs:
            inc.related_runs.append(str(run))
    return list(incidents.values())
