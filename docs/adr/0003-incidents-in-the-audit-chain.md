# 3. Incidents and drills are records in the audit chain

Date: 2026-12-17
Status: accepted

## Context

RAAI paras 168-170 ask for incidents to be recorded, contained, investigated and closed with a
root-cause analysis; paras 163-164 ask for periodic tests of suspension and fallback. The
evidence pack has to show both for a chosen period, and a reader has to be able to trust that
an incident wasn't quietly edited or deleted afterwards.

Options:

1. A separate incidents table (or ticketing system) with its own history.
2. Incident and drill events appended to the existing hash-chained audit log, with the current
   state of each incident folded from its events.

## Decision

Option 2. `IncidentLog` writes `INCIDENT` events (`opened`, `update`, `resolved`) and drill
results are `KILL_SWITCH` events (`drill_passed` / `drill_failed`). State is derived by
replaying the log; nothing is updated in place.

- The integrity guarantee we already have (and that `verify` checks, optionally against an
  external anchor) covers incidents and drills too. Rewriting an RCA after the fact breaks the
  chain.
- One source for the evidence pack: every runtime figure in it is read from the verified log.
- Rules are enforced on write: an incident can't be resolved without root cause (20+ chars),
  impact and at least one corrective action, and `agent:*` actors can't resolve incidents.
- Automatic sources (`llm_outage`, `kill_switch_unreadable`) dedupe onto the open incident of
  the same source, so an outage that hits fifty applications is one incident with fifty
  related runs.

## Consequences

- Listing incidents means replaying the agent's log. Fine at this scale; at real volume the
  fold would be cached or materialised, with the chain still the source of truth.
- A typo in an RCA can't be fixed in place; it takes a new update event. That's the point.
- Incidents found outside the runtime (e.g. by a red-team exercise) are opened by hand with
  `sutraguard incident open`; nothing opens them from CI yet.
