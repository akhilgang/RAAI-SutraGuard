# 7. A small SDK, and claim/report for approvals executed elsewhere

Date: 2026-12-17
Status: accepted

## Context

To be usable by teams other than ours, SutraGuard has to guard agents it doesn't host. Their
tools run in their own process, so the control plane can't execute an approved action for
them. That leaves a gap. An approval could be replayed with different arguments, or
executed after the kill switch was thrown.

## Decision

- `sutraguard.sdk` exposes one interface with two backends. `LocalGuard` uses the policy file
  and SQLite, with no network. `RemoteGuard` calls the deployed gateway with SigV4. Agent code
  wraps each tool call in `run.call(tool, fn, **args)`. A denial raises `ToolDenied`, and a
  needed approval raises `ApprovalPending` with the approval id.
- When a person approves, the agent **claims** the approval. The gateway checks that the
  argument hash matches what was approved, re-checks the kill switch and the policy with fresh
  context, and moves the approval APPROVED → EXECUTING atomically, so a second claim fails. The
  agent then **reports** the outcome (EXECUTED/FAILED), which is chained into the audit log.
- `sutraguard init <agent>` writes a starter policy (autonomous / needs-approval / forbidden
  examples with RAAI citations) that loads and lints straight away.

Rejected: publishing to PyPI now. `pip install git+https://…` is enough for a reference
implementation and avoids taking on a package name.

## Consequences

- The gateway can't prove the agent ran exactly the approved call. It proves the agent
  *claimed* that call and reported its outcome. Tools that matter should also check
  server-side; that note is in the README.
- One extra round trip per approved action.
