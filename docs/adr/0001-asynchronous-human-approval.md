# ADR 0001: Human approval is asynchronous, not a paused agent run

**Status:** accepted (M2) · **RAAI:** paras 40-43, 140, 152; Annex step 5

## Context

LoanSathi can't approve, reject or message a customer without a person (Annex step 5). A
reviewer may take minutes or days to respond. LangGraph can pause a run with `interrupt()` and a
checkpointer, then resume it later. Lambda caps a run at 15 minutes, and a free-tier
checkpointer would need its own store.

## Decision

A `needs_approval` tool call becomes an item in an approvals queue and the agent is told it is
pending. The run continues or ends. When a reviewer approves, `ApprovalService.execute` runs
**exactly the approved arguments** (checked against a hash taken at submission). Before it does,
it re-reads the kill switch and re-checks the policy against fresh context from the system of
record. An approval decided before a suspension is marked `failed`, not deferred: after a
resume, it needs a fresh review.

## Consequences

- Runs stay short, so plain Lambda works without Step Functions or a checkpointer.
- The model never sees the human's decision within the same run. That's acceptable for
  pre-underwriting, where the human decision is the end of the agent's job.
- Pending and approved amounts count against the per-applicant exposure limit, so splitting
  one request into several small ones still escalates (anti-splitting, para 140).
- Reviewer identity is self-asserted in the local CLI. The deployed dashboard authenticates
  it (M5).
