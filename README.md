# SutraGuard

A runtime control plane that makes AI agents meet the RBI's
*Guidance on Responsible Adoption of Artificial Intelligence (RAAI Guidance) in the Financial Sector, 2026*
(RBI/2026-27/327). Every tool call an agent makes passes through SutraGuard first. The call is
checked against a deterministic policy and recorded in a tamper-evident log, and the record
cites the RAAI paragraph(s) that motivated the decision.

> **Not legal advice.** The RAAI Guidance is voluntary; this is a reference implementation.

## Status

| Milestone | State |
|---|---|
| M1: policy engine, hash-chained audit log, `verify` CLI (local) | ✅ done |
| M2: LoanSathi agent (LangGraph), approvals queue, kill switch | next |
| M3: eval and red-team suite, GitHub Action | |
| M4: evidence pack with RAAI coverage matrix | |
| M5: AWS deployment, dashboard, budget alarm | |
| M6: README polish, ADRs, MCP proxy | |

## Quickstart (M1)

```powershell
python -m pip install --user uv
python -m uv sync
.venv\Scripts\sutraguard policy check policies/loansathi.yaml
.venv\Scripts\sutraguard inventory policies/loansathi.yaml
.venv\Scripts\sutraguard evaluate policies/loansathi.yaml --tool approve_loan --args '{\"application_id\":\"APP-0042\",\"amount_inr\":800000,\"tenure_months\":24,\"rate_pct\":13}' --context '{\"applicant_flagged\":false}' --db audit.db
.venv\Scripts\sutraguard log --db audit.db
.venv\Scripts\sutraguard anchor --db audit.db --out anchor.json
.venv\Scripts\sutraguard verify --db audit.db --anchor anchor.json
```

Checks: `uv run ruff check .`, `uv run mypy` (strict, on `sutraguard/`), `uv run pytest` (coverage gate 80%).

## What M1 enforces

- **Fail closed.** Unlisted tools, unknown or malformed arguments, conditions that can't be
  evaluated, an unreadable kill switch, an engine error or a failed audit write all deny the call.
- **Three tiers per tool:** `autonomous`, `needs_approval` (with an approver role and escalation
  to a more senior role) or `forbidden`, plus `forbid_when` conditions and rate limits.
- **LoanSathi follows RAAI Annex step 5:** the agent can't approve *or reject* a loan on its own.
  Approvals above ₹5,00,000 go to a senior credit officer. A flagged applicant can't be approved
  at all.
- **Hash-chained log:** SHA-256 over canonical JSON, with conditional appends so concurrent
  writers still produce one linear chain. `verify` catches edits, inserts, deletions and
  reordering. Truncation at the tail, or a rewrite of the whole chain, is caught against an
  anchor stored somewhere else.
- **PII stays out of the log:** arguments marked `pii: true` are stored as keyed HMAC tokens
  (set `SUTRAGUARD_PII_KEY`). Arguments the policy doesn't describe are stored only as a token
  plus their type and length.
- **The policy file checks itself:** a use case that affects customer credit must be tiered
  `high` (para 38), every tool needs a rationale and a permission review date (paras 41, 139),
  and unknown keys are rejected.

## RAAI paragraph map

[docs/raai_control_map.yaml](docs/raai_control_map.yaml) maps each RAAI paragraph we implement
to a control, its evidence and a target status. It also lists the paragraphs we deliberately
don't claim, because runtime data can't evidence them (board policy, contracts, audit). A test
checks that every paragraph the code cites appears in the map.
