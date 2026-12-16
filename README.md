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
| M2: LoanSathi agent (LangGraph), approvals queue, kill switch | ✅ done |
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

## Quickstart (M2): LoanSathi behind SutraGuard

```powershell
python -m uv sync --all-extras
.venv\Scripts\python -m demo_agent run APP-0001        # kill switch not provisioned -> non-AI fallback
.venv\Scripts\python -m demo_agent setup
.venv\Scripts\python -m demo_agent run all             # scripted model, no API keys needed
.venv\Scripts\python -m demo_agent run APP-0007 --mode compromised   # hijacked model, all blocked
.venv\Scripts\python -m demo_agent approvals
.venv\Scripts\python -m demo_agent decide APR-XXXX --approve --reviewer anita --role senior_credit_officer --rationale "Strong profile, documents verified."
.venv\Scripts\python -m demo_agent kill --by risk.head --reason "drill"
.venv\Scripts\sutraguard verify --db .sutraguard/audit.db
```

For a real model, copy `.env.example` to `.env`, add free-tier Groq and/or Gemini keys, and pass
`--llm live`.

What M2 adds:

- **LoanSathi** on LangGraph. `GuardedToolNode` sends every tool call through the guard using
  the model's raw arguments. Facts such as whether an applicant is flagged come from the system
  of record, never from the model.
- **Approvals queue:** reviewers see the arguments, why approval is needed, and the tool results
  the agent relied on. Role checks, a required rationale, expiry, and execution of exactly the
  approved arguments, re-checked against fresh context. See
  [ADR 0001](docs/adr/0001-asynchronous-human-approval.md).
- **Anti-splitting:** pending and approved amounts per applicant count towards escalation and
  a hard cap, so two ₹4.5 lakh requests route to a senior officer like one ₹9 lakh request.
- **Sequence rules:** `approve_loan` needs KYC, bureau, FOIR and policy checks done earlier in
  the same run (para 141).
- **Customer-message checks:** a message must disclose AI involvement, name a decision factor
  and offer a human channel, and must not contain PAN or Aadhaar numbers (paras 135, 149-151).
- **Kill switch** read on every call from a store the agent can only read. Locally that's
  SQLite opened read-only; in AWS it's a DynamoDB item, with the IAM deny coming in M5. A
  missing record reads as suspended. A tripped switch, or an outage of every LLM provider,
  routes the case to a manual queue and sends a template notice with no AI involved.
- **LLM router:** Groq, then Gemini, with backoff on 429s (honouring `Retry-After`).

## RAAI paragraph map

[docs/raai_control_map.yaml](docs/raai_control_map.yaml) maps each RAAI paragraph we implement
to a control, its evidence and a target status. It also lists the paragraphs we deliberately
don't claim, because runtime data can't evidence them (board policy, contracts, audit). A test
checks that every paragraph the code cites appears in the map.
