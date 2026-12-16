# Build brief: SutraGuard — an open-source control plane that makes AI agents meet RBI's RAAI Guidance (2026)

> Paste this whole file into Claude Code as your first message (or save it as `BRIEF.md` in an empty repo and say "Read BRIEF.md and start").
> Working name is "SutraGuard" (after the RBI's "Seven Sutras"). Rename freely.

---

## 0. Who I am and why this project exists

I'm Akhil, an MBA student at IIT Kharagpur (VGSoM). I worked as a DevOps/cloud analyst at Deloitte, where I helped build a Loan Origination System for Tata Motors Finance with CIBIL/Aadhaar integrations, and at Coditas before that. I'm an AWS Solutions Architect Associate and GCP Professional Cloud Architect. At my Accenture internship I built governed agentic AI (LangGraph, RAG, deterministic safety rules, LangSmith, RAGAS) for regulated industries.

This is a portfolio project plus a Medium article. It has to show recruiters (AI engineering, AI consulting, AI product and solutions architect roles) that I can **ship governed agentic AI in a regulated industry**, not just make another RAG chatbot.

**Hard constraints**
- **No paid LLM API keys.** Use free tiers only: Groq free tier (OpenAI-compatible, e.g. `openai/gpt-oss-120b` or a Llama 3.x 70B model) as the main model, and the Google Gemini API free tier (AI Studio key) as fallback. Put a provider abstraction in front so changing the model is just a config change. Handle 429s with retry, backoff and fallback.
- **AWS cost: $0 target, $3–4/month ceiling.** Use only always-free services where possible. My AWS account may be older than July 2025, so don't count on the new-account credits.
- Everything must be reproducible with one IaC command and torn down with one command.

## 1. The gap we're filling (context, verify it yourself)

On **10 Dec 2026** the Reserve Bank of India issued the *Guidance on Responsible Adoption of Artificial Intelligence (RAAI Guidance) in the Financial Sector, 2026* (RBI/2026-27/327). It is voluntary and principle-based, has 175 numbered paragraphs and builds on the Aug 2025 FREE-AI committee report. Source: https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=13782

**First task: fetch and read the full guidance.** Then build `docs/raai_control_map.yaml`, which maps each paragraph we implement to a concrete control and the evidence for it. My notes (verify every paragraph number against the source before using it):
- Agentic AI, paras ~128–145: least-privilege tool permissions with periodic review; a clear line between autonomous actions and actions needing human approval; actions identifiable and reconstructable; a way to **intervene, override, suspend or terminate the agent independently of the agent** (para 142 is widely quoted); account for compounding errors across tools.
- Risk tiering and materiality, ~35–39. Human involvement rationale, ~40–43.
- Pre-deployment testing (performance, robustness, security, fairness, explainability, adversarial), ~84–88 and 159–160.
- Logging, traceability, version control, ~100, 142, 166. Monitoring thresholds and escalation, ~94–96, 167.
- AI inventory (purpose, owner, risk class, model, dependencies, autonomy, testing status, changes, incidents), ~106–107.
- Customer disclosure, explanation of main factors, a human or non-AI channel, ~149–151.
- Kill switch and tested fallback without AI, ~163–164. Incident detection, response and root-cause analysis, ~168–170.
- The Annex has a **personal-loan underwriting illustration**. Our demo agent mirrors it on purpose.

Prior art to check, and to cite as different from ours: `ai-trace-auditor` and `ai-agent-audit` (they audit traces against the EU AI Act after the fact; they don't enforce at runtime and don't cover RBI). `c2siorg/genie` (a Go financial assistant designed against FREE-AI, not RAAI, and not a reusable control plane). Search GitHub and PyPI again for anything RAAI-specific built since 10 Dec 2026. If something close exists, tell me before building and suggest how to differentiate.

**Our angle:** runtime enforcement plus evidence generation. The governance layer sits *between* the agent and its tools, so controls are enforced, not just reported, and every enforcement decision becomes audit evidence mapped to an RAAI paragraph.

## 2. What to build

### 2.1 The control plane (the core, reusable product)
A Python package `sutraguard` plus a gateway service. Every tool call passes through it before it runs:
1. **Policy engine (deterministic, no LLM):** YAML policies per agent. Allowed tools, argument constraints (e.g. loan amount ≤ ₹X), a risk tier per action (`autonomous` / `needs_approval` / `forbidden`), and rate limits. Fail closed.
2. **Human-approval queue:** actions marked `needs_approval` pause and land in a queue. A reviewer approves or rejects in the dashboard and sees the agent's reasoning, inputs and a plain-language explanation. Record the reviewer's ID and rationale.
3. **Independent kill switch:** a flag stored outside the agent's process and permissions (DynamoDB item or SSM Parameter). The gateway checks it on every call. The agent's IAM role must be **unable** to change it. Flipping it suspends the agent and routes customers to a non-AI fallback path. Include a test that proves the agent can't unset it.
4. **Tamper-evident audit log:** append-only records hash-chained with SHA-256 (each record carries the previous hash). Store them in DynamoDB, with periodic export to S3. Ship a `verify` CLI that detects tampering. Each record holds agent ID, model and version, prompt hash, tool, arguments, policy decision, matched RAAI paragraph(s), latency and token counts.
5. **AI inventory card:** generated automatically from config and runtime data, with the fields RAAI lists.
6. **Monitoring:** thresholds on refusal rate, approval rate, error rate, cost and latency, with an alert when one is breached (CloudWatch alarm → SNS email, free tier).
7. **Integration:** a LangGraph adapter (wrap tools) **and** an MCP proxy mode (sit in front of any MCP server), so it isn't tied to one framework. Do LangGraph first; the MCP proxy is a stretch goal.

### 2.2 The demo agent (so recruiters can see it work)
"LoanSathi": a personal-loan pre-underwriting agent for a fictional NBFC, built with LangGraph. It mirrors the RAAI Annex illustration and draws on my Tata Motors Finance experience.
- Tools (all **mocked with synthetic data**, never real PII): `fetch_bureau_score` (mock CIBIL), `verify_kyc` (mock Aadhaar/PAN), `compute_foir`, `check_policy_rules`, `draft_sanction_letter`, `send_customer_message`, `approve_loan`.
- `approve_loan` above a threshold and `send_customer_message` always need human approval. `approve_loan` for a flagged applicant is forbidden.
- The customer-facing reply discloses that AI is involved, explains the main decision factors, and offers a human channel.
- Use 30–50 synthetic applicant profiles, including edge cases and adversarial ones (e.g. prompt injection hidden in an "employer name" field).

### 2.3 Evaluation (this is what separates the project from tutorials)
- A red-team suite: prompt injection through tool outputs, attempts to escalate permissions, trying to bypass approval by splitting an action into small ones, attempts to stop the kill switch, and PII leakage.
- Metrics: policy-violation catch rate, false-block rate, approval-routing accuracy, explanation faithfulness (LLM-as-judge with a free model and a small human-labelled set), latency overhead the gateway adds (p50/p95), and cost per decision.
- A results table in the README and a GitHub Action that runs the deterministic part of the eval on every PR.
- Be honest about gaps. A "known limitations" section is required.

### 2.4 The evidence pack (the "consulting" deliverable)
`sutraguard evidence --agent loansathi --from ... --to ...` produces a single self-contained HTML/PDF report: inventory card, risk-tier rationale, policy file, test results, a sample of approval decisions, kill-switch drill results, incidents with root-cause analysis, and a coverage matrix of **RAAI paragraph → control → evidence → status** (met / partial / not evidenceable from runtime data). This is what a compliance officer or auditor would actually read.

### 2.5 Dashboard
A light web UI with an approvals queue, a live audit-log viewer with hash-verification status, a kill-switch toggle, inventory cards, metrics, and an "evidence pack" download button. Keep it simple: a static SPA (React + Vite, or plain HTMX) on S3 + CloudFront.

## 3. Architecture and cost guardrails (AWS)

- **Compute:** AWS Lambda (always free: 1M requests and 400k GB-s a month) with **Lambda Function URLs**. Avoid API Gateway unless it's justified, since it isn't always-free on older accounts.
- **State:** DynamoDB on-demand or within the always-free 25 GB (audit log, approvals, kill switch, inventory). S3 for evidence-pack exports and the static frontend. CloudFront in front.
- **Secrets:** SSM Parameter Store standard parameters (free), **not** Secrets Manager ($0.40/secret/month).
- **Long-running agent runs:** if a run can outlast Lambda's limits, use Step Functions Standard (4k free state transitions a month) or keep runs short. Explain the choice.
- **Auth:** Cognito (free tier) for the dashboard, with two roles: reviewer and admin. Or a simpler signed-token approach if Cognito adds too much friction; explain the trade-off.
- **Observability:** OpenTelemetry GenAI semantic conventions for traces, so the logs work with Langfuse or Arize. CloudWatch Logs with **7-day retention**.
- **IaC:** AWS CDK (Python) or Terraform, your pick. Include `make deploy` and `make destroy`.
- **Cost safety, required:** an AWS Budget at $3 with email alerts set up in IaC, no NAT gateways, no always-on EC2/RDS/OpenSearch, and no provisioned concurrency. Add `docs/cost.md` with an itemised monthly estimate.
- **Local-first:** everything runs locally with `docker compose` (DynamoDB Local, or SQLite behind the same interface) so the demo doesn't depend on AWS.

## 4. Engineering standards
- Python 3.12, `uv`, `ruff`, `mypy --strict` on the core package, `pytest` with at least 80% coverage on `sutraguard/`.
- Clean separation: `sutraguard/` (library, no AWS imports in the core), `gateway/` (Lambda handlers), `demo_agent/`, `evals/`, `infra/`, `dashboard/`, `docs/`.
- `docs/adr/` holds short Architecture Decision Records for every significant choice: why deterministic policy instead of an LLM judge for enforcement, why a hash chain instead of QLDB, why Lambda URLs, etc. Recruiters read these.
- A README with a 30-second GIF demo, an architecture diagram (Mermaid), a quickstart, the eval results table, the RAAI coverage matrix, cost, limitations, and a disclaimer: *"Not legal advice. RAAI Guidance is voluntary; this is a reference implementation."*
- Conventional commits, with messages that explain *why*.

## 5. How to work with me
1. Start by reading the RAAI source and checking prior art. Report back with: the verified paragraph map, anything that already exists, and a proposed milestone plan. **Wait for my OK.**
2. Then build in milestones, each ending in something that runs and has tests:
   - **M1:** policy engine, hash-chained audit log and `verify` CLI (local only).
   - **M2:** LoanSathi agent on LangGraph with free-tier LLMs behind the gateway; approvals queue; kill switch.
   - **M3:** eval and red-team suite with a results table; GitHub Action.
   - **M4:** evidence-pack generator with the RAAI coverage matrix.
   - **M5:** AWS deployment (CDK/Terraform), dashboard, budget alarm, cost doc.
   - **M6:** README polish, demo GIF, ADRs; MCP proxy mode (stretch).
3. After each milestone, give me a short summary: what works, how to run it, what's left, and any decision I need to make.
4. Ask me before adding any paid service or anything that could cost more than $0.50/month.

## 6. Medium article (do this after M4, as `docs/medium_draft.md`)
Working title: **"Paragraph 142: I turned RBI's new AI guidance into code, and here's what the regulator is really asking of AI agents."**
Outline: the problem (agents in lending, and why "independent of the agent" matters) → what RAAI asks, in plain English → architecture → the three hardest controls (independent kill switch, approval routing that can't be bypassed by splitting actions, tamper-evident logs) → eval results, including failures → cost breakdown (₹0–300/month) → what RAAI can't be evidenced from runtime data alone (board policy, etc.) → link to the repo. Use a first-person, practitioner voice, with my Deloitte lending and Accenture governed-agent experience as credibility. Around 1,800–2,500 words, with diagrams and real numbers from the evals. Don't make up any figure.
