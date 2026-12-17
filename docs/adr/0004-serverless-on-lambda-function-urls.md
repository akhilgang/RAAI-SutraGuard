# 4. Serverless on Lambda Function URLs, with Terraform

Date: 2026-12-17
Status: accepted

## Context

The AWS deployment has to cost about $0 when idle, stay under $3–4 a month for a pilot, deploy
and tear down with one command, and keep the kill switch independent of the agent (para 142).

Options for the HTTP front door: API Gateway (REST or HTTP API), an ALB, or Lambda Function
URLs. Options for IaC: CloudFormation/SAM, CDK, Terraform.

## Decision

- **Lambda Function URLs.** They cost nothing beyond the Lambda invocation and support
  `AWS_IAM` auth natively. Agents call the gateway with SigV4, so identity comes from IAM and
  there is no shared secret to leak. API Gateway's free tier lasts 12 months only, and an ALB
  has an hourly charge.
- **Five functions, one zip.** gateway (agents), console (reviewers), admin (kill switch),
  agent (demo runs), jobs (export, verify, expire). Splitting is what makes least privilege
  real. Each has its own role, and only `admin`'s role can write the kill-switch table. Every
  other role carries an explicit `Deny` on control-table writes, so a later `Allow` can't widen
  it by accident.
- **Terraform** for IaC. It is widely known in Indian bank platform teams, the plan output
  is reviewable, and `destroy` is reliable. CDK would add a Node toolchain.
- **arm64 + on-demand DynamoDB, no provisioned concurrency, no NAT, no VPC.** Nothing runs or
  bills while idle.

## Consequences

- The console and admin URLs are public (`NONE` auth) because browsers can't sign SigV4. They
  verify a Cognito access token on every request (ADR 0005). Since October 2025 a public URL
  needs both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction`. The second is scoped
  with `invoked_via_function_url`, so the public principal can't invoke the function directly.
- No WAF, so there is no per-IP rate limiting at the edge. The account's Lambda concurrency
  limit and the budget alarm bound the damage of a flood (docs/cost.md).
- Cold starts on the agent function (~1–3 s with LangGraph). This is acceptable for a demo,
  and the gateway function stays light because it doesn't import LangChain.
