# 5. Cognito for people, IAM for agents

Date: 2026-12-17
Status: accepted

## Context

Two kinds of callers need to be authenticated. People: reviewers who decide approvals, and
admins who flip the kill switch. Agents: software that asks "may I call this tool?" The
approval line (para 140) only means something if the approver's role is proven, not
self-declared.

## Decision

- **People sign in with Cognito** (Lite tier, free up to 10,000 MAU) through the hosted UI,
  using the authorization-code flow with PKCE and a public client (no secret in the browser).
  Accounts are admin-created only. Cognito **groups** carry the roles named in the agent
  policy (`credit_officer`, `senior_credit_officer`, `customer_comms_reviewer`) plus `admin`.
  The console checks the access token's signature (JWKS, RS256), issuer, client id, `token_use`
  and expiry, then requires the group for the approver role being exercised. The rationale is
  recorded against the Cognito username in the hash chain.
- **Agents authenticate with IAM.** The gateway URL uses `AWS_IAM` auth, and the caller's
  ARN is matched against an allow-list mapping ARN patterns to agent ids
  (`agent_callers`). An agent can only speak as itself, and refusals are logged and alarmed.

Rejected: home-grown signed tokens (key management, revocation), and a shared API key per
agent (a secret to rotate and leak; no per-call identity).

## Consequences

- Two auth paths to understand. Each is the platform-native one for its caller.
- Group membership lives in Cognito, not in the audit log. The log records who acted and in
  which role at decision time, which is what para 142 reconstruction needs.
- Locally, `python -m gateway.local` swaps in a dev verifier that accepts one fixed token on
  127.0.0.1 only.
