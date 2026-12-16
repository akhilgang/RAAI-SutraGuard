# ADR 0002: Deterministic rules enforce; an LLM judge only evaluates

**Status:** accepted (M3) · **RAAI:** paras 140, 142, 150, 159

## Context

Some controls are easy to state in rules (amount limits, role checks, forbidden tools). Others,
like "the explanation reflects the real reasons", seem to call for a model's judgement. We
could ask an LLM to approve or block each customer message.

## Decision

Everything that blocks an action is deterministic: the policy engine, argument bindings,
sequence rules, exposure limits and content checks, including `figures_grounded`, which
blocks messages that quote numbers the tools never returned. An LLM judge is used only
offline, in the eval suite, to measure the failure modes the deterministic checks miss
(flipped outcomes, invented reasons).

## Why

- **Reproducible:** the same call gets the same decision, and an auditor can re-derive it
  from the policy file and the audit record (para 142).
- **Not attackable the same way:** a judge reading attacker-influenced text can itself be
  prompt-injected. A regex can't be talked out of its job.
- **Available:** free-tier LLMs rate-limit and fail. An enforcement path that depends on one
  would either fail closed (blocking all customer messages) or fail open.
- **Honest scoping:** the eval reports what the deterministic check catches (changed
  numbers: all) and what it doesn't (flipped outcomes, invented reasons: none). A human
  reviews every customer message anyway (`needs_approval`), and that review is the control
  for the rest.

## Consequences

The runtime checks are narrow and will miss paraphrased or obfuscated problems; the red team
keeps those misses visible as known gaps.
