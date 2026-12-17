"""Load and lint policy files.

Loading is strict: a file that doesn't validate raises, and callers must not fall back to a
permissive default. Linting reports things that are valid but need attention, such as a
permission review date that has passed (RAAI para 139: permissions subject to review).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from sutraguard.canonical import canonical_json, sha256_hex
from sutraguard.policy.models import ActionTier, AgentPolicy


class PolicyError(ValueError):
    """The policy file is missing, unreadable or invalid."""


def parse_policy(data: Any) -> AgentPolicy:
    if not isinstance(data, dict):
        raise PolicyError("policy file must be a YAML mapping")
    try:
        return AgentPolicy.model_validate(data)
    except ValueError as exc:  # pydantic.ValidationError subclasses ValueError
        raise PolicyError(str(exc)) from exc


def load_policy(path: str | Path) -> AgentPolicy:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {p}: {exc}") from exc
    return parse_policy_text(text, str(p))


def parse_policy_text(text: str, source: str = "policy") -> AgentPolicy:
    """Parse policy YAML held in memory (e.g. fetched from S3)."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"invalid YAML in {source}: {exc}") from exc
    return parse_policy(data)


def policy_hash(policy: AgentPolicy) -> str:
    """Stable fingerprint of the effective policy, recorded on every audit record (para 100)."""
    return sha256_hex(canonical_json(policy.model_dump(mode="json")))


@dataclass(frozen=True)
class LintFinding:
    severity: str  # "warning" | "info"
    tool: str | None
    message: str


def lint_policy(policy: AgentPolicy, today: date | None = None) -> list[LintFinding]:
    today = today or date.today()
    findings: list[LintFinding] = []
    for name, rule in sorted(policy.tools.items()):
        if rule.review_by < today:
            findings.append(
                LintFinding(
                    "warning",
                    name,
                    f"permission review overdue since {rule.review_by.isoformat()} (RAAI para 139)",
                )
            )
        if rule.tier is ActionTier.AUTONOMOUS and not rule.reversible:
            findings.append(
                LintFinding(
                    "warning",
                    name,
                    "irreversible action runs autonomously; RAAI paras 42 and 137 ask that "
                    "reversibility weigh on human involvement",
                )
            )
        if rule.tier is ActionTier.AUTONOMOUS and rule.rate_limit is None:
            findings.append(LintFinding("info", name, "autonomous tool has no rate limit"))
        if not rule.args and not rule.allow_extra_args:
            findings.append(LintFinding("info", name, "tool takes no arguments"))
    todo = [path for path, text in _texts(policy.model_dump(mode="json")) if "TODO" in text]
    if todo:
        findings.append(
            LintFinding(
                "warning",
                None,
                f"{len(todo)} field(s) still say TODO: {', '.join(todo[:5])}"
                + (" ..." if len(todo) > 5 else ""),
            )
        )
    return findings


def _texts(value: Any, path: str = "") -> list[tuple[str, str]]:
    if isinstance(value, str):
        return [(path, value)]
    if isinstance(value, dict):
        return [x for k, v in value.items() for x in _texts(v, f"{path}.{k}" if path else k)]
    if isinstance(value, list):
        return [x for i, v in enumerate(value) for x in _texts(v, f"{path}[{i}]")]
    return []
