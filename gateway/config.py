"""Deployment settings, read once from the Lambda environment (set by Terraform)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    region: str
    audit_table: str
    state_table: str
    control_table: str
    artifact_bucket: str = ""  # evidence packs, audit exports, anchors, policies
    pii_key_param: str = ""
    llm_key_params: dict[str, str] = field(default_factory=dict)  # env var -> SSM name
    cognito_issuer: str = ""
    cognito_client_id: str = ""
    agent_function: str = ""
    allowed_origin: str = "*"
    scratch_dir: str = "/tmp/sutraguard"  # noqa: S108 - Lambda's only writable path
    # agent id -> IAM principal ARN patterns allowed to call the gateway as that agent
    agent_callers: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        e = dict(os.environ) if env is None else env
        return cls(
            region=e.get("AWS_REGION", e.get("AWS_DEFAULT_REGION", "ap-south-1")),
            audit_table=e.get("SG_AUDIT_TABLE", "sutraguard-audit"),
            state_table=e.get("SG_STATE_TABLE", "sutraguard-state"),
            control_table=e.get("SG_CONTROL_TABLE", "sutraguard-control"),
            artifact_bucket=e.get("SG_ARTIFACT_BUCKET", ""),
            pii_key_param=e.get("SG_PII_KEY_PARAM", ""),
            llm_key_params=json.loads(e.get("SG_LLM_KEY_PARAMS", "{}")),
            cognito_issuer=e.get("SG_COGNITO_ISSUER", ""),
            cognito_client_id=e.get("SG_COGNITO_CLIENT_ID", ""),
            agent_function=e.get("SG_AGENT_FUNCTION", ""),
            allowed_origin=e.get("SG_ALLOWED_ORIGIN", "*"),
            scratch_dir=e.get("SG_SCRATCH_DIR", "/tmp/sutraguard"),  # noqa: S108
            agent_callers=json.loads(e.get("SG_AGENT_CALLERS", "{}")),
        )
