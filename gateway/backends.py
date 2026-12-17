"""Wire SutraGuard to its AWS stores. One instance per Lambda container, reused across calls."""

from __future__ import annotations

import time
from functools import cached_property
from pathlib import Path
from typing import TYPE_CHECKING, Any

from gateway.config import Settings
from gateway.dynamodb import DynamoDBKillSwitch, DynamoDBKillSwitchAdmin
from gateway.stores import (
    DynamoDBApprovalStore,
    DynamoDBAuditStore,
    DynamoDBExposureLedger,
    DynamoDBRateLimiter,
    DynamoDBRunHistory,
)
from sutraguard.approvals import ApprovalService
from sutraguard.audit.chain import AuditLog
from sutraguard.guard import Guard
from sutraguard.incidents import IncidentLog
from sutraguard.policy.engine import PolicyEngine
from sutraguard.policy.loader import parse_policy_text
from sutraguard.policy.models import AgentPolicy

if TYPE_CHECKING:
    from demo_agent.runner import LoanSathi

POLICY_DIR = Path(__file__).resolve().parents[1] / "policies"
POLICY_TTL = 60.0  # seconds a container keeps a policy before checking S3 again


class UnknownAgent(LookupError):
    pass


class Backends:
    def __init__(self, settings: Settings, session: Any = None) -> None:
        import boto3

        self.settings = settings
        self._session = session or boto3.session.Session(region_name=settings.region)
        self._policies: dict[str, tuple[float, str, AgentPolicy, str]] = {}
        self._guards: dict[tuple[str, str], Guard] = {}

    # ------------------------------------------------------------------ clients

    @cached_property
    def ddb(self) -> Any:
        return self._session.client("dynamodb")

    @cached_property
    def s3(self) -> Any:
        return self._session.client("s3")

    @cached_property
    def ssm(self) -> Any:
        return self._session.client("ssm")

    def secret(self, name: str) -> str | None:
        """An SSM SecureString, or None if it's unset (Terraform creates it as 'unset')."""
        if not name:
            return None
        value = str(self.ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"])
        return None if value in ("", "unset") else value

    @cached_property
    def pii_key(self) -> bytes | None:
        value = self.secret(self.settings.pii_key_param)
        return value.encode("utf-8") if value else None

    # ------------------------------------------------------------------ policies

    def policy(self, agent_id: str) -> tuple[AgentPolicy, str]:
        """The agent's policy and its source text: S3 ``policies/<id>.yaml``, else bundled."""
        cached = self._policies.get(agent_id)
        if cached and time.monotonic() - cached[0] < POLICY_TTL:
            return cached[2], cached[3]
        text = self._policy_text(agent_id)
        if cached and cached[1] == text:
            self._policies[agent_id] = (time.monotonic(), text, cached[2], text)
            return cached[2], text
        policy = parse_policy_text(text)
        if policy.agent.id != agent_id:
            raise UnknownAgent(f"policy file for '{agent_id}' declares '{policy.agent.id}'")
        self._policies[agent_id] = (time.monotonic(), text, policy, text)
        return policy, text

    def _policy_text(self, agent_id: str) -> str:
        if not agent_id.replace("-", "").replace("_", "").isalnum():
            raise UnknownAgent(f"invalid agent id '{agent_id}'")
        if self.settings.artifact_bucket:
            # List first: without bucket-wide ListBucket (deliberately not granted), S3 answers
            # a GetObject for a missing key with AccessDenied, not NoSuchKey.
            key = f"policies/{agent_id}.yaml"
            listed = self.s3.list_objects_v2(
                Bucket=self.settings.artifact_bucket, Prefix=key, MaxKeys=1
            )
            if any(o["Key"] == key for o in listed.get("Contents", [])):
                obj = self.s3.get_object(Bucket=self.settings.artifact_bucket, Key=key)
                return str(obj["Body"].read().decode("utf-8"))
        path = POLICY_DIR / f"{agent_id}.yaml"
        if not path.is_file():
            raise UnknownAgent(f"no policy for agent '{agent_id}'")
        return path.read_text(encoding="utf-8")

    # ------------------------------------------------------------------ guard and friends

    def audit_store(self) -> DynamoDBAuditStore:
        return DynamoDBAuditStore(self.settings.audit_table, self.ddb)

    def guard(self, agent_id: str) -> Guard:
        policy, text = self.policy(agent_id)
        key = (agent_id, text)
        if key not in self._guards:
            s = self.settings
            engine = PolicyEngine(
                policy,
                rate_limiter=DynamoDBRateLimiter(s.state_table, self.ddb),
                run_history=DynamoDBRunHistory(s.state_table, self.ddb),
                exposure_ledger=DynamoDBExposureLedger(s.state_table, self.ddb),
            )
            self._guards[key] = Guard(
                engine,
                AuditLog(self.audit_store()),
                kill_switch=DynamoDBKillSwitch(s.control_table, self.ddb),
                pii_key=self.pii_key,
            )
        return self._guards[key]

    def approvals(self, agent_id: str) -> ApprovalService:
        return ApprovalService(
            DynamoDBApprovalStore(self.settings.state_table, self.ddb), self.guard(agent_id)
        )

    def incidents(self, agent_id: str) -> IncidentLog:
        policy, _ = self.policy(agent_id)
        return IncidentLog(AuditLog(self.audit_store()), agent_id, policy.agent.version)

    def kill_reader(self) -> DynamoDBKillSwitch:
        return DynamoDBKillSwitch(self.settings.control_table, self.ddb)

    def kill_admin(self) -> DynamoDBKillSwitchAdmin:
        """Only works under a role allowed to write the control table (the admin function)."""
        return DynamoDBKillSwitchAdmin(self.settings.control_table, self.ddb)

    def loansathi(self, *, admin: bool = False) -> LoanSathi:
        """The demo agent on AWS stores. Its mock lending system lives in /tmp (synthetic)."""
        from demo_agent.runner import LoanSathi
        from demo_agent.tools import MockSystems

        home = Path(self.settings.scratch_dir)
        home.mkdir(parents=True, exist_ok=True)
        policy, _ = self.policy("loansathi")
        return LoanSathi(
            policy,
            self.guard("loansathi"),
            self.approvals("loansathi"),
            MockSystems(home / "los.db"),
            home,
            kill_admin=self.kill_admin() if admin else None,
        )

    def load_llm_keys(self) -> list[str]:
        """Put the LLM keys from SSM into the environment for the router. Returns names set."""
        import os

        found = []
        for env_var, param in self.settings.llm_key_params.items():
            value = self.secret(param)
            if value:
                os.environ[env_var] = value
                found.append(env_var)
        return found
