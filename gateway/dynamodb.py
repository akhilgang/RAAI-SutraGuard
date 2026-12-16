"""DynamoDB-backed kill switch (single-table design).

Item layout in the control table (partition key ``pk``, sort key ``sk``, both strings)::

    pk = "AGENT#<agent_id>", sk = "KILLSWITCH"                 current state
    pk = "AGENT#<agent_id>", sk = "KILLSWITCH#HISTORY#<iso>"   one item per change

Independence from the agent (RAAI para 142) comes from IAM, not from this code: the agent's
Lambda role gets ``dynamodb:GetItem`` on the table and an explicit ``Deny`` on every write
action, while only the admin role can call :meth:`DynamoDBKillSwitchAdmin.set`. M5 ships that
policy and a test that proves the agent role can't flip the switch.

Reads are strongly consistent, so a suspension takes effect on the very next tool call.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sutraguard.killswitch import KillState, KillSwitchNotProvisioned

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.client import DynamoDBClient

STATE_SK = "KILLSWITCH"


def _pk(agent_id: str) -> str:
    return f"AGENT#{agent_id}"


class DynamoDBKillSwitch:
    """Read side, used by the gateway on every tool call."""

    def __init__(self, table_name: str, client: DynamoDBClient) -> None:
        self.table_name = table_name
        self._client = client

    def state(self, agent_id: str) -> KillState:
        resp = self._client.get_item(
            TableName=self.table_name,
            Key={"pk": {"S": _pk(agent_id)}, "sk": {"S": STATE_SK}},
            ConsistentRead=True,
        )
        item = resp.get("Item")
        if item is None:
            raise KillSwitchNotProvisioned(f"no kill-switch item for agent '{agent_id}'")
        return KillState(
            suspended=bool(item["suspended"]["BOOL"]),
            reason=item.get("reason", {}).get("S", ""),
            set_by=item.get("set_by", {}).get("S", ""),
            suspended_tools=frozenset(v["S"] for v in item.get("suspended_tools", {}).get("L", [])),
        )


class DynamoDBKillSwitchAdmin:
    """Write side, used only with administrator credentials."""

    def __init__(
        self,
        table_name: str,
        client: DynamoDBClient,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.table_name = table_name
        self._client = client
        self._clock = clock or (lambda: datetime.now(UTC))

    def set(
        self,
        agent_id: str,
        *,
        suspended: bool,
        reason: str,
        set_by: str,
        suspended_tools: Iterable[str] | None = None,
    ) -> KillState:
        """Set the agent's state. ``suspended_tools=None`` keeps the current tool list."""
        if not set_by:
            raise ValueError("set_by is required")
        now = self._clock().isoformat()
        if suspended_tools is None:
            current = self._client.get_item(
                TableName=self.table_name,
                Key={"pk": {"S": _pk(agent_id)}, "sk": {"S": STATE_SK}},
                ConsistentRead=True,
            ).get("Item", {})
            tools = frozenset(v["S"] for v in current.get("suspended_tools", {}).get("L", []))
        else:
            tools = frozenset(t for t in suspended_tools if t)
        attrs: dict[str, Any] = {
            "suspended_tools": {"L": [{"S": t} for t in sorted(tools)]},
            "suspended": {"BOOL": suspended},
            "reason": {"S": reason},
            "set_by": {"S": set_by},
            "updated_at": {"S": now},
        }
        self._client.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": self.table_name,
                        "Item": {"pk": {"S": _pk(agent_id)}, "sk": {"S": STATE_SK}, **attrs},
                    }
                },
                {
                    "Put": {
                        "TableName": self.table_name,
                        "Item": {
                            "pk": {"S": _pk(agent_id)},
                            "sk": {"S": f"{STATE_SK}#HISTORY#{now}"},
                            **attrs,
                        },
                    }
                },
            ]
        )
        return KillState(suspended, reason, set_by, tools)


def create_control_table(client: DynamoDBClient, table_name: str) -> None:
    """For local tests and DynamoDB Local; the AWS table is created by IaC."""
    client.create_table(
        TableName=table_name,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
