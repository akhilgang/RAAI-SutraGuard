"""DynamoDB implementations of SutraGuard's storage interfaces.

Two tables besides the kill-switch ``control`` table (see :mod:`gateway.dynamodb`):

``audit``   pk = "CHAIN#<chain>", sk = seq (number), body = canonical JSON of the record.
            One partition per chain keeps the chain strictly ordered; ``put`` is a
            conditional insert, so two writers can't both claim a sequence number.
``state``   everything mutable: approvals, run history, exposure and rate-limit counters.
            pk/sk strings, a ``gsi1`` index for approvals by status, and a ``ttl`` attribute
            so short-lived rows expire for free.

Bodies are stored as JSON strings rather than DynamoDB maps. That keeps floats exact (no
Decimal round-trip) and means a tampered row reaches ``verify`` as-is instead of failing to
deserialise.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any

from sutraguard.approvals import ApprovalError, ApprovalRequest, ApprovalStatus
from sutraguard.audit.store import SeqConflict
from sutraguard.canonical import canonical_json
from sutraguard.policy.models import RateLimit
from sutraguard.policy.state import ExposureClaim

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.client import DynamoDBClient

DAY = 86_400


def _conditional_failed(exc: Exception) -> bool:
    code = getattr(exc, "response", {}).get("Error", {}).get("Code")
    return code in ("ConditionalCheckFailedException", "TransactionCanceledException")


# --------------------------------------------------------------------------- audit


class DynamoDBAuditStore:
    def __init__(self, table_name: str, client: DynamoDBClient, chain: str = "main") -> None:
        self.table_name = table_name
        self._client = client
        self._pk = {"S": f"CHAIN#{chain}"}

    def last(self) -> dict[str, Any] | None:
        resp = self._client.query(
            TableName=self.table_name,
            KeyConditionExpression="pk = :pk",
            ExpressionAttributeValues={":pk": self._pk},
            ScanIndexForward=False,
            Limit=1,
            ConsistentRead=True,
        )
        items = resp.get("Items", [])
        return _decode(items[0]) if items else None

    def put(self, record: dict[str, Any]) -> None:
        try:
            self._client.put_item(
                TableName=self.table_name,
                Item={
                    "pk": self._pk,
                    "sk": {"N": str(int(record["seq"]))},
                    "agent_id": {"S": str(record["agent_id"])},
                    "run_id": {"S": str(record["run_id"])},
                    "event_type": {"S": str(record["event_type"])},
                    "timestamp": {"S": str(record["timestamp"])},
                    "body": {"S": canonical_json(record).decode("utf-8")},
                },
                ConditionExpression="attribute_not_exists(sk)",
            )
        except Exception as exc:
            if _conditional_failed(exc):
                raise SeqConflict(record["seq"]) from exc
            raise

    def iter_records(self) -> Iterator[dict[str, Any]]:
        kwargs: dict[str, Any] = {
            "TableName": self.table_name,
            "KeyConditionExpression": "pk = :pk",
            "ExpressionAttributeValues": {":pk": self._pk},
            "ConsistentRead": True,
        }
        while True:
            resp = self._client.query(**kwargs)
            for item in resp.get("Items", []):
                yield _decode(item)
            if "LastEvaluatedKey" not in resp:
                return
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    def latest(self, n: int) -> list[dict[str, Any]]:
        """The newest ``n`` records, newest first (for the live log view)."""
        resp = self._client.query(
            TableName=self.table_name,
            KeyConditionExpression="pk = :pk",
            ExpressionAttributeValues={":pk": self._pk},
            ScanIndexForward=False,
            Limit=max(1, min(n, 500)),
        )
        return [_decode(i) for i in resp.get("Items", [])]

    def records_after(self, seq: int) -> Iterator[dict[str, Any]]:
        """Records with sequence number > ``seq``, for incremental S3 export."""
        kwargs: dict[str, Any] = {
            "TableName": self.table_name,
            "KeyConditionExpression": "pk = :pk AND sk > :s",
            "ExpressionAttributeValues": {":pk": self._pk, ":s": {"N": str(seq)}},
            "ConsistentRead": True,
        }
        while True:
            resp = self._client.query(**kwargs)
            for item in resp.get("Items", []):
                yield _decode(item)
            if "LastEvaluatedKey" not in resp:
                return
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]


def _decode(item: dict[str, Any]) -> dict[str, Any]:
    body = item.get("body", {}).get("S", "")
    try:
        rec: Any = json.loads(body)
    except json.JSONDecodeError:
        return {"_malformed": body}
    if not isinstance(rec, dict):
        return {"_malformed": body}
    row_seq = int(item["sk"]["N"])
    if rec.get("seq") != row_seq:
        rec = {**rec, "_row_seq": row_seq}
    out: dict[str, Any] = rec
    return out


# --------------------------------------------------------------------------- approvals


class DynamoDBApprovalStore:
    def __init__(self, table_name: str, client: DynamoDBClient) -> None:
        self.table_name = table_name
        self._client = client

    @staticmethod
    def _item(req: ApprovalRequest) -> dict[str, Any]:
        return {
            "pk": {"S": f"APPROVAL#{req.id}"},
            "sk": {"S": "APPROVAL"},
            "status": {"S": req.status.value},
            "agent_id": {"S": req.agent_id},
            "gsi1pk": {"S": f"APPROVALS#{req.status.value}"},
            "gsi1sk": {"S": f"{req.created_at}#{req.id}"},
            "body": {"S": req.model_dump_json()},
        }

    def create(self, req: ApprovalRequest) -> None:
        try:
            self._client.put_item(
                TableName=self.table_name,
                Item=self._item(req),
                ConditionExpression="attribute_not_exists(pk)",
            )
        except Exception as exc:
            if _conditional_failed(exc):
                raise ApprovalError(f"duplicate approval id {req.id}") from exc
            raise

    def get(self, approval_id: str) -> ApprovalRequest | None:
        item = self._client.get_item(
            TableName=self.table_name,
            Key={"pk": {"S": f"APPROVAL#{approval_id}"}, "sk": {"S": "APPROVAL"}},
            ConsistentRead=True,
        ).get("Item")
        return ApprovalRequest.model_validate_json(item["body"]["S"]) if item else None

    def list(self, status: ApprovalStatus | None = None) -> list[ApprovalRequest]:
        statuses = [status] if status is not None else list(ApprovalStatus)
        out: list[ApprovalRequest] = []
        for s in statuses:
            kwargs: dict[str, Any] = {
                "TableName": self.table_name,
                "IndexName": "gsi1",
                "KeyConditionExpression": "gsi1pk = :p",
                "ExpressionAttributeValues": {":p": {"S": f"APPROVALS#{s.value}"}},
            }
            while True:
                resp = self._client.query(**kwargs)
                out += [ApprovalRequest.model_validate_json(i["body"]["S"]) for i in resp["Items"]]
                if "LastEvaluatedKey" not in resp:
                    break
                kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]
        return sorted(out, key=lambda r: (r.created_at, r.id))

    def transition(self, req: ApprovalRequest, expected: ApprovalStatus) -> bool:
        try:
            self._client.put_item(
                TableName=self.table_name,
                Item=self._item(req),
                ConditionExpression="#s = :expected",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":expected": {"S": expected.value}},
            )
        except Exception as exc:
            if _conditional_failed(exc):
                return False
            raise
        return True


# --------------------------------------------------------------------------- engine state


class DynamoDBRunHistory:
    """Which tools completed in a run (for ``requires_prior`` sequence rules)."""

    def __init__(
        self, table_name: str, client: DynamoDBClient, clock: Callable[[], float] = time.time
    ) -> None:
        self.table_name = table_name
        self._client = client
        self._clock = clock

    def completed(self, run_id: str) -> set[str]:
        resp = self._client.query(
            TableName=self.table_name,
            KeyConditionExpression="pk = :pk",
            ExpressionAttributeValues={":pk": {"S": f"RUN#{run_id}"}},
            ConsistentRead=True,
        )
        return {i["sk"]["S"].removeprefix("TOOL#") for i in resp.get("Items", [])}

    def mark_completed(self, run_id: str, tool: str) -> None:
        self._client.put_item(
            TableName=self.table_name,
            Item={
                "pk": {"S": f"RUN#{run_id}"},
                "sk": {"S": f"TOOL#{tool}"},
                "ttl": {"N": str(int(self._clock()) + 7 * DAY)},
            },
        )


class DynamoDBExposureLedger:
    """Pending and approved amounts per group, for anti-splitting limits (para 140)."""

    def __init__(
        self, table_name: str, client: DynamoDBClient, clock: Callable[[], float] = time.time
    ) -> None:
        self.table_name = table_name
        self._client = client
        self._clock = clock

    def total(self, limit_id: str, group: str, window_seconds: int) -> float:
        since = self._clock() - window_seconds
        kwargs: dict[str, Any] = {
            "TableName": self.table_name,
            "KeyConditionExpression": "pk = :pk",
            "FilterExpression": "#at >= :since",
            "ExpressionAttributeNames": {"#at": "at"},
            "ExpressionAttributeValues": {
                ":pk": {"S": f"EXPOSURE#{limit_id}#{group}"},
                ":since": {"N": repr(since)},
            },
            "ConsistentRead": True,
        }
        total = 0.0
        while True:
            resp = self._client.query(**kwargs)
            total += sum(float(i["amount"]["N"]) for i in resp.get("Items", []))
            if "LastEvaluatedKey" not in resp:
                return total
            kwargs["ExclusiveStartKey"] = resp["LastEvaluatedKey"]

    def reserve(self, claim: ExposureClaim, ref: str) -> None:
        now = self._clock()
        pk = f"EXPOSURE#{claim.limit_id}#{claim.group}"
        self._client.transact_write_items(
            TransactItems=[
                {
                    "Put": {
                        "TableName": self.table_name,
                        "Item": {
                            "pk": {"S": pk},
                            "sk": {"S": f"REF#{ref}"},
                            "amount": {"N": repr(float(claim.amount))},
                            "at": {"N": repr(now)},
                        },
                    }
                },
                {  # pointer so release(ref) can find every claim made under this ref
                    "Update": {
                        "TableName": self.table_name,
                        "Key": {"pk": {"S": f"EXPREF#{ref}"}, "sk": {"S": "CLAIMS"}},
                        "UpdateExpression": "ADD claims :c",
                        "ExpressionAttributeValues": {":c": {"SS": [pk]}},
                    }
                },
            ]
        )

    def release(self, ref: str) -> None:
        key = {"pk": {"S": f"EXPREF#{ref}"}, "sk": {"S": "CLAIMS"}}
        item = self._client.get_item(TableName=self.table_name, Key=key, ConsistentRead=True)
        for pk in item.get("Item", {}).get("claims", {}).get("SS", []):
            self._client.delete_item(
                TableName=self.table_name, Key={"pk": {"S": pk}, "sk": {"S": f"REF#{ref}"}}
            )
        self._client.delete_item(TableName=self.table_name, Key=key)


class DynamoDBRateLimiter:
    """Fixed-window counter shared by every Lambda instance.

    A fixed window can let up to ``2 * max_calls`` through across a window boundary; the
    in-memory limiter is a true sliding window. That is the documented trade for an atomic
    single-item update.
    """

    def __init__(
        self, table_name: str, client: DynamoDBClient, clock: Callable[[], float] = time.time
    ) -> None:
        self.table_name = table_name
        self._client = client
        self._clock = clock

    def try_acquire(self, key: str, limit: RateLimit) -> bool:
        now = int(self._clock())
        window = now - now % limit.per_seconds
        try:
            self._client.update_item(
                TableName=self.table_name,
                Key={"pk": {"S": f"RATE#{key}"}, "sk": {"S": f"W#{window}"}},
                UpdateExpression="ADD n :one SET #ttl = :ttl",
                ConditionExpression="attribute_not_exists(n) OR n < :max",
                ExpressionAttributeNames={"#ttl": "ttl"},
                ExpressionAttributeValues={
                    ":one": {"N": "1"},
                    ":max": {"N": str(limit.max_calls)},
                    ":ttl": {"N": str(window + limit.per_seconds + DAY)},
                },
            )
        except Exception as exc:
            if _conditional_failed(exc):
                return False
            raise
        return True


# --------------------------------------------------------------------------- tables


def create_tables(client: DynamoDBClient, *, audit: str, state: str) -> None:
    """For tests and DynamoDB Local; in AWS the tables come from Terraform."""
    client.create_table(
        TableName=audit,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "N"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    client.create_table(
        TableName=state,
        KeySchema=[
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
            {"AttributeName": "gsi1pk", "AttributeType": "S"},
            {"AttributeName": "gsi1sk", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "gsi1",
                "KeySchema": [
                    {"AttributeName": "gsi1pk", "KeyType": "HASH"},
                    {"AttributeName": "gsi1sk", "KeyType": "RANGE"},
                ],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
        BillingMode="PAY_PER_REQUEST",
    )
