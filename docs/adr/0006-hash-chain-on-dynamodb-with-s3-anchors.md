# 6. Hash chain on DynamoDB, anchored in Object-Locked S3

Date: 2026-12-17
Status: accepted

## Context

The audit log has to be tamper-evident (para 142) and retained (para 166). The ledger
service AWS used to offer for this, QLDB, has been discontinued. Managed blockchains and
OpenSearch cost money when idle.

## Decision

- The same SHA-256 hash chain as the local SQLite store, written to DynamoDB with a
  conditional put on the next sequence number. Concurrent writers can't fork the chain: one
  wins and the other re-reads the head and retries.
- Every Lambda role may `PutItem`/`GetItem`/`Query` on the audit table and is explicitly
  denied everything else (no update, delete or batch write).
- A daily job exports new records to S3, verifies the whole chain against the previous
  anchor, and only then writes a new **anchor** (head sequence and hash). The bucket has
  Object Lock, and anchors and exports carry governance-mode retention. The job's role can
  put objects but is explicitly denied delete, retention bypass and lock-config changes.
  Truncating the newest records, or rewriting history and re-hashing it, is caught at the
  next verify. That verify alarms by email.

## Consequences

- Someone with account-admin rights can still bypass governance retention. Compliance mode
  would stop even them, but it makes `destroy` impossible until retention expires, so it is
  the wrong default for a demo. A production deployment should switch to compliance mode and
  copy anchors to a second account.
- A full verify reads the whole chain. Cost and time grow linearly (docs/cost.md has the
  numbers). Exports allow archiving old segments later.
