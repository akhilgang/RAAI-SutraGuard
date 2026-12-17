# What the AWS deployment costs

Target: **$0 a month**, ceiling **$3–4**. An AWS Budget at $3 (in Terraform) emails you at 80%
of actual spend and at 100% of forecast spend.

Unit prices are **ap-south-1 (Mumbai) list prices from the AWS Price List API, fetched on
2026-12-17**. Free allowances are AWS's *always free* offers, not the 12-month trial. Accounts
created after 15 July 2025 are on AWS's credit-based Free plan. Always-free allowances still
apply there, but check your account's billing page.

## Assumed usage (a demo or small pilot)

| Activity | Per month |
|---|---|
| Agent tool calls checked by the gateway (`/v1/check` + `/v1/result`) | 2,000 |
| LoanSathi demo runs (each ~10 tool calls) | 100 |
| Dashboard page loads (each 1–3 API calls) | 1,000 |
| Scheduled jobs: export + verify (daily), expire (6-hourly), drill (weekly) | ~155 |
| Audit chain size by month end | ~5,000 records, ~1.5 KB each |

## Itemised estimate

| Service | What we use | Free allowance | Usage at the assumption | Cost |
|---|---|---|---|---|
| Lambda (arm64) | 5 functions, no provisioned concurrency | 1M requests + 400,000 GB-s | ~10k requests, < 20,000 GB-s | **$0.00** |
| DynamoDB on-demand | 3 tables, no PITR | 25 GB storage | writes ≤ 15k WRU × $0.71/M; reads ≤ 1M RRU × $0.1425/M (daily full-chain verify + dashboard metrics dominate) | **≤ $0.16** |
| S3 | artifacts (Object Lock) + dashboard | none always-free | < 1 GB × $0.025/GB-month; < 1,000 PUTs × $0.005/1k; GETs × $0.0004/1k | **≤ $0.03** |
| CloudFront | dashboard, PriceClass_200 | 1 TB out + 10M requests | a few MB | **$0.00** |
| Cognito (Lite tier) | dashboard sign-in, 4 groups | 10,000 monthly active users | < 10 | **$0.00** |
| SSM Parameter Store | 3 standard SecureStrings | standard tier has no charge | 3 parameters | **$0.00** |
| KMS | AWS-managed `aws/ssm` key (no key fee) | 20,000 requests | decrypts on cold starts only, < 5,000 | **$0.00** |
| CloudWatch Logs | 5 log groups, 7-day retention | 5 GB ingest/storage | < 0.5 GB | **$0.00** |
| CloudWatch metrics + alarms | 5 custom metrics, 7 alarms | 10 metrics + 10 alarms | 5 + 7 | **$0.00** |
| SNS | alert emails | 1,000 emails | a handful | **$0.00** |
| EventBridge | 3 scheduled rules | scheduled rules have no charge | 3 | **$0.00** |
| AWS Budgets | 1 budget, no actions | first 2 budgets | 1 | **$0.00** |
| **Total** | | | | **≤ $0.20 / month** |

The upper bounds are deliberately pessimistic. They assume every read is strongly consistent
and that the dashboard reads the full chain on every load. Real usage at this scale should
round to a few cents.

## What would make it cost more

| Risk | Guard |
|---|---|
| Past 10 custom metrics or 10 alarms | $0.30 per metric and $0.10 per alarm a month. The stack uses 5 and 7; a test reminds whoever adds more. |
| A large audit chain: the daily verify reads all of it | At 100k records (~150 MB), a full verify is ~37k RRU, ≈ $0.16 a month at one run a day. Archive old segments (exports are already in S3) if it grows beyond that. |
| Someone floods the public console or admin URLs | Unauthenticated calls return 401 in milliseconds. This account's Lambda concurrency limit is 10, so at most 10 run at once. 1M requests are free, then $0.20 per million. The budget alarm fires first. |
| Turning on PITR, Secrets Manager, NAT, API Gateway, provisioned concurrency | Not used, by design. Each would need the owner's sign-off (> $0.50/month). |
| Live LLM mode | Groq and Gemini *free tiers* only. No paid keys. The agent falls back to a human queue when the free quota runs out (para 162). |

## Tear down

```powershell
python infra/deploy.py destroy --yes
```

This empties the Object-Lock bucket (governance retention is bypassed with your admin
credentials, which the Lambda roles can't do) and removes every resource. No snapshots or
backups are left behind to bill.
