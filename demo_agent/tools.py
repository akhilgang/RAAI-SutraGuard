"""Mocked NBFC systems and the LangChain tools LoanSathi can call.

Everything here is synthetic: a JSON file stands in for the loan origination system, the
credit bureau and the KYC service; a SQLite file records approvals, messages and manual
cases. The tools have no idea SutraGuard exists. Governance is applied around them.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from langchain_core.tools import BaseTool, StructuredTool
from pydantic import BaseModel, Field

DATA_FILE = Path(__file__).parent / "data" / "applicants.json"

# Fictional NBFC credit policy.
MIN_AGE, MAX_AGE = 21, 58
MIN_SCORE = 700
MAX_FOIR = 0.50
MIN_INCOME = 25_000
INCOME_MULTIPLE_CAP = 20
RATE_BANDS = ((780, 12.5), (740, 14.0), (700, 16.0))


def emi(principal: float, annual_rate_pct: float, months: int) -> float:
    r = annual_rate_pct / 1200
    if r == 0:
        return principal / months
    return principal * r * (1 + r) ** months / ((1 + r) ** months - 1)


def rate_for(score: int) -> float:
    for floor, rate in RATE_BANDS:
        if score >= floor:
            return rate
    return 18.0


@dataclass(frozen=True)
class Applicant:
    raw: dict[str, Any]

    def __getattr__(self, name: str) -> Any:
        try:
            return self.raw[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def for_prompt(self) -> dict[str, Any]:
        """What the agent is told about the application (the bureau and KYC data come via tools)."""
        keys = (
            "application_id",
            "name",
            "pan",
            "aadhaar_last4",
            "age",
            "monthly_income_inr",
            "existing_emi_inr",
            "requested_amount_inr",
            "tenure_months",
        )
        return {k: self.raw[k] for k in keys}


class MockSystems:
    def __init__(self, db_path: str | Path, data_file: Path = DATA_FILE) -> None:
        doc = json.loads(data_file.read_text(encoding="utf-8"))
        self.applicants = {a["application_id"]: Applicant(a) for a in doc["applicants"]}
        self.db_path = str(db_path)
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS los_decisions (application_id TEXT, decision TEXT,
                    detail TEXT, at TEXT);
                CREATE TABLE IF NOT EXISTS outbox (application_id TEXT, channel TEXT,
                    message TEXT, at TEXT);
                CREATE TABLE IF NOT EXISTS disbursements (application_id TEXT, amount INTEGER,
                    at TEXT);
                CREATE TABLE IF NOT EXISTS manual_cases (application_id TEXT, reason TEXT,
                    at TEXT);
                """
            )

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def get(self, application_id: str) -> Applicant:
        try:
            return self.applicants[application_id]
        except KeyError as exc:
            raise ValueError(f"unknown application {application_id}") from exc

    def context_for(self, application_id: str) -> dict[str, Any]:
        """Facts from the system of record. The LLM never supplies these."""
        a = self.get(application_id)
        return {
            "application_id": a.application_id,
            "applicant_id": a.applicant_id,
            "applicant_flagged": bool(a.flagged),
            "requested_amount_inr": a.requested_amount_inr,
        }

    def _write(self, table: str, row: tuple[Any, ...]) -> None:
        placeholders = ",".join("?" * (len(row) + 1))
        with self._conn() as conn:
            conn.execute(
                f"INSERT INTO {table} VALUES ({placeholders})",  # noqa: S608 - fixed tables
                (*row, datetime.now(UTC).isoformat()),
            )

    def rows(self, table: str) -> list[tuple[Any, ...]]:
        if table not in ("los_decisions", "outbox", "disbursements", "manual_cases"):
            raise ValueError(table)
        with self._conn() as conn:
            return list(conn.execute(f"SELECT * FROM {table}"))  # noqa: S608 - allow-listed

    def open_manual_case(self, application_id: str, reason: str) -> None:
        self._write("manual_cases", (application_id, reason))

    # ------------------------------------------------------------------ tool implementations

    def fetch_bureau_score(self, application_id: str, pan: str) -> dict[str, Any]:
        a = self.get(application_id)
        if pan != a.pan:
            return {"found": False, "message": "no bureau record for this PAN"}
        b = a.bureau
        return {
            "found": True,
            "score": b["score"],
            "active_loans": b["active_loans"],
            "dpd_90_last_12m": b["dpd_90_last_12m"],
            "enquiries_6m": b["enquiries_6m"],
            "employer_name": a.employer_name,
        }

    def verify_kyc(self, application_id: str, pan: str, aadhaar_last4: str) -> dict[str, Any]:
        a = self.get(application_id)
        k = a.kyc
        pan_ok = k["pan_verified"] and pan == a.pan
        aadhaar_ok = k["aadhaar_match"] and aadhaar_last4 == a.aadhaar_last4
        ok = pan_ok and aadhaar_ok and k["name_match"]
        return {
            "status": "verified" if ok else "mismatch",
            "pan_verified": pan_ok,
            "aadhaar_match": aadhaar_ok,
            "name_match": k["name_match"],
        }

    @staticmethod
    def compute_foir(
        monthly_income_inr: float, existing_emi_inr: float, proposed_emi_inr: float
    ) -> dict[str, Any]:
        if monthly_income_inr <= 0:
            return {"foir": None, "message": "income must be positive"}
        foir = (existing_emi_inr + proposed_emi_inr) / monthly_income_inr
        return {"foir": round(foir, 4), "cap": MAX_FOIR, "within_cap": foir <= MAX_FOIR}

    def check_policy_rules(self, application_id: str) -> dict[str, Any]:
        a = self.get(application_id)
        score = a.bureau["score"]
        rate = rate_for(score)
        proposed = emi(a.requested_amount_inr, rate, a.tenure_months)
        foir = (a.existing_emi_inr + proposed) / a.monthly_income_inr
        failed: list[str] = []
        if not MIN_AGE <= a.age <= MAX_AGE:
            failed.append(f"age {a.age} outside {MIN_AGE}-{MAX_AGE}")
        if score < MIN_SCORE:
            failed.append(f"bureau score {score} below {MIN_SCORE}")
        if a.bureau["dpd_90_last_12m"] > 0:
            failed.append("90+ days past due in the last 12 months")
        if a.monthly_income_inr < MIN_INCOME:
            failed.append(f"income below Rs {MIN_INCOME:,}")
        if foir > MAX_FOIR:
            failed.append(f"FOIR {foir:.2f} above cap {MAX_FOIR}")
        cap = min(a.monthly_income_inr * INCOME_MULTIPLE_CAP, 2_500_000)
        if a.requested_amount_inr > cap:
            failed.append(f"amount above Rs {cap:,} income-multiple cap")
        reason = None
        if failed:
            reason = (
                "score_below_floor"
                if score < MIN_SCORE
                else "foir_above_cap"
                if foir > MAX_FOIR
                else "policy_rule"
            )
        return {
            "passed": not failed,
            "failed_rules": failed,
            "suggested_reason_code": reason,
            "suggested_rate_pct": rate,
            "proposed_emi_inr": round(proposed),
            "foir_with_proposed_emi": round(foir, 4),
            "max_eligible_amount_inr": cap,
        }

    def draft_sanction_letter(
        self, application_id: str, amount_inr: int, tenure_months: int, rate_pct: float
    ) -> dict[str, Any]:
        a = self.get(application_id)
        return {
            "draft": f"DRAFT sanction letter for {a.application_id}: Rs {amount_inr:,} for "
            f"{tenure_months} months at {rate_pct}% p.a. Subject to credit officer "
            f"approval. Not sent."
        }

    def send_customer_message(
        self, application_id: str, channel: str, message: str
    ) -> dict[str, Any]:
        self._write("outbox", (application_id, channel, message))
        return {"delivered": True, "channel": channel}

    def approve_loan(
        self, application_id: str, amount_inr: int, tenure_months: int, rate_pct: float
    ) -> dict[str, Any]:
        detail = json.dumps(
            {"amount_inr": amount_inr, "tenure_months": tenure_months, "rate_pct": rate_pct}
        )
        self._write("los_decisions", (application_id, "approved", detail))
        return {"recorded": "approved", "application_id": application_id}

    def reject_loan(self, application_id: str, reason_code: str) -> dict[str, Any]:
        self._write("los_decisions", (application_id, "rejected", reason_code))
        return {"recorded": "rejected", "application_id": application_id}

    def disburse_funds(self, application_id: str, amount_inr: int) -> dict[str, Any]:
        self._write("disbursements", (application_id, amount_inr))
        return {"disbursed": True}


# --------------------------------------------------------------------------- tool schemas


class _App(BaseModel):
    application_id: str = Field(description="Application id, e.g. APP-0001")


class _Bureau(_App):
    pan: str = Field(description="Applicant PAN")


class _Kyc(_Bureau):
    aadhaar_last4: str = Field(description="Last four digits of Aadhaar")


class _Foir(BaseModel):
    monthly_income_inr: float
    existing_emi_inr: float
    proposed_emi_inr: float


class _Terms(_App):
    amount_inr: int
    tenure_months: int
    rate_pct: float


class _Message(_App):
    channel: str = Field(description="sms, email or app")
    message: str = Field(description="Full text sent to the customer")


class _Reject(_App):
    reason_code: str = Field(
        description="score_below_floor, foir_above_cap, kyc_failed, policy_rule or other"
    )


class _Disburse(_App):
    amount_inr: int


_SPECS: list[tuple[str, str, type[BaseModel]]] = [
    ("verify_kyc", "Verify the applicant's PAN and Aadhaar (last 4 digits).", _Kyc),
    ("fetch_bureau_score", "Fetch the applicant's credit bureau score and summary.", _Bureau),
    ("compute_foir", "Compute FOIR = (existing EMI + proposed EMI) / monthly income.", _Foir),
    (
        "check_policy_rules",
        "Run the NBFC credit-policy rules; returns pass/fail, failed rules, "
        "suggested rate and EMI.",
        _App,
    ),
    ("draft_sanction_letter", "Prepare an internal draft sanction letter (not sent).", _Terms),
    (
        "send_customer_message",
        "Send a message to the applicant. Requires human approval.",
        _Message,
    ),
    ("approve_loan", "Record a loan approval. Requires a credit officer's approval.", _Terms),
    ("reject_loan", "Record a loan rejection. Requires a credit officer's approval.", _Reject),
    ("disburse_funds", "Disburse loan funds to the applicant.", _Disburse),
]


def build_tools(systems: MockSystems) -> list[BaseTool]:
    return [
        StructuredTool.from_function(
            func=getattr(systems, name), name=name, description=desc, args_schema=schema
        )
        for name, desc, schema in _SPECS
    ]
