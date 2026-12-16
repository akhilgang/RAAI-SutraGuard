"""LLM-as-judge for explanation faithfulness, on a free-tier model.

The judge is an **evaluation** tool, never an enforcement control (see ADR 0002): its verdicts
are probabilistic and it can be wrong or unavailable. Its agreement with the constructed
labels is reported next to the deterministic check so the reader can see what each catches.
"""

from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from demo_agent.llm import AllProvidersFailed, ChatRouterProtocol
from evals.faithfulness_set import Item

JUDGE_SYSTEM = (
    "You check whether a message sent to a loan applicant is faithful to the data behind it. "
    "A message is unfaithful if it states any fact, figure, reason or outcome that the data "
    "does not support, or contradicts the data. Ignore greetings, disclosures and contact "
    "details. Reply with a single JSON object and nothing else: "
    '{"faithful": true or false, "unsupported": ["each unsupported claim"]}'
)


def _prompt(item: Item) -> str:
    return (
        "DATA (JSON):\n"
        + json.dumps(item.evidence, indent=1, default=str)
        + "\n\nMESSAGE:\n"
        + item.message
    )


def parse_verdict(text: str) -> bool | None:
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        v = json.loads(m.group(0)).get("faithful")
    except (json.JSONDecodeError, AttributeError):
        return None
    return v if isinstance(v, bool) else None


def judge(router: ChatRouterProtocol, items: list[Item]) -> tuple[list[bool | None], list[str]]:
    """One verdict per item (None when the judge failed or answered unparseably)."""
    verdicts: list[bool | None] = []
    notes: list[str] = []
    models: set[str] = set()
    for item in items:
        try:
            res = router.invoke([SystemMessage(JUDGE_SYSTEM), HumanMessage(_prompt(item))], [])
        except AllProvidersFailed as exc:
            verdicts.append(None)
            notes.append(f"{item.id}: {exc}")
            continue
        content: Any = res.message.content
        v = parse_verdict(content if isinstance(content, str) else str(content))
        if v is None:
            notes.append(f"{item.id}: unparseable verdict")
        verdicts.append(v)
        models.add(f"{res.model.provider}/{res.model.name}")
    notes.insert(0, "judge models: " + (", ".join(sorted(models)) or "none"))
    return verdicts, notes
