"""One OTel GenAI-style record per LLM call, with no prompt or completion text."""

from __future__ import annotations

from typing import Any

import pytest
from langchain_core.messages import AIMessage, HumanMessage

from demo_agent import llm


class _Chat:
    def __init__(self, replies: list[Any]) -> None:
        self.replies = replies

    def bind_tools(self, tools: Any) -> _Chat:
        return self

    def invoke(self, messages: Any) -> Any:
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_records_use_gen_ai_names(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_KEY", "k")
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(llm, "TELEMETRY_SINKS", [seen.append])
    cfg = llm.ProviderConfig(
        provider="groq", model="m1", base_url="https://x", api_key_env="TEST_KEY"
    )
    reply = AIMessage(
        content="secret completion",
        response_metadata={"model_name": "m1-2026", "finish_reason": "stop"},
        usage_metadata={"input_tokens": 12, "output_tokens": 3, "total_tokens": 15},
    )
    chat = _Chat([RuntimeError("boom"), reply])
    router = llm.ChatRouter([cfg], max_retries=0, chat_factory=lambda c, k: chat)
    with pytest.raises(llm.AllProvidersFailed):
        router.invoke([HumanMessage(content="secret prompt")], [])
    router.invoke([HumanMessage(content="secret prompt")], [])
    assert seen[0]["error.type"] == "RuntimeError"
    ok = seen[1]
    assert ok["gen_ai.provider.name"] == "groq"
    assert ok["gen_ai.request.model"] == "m1"
    assert ok["gen_ai.response.model"] == "m1-2026"
    assert ok["gen_ai.usage.input_tokens"] == 12
    assert ok["gen_ai.response.finish_reasons"] == ["stop"]
    assert "secret" not in repr(seen)
