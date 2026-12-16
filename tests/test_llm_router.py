from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import httpx
import openai
import pytest
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage

from demo_agent.llm import AllProvidersFailed, ChatRouter, ProviderConfig, prompt_hash

GROQ = ProviderConfig.for_provider("groq", "openai/gpt-oss-120b")
GEMINI = ProviderConfig.for_provider("gemini", "gemini-2.5-flash")
MSGS: list[BaseMessage] = [HumanMessage("hi")]


def _status_error(
    cls: type[openai.APIStatusError], code: int, headers: dict[str, str] | None = None
) -> openai.APIStatusError:
    resp = httpx.Response(code, request=httpx.Request("POST", "https://x"), headers=headers or {})
    return cls("err", response=resp, body=None)


class FakeChat:
    def __init__(self, script: list[Any]) -> None:
        self.script = script
        self.calls = 0

    def bind_tools(self, tools: Sequence[Any]) -> FakeChat:
        return self

    def invoke(self, messages: list[BaseMessage]) -> Any:
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def ok_msg() -> AIMessage:
    return AIMessage(
        content="done",
        usage_metadata={"input_tokens": 11, "output_tokens": 3, "total_tokens": 14},
        response_metadata={"model_name": "gpt-oss-120b-2026"},
    )


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "g")
    monkeypatch.setenv("GEMINI_API_KEY", "m")


def make(scripts: dict[str, list[Any]], sleeps: list[float]) -> ChatRouter:
    chats = {p: FakeChat(s) for p, s in scripts.items()}
    return ChatRouter(
        [GROQ, GEMINI], sleep=sleeps.append, chat_factory=lambda cfg, key: chats[cfg.provider]
    )


def test_rate_limit_then_success_with_backoff(keys: None) -> None:
    sleeps: list[float] = []
    r = make(
        {
            "groq": [
                _status_error(openai.RateLimitError, 429),
                _status_error(openai.RateLimitError, 429, {"retry-after": "3"}),
                ok_msg(),
            ],
            "gemini": [],
        },
        sleeps,
    )
    res = r.invoke(MSGS, [])
    assert res.model.provider == "groq"
    assert res.model.version == "gpt-oss-120b-2026"
    assert (res.tokens_in, res.tokens_out) == (11, 3)
    assert sleeps == [1.0, 3.0]  # exponential, then Retry-After honoured
    assert res.prompt_hash == prompt_hash(MSGS)


def test_falls_back_to_gemini_after_retries(keys: None) -> None:
    sleeps: list[float] = []
    r = make(
        {"groq": [_status_error(openai.RateLimitError, 429)] * 3, "gemini": [ok_msg()]}, sleeps
    )
    res = r.invoke(MSGS, [])
    assert res.model.provider == "gemini"
    assert any("giving up" in a for a in res.attempts)
    assert len(sleeps) == 2


def test_non_transient_error_skips_retries(keys: None) -> None:
    sleeps: list[float] = []
    r = make(
        {"groq": [_status_error(openai.AuthenticationError, 401)], "gemini": [ok_msg()]}, sleeps
    )
    assert r.invoke(MSGS, []).model.provider == "gemini"
    assert sleeps == []


def test_server_errors_and_bad_response_types(keys: None) -> None:
    sleeps: list[float] = []
    r = make(
        {
            "groq": [_status_error(openai.InternalServerError, 503), "not a message"],
            "gemini": [ok_msg()],
        },
        sleeps,
    )
    res = r.invoke(MSGS, [])
    assert res.model.provider == "gemini"
    assert any("unexpected response" in a for a in res.attempts)


def test_missing_keys_are_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "m")
    sleeps: list[float] = []
    r = make({"groq": [], "gemini": [ok_msg()]}, sleeps)
    assert [p.provider for p in r.available()] == ["gemini"]
    res = r.invoke(MSGS, [])
    assert res.attempts[0].startswith("groq: skipped")


def test_all_fail(keys: None) -> None:
    r = make(
        {
            "groq": [_status_error(openai.AuthenticationError, 401)],
            "gemini": [_status_error(openai.AuthenticationError, 401)],
        },
        [],
    )
    with pytest.raises(AllProvidersFailed) as exc:
        r.invoke(MSGS, [])
    assert len(exc.value.attempts) == 2


def test_requires_a_provider() -> None:
    with pytest.raises(ValueError, match="at least one"):
        ChatRouter([])


def test_default_chat_factory_builds_openai_compatible_client(keys: None) -> None:
    from demo_agent.llm import _default_chat

    chat = _default_chat(GROQ, "secret")
    assert chat.bind_tools([]) is not None
