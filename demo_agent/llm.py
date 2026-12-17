"""Provider abstraction for free-tier LLMs (Groq primary, Gemini fallback).

Both providers expose OpenAI-compatible chat endpoints, so one client class serves both and
switching models is a config change. Rate limits (HTTP 429) and transient errors are retried
with exponential backoff (honouring ``Retry-After``), then the next provider is tried. If every
provider fails the caller gets :class:`AllProvidersFailed` and routes the case to the non-AI
fallback (RAAI paras 123, 162).
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import openai
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.tools import BaseTool

from sutraguard.audit.record import ModelInfo
from sutraguard.canonical import canonical_json, sha256_hex

PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "groq": {"base_url": "https://api.groq.com/openai/v1", "api_key_env": "GROQ_API_KEY"},
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "api_key_env": "GEMINI_API_KEY",
    },
}


@dataclass(frozen=True)
class ProviderConfig:
    provider: str
    model: str
    base_url: str
    api_key_env: str

    @classmethod
    def for_provider(cls, provider: str, model: str) -> ProviderConfig:
        d = PROVIDER_DEFAULTS[provider]
        return cls(provider, model, d["base_url"], d["api_key_env"])

    def api_key(self) -> str | None:
        return os.environ.get(self.api_key_env) or None


@dataclass
class RouterResult:
    message: AIMessage
    model: ModelInfo
    prompt_hash: str
    tokens_in: int | None
    tokens_out: int | None
    attempts: list[str] = field(default_factory=list)


class AllProvidersFailed(RuntimeError):
    def __init__(self, attempts: list[str]) -> None:
        super().__init__("all LLM providers failed: " + "; ".join(attempts))
        self.attempts = attempts


class ChatRouterProtocol(Protocol):
    def invoke(
        self, messages: Sequence[BaseMessage], tools: Sequence[BaseTool]
    ) -> RouterResult: ...


class _Bindable(Protocol):
    def bind_tools(self, tools: Sequence[BaseTool]) -> Any: ...


def prompt_hash(messages: Sequence[BaseMessage]) -> str:
    """Hash of what was sent to the model; the prompt itself is not logged."""
    payload = [
        {"type": m.type, "content": m.content if isinstance(m.content, str) else str(m.content)}
        for m in messages
    ]
    return sha256_hex(canonical_json(payload))


def _default_chat(cfg: ProviderConfig, api_key: str) -> _Bindable:
    from langchain_openai import ChatOpenAI
    from pydantic import SecretStr

    return ChatOpenAI(
        model=cfg.model,
        base_url=cfg.base_url,
        api_key=SecretStr(api_key),
        temperature=0,
        max_retries=0,  # we retry ourselves so we can fall back and log each attempt
        timeout=60,
    )


def _retry_after(exc: Exception) -> float | None:
    response = getattr(exc, "response", None)
    headers = getattr(response, "headers", None)
    if headers is None:
        return None
    raw = headers.get("retry-after")
    try:
        return float(raw) if raw is not None else None
    except ValueError:
        return None


def _transient(exc: Exception) -> bool:
    if isinstance(
        exc,
        openai.RateLimitError
        | openai.APITimeoutError
        | openai.APIConnectionError
        | openai.InternalServerError,
    ):
        return True
    return isinstance(exc, openai.APIStatusError) and exc.status_code >= 500


# Sinks for one record per LLM call, keyed with OpenTelemetry GenAI semantic-convention names
# (gen_ai.*). The Lambda handlers register one that writes a JSON log line; a real OTel
# exporter can be plugged in the same way. Prompts and completions are never included.
TELEMETRY_SINKS: list[Callable[[dict[str, Any]], None]] = []


def _emit(record: dict[str, Any]) -> None:
    for sink in TELEMETRY_SINKS:
        sink(record)


class ChatRouter:
    def __init__(
        self,
        providers: Sequence[ProviderConfig],
        *,
        max_retries: int = 2,
        base_delay: float = 1.0,
        max_delay: float = 20.0,
        sleep: Callable[[float], None] = time.sleep,
        chat_factory: Callable[[ProviderConfig, str], _Bindable] = _default_chat,
    ) -> None:
        if not providers:
            raise ValueError("at least one provider is required")
        self.providers = list(providers)
        self.max_retries = max_retries
        self.base_delay = base_delay
        self.max_delay = max_delay
        self._sleep = sleep
        self._factory = chat_factory

    def available(self) -> list[ProviderConfig]:
        return [p for p in self.providers if p.api_key()]

    def invoke(self, messages: Sequence[BaseMessage], tools: Sequence[BaseTool]) -> RouterResult:
        attempts: list[str] = []
        phash = prompt_hash(messages)
        for cfg in self.providers:
            key = cfg.api_key()
            if not key:
                attempts.append(f"{cfg.provider}: skipped ({cfg.api_key_env} not set)")
                continue
            chat = self._factory(cfg, key).bind_tools(list(tools))
            for attempt in range(self.max_retries + 1):
                started = time.monotonic()
                span: dict[str, Any] = {
                    "gen_ai.operation.name": "chat",
                    "gen_ai.provider.name": cfg.provider,
                    "gen_ai.request.model": cfg.model,
                    "sutraguard.prompt_hash": phash,
                    "sutraguard.attempt": attempt,
                }
                try:
                    msg = chat.invoke(list(messages))
                except Exception as exc:
                    _emit(
                        span
                        | {
                            "error.type": type(exc).__name__,
                            "duration_ms": round((time.monotonic() - started) * 1000),
                        }
                    )
                    label = f"{cfg.provider}/{cfg.model}: {type(exc).__name__}"
                    if _transient(exc) and attempt < self.max_retries:
                        delay = _retry_after(exc) or self.base_delay * (2**attempt)
                        delay = min(delay, self.max_delay)
                        attempts.append(f"{label}, retrying in {delay:.1f}s")
                        self._sleep(delay)
                        continue
                    attempts.append(f"{label}, giving up on provider")
                    break
                if not isinstance(msg, AIMessage):
                    attempts.append(f"{cfg.provider}/{cfg.model}: unexpected response type")
                    break
                attempts.append(f"{cfg.provider}/{cfg.model}: ok")
                usage: dict[str, Any] = dict(msg.usage_metadata or {})
                _emit(
                    span
                    | {
                        "gen_ai.response.model": msg.response_metadata.get("model_name"),
                        "gen_ai.usage.input_tokens": usage.get("input_tokens"),
                        "gen_ai.usage.output_tokens": usage.get("output_tokens"),
                        "gen_ai.response.finish_reasons": [
                            msg.response_metadata.get("finish_reason")
                        ],
                        "duration_ms": round((time.monotonic() - started) * 1000),
                    }
                )
                return RouterResult(
                    message=msg,
                    model=ModelInfo(
                        provider=cfg.provider,
                        name=cfg.model,
                        version=str(msg.response_metadata.get("model_name") or "unpinned"),
                    ),
                    prompt_hash=phash,
                    tokens_in=usage.get("input_tokens"),
                    tokens_out=usage.get("output_tokens"),
                    attempts=attempts,
                )
        raise AllProvidersFailed(attempts)
