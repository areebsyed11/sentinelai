"""LLM runtime: provider factory, per-provider rate limiting, retries, usage metering and structured output.

Every LLM call in SentinelAI goes through :func:`invoke` (plain / tool-calling) or
:func:`structured` (Pydantic-validated JSON). Both:

* wait on the provider's requests-per-minute budget (free tiers are strict),
* retry on HTTP 429 / transient 5xx with the provider's suggested delay,
* record input/output tokens and latency against the current agent in a :class:`UsageMeter`.
"""

from __future__ import annotations

import contextvars
import json
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Type, TypeVar

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from pydantic import BaseModel, ValidationError

from app.config import settings
from app.llm.catalog import PROVIDERS

T = TypeVar("T", bound=BaseModel)


class LLMConfigurationError(RuntimeError):
    """The requested model cannot be used (missing key, unknown provider, unreachable server)."""


class DailyQuotaError(RuntimeError):
    """The provider's daily request/token quota for this model is exhausted (retry tomorrow or use a paid tier)."""


def parse_spec(spec: str) -> Tuple[str, str]:
    if ":" not in spec:
        raise LLMConfigurationError(f"Model '{spec}' must be written as provider:model (e.g. groq:openai/gpt-oss-20b).")
    provider, model = spec.split(":", 1)
    provider = provider.strip().lower()
    provider = {"grok": "xai", "openai_compatible": "openai", "google": "gemini"}.get(provider, provider)
    if provider not in PROVIDERS:
        raise LLMConfigurationError(f"Unknown provider '{provider}'. Known: {', '.join(PROVIDERS)}.")
    return provider, model.strip()


def provider_ready(provider: str) -> bool:
    key_attr = PROVIDERS.get(provider, {}).get("key")
    if key_attr is None:
        return True
    return bool(str(getattr(settings, key_attr, "")).strip())


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class _Limiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: Dict[str, deque] = {}
        self._tokens: Dict[str, deque] = {}  # model key -> (time, tokens)
        self._cooldown_until: Dict[str, float] = {}

    def acquire(self, provider: str, model_key: Optional[str] = None, est_tokens: int = 0) -> Optional[Tuple[str, float]]:
        """Block until the provider's RPM and the model's TPM budget allow the call.

        Returns a handle used by :meth:`settle` to replace the token estimate with the real count.
        """
        rpm = int(getattr(settings, f"rpm_{provider}", 0) or 0)
        tpm = int(getattr(settings, f"tpm_{provider}", 0) or 0)
        while True:
            with self._lock:
                now = time.monotonic()
                cool = self._cooldown_until.get(provider, 0.0)
                wait = 0.0
                if now < cool:
                    wait = cool - now
                else:
                    q = self._calls.setdefault(provider, deque())
                    while q and now - q[0] > 60.0:
                        q.popleft()
                    if rpm > 0 and len(q) >= rpm:
                        wait = 60.0 - (now - q[0]) + 0.05
                    elif tpm > 0 and model_key:
                        tq = self._tokens.setdefault(model_key, deque())
                        while tq and now - tq[0][0] > 60.0:
                            tq.popleft()
                        used = sum(t for _, t in tq)
                        need = min(est_tokens, tpm)
                        if used + need > tpm and tq:
                            wait = 60.0 - (now - tq[0][0]) + 0.1
                    if wait <= 0:
                        q.append(now)
                        if tpm > 0 and model_key:
                            self._tokens.setdefault(model_key, deque()).append((now, est_tokens))
                            return model_key, now
                        return None
            time.sleep(min(max(wait, 0.05), 5.0))

    def settle(self, handle: Optional[Tuple[str, float]], actual_tokens: int) -> None:
        if not handle or actual_tokens <= 0:
            return
        key, stamp = handle
        with self._lock:
            tq = self._tokens.get(key)
            if not tq:
                return
            for i, (t, _) in enumerate(tq):
                if t == stamp:
                    tq[i] = (t, actual_tokens)
                    break

    def cooldown(self, provider: str, seconds: float) -> None:
        with self._lock:
            self._cooldown_until[provider] = max(self._cooldown_until.get(provider, 0.0), time.monotonic() + seconds)


limiter = _Limiter()


# ---------------------------------------------------------------------------
# Usage metering
# ---------------------------------------------------------------------------

@dataclass
class CallRecord:
    agent: str
    model: str
    input_tokens: int
    output_tokens: int
    latency_ms: int
    kind: str  # chat | tools | structured | guard
    retries: int = 0
    error: Optional[str] = None


@dataclass
class UsageMeter:
    calls: List[CallRecord] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, rec: CallRecord) -> None:
        with self._lock:
            self.calls.append(rec)

    def totals(self) -> Dict[str, Any]:
        by_agent: Dict[str, Dict[str, int]] = {}
        by_model: Dict[str, Dict[str, int]] = {}
        for c in self.calls:
            for bucket, key in ((by_agent, c.agent), (by_model, c.model)):
                b = bucket.setdefault(key, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "latency_ms": 0})
                b["calls"] += 1
                b["input_tokens"] += c.input_tokens
                b["output_tokens"] += c.output_tokens
                b["latency_ms"] += c.latency_ms
        return {
            "llm_calls": len([c for c in self.calls if c.kind != "guard"]),
            "guard_calls": len([c for c in self.calls if c.kind == "guard"]),
            "input_tokens": sum(c.input_tokens for c in self.calls),
            "output_tokens": sum(c.output_tokens for c in self.calls),
            "llm_latency_ms": sum(c.latency_ms for c in self.calls),
            "retries": sum(c.retries for c in self.calls),
            "by_agent": by_agent,
            "by_model": by_model,
        }


_meter: contextvars.ContextVar[Optional[UsageMeter]] = contextvars.ContextVar("usage_meter", default=None)
_agent: contextvars.ContextVar[str] = contextvars.ContextVar("current_agent", default="system")


def set_meter(meter: Optional[UsageMeter]) -> contextvars.Token:
    return _meter.set(meter)


def current_meter() -> Optional[UsageMeter]:
    return _meter.get()


class agent_scope:
    """Context manager that attributes LLM usage to an agent name."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._tok: Optional[contextvars.Token] = None

    def __enter__(self) -> "agent_scope":
        self._tok = _agent.set(self.name)
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._tok is not None:
            _agent.reset(self._tok)


def _usage_of(msg: Any) -> Tuple[int, int]:
    um = getattr(msg, "usage_metadata", None) or {}
    if um:
        return int(um.get("input_tokens", 0) or 0), int(um.get("output_tokens", 0) or 0)
    meta = getattr(msg, "response_metadata", None) or {}
    tu = meta.get("token_usage") or meta.get("usage") or {}
    return int(tu.get("prompt_tokens", tu.get("input_tokens", 0)) or 0), int(
        tu.get("completion_tokens", tu.get("output_tokens", 0)) or 0)


# ---------------------------------------------------------------------------
# Model factory
# ---------------------------------------------------------------------------

_cache: Dict[Tuple, BaseChatModel] = {}
_cache_lock = threading.Lock()


def get_chat_model(spec: str, temperature: Optional[float] = None, max_tokens: int = 2048,
                   json_mode: bool = False) -> BaseChatModel:
    provider, model = parse_spec(spec)
    temp = settings.llm_temperature if temperature is None else temperature
    if not provider_ready(provider):
        key_attr = PROVIDERS[provider]["key"]
        raise LLMConfigurationError(
            f"{key_attr.upper()} is not set. Add it in Settings or backend/.env ({PROVIDERS[provider]['signup']}).")
    ck = (provider, model, round(temp, 3), max_tokens, json_mode,
          getattr(settings, PROVIDERS[provider]["key"] or "ollama_base_url", ""))
    with _cache_lock:
        if ck in _cache:
            return _cache[ck]

    if provider == "groq":
        from langchain_groq import ChatGroq

        kwargs: Dict[str, Any] = {"api_key": settings.groq_api_key.strip(), "model": model, "temperature": temp,
                                  "max_tokens": max_tokens, "max_retries": 0, "timeout": 90}
        if "gpt-oss" in model:
            kwargs["reasoning_effort"] = "low"
        if json_mode:
            kwargs["model_kwargs"] = {"response_format": {"type": "json_object"}}
        llm: BaseChatModel = ChatGroq(**kwargs)
    elif provider == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI

        kwargs = {"google_api_key": settings.gemini_api_key.strip(), "model": model, "temperature": temp,
                  "max_output_tokens": max_tokens, "max_retries": 0, "timeout": 120}
        if json_mode:
            kwargs["response_mime_type"] = "application/json"
        llm = ChatGoogleGenerativeAI(**kwargs)
    elif provider == "ollama":
        from langchain_ollama import ChatOllama

        kwargs = {"base_url": settings.ollama_base_url, "model": model, "temperature": temp, "num_ctx": 12288,
                  "num_predict": max_tokens}
        if json_mode:
            kwargs["format"] = "json"
        llm = ChatOllama(**kwargs)
    elif provider == "anthropic":
        from langchain_anthropic import ChatAnthropic

        llm = ChatAnthropic(api_key=settings.anthropic_api_key.strip(), model=model, temperature=temp,
                            max_tokens=max_tokens, max_retries=0, timeout=120)
    elif provider in ("openai", "openrouter", "xai"):
        from langchain_openai import ChatOpenAI

        base = {"openai": settings.openai_base_url.strip() or None, "openrouter": "https://openrouter.ai/api/v1",
                "xai": "https://api.x.ai/v1"}[provider]
        key = {"openai": settings.openai_api_key, "openrouter": settings.openrouter_api_key,
               "xai": settings.xai_api_key}[provider].strip()
        kwargs = {"api_key": key, "model": model, "temperature": temp, "max_tokens": max_tokens, "max_retries": 0,
                  "timeout": 120}
        if base:
            kwargs["base_url"] = base
        if json_mode:
            kwargs["model_kwargs"] = {"response_format": {"type": "json_object"}}
        llm = ChatOpenAI(**kwargs)
    else:  # pragma: no cover - parse_spec guards this
        raise LLMConfigurationError(f"Unsupported provider {provider}")

    with _cache_lock:
        _cache[ck] = llm
    return llm


def clear_model_cache() -> None:
    with _cache_lock:
        _cache.clear()


# ---------------------------------------------------------------------------
# Invocation with retries
# ---------------------------------------------------------------------------

_RETRY_AFTER = re.compile(r"(?:try again in|retry in|retry after|retryDelay\W+)\s*(\d+(?:\.\d+)?)\s*(ms|s)?", re.I)


_MALFORMED = ("output_parse_failed", "tool_use_failed", "failed to call a function", "json_validate_failed",
              "failed_generation")


def _is_malformed(msg: str) -> bool:
    """The provider rejected a malformed generation (e.g. a broken tool call); sampling again usually succeeds."""
    return any(t in msg for t in _MALFORMED)


def is_malformed_generation(exc: Exception) -> bool:
    return _is_malformed(str(exc).lower())


def _is_retryable(exc: Exception) -> Tuple[bool, Optional[float], bool]:
    """Return (retryable, suggested_wait_seconds, is_rate_limit)."""
    msg = f"{type(exc).__name__}: {exc}".lower()
    rate = any(t in msg for t in ("429", "rate limit", "rate_limit", "too many requests", "resource_exhausted", "quota"))
    transient = any(t in msg for t in ("500", "502", "503", "504", "overloaded", "timeout", "timed out", "connection reset",
                                       "temporarily unavailable", "server error", "remoteprotocolerror"))
    if rate and any(t in msg for t in ("per day", "perday", "daily", "(rpd)", "(tpd)")):
        return False, None, True  # daily quota: retrying for minutes will not help
    if _is_malformed(msg):
        return True, 1.0, False
    wait = None
    m = _RETRY_AFTER.search(msg)
    if m:
        wait = float(m.group(1)) / (1000.0 if (m.group(2) or "s").lower() == "ms" else 1.0)
    return (rate or transient), wait, rate


def invoke(llm: Any, messages: List[BaseMessage], spec: str, kind: str = "chat",
           max_attempts: int = 6, limiter_key: Optional[str] = None) -> AIMessage:
    provider, _ = parse_spec(spec)
    provider = limiter_key or provider
    est = int(sum(len(str(m.content)) for m in messages) / 3.6) + 400
    for m in messages:
        for tc in getattr(m, "tool_calls", None) or []:
            est += len(json.dumps(tc.get("args", {}))) // 4
    delays = [3, 8, 15, 30, 45, 60]
    retries = 0
    malformed = 0
    last: Optional[Exception] = None
    for attempt in range(max_attempts):
        handle = limiter.acquire(provider, spec, est)
        t0 = time.perf_counter()
        try:
            msg = llm.invoke(messages)
            ms = int((time.perf_counter() - t0) * 1000)
            inp, out = _usage_of(msg)
            limiter.settle(handle, inp + out)
            meter = current_meter()
            if meter is not None:
                meter.add(CallRecord(agent=_agent.get(), model=spec, input_tokens=inp, output_tokens=out,
                                     latency_ms=ms, kind=kind, retries=retries))
            return msg
        except Exception as exc:  # noqa: BLE001 - provider SDKs raise many types
            last = exc
            retryable, wait, is_rate = _is_retryable(exc)
            if is_rate and not retryable:
                raise DailyQuotaError(f"Daily quota exhausted for {spec}: {str(exc)[:300]}") from exc
            if not retryable or attempt == max_attempts - 1:
                break
            if _is_malformed(f"{exc}".lower()):
                malformed += 1
                if malformed > 2:
                    break
            retries += 1
            sleep_for = min(65.0, (wait + 1.0) if wait else delays[min(attempt, len(delays) - 1)])
            if is_rate:
                limiter.cooldown(provider, sleep_for)
            time.sleep(sleep_for)
    assert last is not None
    raise last


# ---------------------------------------------------------------------------
# Structured output
# ---------------------------------------------------------------------------

def extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Find the first JSON object in a model response (handles fences and <think> blocks)."""
    if not text:
        return None
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    for candidate in (text,):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.S)
    if fence:
        try:
            obj = json.loads(fence.group(1))
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    start = text.find("{")
    while start != -1:
        depth = 0
        for i in range(start, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[start:i + 1])
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        break
                    break
        start = text.find("{", start + 1)
    return None


def _content_text(msg: AIMessage) -> str:
    c = msg.content
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "".join(p.get("text", "") if isinstance(p, dict) else str(p) for p in c)
    return str(c)


def structured(spec: str, system: str, user: str, schema: Type[T], temperature: Optional[float] = None,
               max_tokens: int = 2500) -> T:
    """Call a model and return a validated ``schema`` instance.

    Strategy: JSON mode with the schema in the prompt (works on every provider, including small local
    models), then validation; on failure one repair round that shows the model its validation error.
    """
    schema_json = json.dumps(schema.model_json_schema(), separators=(",", ":"))
    sys_prompt = (f"{system}\n\nRespond with a single JSON object that validates against this JSON Schema. "
                  f"No prose, no markdown fences.\nSchema: {schema_json}")
    llm = get_chat_model(spec, temperature=temperature, max_tokens=max_tokens, json_mode=True)
    messages: List[BaseMessage] = [SystemMessage(content=sys_prompt), HumanMessage(content=user)]
    last_err = ""
    for attempt in range(2):
        msg = invoke(llm, messages, spec, kind="structured")
        text = _content_text(msg)
        data = extract_json(text)
        if data is not None:
            try:
                return schema.model_validate(data)
            except ValidationError as exc:
                last_err = str(exc)[:1200]
        else:
            last_err = "The response was not a JSON object."
        messages = messages + [AIMessage(content=text[:4000]),
                               HumanMessage(content=f"Your JSON did not validate: {last_err}\nReturn the corrected JSON object only.")]
    raise ValueError(f"{spec} did not return valid {schema.__name__}: {last_err}")
