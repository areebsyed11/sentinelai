"""Pluggable LLM provider factory supporting Groq, xAI Grok, Google Gemini, Ollama, and OpenAI-compatible APIs."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, Tuple

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage

from app.config import settings


class LLMConfigurationError(RuntimeError):
    """Raised when the configured LLM provider is missing credentials or unreachable."""


PROVIDER_CATALOG: Dict[str, Dict[str, Any]] = {
    "groq": {
        "label": "Groq Cloud (Free Open-Source LLMs)",
        "default_model": "openai/gpt-oss-20b",
        "recommended_models": [
            "openai/gpt-oss-20b",
            "openai/gpt-oss-120b",
            "qwen/qwen3.8-27b",
        ],
        "requires_api_key": True,
        "key_env_var": "GROQ_API_KEY",
        "signup_url": "https://console.groq.com/keys",
    },
    "xai": {
        "label": "xAI Grok API",
        "default_model": "grok-3-mini",
        "recommended_models": [
            "grok-3-mini",
            "grok-3",
            "grok-2-latest",
        ],
        "requires_api_key": True,
        "key_env_var": "XAI_API_KEY",
        "signup_url": "https://console.x.ai/",
    },
    "gemini": {
        "label": "Google Gemini (Free Tier)",
        "default_model": "gemini-2.5-flash",
        "recommended_models": [
            "gemini-2.5-flash",
            "gemini-2.0-flash",
        ],
        "requires_api_key": True,
        "key_env_var": "GEMINI_API_KEY",
        "signup_url": "https://aistudio.google.com/apikey",
    },
    "ollama": {
        "label": "Ollama (100% Local Offline)",
        "default_model": "qwen2.5:3b",
        "recommended_models": [
            "qwen2.5:3b",
            "llama3.2:3b",
            "qwen2.5:7b",
        ],
        "requires_api_key": False,
        "key_env_var": None,
        "signup_url": "https://ollama.com/",
    },
    "openai_compatible": {
        "label": "OpenAI-Compatible Endpoint",
        "default_model": "gpt-4o-mini",
        "recommended_models": ["gpt-4o-mini"],
        "requires_api_key": True,
        "key_env_var": "OPENAI_API_KEY",
        "signup_url": "",
    },
}


def get_llm_status() -> Dict[str, Any]:
    """Return current LLM configuration state without ever exposing raw API keys."""
    provider = settings.llm_provider.lower()
    if provider == "grok":
        provider = "xai"

    key_configured = False
    if provider == "groq":
        key_configured = bool(settings.groq_api_key.strip())
    elif provider == "xai":
        key_configured = bool(settings.xai_api_key.strip())
    elif provider == "gemini":
        key_configured = bool(settings.gemini_api_key.strip())
    elif provider == "ollama":
        key_configured = True  # No API key required
    elif provider == "openai_compatible":
        key_configured = bool(settings.openai_api_key.strip())

    return {
        "provider": provider,
        "model": settings.llm_model,
        "temperature": settings.llm_temperature,
        "key_configured": key_configured,
        "ollama_base_url": settings.ollama_base_url,
        "openai_base_url": settings.openai_base_url,
        "max_critic_loops": settings.max_critic_loops,
        "hitl_confidence_threshold": settings.hitl_confidence_threshold,
        "providers": PROVIDER_CATALOG,
    }


def get_chat_model(temperature: float | None = None, json_mode: bool = False) -> BaseChatModel:
    """Instantiate a LangChain ChatModel for the currently configured provider."""
    provider = settings.llm_provider.lower()
    if provider == "grok":
        provider = "xai"

    temp = settings.llm_temperature if temperature is None else temperature

    if provider == "groq":
        if not settings.groq_api_key.strip():
            raise LLMConfigurationError(
                "GROQ_API_KEY is not set. Configure it in Settings or backend/.env (keys from console.groq.com)."
            )
        from langchain_groq import ChatGroq

        model_name = settings.llm_model
        kwargs: Dict[str, Any] = {
            "api_key": settings.groq_api_key.strip(),
            "model": model_name,
            "temperature": temp,
            "max_tokens": 2048,
            "max_retries": 1,
        }
        # Keep reasoning models concise so they never truncate JSON or burn free-tier TPM
        low_model = model_name.lower()
        if any(tag in low_model for tag in ("gpt-oss", "qwen3", "deepseek", "r1")):
            kwargs["reasoning_effort"] = "low"
        if json_mode:
            kwargs["model_kwargs"] = {"response_format": {"type": "json_object"}}
        return ChatGroq(**kwargs)

    if provider == "xai":
        if not settings.xai_api_key.strip():
            raise LLMConfigurationError(
                "XAI_API_KEY is not set. Configure it in Settings or backend/.env (keys from console.x.ai)."
            )
        from langchain_openai import ChatOpenAI

        return ChatOpenAI(
            api_key=settings.xai_api_key.strip(),
            base_url="https://api.x.ai/v1",
            model=settings.llm_model,
            temperature=temp,
            max_retries=2,
        )

    if provider == "gemini":
        if not settings.gemini_api_key.strip():
            raise LLMConfigurationError(
                "GEMINI_API_KEY is not set. Configure it in Settings or backend/.env (keys from aistudio.google.com)."
            )
        from langchain_google_genai import ChatGoogleGenerativeAI

        return ChatGoogleGenerativeAI(
            google_api_key=settings.gemini_api_key.strip(),
            model=settings.llm_model,
            temperature=temp,
            max_retries=2,
        )

    if provider == "ollama":
        from langchain_ollama import ChatOllama

        return ChatOllama(
            base_url=settings.ollama_base_url,
            model=settings.llm_model or settings.ollama_model,
            temperature=temp,
        )

    if provider == "openai_compatible":
        if not settings.openai_api_key.strip():
            raise LLMConfigurationError(
                "OPENAI_API_KEY is not set. Configure it in Settings or backend/.env."
            )
        from langchain_openai import ChatOpenAI

        kwargs: Dict[str, Any] = {
            "api_key": settings.openai_api_key.strip(),
            "model": settings.llm_model,
            "temperature": temp,
            "max_retries": 2,
        }
        if settings.openai_base_url.strip():
            kwargs["base_url"] = settings.openai_base_url.strip()
        return ChatOpenAI(**kwargs)

    raise LLMConfigurationError(f"Unsupported LLM_PROVIDER: {provider}")


def test_llm_connection() -> Tuple[bool, str]:
    """Perform a lightweight live ping against the configured LLM."""
    try:
        llm = get_chat_model(temperature=0.0)
        resp = llm.invoke(
            [
                SystemMessage(content="Reply with exactly one word: OK"),
                HumanMessage(content="Health check"),
            ]
        )
        text = str(resp.content).strip()
        return True, f"Connected to {settings.llm_provider}/{settings.llm_model} (response: {text[:40]})"
    except Exception as exc:
        return False, str(exc)


def parse_json_response(raw_text: str) -> Dict[str, Any]:
    """Robustly extract a JSON object from an LLM response (handling markdown fences & thinking tags)."""
    text = raw_text.strip()
    # Strip <think>...</think> blocks produced by reasoning models (e.g., Qwen3 / DeepSeek)
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    # Try direct JSON parse
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Try fenced ```json ... ``` block
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    if fence_match:
        try:
            parsed = json.loads(fence_match.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    # Try outermost { ... } slice
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidate = text[start : end + 1]
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass

    return {"raw_text": text, "parse_error": True}


def _invoke_with_backoff(llm: BaseChatModel, messages: list) -> Any:
    """Invoke LLM with smart rate-limit aware backoff on transient HTTP 429 responses."""
    delays = [4, 10, 20, 35, 50]
    last_exc: Exception | None = None
    for attempt in range(len(delays) + 1):
        try:
            return llm.invoke(messages)
        except Exception as exc:
            last_exc = exc
            msg = str(exc)
            low = msg.lower()
            is_rate_limit = "429" in low or "rate_limit" in low or "rate limit" in low or "too many requests" in low
            if is_rate_limit and attempt < len(delays):
                wait_sec = delays[attempt]
                m = re.search(r"try again in\s+(\d+(?:\.\d+)?)s", low)
                if m:
                    wait_sec = min(65.0, float(m.group(1)) + 1.5)
                time.sleep(wait_sec)
                continue
            raise
    if last_exc:
        raise last_exc


def invoke_json_llm(
    system_prompt: str,
    user_prompt: str,
    temperature: float | None = None,
) -> Dict[str, Any]:
    """Invoke the configured LLM expecting a strict JSON object response."""
    llm = get_chat_model(temperature=temperature, json_mode=True)
    response = _invoke_with_backoff(
        llm,
        [
            SystemMessage(content=system_prompt),
            HumanMessage(content=user_prompt),
        ],
    )
    content = response.content if isinstance(response.content, str) else json.dumps(response.content)
    parsed = parse_json_response(content)
    if parsed.get("parse_error"):
        # One clean retry reminding the model to return pure JSON only
        retry = _invoke_with_backoff(
            llm,
            [
                SystemMessage(
                    content=system_prompt
                    + "\nCRITICAL: Output ONLY a single valid JSON object. No markdown, no commentary."
                ),
                HumanMessage(content=user_prompt),
            ],
        )
        retry_content = (
            retry.content if isinstance(retry.content, str) else json.dumps(retry.content)
        )
        parsed = parse_json_response(retry_content)
    return parsed
