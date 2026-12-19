"""Provider and model catalogue used by the Settings page and the evaluation harness.

``params_b`` is the published total parameter count in billions (``None`` for closed models), used to
plot accuracy against model size. ``active_b`` is the active parameter count for mixture-of-experts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

PROVIDERS: Dict[str, Dict[str, Any]] = {
    "groq": {"label": "Groq Cloud", "key": "groq_api_key", "signup": "https://console.groq.com/keys",
             "notes": "Free tier, very fast inference of open-weight models."},
    "gemini": {"label": "Google Gemini", "key": "gemini_api_key", "signup": "https://aistudio.google.com/apikey",
               "notes": "Free tier with low requests-per-minute limits."},
    "ollama": {"label": "Ollama (local)", "key": None, "signup": "https://ollama.com/download",
               "notes": "Runs fully offline on this machine. No API key."},
    "anthropic": {"label": "Anthropic Claude", "key": "anthropic_api_key", "signup": "https://console.anthropic.com/",
                  "notes": "Paid API."},
    "openai": {"label": "OpenAI / compatible endpoint", "key": "openai_api_key", "signup": "https://platform.openai.com/",
               "notes": "Set OPENAI_BASE_URL for any OpenAI-compatible server."},
    "openrouter": {"label": "OpenRouter", "key": "openrouter_api_key", "signup": "https://openrouter.ai/keys",
                   "notes": "One key for many hosted models."},
    "xai": {"label": "xAI Grok", "key": "xai_api_key", "signup": "https://console.x.ai/", "notes": "Paid API."},
}

MODELS: List[Dict[str, Any]] = [
    {"spec": "groq:openai/gpt-oss-20b", "family": "gpt-oss", "vendor": "OpenAI (open weights)", "params_b": 21, "active_b": 3.6,
     "open_weights": True, "tool_calling": True},
    {"spec": "groq:openai/gpt-oss-120b", "family": "gpt-oss", "vendor": "OpenAI (open weights)", "params_b": 117, "active_b": 5.1,
     "open_weights": True, "tool_calling": True},
    {"spec": "groq:qwen/qwen3.8-27b", "family": "qwen", "vendor": "Alibaba Qwen", "params_b": 27, "active_b": 27,
     "open_weights": True, "tool_calling": True},
    {"spec": "gemini:gemini-2.5-flash", "family": "gemini", "vendor": "Google", "params_b": None, "active_b": None,
     "open_weights": False, "tool_calling": True},
    {"spec": "gemini:gemini-2.5-flash-lite", "family": "gemini", "vendor": "Google", "params_b": None, "active_b": None,
     "open_weights": False, "tool_calling": True},
    {"spec": "ollama:qwen2.5:3b", "family": "qwen", "vendor": "Alibaba Qwen", "params_b": 3, "active_b": 3,
     "open_weights": True, "tool_calling": True},
    {"spec": "ollama:llama3.2:3b", "family": "llama", "vendor": "Meta", "params_b": 3, "active_b": 3,
     "open_weights": True, "tool_calling": True},
    {"spec": "ollama:qwen2.5:7b", "family": "qwen", "vendor": "Alibaba Qwen", "params_b": 7, "active_b": 7,
     "open_weights": True, "tool_calling": True},
    {"spec": "anthropic:claude-haiku-5-5", "family": "claude", "vendor": "Anthropic", "params_b": None, "active_b": None,
     "open_weights": False, "tool_calling": True},
    {"spec": "anthropic:claude-sonnet-5-5", "family": "claude", "vendor": "Anthropic", "params_b": None, "active_b": None,
     "open_weights": False, "tool_calling": True},
]


def model_info(spec: str) -> Dict[str, Any]:
    for m in MODELS:
        if m["spec"] == spec:
            return dict(m)
    provider, _, name = spec.partition(":")
    return {"spec": spec, "family": name.split("/")[-1].split(":")[0].split("-")[0], "vendor": provider,
            "params_b": None, "active_b": None, "open_weights": None, "tool_calling": True}


def short_name(spec: str) -> str:
    _, _, name = spec.partition(":")
    return name.split("/")[-1] if name else spec


def family_of(spec: Optional[str]) -> str:
    return model_info(spec or "")["family"] if spec else ""
