"""Runtime configuration for SentinelAI, loaded from environment variables and ``backend/.env``.

Models are addressed as ``provider:model`` strings, e.g. ``groq:openai/gpt-oss-20b``,
``gemini:gemini-2.5-flash`` or ``ollama:qwen2.5:3b``. Each agent can use a different model
(``MODEL_CRITIC=gemini:gemini-2.5-flash`` gives a heterogeneous critic).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional

from dotenv import load_dotenv, set_key
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BACKEND_DIR / ".env"
STORAGE_DIR = BACKEND_DIR / "storage"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

if ENV_FILE.exists():
    load_dotenv(ENV_FILE, override=False)

AGENT_ROLES = ["orchestrator", "log_analyst", "context", "threat_intel", "critic"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=str(ENV_FILE), env_file_encoding="utf-8", extra="ignore")

    # --- Models -------------------------------------------------------------------------------
    default_model: str = ""  # provider:model; falls back to LLM_PROVIDER + LLM_MODEL (legacy)
    llm_provider: str = "groq"  # legacy
    llm_model: str = "openai/gpt-oss-20b"  # legacy
    llm_temperature: float = 0.1
    model_orchestrator: str = ""
    model_log_analyst: str = ""
    model_context: str = ""
    model_threat_intel: str = ""
    model_critic: str = ""
    judge_model: str = "groq:openai/gpt-oss-120b"

    # --- Provider credentials -------------------------------------------------------------------
    groq_api_key: str = ""
    gemini_api_key: str = ""
    anthropic_api_key: str = ""
    openai_api_key: str = ""
    openai_base_url: str = ""
    openrouter_api_key: str = ""
    xai_api_key: str = ""
    ollama_base_url: str = "http://127.0.0.1:11434"

    # --- Rate limits (requests per minute, per provider; 0 = unlimited) ----------------------------
    rpm_groq: int = 28
    rpm_gemini: int = 9
    rpm_anthropic: int = 45
    rpm_openai: int = 60
    rpm_openrouter: int = 18
    rpm_xai: int = 30
    rpm_ollama: int = 0
    # Tokens per minute per model (Groq free tier: 8,000). 0 = unlimited.
    tpm_groq: int = 7600
    tpm_gemini: int = 0

    # --- Agent behaviour ------------------------------------------------------------------------
    max_specialist_steps: int = 4  # tool-calling turns per specialist dispatch
    max_supervisor_dispatches: int = 4  # specialist tasks the supervisor may issue (excl. critic follow-ups)
    max_critic_loops: int = 1  # critic rounds that may request follow-up work
    max_critic_followups: int = 1  # follow-up tasks per critic round
    critic_rereview: bool = False  # re-run the critic after its follow-ups (costs one more call)
    hitl_confidence_threshold: float = 0.70
    guardrails: str = "full"  # off | heuristic | full (heuristic + Llama Prompt Guard 2)
    prompt_guard_model: str = "groq:meta-llama/llama-prompt-guard-2-86m"
    case_memory: bool = True  # long-term memory of analyst-reviewed cases (disabled during evaluation)

    # --- Storage / infra -------------------------------------------------------------------------
    embedding_model: str = "all-MiniLM-L6-v2"
    chroma_persist_dir: str = str(STORAGE_DIR / "chroma")
    database_url: str = f"sqlite:///{(STORAGE_DIR / 'sentinelai.db').as_posix()}"
    checkpoint_db: str = str(STORAGE_DIR / "checkpoints.db")
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- Evaluation ---------------------------------------------------------------------------------
    eval_max_attempts: int = 3

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_default_model(self) -> str:
        if self.default_model.strip():
            return self.default_model.strip()
        provider = (self.llm_provider or "groq").strip().lower()
        provider = {"grok": "xai", "openai_compatible": "openai"}.get(provider, provider)
        return f"{provider}:{self.llm_model.strip()}"

    def model_for(self, role: str) -> str:
        override = getattr(self, f"model_{role}", "") if role in AGENT_ROLES else ""
        return override.strip() or self.resolved_default_model

    def agent_models(self, overrides: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        overrides = overrides or {}
        return {role: (overrides.get(role) or self.model_for(role)) for role in AGENT_ROLES}

    @property
    def resolved_chroma_dir(self) -> str:
        p = Path(self.chroma_persist_dir)
        if not p.is_absolute():
            p = (BACKEND_DIR / p).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return str(p)

    @property
    def resolved_database_url(self) -> str:
        if self.database_url.startswith("sqlite:///./"):
            abs_path = (BACKEND_DIR / self.database_url.replace("sqlite:///./", "")).resolve()
            abs_path.parent.mkdir(parents=True, exist_ok=True)
            return f"sqlite:///{abs_path.as_posix()}"
        return self.database_url

    @property
    def resolved_checkpoint_db(self) -> str:
        p = Path(self.checkpoint_db)
        if not p.is_absolute():
            p = (BACKEND_DIR / p).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        return str(p)


settings = Settings()

EDITABLE = {
    "default_model", "model_orchestrator", "model_log_analyst", "model_context", "model_threat_intel", "model_critic",
    "judge_model", "llm_temperature", "groq_api_key", "gemini_api_key", "anthropic_api_key", "openai_api_key",
    "openai_base_url", "openrouter_api_key", "xai_api_key", "ollama_base_url", "max_specialist_steps",
    "max_supervisor_dispatches", "max_critic_loops", "max_critic_followups", "critic_rereview",
    "hitl_confidence_threshold", "guardrails", "case_memory",
}


def update_settings(values: Dict[str, object], persist: bool = True) -> Settings:
    """Apply runtime changes (from the Settings page) and persist them to backend/.env."""
    for key, value in values.items():
        if key not in EDITABLE or value is None:
            continue
        current = getattr(settings, key)
        if isinstance(current, bool):
            value = str(value).lower() in ("1", "true", "yes", "on")
        elif isinstance(current, int) and not isinstance(current, bool):
            value = int(value)
        elif isinstance(current, float):
            value = float(value)
        else:
            value = str(value).strip()
        if key == "guardrails" and value not in ("off", "heuristic", "full"):
            continue
        setattr(settings, key, value)
        env_key = key.upper()
        os.environ[env_key] = str(value)
        if persist:
            if not ENV_FILE.exists():
                ENV_FILE.touch()
            set_key(str(ENV_FILE), env_key, str(value))
    return settings
