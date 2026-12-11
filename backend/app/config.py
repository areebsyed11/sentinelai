"""Application configuration and runtime settings management for SentinelAI."""

from __future__ import annotations

import os
from pathlib import Path
from typing import List

from dotenv import load_dotenv, set_key
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BACKEND_DIR / ".env"
STORAGE_DIR = BACKEND_DIR / "storage"
DATA_STORAGE_DIR = BACKEND_DIR / "app" / "data" / "storage"

# Ensure storage directories exist
STORAGE_DIR.mkdir(parents=True, exist_ok=True)
DATA_STORAGE_DIR.mkdir(parents=True, exist_ok=True)

if ENV_FILE.exists():
    load_dotenv(ENV_FILE, override=False)


class Settings(BaseSettings):
    """Typed runtime settings loaded from environment variables and backend/.env."""

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    llm_provider: str = "groq"  # groq | xai | gemini | ollama | openai_compatible
    llm_model: str = "openai/gpt-oss-20b"
    llm_temperature: float = 0.1

    groq_api_key: str = ""
    xai_api_key: str = ""
    gemini_api_key: str = ""
    openai_api_key: str = ""
    openai_base_url: str = ""

    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen2.5:3b"

    embedding_model: str = "all-MiniLM-L6-v2"
    chroma_persist_dir: str = str(STORAGE_DIR / "chroma")
    database_url: str = f"sqlite:///{(STORAGE_DIR / 'sentinelai.db').as_posix()}"

    max_critic_loops: int = 1
    hitl_confidence_threshold: float = 0.70

    # Evaluation harness: retries per case and pause between cases (helps free-tier rate limits)
    eval_max_attempts: int = 3
    eval_case_delay_seconds: float = 0.0

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Labeled scenarios shown in the dashboard (Alert Queue, Overview, Evaluation Lab):
    # one per category. Leave empty in .env (DEMO_SCENARIOS=) to show all 15.
    demo_scenarios: str = "SCN-BF-01,SCN-SL-01,SCN-PH-02,SCN-PS-01,SCN-BN-02"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def demo_scenario_ids(self) -> List[str]:
        return [s.strip().upper() for s in self.demo_scenarios.split(",") if s.strip()]

    def is_scenario_visible(self, scenario_id: str | None, is_benchmark: bool) -> bool:
        """Custom alerts are always visible; labeled scenarios only if in the demo set (or no set)."""
        if not is_benchmark or not self.demo_scenario_ids:
            return True
        return (scenario_id or "").upper() in self.demo_scenario_ids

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
            rel = self.database_url.replace("sqlite:///./", "")
            abs_path = (BACKEND_DIR / rel).resolve()
            abs_path.parent.mkdir(parents=True, exist_ok=True)
            return f"sqlite:///{abs_path.as_posix()}"
        return self.database_url


settings = Settings()


def update_runtime_llm_settings(
    provider: str | None = None,
    model: str | None = None,
    temperature: float | None = None,
    api_key: str | None = None,
    ollama_base_url: str | None = None,
    openai_base_url: str | None = None,
    max_critic_loops: int | None = None,
    hitl_confidence_threshold: float | None = None,
    persist_to_env: bool = True,
) -> Settings:
    """Update active LLM/policy settings in memory and optionally persist to backend/.env."""
    if provider is not None:
        normalized = provider.strip().lower()
        if normalized == "grok":
            normalized = "xai"
        settings.llm_provider = normalized
        os.environ["LLM_PROVIDER"] = normalized
        if persist_to_env and ENV_FILE.exists():
            set_key(str(ENV_FILE), "LLM_PROVIDER", normalized)

    if model is not None and model.strip():
        settings.llm_model = model.strip()
        os.environ["LLM_MODEL"] = settings.llm_model
        if persist_to_env and ENV_FILE.exists():
            set_key(str(ENV_FILE), "LLM_MODEL", settings.llm_model)

    if temperature is not None:
        settings.llm_temperature = float(temperature)
        os.environ["LLM_TEMPERATURE"] = str(settings.llm_temperature)
        if persist_to_env and ENV_FILE.exists():
            set_key(str(ENV_FILE), "LLM_TEMPERATURE", str(settings.llm_temperature))

    if api_key is not None and api_key.strip():
        clean_key = api_key.strip()
        # Smart auto-detection if user pasted a key whose prefix clearly identifies provider
        prov = settings.llm_provider
        if prov == "groq":
            settings.groq_api_key = clean_key
            os.environ["GROQ_API_KEY"] = clean_key
            if persist_to_env and ENV_FILE.exists():
                set_key(str(ENV_FILE), "GROQ_API_KEY", clean_key)
        elif prov == "xai":
            settings.xai_api_key = clean_key
            os.environ["XAI_API_KEY"] = clean_key
            if persist_to_env and ENV_FILE.exists():
                set_key(str(ENV_FILE), "XAI_API_KEY", clean_key)
        elif prov == "gemini":
            settings.gemini_api_key = clean_key
            os.environ["GEMINI_API_KEY"] = clean_key
            if persist_to_env and ENV_FILE.exists():
                set_key(str(ENV_FILE), "GEMINI_API_KEY", clean_key)
        elif prov == "openai_compatible":
            settings.openai_api_key = clean_key
            os.environ["OPENAI_API_KEY"] = clean_key
            if persist_to_env and ENV_FILE.exists():
                set_key(str(ENV_FILE), "OPENAI_API_KEY", clean_key)

    if ollama_base_url is not None and ollama_base_url.strip():
        settings.ollama_base_url = ollama_base_url.strip()
        os.environ["OLLAMA_BASE_URL"] = settings.ollama_base_url
        if persist_to_env and ENV_FILE.exists():
            set_key(str(ENV_FILE), "OLLAMA_BASE_URL", settings.ollama_base_url)

    if openai_base_url is not None:
        settings.openai_base_url = openai_base_url.strip()
        os.environ["OPENAI_BASE_URL"] = settings.openai_base_url
        if persist_to_env and ENV_FILE.exists():
            set_key(str(ENV_FILE), "OPENAI_BASE_URL", settings.openai_base_url)

    if max_critic_loops is not None:
        settings.max_critic_loops = max(0, min(2, int(max_critic_loops)))
        if persist_to_env and ENV_FILE.exists():
            set_key(str(ENV_FILE), "MAX_CRITIC_LOOPS", str(settings.max_critic_loops))

    if hitl_confidence_threshold is not None:
        settings.hitl_confidence_threshold = max(0.3, min(0.95, float(hitl_confidence_threshold)))
        if persist_to_env and ENV_FILE.exists():
            set_key(
                str(ENV_FILE),
                "HITL_CONFIDENCE_THRESHOLD",
                str(settings.hitl_confidence_threshold),
            )

    return settings
