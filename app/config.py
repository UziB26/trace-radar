"""Application settings and Spark by Elenjical auto-detection."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

SPARK_DEFAULT_BASE_URL = "https://appproxyspark-elenjicalsolutions.msappproxy.net/v1"
SPARK_DEFAULT_MODEL = "ornith-1.5-35b"

PROVIDER_DEFAULT_BASE_URLS: dict[str, str] = {
    "spark": SPARK_DEFAULT_BASE_URL,
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "groq": "https://api.groq.com/openai/v1",
}

PROVIDER_DEFAULT_MODELS: dict[str, str] = {
    "spark": SPARK_DEFAULT_MODEL,
    "openai": "gpt-4o-mini",
    "gemini": "gemini-2.5-flash",
    "groq": "llama-3.3-70b-versatile",
}

PROVIDER_DISPLAY_NAMES: dict[str, str] = {
    "spark": "Spark",
    "openai": "OpenAI",
    "gemini": "Gemini",
    "groq": "Groq",
}

ResolvedProvider = Literal["spark", "openai", "gemini", "groq"]


def _normalize_base_url(url: str, *, ensure_v1: bool = True) -> str:
    """Trim trailing slashes and ensure `/v1` suffix when required."""
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        return ""
    if ensure_v1 and not cleaned.endswith("/v1") and "/v1beta/" not in cleaned:
        return f"{cleaned}/v1"
    return cleaned


class Settings(BaseSettings):
    """Runtime configuration for Trace-Radar."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    LLM_PROVIDER: Literal["auto", "spark", "openai", "gemini", "groq"] = "auto"
    LLM_API_KEY: str = ""
    ELENJICAL_API_KEY: str = ""
    SPARK_API_KEY: str = ""
    OPENAI_API_KEY: str = ""

    LLM_BASE_URL: str = ""
    ELENJICAL_API_URL: str = ""
    LLM_MODEL: str = ""
    LLM_STREAM: Literal["auto", "true", "false"] = "auto"
    LLM_TIMEOUT_SECONDS: float = 120.0
    LLM_REASONING_EFFORT: str = "low"

    DATABASE_PATH: Path = Path("./data/trace_radar.db")
    DEFAULT_REPO_PATH: Path = Path(".")
    MAX_LOG_LINES: int = 400

    @property
    def resolved_api_key(self) -> str:
        """Resolve effective API key with Spark-first fallbacks."""
        for candidate in (
            self.LLM_API_KEY,
            self.ELENJICAL_API_KEY,
            self.SPARK_API_KEY,
            self.OPENAI_API_KEY,
        ):
            if candidate and candidate.strip():
                return candidate.strip()
        return ""

    @property
    def resolved_provider(self) -> ResolvedProvider:
        """Auto-detect provider with Spark by Elenjical as the primary target."""
        if self.LLM_PROVIDER != "auto":
            return self.LLM_PROVIDER

        api_key = self.resolved_api_key
        raw_url = (self.LLM_BASE_URL or self.ELENJICAL_API_URL).strip().lower()
        raw_model = self.LLM_MODEL.strip().lower()

        is_spark = (
            api_key.startswith("ej_")
            or bool(self.ELENJICAL_API_KEY.strip() or self.SPARK_API_KEY.strip())
            or "spark.elenjical" in raw_url
            or "appproxyspark-elenjicalsolutions.msappproxy.net" in raw_url
            or raw_model.startswith("ornith")
            or raw_model.startswith("elenjical/")
        )
        if is_spark:
            return "spark"

        if api_key.startswith("gsk_") or "groq.com" in raw_url:
            return "groq"

        if (
            api_key.startswith("AIza")
            or "googleapis.com" in raw_url
            or raw_model.startswith("gemini")
        ):
            return "gemini"

        if (
            api_key.startswith("sk-")
            or "openai.com" in raw_url
            or raw_model.startswith(("gpt-", "o1", "o3", "o4"))
        ):
            return "openai"

        return "spark"

    @property
    def resolved_base_url(self) -> str:
        """Resolve normalized base URL with `/v1` ensured."""
        provider = self.resolved_provider
        raw_url = self.LLM_BASE_URL.strip() or self.ELENJICAL_API_URL.strip()
        if raw_url:
            return _normalize_base_url(raw_url, ensure_v1=True)
        return PROVIDER_DEFAULT_BASE_URLS[provider]

    @property
    def resolved_model(self) -> str:
        """Resolve model name, stripping any leading `elenjical/` prefix."""
        provider = self.resolved_provider
        model = self.LLM_MODEL.strip()
        if model:
            if model.lower().startswith("elenjical/"):
                return model[len("elenjical/") :]
            return model
        return PROVIDER_DEFAULT_MODELS[provider]

    @property
    def resolved_stream(self) -> bool:
        """Resolve SSE streaming preference (`auto` -> True for Spark)."""
        if self.LLM_STREAM == "true":
            return True
        if self.LLM_STREAM == "false":
            return False
        return self.resolved_provider == "spark"

    @property
    def provider_badge(self) -> str:
        """Human-readable HUD badge, e.g. `Spark · ornith-1.5-35b`."""
        display = PROVIDER_DISPLAY_NAMES.get(self.resolved_provider, self.resolved_provider.title())
        return f"{display} · {self.resolved_model}"


def load_settings() -> Settings:
    """Load fresh settings from environment and `.env`."""
    return Settings()
