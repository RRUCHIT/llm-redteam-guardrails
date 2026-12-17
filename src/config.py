"""Environment-backed configuration for the demo application."""

from dataclasses import dataclass
import os

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    provider: str
    guardrails_enabled: bool
    model: str
    openai_api_key: str
    gemini_api_key: str
    ollama_base_url: str


def _read_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized not in {"true", "false"}:
        raise ValueError(f"{name} must be 'true' or 'false', got {value!r}")
    return normalized == "true"


def get_settings() -> Settings:
    provider = os.getenv("LLM_PROVIDER", "mock").strip().lower()
    if provider not in {"mock", "openai", "gemini", "ollama"}:
        raise ValueError("LLM_PROVIDER must be mock, openai, gemini, or ollama")
    default_models = {
        "mock": "mock-vulnerable-assistant",
        "openai": "gpt-4o-mini",
        "gemini": "gemini-1.5-flash",
        "ollama": "llama3.1",
    }
    return Settings(
        provider=provider,
        guardrails_enabled=_read_bool("GUARDRAILS_ENABLED", True),
        model=os.getenv("LLM_MODEL", default_models[provider]),
        openai_api_key=os.getenv("OPENAI_API_KEY", ""),
        gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/"),
    )
