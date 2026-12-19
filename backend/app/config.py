"""Central configuration. Every value comes from the environment (.env supported).

Owner: Developer 3 (Backend & AI). Other modules only read from `settings`.
Placeholder values such as YOUR_API_KEY are treated as "not configured".
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BACKEND_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BACKEND_DIR / ".env")

_PLACEHOLDERS = {"", "your_api_key", "your_provider", "your_model", "changeme", "none", "null"}


def _env(name: str, default: str = "") -> str:
    value = os.getenv(name, default)
    value = (value or "").strip()
    if value.lower() in _PLACEHOLDERS or value.upper().startswith(("YOUR_", "YOUR-")) or value.lower() in ("your key", "your-key", "yourkey"):
        return ""
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass
class Settings:
    # Storage
    data_dir: Path = field(default_factory=lambda: Path(_env("DATA_DIR") or (BACKEND_DIR / "data")))
    max_upload_mb: int = field(default_factory=lambda: _env_int("MAX_UPLOAD_MB", 150))
    cache_ttl_hours: int = field(default_factory=lambda: _env_int("CACHE_TTL_HOURS", 72))
    cors_origins: list[str] = field(
        default_factory=lambda: [o.strip() for o in (_env("CORS_ORIGINS") or "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
    )

    # Static analysis
    mobsf_url: str = field(default_factory=lambda: _env("MOBSF_URL").rstrip("/"))
    mobsf_api_key: str = field(default_factory=lambda: _env("MOBSF_API_KEY"))
    mobsf_timeout: int = field(default_factory=lambda: _env_int("MOBSF_TIMEOUT", 600))
    static_cache_version: str = "3"

    # Google Play
    google_play_timeout: int = field(default_factory=lambda: _env_int("GOOGLE_PLAY_TIMEOUT", 12))
    google_play_country: str = field(default_factory=lambda: _env("GOOGLE_PLAY_COUNTRY") or "us")
    google_play_lang: str = field(default_factory=lambda: _env("GOOGLE_PLAY_LANG") or "en")
    # Test hook: force the Google lookup to fail (Test C). Never enable in a demo by accident.
    google_play_force_fail: bool = field(default_factory=lambda: _env_bool("GOOGLE_PLAY_FORCE_FAIL", False))

    # Dynamic analysis (Hatching Triage, lookup by SHA-256 only)
    triage_api_key: str = field(default_factory=lambda: _env("TRIAGE_API_KEY"))
    triage_url: str = field(default_factory=lambda: (_env("TRIAGE_URL") or "https://tria.ge/api/v0").rstrip("/"))
    virustotal_api_key: str = field(default_factory=lambda: _env("VIRUSTOTAL_API_KEY"))
    virustotal_url: str = field(default_factory=lambda: (_env("VIRUSTOTAL_URL") or "https://www.virustotal.com/api/v3").rstrip("/"))
    hybrid_analysis_api_key: str = field(default_factory=lambda: _env("HYBRID_ANALYSIS_API_KEY"))
    hybrid_analysis_url: str = field(default_factory=lambda: (_env("HYBRID_ANALYSIS_URL") or "https://www.hybrid-analysis.com/api/v2").rstrip("/"))
    dynamic_timeout: int = field(default_factory=lambda: _env_int("DYNAMIC_TIMEOUT", 15))

    # LLM
    llm_provider: str = field(default_factory=lambda: (_env("LLM_PROVIDER") or "anthropic").lower())
    llm_api_key: str = field(default_factory=lambda: _env("LLM_API_KEY"))
    llm_model: str = field(default_factory=lambda: _env("LLM_MODEL") or ("gemini-2.5-flash" if (_env("LLM_PROVIDER") or "").lower() == "gemini" else "claude-opus-5-5"))
    llm_timeout: int = field(default_factory=lambda: _env_int("LLM_TIMEOUT", 60))            # total budget for the AI explanation
    llm_attempt_timeout: int = field(default_factory=lambda: _env_int("LLM_ATTEMPT_TIMEOUT", 35))  # max wait on the primary model
    llm_fallback_models: list = field(default_factory=lambda: [m.strip() for m in (
        _env("LLM_FALLBACK_MODELS") or ("gemini-3.1-flash-lite" if (_env("LLM_PROVIDER") or "").lower() == "gemini" else "")).split(",") if m.strip()])
    llm_thinking: str = field(default_factory=lambda: (_env("LLM_THINKING") or "low").lower())  # Gemini thinking depth: low is much faster
    llm_fallbacks: str = field(default_factory=lambda: (_env("LLM_FALLBACKS") or "default").lower())
    llm_multimodal: bool = field(default_factory=lambda: _env_bool("LLM_MULTIMODAL", True))

    @property
    def llm_configured(self) -> bool:
        return bool(self.llm_api_key) and self.llm_provider in SUPPORTED_LLM_PROVIDERS

    @property
    def mobsf_configured(self) -> bool:
        return bool(self.mobsf_url and self.mobsf_api_key)

    @property
    def dynamic_configured(self) -> bool:
        return bool(self.triage_api_key or self.virustotal_api_key or self.hybrid_analysis_api_key)

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


SUPPORTED_LLM_PROVIDERS = {"anthropic", "gemini"}

settings = Settings()

for sub in ("jobs", "cache/static", "cache/icons", "reports"):
    (settings.data_dir / sub).mkdir(parents=True, exist_ok=True)
