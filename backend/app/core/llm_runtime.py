"""Runtime LLM provider preference manager (Cloud LLM vs local Ollama).

Stores only non-secret selection state (`storage/llm_preferences.json`) so users can
toggle between their configured cloud provider (e.g., Gemini in `.env`) and local Ollama
directly from the webpage without modifying `.env` or losing their cloud API key.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx

from app.core.config import Settings, get_settings

LLMMode = Literal["cloud", "groq", "ollama"]

DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:3b"
_PREFS_PATH = Path("./storage/llm_preferences.json")


@dataclass
class LLMPreferences:
    mode: LLMMode = "cloud"
    ollama_base_url: str = DEFAULT_OLLAMA_BASE_URL
    ollama_model: str = DEFAULT_OLLAMA_MODEL


def validate_ollama_base_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Ollama URL must start with http:// or https://.")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Plain HTTP is only allowed for localhost Ollama endpoints.")
    return cleaned


def load_llm_preferences(path: Path | None = None) -> LLMPreferences:
    target = path or _PREFS_PATH
    if not target.is_file():
        return LLMPreferences()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        raw_mode = str(raw.get("mode", "")).lower()
        mode: LLMMode = raw_mode if raw_mode in {"cloud", "groq", "ollama"} else "cloud"  # type: ignore[assignment]
        base_url = validate_ollama_base_url(str(raw.get("ollama_base_url") or DEFAULT_OLLAMA_BASE_URL))
        model = str(raw.get("ollama_model") or DEFAULT_OLLAMA_MODEL).strip() or DEFAULT_OLLAMA_MODEL
        return LLMPreferences(mode=mode, ollama_base_url=base_url, ollama_model=model)
    except (OSError, ValueError, TypeError):
        return LLMPreferences()


def save_llm_preferences(prefs: LLMPreferences, path: Path | None = None) -> LLMPreferences:
    validated_url = validate_ollama_base_url(prefs.ollama_base_url)
    cleaned_model = prefs.ollama_model.strip() or DEFAULT_OLLAMA_MODEL
    cleaned_mode: LLMMode = prefs.mode if prefs.mode in {"cloud", "groq", "ollama"} else "cloud"  # type: ignore[assignment]
    final = LLMPreferences(
        mode=cleaned_mode,
        ollama_base_url=validated_url,
        ollama_model=cleaned_model,
    )
    target = path or _PREFS_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(asdict(final), indent=2), encoding="utf-8")
    return final


def get_effective_llm_settings(
    base_settings: Settings | None = None,
    prefs_path: Path | None = None,
) -> Settings:
    """Return effective Settings applying the webpage's Cloud vs Ollama toggle."""
    base = base_settings or get_settings()
    prefs = load_llm_preferences(prefs_path)
    if prefs.mode == "groq":
        return base.model_copy(
            update={
                "llm_provider": "openai",
                "llm_api_key": base.groq_api_key.strip(),
                "llm_base_url": base.groq_base_url.strip().rstrip("/"),
                "llm_model": base.groq_model.strip(),
                "llm_fast_model": "",
                "llm_reasoning_model": "",
                "llm_coding_model": "",
            }
        )
    if prefs.mode == "ollama":
        return base.model_copy(
            update={
                "llm_provider": "openai",
                "llm_api_key": "ollama",
                "llm_base_url": prefs.ollama_base_url,
                "llm_model": prefs.ollama_model,
                "llm_fast_model": "",
                "llm_reasoning_model": "",
                "llm_coding_model": "",
            }
        )
    return base


def _ollama_origin(base_url: str) -> str:
    parsed = urlparse(base_url.strip().rstrip("/"))
    return f"{parsed.scheme}://{parsed.netloc}"


def probe_ollama(base_url: str = DEFAULT_OLLAMA_BASE_URL, timeout: float = 1.5) -> dict:
    """Probe the local Ollama daemon and list installed models without throwing."""
    try:
        origin = _ollama_origin(validate_ollama_base_url(base_url))
    except ValueError as exc:
        return {"running": False, "models": [], "error": str(exc)}
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(f"{origin}/api/tags")
            resp.raise_for_status()
            data = resp.json()
            models = [
                str(m.get("name"))
                for m in (data.get("models") or [])
                if isinstance(m, dict) and m.get("name")
            ]
            return {"running": True, "models": models, "error": None}
    except (httpx.HTTPError, ValueError) as exc:
        return {"running": False, "models": [], "error": f"Ollama not reachable ({type(exc).__name__})."}
