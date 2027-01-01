"""Runtime LLM provider preference & encrypted API key manager (Gemini / Groq / local Ollama).

Stores provider selection and Fernet-encrypted user API keys in `storage/llm_preferences.json`
so users can paste their Google Gemini or Groq API keys directly from the webpage once, and
keep them persistently across browser refreshes and backend restarts without editing `.env`.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import tempfile
import threading
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import httpx

from app.core.config import Settings, get_settings
from app.core.token_crypto import decrypt_token, encrypt_token

LLMMode = Literal["cloud", "groq", "ollama"]
KeyProvider = Literal["gemini", "groq"]

DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434/v1"
DEFAULT_OLLAMA_MODEL = "qwen2.5-coder:3b"
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GROQ_MODEL = "llama-3.3-70b-versatile"
_PREFS_PATH = Path("./storage/llm_preferences.json")
_PREFS_LOCK = threading.Lock()
_SAFE_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._\-/:]{1,120}$")


@dataclass
class LLMPreferences:
    mode: LLMMode = "cloud"
    ollama_base_url: str = DEFAULT_OLLAMA_BASE_URL
    ollama_model: str = DEFAULT_OLLAMA_MODEL
    gemini_api_key_enc: str = ""
    gemini_model: str = ""
    groq_api_key_enc: str = ""
    groq_model: str = ""


def mask_api_key(plain_key: str) -> str | None:
    cleaned = plain_key.strip()
    if not cleaned:
        return None
    if len(cleaned) <= 10:
        return "••••"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def validate_api_key(raw_key: str) -> str:
    cleaned = raw_key.strip()
    if not cleaned:
        raise ValueError("API key cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("API key must not contain spaces or newlines.")
    if len(cleaned) < 10:
        raise ValueError("API key looks too short — please paste the complete key.")
    if len(cleaned) > 512:
        raise ValueError("API key exceeds maximum allowed length.")
    return cleaned


def validate_model_name(raw_model: str) -> str:
    cleaned = raw_model.strip()
    if not cleaned:
        return ""
    if ".." in cleaned or not _SAFE_MODEL_NAME_RE.match(cleaned):
        raise ValueError("Model name contains invalid characters.")
    return cleaned


def validate_ollama_base_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Ollama URL must start with http:// or https://.")
    if parsed.username or parsed.password:
        raise ValueError("Ollama URL must not include embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("Ollama URL must not include query parameters or fragments.")
    host = parsed.hostname.lower()
    is_loopback = host in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme == "http" and not is_loopback:
        raise ValueError("Plain HTTP is only allowed for localhost Ollama endpoints.")
    if not is_loopback:
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                raise ValueError("Private or link-local Ollama IP addresses are not allowed over HTTPS.")
        except ValueError as exc:
            if "not allowed" in str(exc):
                raise
    return cleaned


def load_llm_preferences(path: Path | None = None) -> LLMPreferences:
    target = path or _PREFS_PATH
    if not target.is_file():
        return LLMPreferences()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return LLMPreferences()
        raw_mode = str(raw.get("mode", "")).lower()
        mode: LLMMode = raw_mode if raw_mode in {"cloud", "groq", "ollama"} else "cloud"  # type: ignore[assignment]
        base_url = validate_ollama_base_url(str(raw.get("ollama_base_url") or DEFAULT_OLLAMA_BASE_URL))
        model = validate_model_name(str(raw.get("ollama_model") or DEFAULT_OLLAMA_MODEL)) or DEFAULT_OLLAMA_MODEL
        return LLMPreferences(
            mode=mode,
            ollama_base_url=base_url,
            ollama_model=model,
            gemini_api_key_enc=str(raw.get("gemini_api_key_enc") or ""),
            gemini_model=str(raw.get("gemini_model") or "").strip(),
            groq_api_key_enc=str(raw.get("groq_api_key_enc") or ""),
            groq_model=str(raw.get("groq_model") or "").strip(),
        )
    except (OSError, ValueError, TypeError):
        return LLMPreferences()


def save_llm_preferences(prefs: LLMPreferences, path: Path | None = None) -> LLMPreferences:
    validated_url = validate_ollama_base_url(prefs.ollama_base_url)
    cleaned_model = validate_model_name(prefs.ollama_model) or DEFAULT_OLLAMA_MODEL
    cleaned_gemini_model = validate_model_name(prefs.gemini_model or "")
    cleaned_groq_model = validate_model_name(prefs.groq_model or "")
    cleaned_mode: LLMMode = prefs.mode if prefs.mode in {"cloud", "groq", "ollama"} else "cloud"  # type: ignore[assignment]
    final = LLMPreferences(
        mode=cleaned_mode,
        ollama_base_url=validated_url,
        ollama_model=cleaned_model,
        gemini_api_key_enc=prefs.gemini_api_key_enc or "",
        gemini_model=cleaned_gemini_model,
        groq_api_key_enc=prefs.groq_api_key_enc or "",
        groq_model=cleaned_groq_model,
    )
    target = path or _PREFS_PATH
    payload = json.dumps(asdict(final), indent=2)
    with _PREFS_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".llm_prefs_", suffix=".tmp")
        try:
            with contextlib.suppress(OSError):
                os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp_name, target)
            with contextlib.suppress(OSError):
                target.chmod(0o600)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
    return final


def save_provider_api_key(
    provider: KeyProvider,
    api_key: str,
    model: str | None = None,
    path: Path | None = None,
) -> LLMPreferences:
    """Encrypt and persist a user-supplied Gemini or Groq API key."""
    cleaned_key = validate_api_key(api_key)
    encrypted = encrypt_token(cleaned_key)
    current = load_llm_preferences(path)
    if provider == "gemini":
        current.gemini_api_key_enc = encrypted
        if model is not None:
            current.gemini_model = model.strip()
    elif provider == "groq":
        current.groq_api_key_enc = encrypted
        if model is not None:
            current.groq_model = model.strip()
    else:
        raise ValueError(f"Unsupported provider: {provider}")
    return save_llm_preferences(current, path=path)


def clear_provider_api_key(provider: KeyProvider, path: Path | None = None) -> LLMPreferences:
    """Remove a saved webpage API key (falls back to `.env` if present)."""
    current = load_llm_preferences(path)
    if provider == "gemini":
        current.gemini_api_key_enc = ""
        current.gemini_model = ""
    elif provider == "groq":
        current.groq_api_key_enc = ""
        current.groq_model = ""
    else:
        raise ValueError(f"Unsupported provider: {provider}")
    return save_llm_preferences(current, path=path)


def resolve_saved_api_key(provider: KeyProvider, prefs: LLMPreferences) -> str | None:
    enc = prefs.gemini_api_key_enc if provider == "gemini" else prefs.groq_api_key_enc
    if not enc:
        return None
    decrypted = decrypt_token(enc)
    return decrypted.strip() if decrypted and decrypted.strip() else None


def get_effective_llm_settings(
    base_settings: Settings | None = None,
    prefs_path: Path | None = None,
) -> Settings:
    """Return effective Settings applying saved webpage keys and the Cloud/Groq/Ollama toggle."""
    base = base_settings or get_settings()
    prefs = load_llm_preferences(prefs_path)

    if prefs.mode == "groq":
        saved_groq = resolve_saved_api_key("groq", prefs)
        groq_key = saved_groq or base.groq_api_key.strip()
        groq_model = prefs.groq_model or base.groq_model.strip() or DEFAULT_GROQ_MODEL
        return base.model_copy(
            update={
                "llm_provider": "openai",
                "llm_api_key": groq_key,
                "llm_base_url": base.groq_base_url.strip().rstrip("/"),
                "llm_model": groq_model,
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

    saved_gemini = resolve_saved_api_key("gemini", prefs)
    if saved_gemini:
        fallback_model = base.llm_model.strip() if base.llm_provider.lower() == "gemini" and base.llm_model.strip() else DEFAULT_GEMINI_MODEL
        return base.model_copy(
            update={
                "llm_provider": "gemini",
                "llm_api_key": saved_gemini,
                "llm_base_url": "",
                "llm_model": prefs.gemini_model or fallback_model,
                "llm_fast_model": "",
                "llm_reasoning_model": "",
                "llm_coding_model": "",
            }
        )

    if prefs.gemini_model and base.llm_provider.lower() == "gemini":
        return base.model_copy(update={"llm_model": prefs.gemini_model})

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
    # On Windows, `localhost` tries IPv6 `::1` first and stalls ~1.5s before falling back to 127.0.0.1.
    parsed = urlparse(origin)
    candidates: list[tuple[str, float]] = [(origin, timeout)]
    if parsed.hostname == "localhost":
        port_part = f":{parsed.port}" if parsed.port else ""
        ipv4_origin = f"{parsed.scheme}://127.0.0.1{port_part}"
        candidates = [(ipv4_origin, timeout), (origin, 0.5)]
    last_exc: Exception | None = None
    for candidate, attempt_timeout in candidates:
        try:
            with httpx.Client(timeout=attempt_timeout) as client:
                resp = client.get(f"{candidate}/api/tags")
                resp.raise_for_status()
                data = resp.json()
                models = [
                    str(m.get("name"))
                    for m in (data.get("models") or [])
                    if isinstance(m, dict) and m.get("name")
                ]
                return {"running": True, "models": models, "error": None}
        except (httpx.HTTPError, ValueError) as exc:
            last_exc = exc
    return {"running": False, "models": [], "error": f"Ollama not reachable ({type(last_exc).__name__})."}
