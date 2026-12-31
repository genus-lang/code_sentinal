"""API routes for toggling between cloud LLM (Gemini/Groq) and local Ollama, and saving API keys."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.core.llm_runtime import (
    DEFAULT_GEMINI_MODEL,
    DEFAULT_GROQ_MODEL,
    LLMPreferences,
    clear_provider_api_key,
    load_llm_preferences,
    mask_api_key,
    probe_ollama,
    resolve_saved_api_key,
    save_llm_preferences,
    save_provider_api_key,
)

router = APIRouter(prefix="/llm", tags=["llm"])


class LLMModeUpdateRequest(BaseModel):
    mode: Literal["cloud", "groq", "ollama"]
    ollama_model: str | None = Field(default=None, max_length=120)
    ollama_base_url: str | None = Field(default=None, max_length=300)


class LLMKeyUpdateRequest(BaseModel):
    provider: Literal["gemini", "groq"]
    api_key: str = Field(min_length=1, max_length=512)
    model: str | None = Field(default=None, max_length=120)


class OllamaProbePayload(BaseModel):
    running: bool
    models: list[str] = Field(default_factory=list)
    error: str | None = None


class LLMStatusResponse(BaseModel):
    active_mode: Literal["cloud", "groq", "ollama"]
    active_provider: str | None
    active_model: str | None
    cloud_configured: bool
    cloud_provider: str | None
    cloud_model: str | None
    cloud_source: Literal["saved", "env", "none"] = "none"
    cloud_key_hint: str | None = None
    groq_configured: bool = False
    groq_model: str | None = None
    groq_source: Literal["saved", "env", "none"] = "none"
    groq_key_hint: str | None = None
    ollama_base_url: str
    ollama_model: str
    ollama: OllamaProbePayload


def _build_status() -> LLMStatusResponse:
    base = get_settings()
    prefs = load_llm_preferences()
    probe = probe_ollama(prefs.ollama_base_url)

    saved_gemini = resolve_saved_api_key("gemini", prefs)
    if saved_gemini:
        cloud_ok = True
        cloud_provider: str | None = "gemini"
        fallback_model = (
            base.llm_model.strip()
            if base.llm_provider.lower() == "gemini" and base.llm_model.strip()
            else DEFAULT_GEMINI_MODEL
        )
        cloud_model: str | None = prefs.gemini_model or fallback_model
        cloud_source: Literal["saved", "env", "none"] = "saved"
        cloud_key_hint = mask_api_key(saved_gemini)
    elif base.llm_enabled:
        cloud_ok = True
        cloud_provider = base.llm_provider
        cloud_model = prefs.gemini_model if prefs.gemini_model and base.llm_provider.lower() == "gemini" else base.llm_model
        cloud_source = "env"
        cloud_key_hint = mask_api_key(base.llm_api_key)
    else:
        cloud_ok = False
        cloud_provider = None
        cloud_model = prefs.gemini_model or DEFAULT_GEMINI_MODEL
        cloud_source = "none"
        cloud_key_hint = None

    saved_groq = resolve_saved_api_key("groq", prefs)
    if saved_groq:
        groq_ok = True
        groq_model = prefs.groq_model or base.groq_model or DEFAULT_GROQ_MODEL
        groq_source: Literal["saved", "env", "none"] = "saved"
        groq_key_hint = mask_api_key(saved_groq)
    elif base.groq_enabled:
        groq_ok = True
        groq_model = prefs.groq_model or base.groq_model or DEFAULT_GROQ_MODEL
        groq_source = "env"
        groq_key_hint = mask_api_key(base.groq_api_key)
    else:
        groq_ok = False
        groq_model = prefs.groq_model or base.groq_model or DEFAULT_GROQ_MODEL
        groq_source = "none"
        groq_key_hint = None

    if prefs.mode == "ollama":
        active_provider = "ollama"
        active_model = prefs.ollama_model
    elif prefs.mode == "groq":
        active_provider = "groq" if groq_ok else None
        active_model = groq_model if groq_ok else None
    else:
        active_provider = cloud_provider
        active_model = cloud_model

    return LLMStatusResponse(
        active_mode=prefs.mode,
        active_provider=active_provider,
        active_model=active_model,
        cloud_configured=cloud_ok,
        cloud_provider=cloud_provider,
        cloud_model=cloud_model,
        cloud_source=cloud_source,
        cloud_key_hint=cloud_key_hint,
        groq_configured=groq_ok,
        groq_model=groq_model,
        groq_source=groq_source,
        groq_key_hint=groq_key_hint,
        ollama_base_url=prefs.ollama_base_url,
        ollama_model=prefs.ollama_model,
        ollama=OllamaProbePayload(**probe),
    )


@router.get("/status", response_model=LLMStatusResponse)
def get_llm_status() -> LLMStatusResponse:
    """Return active LLM provider mode, masked API key hints, and live Ollama status."""
    return _build_status()


@router.put("/mode", response_model=LLMStatusResponse)
def set_llm_mode(request: LLMModeUpdateRequest) -> LLMStatusResponse:
    """Switch active LLM provider while preserving all saved encrypted API keys."""
    current = load_llm_preferences()
    updated = LLMPreferences(
        mode=request.mode,
        ollama_base_url=(request.ollama_base_url or current.ollama_base_url).strip(),
        ollama_model=(request.ollama_model or current.ollama_model).strip(),
        gemini_api_key_enc=current.gemini_api_key_enc,
        gemini_model=current.gemini_model,
        groq_api_key_enc=current.groq_api_key_enc,
        groq_model=current.groq_model,
    )
    try:
        save_llm_preferences(updated)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _build_status()


@router.put("/keys", response_model=LLMStatusResponse)
def save_llm_key(request: LLMKeyUpdateRequest) -> LLMStatusResponse:
    """Encrypt and persistently save a user-provided Gemini or Groq API key."""
    try:
        save_provider_api_key(
            provider=request.provider,
            api_key=request.api_key,
            model=request.model,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _build_status()


@router.delete("/keys/{provider}", response_model=LLMStatusResponse)
def delete_llm_key(provider: Literal["gemini", "groq"]) -> LLMStatusResponse:
    """Delete a saved webpage API key for Gemini or Groq (reverts to `.env` if present)."""
    try:
        clear_provider_api_key(provider)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _build_status()
