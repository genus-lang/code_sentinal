"""API routes for toggling between cloud LLM (Gemini/OpenAI/Anthropic) and local Ollama."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.core.llm_runtime import (
    LLMPreferences,
    load_llm_preferences,
    probe_ollama,
    save_llm_preferences,
)

router = APIRouter(prefix="/llm", tags=["llm"])


class LLMModeUpdateRequest(BaseModel):
    mode: Literal["cloud", "groq", "ollama"]
    ollama_model: str | None = Field(default=None, max_length=120)
    ollama_base_url: str | None = Field(default=None, max_length=300)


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
    groq_configured: bool = False
    groq_model: str | None = None
    ollama_base_url: str
    ollama_model: str
    ollama: OllamaProbePayload


def _build_status() -> LLMStatusResponse:
    base = get_settings()
    prefs = load_llm_preferences()
    probe = probe_ollama(prefs.ollama_base_url)

    cloud_ok = base.llm_enabled
    cloud_provider = base.llm_provider if cloud_ok else None
    cloud_model = base.llm_model if cloud_ok else None
    groq_ok = base.groq_enabled
    groq_model = base.groq_model if groq_ok else base.groq_model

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
        groq_configured=groq_ok,
        groq_model=groq_model,
        ollama_base_url=prefs.ollama_base_url,
        ollama_model=prefs.ollama_model,
        ollama=OllamaProbePayload(**probe),
    )


@router.get("/status", response_model=LLMStatusResponse)
def get_llm_status() -> LLMStatusResponse:
    """Return active LLM provider mode (cloud vs local Ollama) and live Ollama status."""
    return _build_status()


@router.put("/mode", response_model=LLMStatusResponse)
def set_llm_mode(request: LLMModeUpdateRequest) -> LLMStatusResponse:
    """Switch active LLM provider between configured cloud LLM and local Ollama."""
    current = load_llm_preferences()
    updated = LLMPreferences(
        mode=request.mode,
        ollama_base_url=(request.ollama_base_url or current.ollama_base_url).strip(),
        ollama_model=(request.ollama_model or current.ollama_model).strip(),
    )
    try:
        save_llm_preferences(updated)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return _build_status()
