"""Health check, subsystem diagnostics, and language capability endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.llm_runtime import get_effective_llm_settings
from app.database.session import get_db
from app.sandbox.docker_runner import DockerSandboxRunner
from app.services.language_registry import LanguageCapability, get_language_capabilities

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "CodeSentinel AI", "phase": "12"}


@router.get("/health/detailed")
def detailed_health_check(db: Session = Depends(get_db)) -> dict:
    """Probe backend subsystems without exposing credentials or secrets."""
    settings = get_settings()
    llm_settings = get_effective_llm_settings(settings)
    db_ok = True
    db_error: str | None = None
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        db_ok = False
        db_error = type(exc).__name__

    sandbox_status = DockerSandboxRunner(settings).probe_docker()
    return {
        "status": "ok" if db_ok else "degraded",
        "service": "CodeSentinel AI",
        "phase": "12",
        "database": {
            "ok": db_ok,
            "dialect": settings.database_url.split(":", 1)[0],
            "error": db_error,
        },
        "llm": {
            "configured": llm_settings.llm_enabled,
            "provider": llm_settings.llm_provider if llm_settings.llm_enabled else None,
            "default_model": llm_settings.llm_model if llm_settings.llm_enabled else None,
            "fast_model_set": bool(llm_settings.llm_fast_model.strip()),
            "reasoning_model_set": bool(llm_settings.llm_reasoning_model.strip()),
            "coding_model_set": bool(llm_settings.llm_coding_model.strip()),
        },
        "sandbox": {
            "cli_installed": sandbox_status.cli_installed,
            "daemon_running": sandbox_status.daemon_running,
            "image_available": sandbox_status.image_available,
            "image": sandbox_status.image,
            "local_fallback_allowed": settings.sandbox_allow_local_fallback,
        },
    }


@router.get("/health/languages", response_model=list[LanguageCapability])
def language_capabilities() -> list[LanguageCapability]:
    """Return truthful language support matrix with live CLI tool probes."""
    return get_language_capabilities()
