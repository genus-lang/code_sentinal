"""CodeSentinel AI FastAPI application entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import analysis, evaluation, github, health, llm, patches, repositories
from app.core.config import get_settings
from app.database.session import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.ensure_dirs()
    init_db()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="1.2.0",
        description="AI-Powered Autonomous Code Review, Bug Detection & Intelligent Refactoring Agent",
        lifespan=lifespan,
    )

    origins = list(
        dict.fromkeys(
            [
                "http://localhost:3000",
                "http://127.0.0.1:3000",
                settings.frontend_url.strip().rstrip("/"),
            ]
        )
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o for o in origins if o],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "Accept", "X-Hub-Signature-256"],
    )

    @app.get("/", tags=["root"])
    def root() -> dict[str, str]:
        return {
            "service": settings.app_name,
            "version": "1.2.0",
            "phase": "12",
            "docs": "/docs",
            "health": "/api/health",
        }

    app.include_router(health.router, prefix="/api")
    app.include_router(llm.router, prefix="/api")
    app.include_router(repositories.router, prefix="/api")
    app.include_router(analysis.router, prefix="/api")
    app.include_router(patches.router, prefix="/api")
    app.include_router(evaluation.router, prefix="/api")
    app.include_router(github.router, prefix="/api")
    return app


app = create_app()
