"""Repository intake & code-understanding API routes (Phase 1)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.api.routes.github import resolve_github_token
from app.database.session import get_db
from app.models.entities import AnalysisJob, Repository
from app.schemas.analysis import AnalysisSummaryResponse
from app.schemas.repository import (
    ConnectRepositoryRequest,
    RepositoryContextMap,
    RepositoryDetailResponse,
    RepositoryResponse,
)
from app.services.intake_service import IntakeError, IntakeResult, RepositoryIntakeService, _force_rmtree

router = APIRouter(prefix="/repositories", tags=["repositories"])


async def _read_upload_bounded(file: UploadFile, max_bytes: int, label: str) -> bytes:
    """Stream uploaded file bytes in chunks and reject with HTTP 413 as soon as max_bytes is exceeded."""
    chunks: list[bytes] = []
    total = 0
    while chunk := await file.read(65536):
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"{label} exceeds maximum allowed size ({max_bytes // (1024 * 1024) or 1} MB).",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _persist_repository(db: Session, intake: IntakeResult) -> Repository:
    try:
        agent = RepositoryUnderstandingAgent()
        context_map = agent.analyze(intake.local_path, intake.repository_name)

        repo = Repository(
            id=intake.repository_id,
            repository_name=intake.repository_name,
            repository_url=intake.repository_url,
            source_type=intake.source_type,
            local_path=str(intake.local_path),
            default_branch=intake.default_branch,
            language=context_map.primary_language,
            languages=list(context_map.languages.keys()),
            frameworks=context_map.frameworks,
            context_map=context_map.model_dump(),
            total_files=context_map.total_files,
        )
        db.add(repo)
        db.commit()
        db.refresh(repo)
        return repo
    except Exception:
        db.rollback()
        storage_root = RepositoryIntakeService().settings.storage_dir.resolve()
        workspace = (storage_root / intake.repository_id).resolve()
        if workspace.is_relative_to(storage_root) and workspace != storage_root and workspace.exists():
            _force_rmtree(workspace)
        raise


@router.post("/upload", response_model=RepositoryDetailResponse, status_code=status.HTTP_201_CREATED)
async def upload_repository_zip(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> RepositoryDetailResponse:
    """Upload a ZIP archive of source code and build its RepositoryContextMap."""
    filename = file.filename or "repository.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .zip archives are accepted on this endpoint.",
        )

    intake_service = RepositoryIntakeService()
    payload = await _read_upload_bounded(file, intake_service.settings.max_upload_bytes, "ZIP archive")
    try:
        intake = intake_service.ingest_zip(payload, filename)
    except IntakeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    repo = _persist_repository(db, intake)
    return RepositoryDetailResponse.model_validate(repo)


@router.post("/upload-file", response_model=RepositoryDetailResponse, status_code=status.HTTP_201_CREATED)
async def upload_single_source_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> RepositoryDetailResponse:
    """Upload an individual source file for inspection and parsing."""
    filename = file.filename or "source.py"
    intake_service = RepositoryIntakeService()
    payload = await _read_upload_bounded(file, intake_service.settings.max_single_file_bytes, "Source file")
    try:
        intake = intake_service.ingest_single_file(payload, filename)
    except IntakeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    repo = _persist_repository(db, intake)
    return RepositoryDetailResponse.model_validate(repo)


@router.post("/connect", response_model=RepositoryDetailResponse, status_code=status.HTTP_201_CREATED)
def connect_repository(
    request: ConnectRepositoryRequest,
    db: Session = Depends(get_db),
) -> RepositoryDetailResponse:
    """Shallow-clone an allowed HTTPS Git repository and build its context map."""
    intake_service = RepositoryIntakeService()
    token = resolve_github_token(db)
    try:
        intake = intake_service.ingest_git_url(
            repository_url=request.repository_url,
            branch=request.branch,
            repository_name=request.repository_name,
            token_override=token,
        )
    except IntakeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    repo = _persist_repository(db, intake)
    return RepositoryDetailResponse.model_validate(repo)


@router.get("", response_model=list[RepositoryResponse])
def list_repositories(db: Session = Depends(get_db)) -> list[RepositoryResponse]:
    repos = db.scalars(
        select(Repository).options(defer(Repository.context_map)).order_by(Repository.created_at.desc())
    ).all()
    return [RepositoryResponse.model_validate(r) for r in repos]


@router.get("/{repository_id}", response_model=RepositoryDetailResponse)
def get_repository(repository_id: str, db: Session = Depends(get_db)) -> RepositoryDetailResponse:
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    return RepositoryDetailResponse.model_validate(repo)


@router.get("/{repository_id}/context", response_model=RepositoryContextMap)
def get_repository_context(repository_id: str, db: Session = Depends(get_db)) -> RepositoryContextMap:
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not repo.context_map:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Context map has not been generated for this repository.",
        )
    return RepositoryContextMap.model_validate(repo.context_map)


@router.get("/{repository_id}/analyses", response_model=list[AnalysisSummaryResponse])
def list_repository_analyses(
    repository_id: str,
    db: Session = Depends(get_db),
) -> list[AnalysisSummaryResponse]:
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    jobs = db.scalars(
        select(AnalysisJob)
        .where(AnalysisJob.repository_id == repository_id)
        .order_by(AnalysisJob.started_at.desc())
    ).all()
    return [AnalysisSummaryResponse.model_validate(j) for j in jobs]
