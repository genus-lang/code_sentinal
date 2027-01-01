"""Phase 6 patch generation, manual edit, and human approval workflow endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.refactoring_agent import (
    PatchGenerationError,
    RefactoringAgent,
    apply_patch_to_isolated_copy,
    build_unified_diff,
    check_syntax,
)
from app.agents.validation_agent import ValidationAgent
from app.database.session import get_db
from app.models.entities import AnalysisJob, Finding, Patch, Repository, TestResult
from app.sandbox.docker_runner import DockerSandboxRunner
from app.schemas.finding import FindingCategory, FindingSeverity, RemovalSafety, ValidationStatus
from app.schemas.patch import (
    BatchGenerateFixesRequest,
    BatchGenerateFixesResponse,
    GeneratePatchRequest,
    PatchDecisionRequest,
    PatchResponse,
    PatchStatus,
    PreviewApplyResponse,
    UpdatePatchRequest,
)
from app.schemas.validation import (
    PatchValidationReport,
    SandboxStatusResponse,
    TestResultResponse,
    ValidatePatchRequest,
)

router = APIRouter(tags=["patches"])


def _to_patch_response(patch: Patch, finding: Finding) -> PatchResponse:
    return PatchResponse(
        id=patch.id,
        finding_id=patch.finding_id,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        title=finding.title,
        category=FindingCategory(finding.category),
        severity=FindingSeverity(finding.severity),
        original_code=patch.original_code,
        modified_code=patch.modified_code,
        diff=patch.diff,
        explanation=patch.explanation,
        strategy=patch.strategy or "deterministic",
        syntax_check_passed=bool(patch.syntax_check_passed),
        validation_status=ValidationStatus(patch.validation_status),
        approved_by_user=bool(patch.approved_by_user),
        status=PatchStatus(patch.status or "PENDING_REVIEW"),
        reviewer_note=patch.reviewer_note,
        created_at=patch.created_at,
        updated_at=patch.updated_at,
    )


def _load_patch_and_finding(db: Session, patch_id: str) -> tuple[Patch, Finding]:
    patch = db.get(Patch, patch_id)
    if patch is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patch not found.")
    finding = db.get(Finding, patch.finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Associated finding not found.")
    return patch, finding


@router.post("/findings/{finding_id}/fix", response_model=PatchResponse, status_code=status.HTTP_201_CREATED)
def generate_patch_for_finding(
    finding_id: str,
    request: GeneratePatchRequest | None = None,
    db: Session = Depends(get_db),
) -> PatchResponse:
    """Generate a candidate patch for a finding without modifying the original repository."""
    req = request or GeneratePatchRequest()
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")

    job = db.get(AnalysisJob, finding.analysis_id)
    repo = db.get(Repository, job.repository_id) if job else None
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    agent = RefactoringAgent()
    try:
        candidate = agent.generate_patch(
            repo_root=Path(repo.local_path),
            finding=finding,
            use_llm=req.use_llm,
            custom_instruction=req.custom_instruction,
        )
    except PatchGenerationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc

    patch = Patch(
        finding_id=finding.id,
        original_code=candidate.original_code,
        modified_code=candidate.modified_code,
        diff=candidate.diff,
        explanation=candidate.explanation,
        strategy=candidate.strategy,
        syntax_check_passed=candidate.syntax_check_passed,
        validation_status=ValidationStatus.NOT_TESTED.value,
        approved_by_user=False,
        status=PatchStatus.PENDING_REVIEW.value,
    )
    db.add(patch)
    db.commit()
    db.refresh(patch)
    return _to_patch_response(patch, finding)


@router.post("/analysis/{analysis_id}/fixes/generate", response_model=BatchGenerateFixesResponse)
def batch_generate_fixes(
    analysis_id: str,
    request: BatchGenerateFixesRequest | None = None,
    db: Session = Depends(get_db),
) -> BatchGenerateFixesResponse:
    """Generate candidate patches for multiple fixable findings in an analysis job."""
    req = request or BatchGenerateFixesRequest()
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
    repo = db.get(Repository, job.repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    findings = list(db.scalars(select(Finding).where(Finding.analysis_id == analysis_id)).all())
    if req.only_safe_or_high:
        findings = [
            f
            for f in findings
            if f.removal_safety == RemovalSafety.SAFE_TO_REMOVE.value
            or f.severity in {FindingSeverity.CRITICAL.value, FindingSeverity.HIGH.value}
        ]

    agent = RefactoringAgent()
    repo_root = Path(repo.local_path)
    created: list[PatchResponse] = []
    skipped = 0

    for finding in findings:
        if len(created) >= req.max_patches:
            break
        try:
            candidate = agent.generate_patch(
                repo_root=repo_root,
                finding=finding,
                use_llm=req.use_llm,
            )
        except PatchGenerationError:
            skipped += 1
            continue

        patch = Patch(
            finding_id=finding.id,
            original_code=candidate.original_code,
            modified_code=candidate.modified_code,
            diff=candidate.diff,
            explanation=candidate.explanation,
            strategy=candidate.strategy,
            syntax_check_passed=candidate.syntax_check_passed,
            validation_status=ValidationStatus.NOT_TESTED.value,
            approved_by_user=False,
            status=PatchStatus.PENDING_REVIEW.value,
        )
        db.add(patch)
        db.flush()
        created.append(_to_patch_response(patch, finding))

    db.commit()
    return BatchGenerateFixesResponse(
        analysis_id=analysis_id,
        generated_count=len(created),
        skipped_count=skipped,
        patches=created,
    )


@router.get("/analysis/{analysis_id}/patches", response_model=list[PatchResponse])
def list_analysis_patches(
    analysis_id: str,
    patch_status: PatchStatus | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
) -> list[PatchResponse]:
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")

    rows = db.execute(
        select(Patch, Finding)
        .join(Finding, Patch.finding_id == Finding.id)
        .where(Finding.analysis_id == analysis_id)
        .order_by(Patch.created_at.desc())
    ).all()
    if patch_status is not None:
        rows = [(p, f) for p, f in rows if (p.status or "PENDING_REVIEW") == patch_status.value]
    return [_to_patch_response(p, f) for p, f in rows]


@router.get("/patches/{patch_id}", response_model=PatchResponse)
def get_patch(patch_id: str, db: Session = Depends(get_db)) -> PatchResponse:
    patch, finding = _load_patch_and_finding(db, patch_id)
    return _to_patch_response(patch, finding)


@router.put("/patches/{patch_id}", response_model=PatchResponse)
def update_patch_manually(
    patch_id: str,
    request: UpdatePatchRequest,
    db: Session = Depends(get_db),
) -> PatchResponse:
    """Allow a developer to edit a proposed patch manually; resets approval & validation status."""
    patch, finding = _load_patch_and_finding(db, patch_id)
    syntax_ok = check_syntax(finding.file_path, request.modified_code)
    patch.modified_code = request.modified_code
    patch.diff = build_unified_diff(finding.file_path, patch.original_code, request.modified_code)
    patch.strategy = "manual"
    patch.syntax_check_passed = syntax_ok
    patch.approved_by_user = False
    patch.validation_status = ValidationStatus.NOT_TESTED.value
    patch.status = PatchStatus.PENDING_REVIEW.value
    patch.updated_at = datetime.now(timezone.utc)
    if finding.status == "APPROVED_FIX":
        finding.status = "OPEN"
    db.commit()
    db.refresh(patch)
    return _to_patch_response(patch, finding)


@router.post("/patches/{patch_id}/approve", response_model=PatchResponse)
def approve_patch(
    patch_id: str,
    request: PatchDecisionRequest | None = None,
    db: Session = Depends(get_db),
) -> PatchResponse:
    """Record explicit human approval for a patch candidate."""
    patch, finding = _load_patch_and_finding(db, patch_id)
    if not patch.syntax_check_passed:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Cannot approve a patch that fails syntax verification.",
        )
    patch.approved_by_user = True
    patch.status = PatchStatus.APPROVED.value
    patch.reviewer_note = request.note if request else None
    patch.updated_at = datetime.now(timezone.utc)
    finding.status = "APPROVED_FIX"
    db.commit()
    db.refresh(patch)
    return _to_patch_response(patch, finding)


@router.post("/patches/{patch_id}/reject", response_model=PatchResponse)
def reject_patch(
    patch_id: str,
    request: PatchDecisionRequest | None = None,
    db: Session = Depends(get_db),
) -> PatchResponse:
    patch, finding = _load_patch_and_finding(db, patch_id)
    patch.approved_by_user = False
    patch.status = PatchStatus.REJECTED.value
    patch.reviewer_note = request.note if request else None
    patch.updated_at = datetime.now(timezone.utc)
    if finding.status == "APPROVED_FIX":
        finding.status = "OPEN"
    db.commit()
    db.refresh(patch)
    return _to_patch_response(patch, finding)


@router.post("/patches/{patch_id}/preview-apply", response_model=PreviewApplyResponse)
def preview_apply_patch_isolated(
    patch_id: str,
    db: Session = Depends(get_db),
) -> PreviewApplyResponse:
    """Verify the patch applies cleanly in a temporary isolated copy (original repo stays untouched)."""
    patch, finding = _load_patch_and_finding(db, patch_id)
    job = db.get(AnalysisJob, finding.analysis_id)
    repo = db.get(Repository, job.repository_id) if job else None
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    try:
        applied, syntax_ok, msg = apply_patch_to_isolated_copy(
            repo_root=Path(repo.local_path),
            file_path=finding.file_path,
            modified_code=patch.modified_code,
        )
    except PatchGenerationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return PreviewApplyResponse(
        patch_id=patch.id,
        file_path=finding.file_path,
        applied_in_isolation=applied,
        syntax_check_passed=syntax_ok,
        original_repo_untouched=True,
        message=msg,
    )


@router.get("/sandbox/status", response_model=SandboxStatusResponse)
def get_sandbox_status() -> SandboxStatusResponse:
    """Report Docker daemon/image readiness and hardened sandbox security profile."""
    runner = DockerSandboxRunner()
    probe = runner.probe_docker()
    return SandboxStatusResponse(
        docker_cli_installed=probe.cli_installed,
        docker_daemon_running=probe.daemon_running,
        sandbox_image=probe.image,
        sandbox_image_available=probe.image_available,
        local_fallback_enabled=runner.settings.sandbox_allow_local_fallback,
        security_profile=runner.security_profile(),
    )


@router.post("/patches/{patch_id}/validate", response_model=PatchValidationReport)
def validate_patch(
    patch_id: str,
    request: ValidatePatchRequest | None = None,
    db: Session = Depends(get_db),
) -> PatchValidationReport:
    """Validate a candidate patch in isolated original vs. modified copies (Docker sandbox)."""
    req = request or ValidatePatchRequest()
    patch, finding = _load_patch_and_finding(db, patch_id)
    job = db.get(AnalysisJob, finding.analysis_id)
    repo = db.get(Repository, job.repository_id) if job else None
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    agent = ValidationAgent()
    outcome = agent.validate(
        repo_root=Path(repo.local_path),
        patch=patch,
        finding=finding,
        request=req,
    )

    # Replace previous test results for this patch with the latest run.
    old_results = db.scalars(select(TestResult).where(TestResult.patch_id == patch.id)).all()
    for row in old_results:
        db.delete(row)
    db.flush()

    persisted: list[TestResultResponse] = []
    for rec in outcome.recorded_tests:
        tr = TestResult(
            patch_id=patch.id,
            test_name=rec.test_name[:255],
            execution_status=rec.execution_status,
            execution_time=rec.execution_time,
            error_message=rec.error_message,
        )
        db.add(tr)
        db.flush()
        persisted.append(TestResultResponse.model_validate(tr))

    patch.validation_status = outcome.validation_status.value
    patch.syntax_check_passed = outcome.syntax_check_passed
    if outcome.validation_status == ValidationStatus.FAILED:
        patch.approved_by_user = False
        if patch.status == PatchStatus.APPROVED.value:
            patch.status = PatchStatus.PENDING_REVIEW.value
        if finding.status == "APPROVED_FIX":
            finding.status = "OPEN"
    patch.updated_at = datetime.now(timezone.utc)
    finding.validation_status = outcome.validation_status.value
    db.commit()

    return PatchValidationReport(
        patch_id=patch.id,
        finding_id=finding.id,
        file_path=finding.file_path,
        sandbox_mode=outcome.sandbox_mode,
        docker_available=outcome.docker_available,
        validation_status=outcome.validation_status,
        accepted_candidate=outcome.accepted_candidate,
        syntax_check_passed=outcome.syntax_check_passed,
        static_analysis_passed=outcome.static_analysis_passed,
        security_check_passed=outcome.security_check_passed,
        tests_passed=outcome.tests_passed,
        regressions_detected=outcome.regressions_detected,
        improvements_detected=outcome.improvements_detected,
        comparisons=outcome.comparisons,
        test_results=persisted,
    )


@router.get("/patches/{patch_id}/validation", response_model=list[TestResultResponse])
def get_patch_validation_results(
    patch_id: str,
    db: Session = Depends(get_db),
) -> list[TestResultResponse]:
    """Retrieve persisted test results for a patch."""
    _load_patch_and_finding(db, patch_id)
    rows = db.scalars(select(TestResult).where(TestResult.patch_id == patch_id)).all()
    return [TestResultResponse.model_validate(r) for r in rows]
