"""Analysis orchestration, findings, and Phase 3 AI Code Auditing API routes."""

from __future__ import annotations

from pathlib import Path

import json

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agents.ai_auditor_agent import AICodeQualityAuditor
from app.agents.orchestrator import AnalysisOrchestrator, summarize_findings
from app.agents.security_agent import build_security_summary
from app.analyzers.dead_code_analyzer import build_cleanup_preview
from app.database.session import get_db
from app.evaluation.runner import REPORTS_DIR
from app.models.entities import AnalysisJob, Finding, Patch, Repository, RepositoryMetrics
from app.schemas.analysis import (
    AgentExecutionRecord,
    AIAuditSummary,
    AnalysisDetailResponse,
    AnalysisPlan,
    CleanupPreviewResponse,
    DeadCodeSummary,
    EvidenceValidationSummary,
    ExplainFindingRequest,
    ExplainFindingResponse,
    FindingFeedbackRequest,
    FindingResponse,
    ReliabilitySummaryResponse,
    RepositoryMetricsResponse,
    RepositoryProfile,
    SecurityReportResponse,
    SecuritySummary,
    StartAnalysisRequest,
    ToolExecutionStatus,
)
from app.schemas.finding import (
    FindingCategory,
    FindingSchema,
    FindingSeverity,
    RemovalSafety,
    ValidationStatus,
    VerificationTier,
)

router = APIRouter(prefix="/analysis", tags=["analysis"])

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _build_detail_response(
    db: Session,
    job: AnalysisJob,
    tools_override: list[ToolExecutionStatus] | None = None,
    ai_summary_override: AIAuditSummary | None = None,
    dead_code_summary_override: DeadCodeSummary | None = None,
    security_summary_override: SecuritySummary | None = None,
) -> AnalysisDetailResponse:
    findings = db.scalars(select(Finding).where(Finding.analysis_id == job.id)).all()
    sev_counts, cat_counts = summarize_findings(list(findings))
    metrics = db.scalar(select(RepositoryMetrics).where(RepositoryMetrics.analysis_id == job.id))

    if tools_override is not None:
        tools = tools_override
    elif job.tool_statuses:
        tools = [ToolExecutionStatus.model_validate(t) for t in job.tool_statuses]
    else:
        tools = []

    if ai_summary_override is not None:
        ai_summary = ai_summary_override
    elif job.ai_audit_summary:
        ai_summary = AIAuditSummary.model_validate(job.ai_audit_summary)
    else:
        ai_summary = None

    if dead_code_summary_override is not None:
        dc_summary = dead_code_summary_override
    elif job.dead_code_summary:
        dc_summary = DeadCodeSummary.model_validate(job.dead_code_summary)
    else:
        dc_summary = None

    if security_summary_override is not None:
        sec_summary = security_summary_override
    elif job.security_summary:
        sec_summary = SecuritySummary.model_validate(job.security_summary)
    else:
        sec_summary = None

    return AnalysisDetailResponse(
        id=job.id,
        repository_id=job.repository_id,
        status=job.status,
        commit_sha=job.commit_sha,
        started_at=job.started_at,
        completed_at=job.completed_at,
        overall_score=job.overall_score,
        error_message=job.error_message,
        metrics=RepositoryMetricsResponse.model_validate(metrics) if metrics else None,
        severity_counts=sev_counts,
        category_counts=cat_counts,
        tools=tools,
        ai_audit_summary=ai_summary,
        dead_code_summary=dc_summary,
        security_summary=sec_summary,
        scan_mode=job.scan_mode,
        repository_profile=RepositoryProfile.model_validate(job.repository_profile)
        if job.repository_profile
        else None,
        analysis_plan=AnalysisPlan.model_validate(job.analysis_plan) if job.analysis_plan else None,
        evidence_summary=EvidenceValidationSummary.model_validate(job.evidence_summary)
        if job.evidence_summary
        else None,
        agent_executions=[AgentExecutionRecord.model_validate(r) for r in (job.agent_executions or [])],
        duration_ms=job.duration_ms,
    )


@router.get("/reliability/summary", response_model=ReliabilitySummaryResponse)
def get_reliability_summary(db: Session = Depends(get_db)) -> ReliabilitySummaryResponse:
    """Compute honest reliability & accuracy metrics from persisted runs and saved benchmark reports."""
    total_repos = int(db.scalar(select(func.count(Repository.id))) or 0)
    jobs = list(db.scalars(select(AnalysisJob)).all())
    tier_rows = db.execute(
        select(Finding.verification_tier, Finding.status, func.count(Finding.id)).group_by(
            Finding.verification_tier, Finding.status
        )
    ).all()
    patch_rows = db.execute(
        select(Patch.validation_status, func.count(Patch.id)).group_by(Patch.validation_status)
    ).all()

    durations = [j.duration_ms for j in jobs if j.duration_ms is not None]
    total_cache_hits = sum(
        int((j.evidence_summary or {}).get("cache_hits", 0))
        for j in jobs
        if isinstance(j.evidence_summary, dict)
    )

    tiers: dict[str, int] = {}
    feedback_counts: dict[str, int] = {}
    total_findings = 0
    for tier_val, st_val, cnt in tier_rows:
        n = int(cnt or 0)
        total_findings += n
        tier = tier_val or "LIKELY"
        tiers[tier] = tiers.get(tier, 0) + n
        feedback_counts[st_val] = feedback_counts.get(st_val, 0) + n

    agent_status_counts: dict[str, dict[str, int]] = {}
    for j in jobs:
        for rec in (j.agent_executions or []):
            name = str(rec.get("agent", "unknown"))
            st = str(rec.get("status", "UNKNOWN"))
            bucket = agent_status_counts.setdefault(name, {})
            bucket[st] = bucket.get(st, 0) + 1

    patches_total = 0
    patches_validated = 0
    patches_passed = 0
    for vst, cnt in patch_rows:
        n = int(cnt or 0)
        patches_total += n
        if vst in {"PASSED", "FAILED", "PARTIAL"}:
            patches_validated += n
        if vst == "PASSED":
            patches_passed += n
    patch_pass_rate = round(patches_passed / patches_validated, 4) if patches_validated > 0 else None

    bench_precision = None
    bench_recall = None
    bench_f1 = None
    bench_name = None
    report_path = REPORTS_DIR / "latest_report.json"
    if report_path.is_file():
        try:
            bdata = json.loads(report_path.read_text(encoding="utf-8"))
            bench_precision = bdata.get("precision")
            bench_recall = bdata.get("recall")
            bench_f1 = bdata.get("f1_score")
            bench_name = bdata.get("benchmark_name")
        except (OSError, ValueError):
            pass

    return ReliabilitySummaryResponse(
        total_repositories=total_repos,
        total_analyses=len(jobs),
        completed_analyses=sum(1 for j in jobs if j.status == "COMPLETED"),
        partial_analyses=sum(1 for j in jobs if j.status == "PARTIAL"),
        failed_analyses=sum(1 for j in jobs if j.status == "FAILED"),
        avg_duration_ms=round(sum(durations) / len(durations), 2) if durations else None,
        total_cache_hits=total_cache_hits,
        total_findings=total_findings,
        verification_tiers=tiers,
        agent_status_counts=agent_status_counts,
        feedback_counts=feedback_counts,
        patches_total=patches_total,
        patches_validated=patches_validated,
        patches_passed=patches_passed,
        patch_pass_rate=patch_pass_rate,
        benchmark_precision=bench_precision,
        benchmark_recall=bench_recall,
        benchmark_f1=bench_f1,
        benchmark_name=bench_name,
    )


@router.patch("/findings/{finding_id}/feedback", response_model=FindingResponse)
def update_finding_feedback(
    finding_id: str,
    request: FindingFeedbackRequest,
    db: Session = Depends(get_db),
) -> FindingResponse:
    """Record developer feedback (false positive / accepted risk / resolved) without altering global rules."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    finding.status = request.status
    if request.note is not None:
        finding.feedback_note = request.note.strip()[:500] or None
    db.commit()
    db.refresh(finding)
    return FindingResponse.model_validate(finding)


@router.post("/plan")
def preview_analysis_plan(
    request: StartAnalysisRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Dry-run Repository Profiler, Knowledge Graph, and Analysis Planner without launching agents."""
    repo = db.get(Repository, request.repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    orchestrator = AnalysisOrchestrator()
    try:
        profile, plan = orchestrator.preview_plan(repository=repo, config=request.config)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return {
        "repository_id": repo.id,
        "profile": profile.model_dump(),
        "plan": plan.model_dump(),
    }


@router.post("/start", response_model=AnalysisDetailResponse, status_code=status.HTTP_201_CREATED)
def start_analysis(
    request: StartAnalysisRequest,
    db: Session = Depends(get_db),
) -> AnalysisDetailResponse:
    """Run static analysis, bug detection, security auditing, dead-code analysis, and optional AI auditing."""
    repo = db.get(Repository, request.repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    orchestrator = AnalysisOrchestrator()
    try:
        job, tools, ai_summary, dc_summary, sec_summary = orchestrator.run_analysis(
            db=db,
            repository=repo,
            config=request.config,
            commit_sha=request.commit_sha,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except Exception as exc:
        import logging

        logging.getLogger(__name__).exception("Analysis failed for repository %s", repo.id)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Analysis failed due to an internal server error.",
        ) from exc

    return _build_detail_response(
        db,
        job,
        tools_override=tools,
        ai_summary_override=ai_summary,
        dead_code_summary_override=dc_summary,
        security_summary_override=sec_summary,
    )


@router.get("/{analysis_id}", response_model=AnalysisDetailResponse)
def get_analysis_status(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> AnalysisDetailResponse:
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
    return _build_detail_response(db, job)


@router.get("/{analysis_id}/findings", response_model=list[FindingResponse])
def get_analysis_findings(
    analysis_id: str,
    category: FindingCategory | None = Query(default=None),
    severity: FindingSeverity | None = Query(default=None),
    verification_tier: VerificationTier | None = Query(default=None),
    file_path: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[FindingResponse]:
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")

    stmt = select(Finding).where(Finding.analysis_id == analysis_id)
    if category is not None:
        stmt = stmt.where(Finding.category == category.value)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity.value)
    if verification_tier is not None:
        stmt = stmt.where(Finding.verification_tier == verification_tier.value)
    if file_path is not None:
        stmt = stmt.where(Finding.file_path == file_path)

    items = list(db.scalars(stmt).all())
    items.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            -f.confidence,
            f.file_path,
            f.line_start,
        )
    )
    return [FindingResponse.model_validate(item) for item in items]


@router.get("/{analysis_id}/metrics", response_model=RepositoryMetricsResponse)
def get_analysis_metrics(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> RepositoryMetricsResponse:
    metrics = db.scalar(select(RepositoryMetrics).where(RepositoryMetrics.analysis_id == analysis_id))
    if metrics is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Metrics not found for analysis job.")
    return RepositoryMetricsResponse.model_validate(metrics)


@router.post("/{analysis_id}/explain", response_model=ExplainFindingResponse)
def explain_analysis_finding(
    analysis_id: str,
    request: ExplainFindingRequest,
    db: Session = Depends(get_db),
) -> ExplainFindingResponse:
    """Return a structured contextual explanation for a specific finding (LLM or deterministic fallback)."""
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
    finding = db.get(Finding, request.finding_id)
    if finding is None or finding.analysis_id != analysis_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found for this analysis.")

    repo = db.get(Repository, job.repository_id)
    snippet = finding.evidence or ""
    if repo is not None:
        repo_root = Path(repo.local_path).resolve()
        target = (repo_root / finding.file_path).resolve()
        if target.is_file() and target.is_relative_to(repo_root):
            try:
                all_lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
                start = max(finding.line_start - 4, 0)
                end = min(finding.line_end + 4, len(all_lines))
                snippet = "\n".join(all_lines[start:end])
            except OSError:
                pass

    auditor = AICodeQualityAuditor()
    return auditor.explain_finding(
        finding_id=finding.id,
        file_path=finding.file_path,
        line_start=finding.line_start,
        line_end=finding.line_end,
        title=finding.title,
        description=finding.description,
        recommendation=finding.recommended_fix,
        code_snippet=snippet,
    )


@router.post("/{analysis_id}/dead-code/plan", response_model=CleanupPreviewResponse)
def preview_dead_code_cleanup(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> CleanupPreviewResponse:
    """Generate a non-destructive unified-diff cleanup preview for SAFE_TO_REMOVE findings."""
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")

    repo = db.get(Repository, job.repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    safe_findings = db.scalars(
        select(Finding).where(
            Finding.analysis_id == analysis_id,
            Finding.category == FindingCategory.DEAD_CODE.value,
            Finding.removal_safety == RemovalSafety.SAFE_TO_REMOVE.value,
        )
    ).all()

    items = [
        (f.file_path, f.line_start, f.line_end, f.title, f.recommended_fix or f.description)
        for f in safe_findings
    ]
    previews = build_cleanup_preview(Path(repo.local_path), items)
    return CleanupPreviewResponse(
        analysis_id=analysis_id,
        total_safe_actions=len(previews),
        files_affected=len({p.file_path for p in previews}),
        previews=previews,
    )


@router.get("/{analysis_id}/security-report", response_model=SecurityReportResponse)
def get_security_report(
    analysis_id: str,
    db: Session = Depends(get_db),
) -> SecurityReportResponse:
    """Return a structured security report with risk rating, CWE counts, and prioritized findings."""
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")

    sec_rows = list(
        db.scalars(
            select(Finding).where(
                Finding.analysis_id == analysis_id,
                Finding.category == FindingCategory.SECURITY.value,
            )
        ).all()
    )
    sec_rows.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            -f.confidence,
            f.file_path,
            f.line_start,
        )
    )

    if job.security_summary:
        summary = SecuritySummary.model_validate(job.security_summary)
    else:
        schemas = [
            FindingSchema(
                file=r.file_path,
                line_start=r.line_start,
                line_end=r.line_end,
                category=FindingCategory(r.category),
                severity=FindingSeverity(r.severity),
                confidence=r.confidence,
                title=r.title,
                description=r.description,
                impact=r.impact or "",
                evidence=r.evidence or "",
                recommendation=r.recommended_fix or "",
                auto_fix_available=r.auto_fix_available,
                validation_status=ValidationStatus(r.validation_status),
            )
            for r in sec_rows
        ]
        summary = build_security_summary(schemas)

    if summary.critical_count > 0:
        risk_level = "CRITICAL"
    elif summary.high_count > 0:
        risk_level = "HIGH"
    elif summary.medium_count > 0:
        risk_level = "MEDIUM"
    elif summary.total_issues > 0:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    tools = (
        [
            ToolExecutionStatus.model_validate(t)
            for t in job.tool_statuses
            if t.get("tool") in {"codesentinel-security", "bandit", "gitleaks", "pip-audit", "npm-audit", "semgrep", "codesentinel-prompt-guard"}
        ]
        if job.tool_statuses
        else []
    )

    return SecurityReportResponse(
        analysis_id=analysis_id,
        repository_id=job.repository_id,
        overall_score=job.overall_score,
        risk_level=risk_level,
        summary=summary,
        tools=tools,
        findings=[FindingResponse.model_validate(r) for r in sec_rows],
    )
