"""Phase 8 benchmarking, evaluation report, and AST mutation testing API endpoints."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.evaluation.mutation_engine import MutationTestingEngine
from app.evaluation.runner import REPORTS_DIR, list_benchmarks, run_benchmark
from app.models.entities import Repository
from app.schemas.evaluation import (
    BenchmarkEvaluationReport,
    BenchmarkInfo,
    MutationTestReport,
    MutationTestRequest,
    RunBenchmarkRequest,
)

router = APIRouter(prefix="/evaluation", tags=["evaluation"])


@router.get("/benchmarks", response_model=list[BenchmarkInfo])
def get_available_benchmarks() -> list[BenchmarkInfo]:
    """List seeded benchmark suites available under benchmark/expected_findings/."""
    return list_benchmarks()


@router.post("/run", response_model=BenchmarkEvaluationReport)
def execute_benchmark(request: RunBenchmarkRequest | None = None) -> BenchmarkEvaluationReport:
    """Execute the full CodeSentinel AI pipeline against a ground-truth benchmark."""
    req = request or RunBenchmarkRequest()
    try:
        return run_benchmark(
            benchmark_name=req.benchmark_name,
            validate_patches=req.validate_patches,
            save_report=True,
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/reports/latest", response_model=BenchmarkEvaluationReport)
def get_latest_report() -> BenchmarkEvaluationReport:
    """Return the latest saved benchmark evaluation report."""
    report_path = REPORTS_DIR / "latest_report.json"
    if not report_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No benchmark report has been generated yet. Call POST /api/evaluation/run first.",
        )
    try:
        return BenchmarkEvaluationReport.model_validate(json.loads(report_path.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Saved benchmark report is unreadable or corrupted.",
        ) from exc


@router.post("/mutation-test/{repository_id}", response_model=MutationTestReport)
def run_mutation_testing(
    repository_id: str,
    request: MutationTestRequest | None = None,
    db: Session = Depends(get_db),
) -> MutationTestReport:
    """Run AST mutation testing on an ingested repository via the isolated sandbox runner."""
    req = request or MutationTestRequest()
    repo = db.get(Repository, repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    engine = MutationTestingEngine()
    return engine.run(
        repo_root=Path(repo.local_path),
        target_file=req.target_file,
        max_mutants=req.max_mutants,
    )
