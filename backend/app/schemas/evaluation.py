"""Pydantic schemas for Phase 8 benchmarking, ground-truth evaluation, and mutation testing."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ExpectedFindingSpec(BaseModel):
    id: str
    file: str
    line_start: int
    line_end: int
    line_tolerance: int = 2
    category: str
    expected_keywords: list[str] = Field(default_factory=list)
    severity: str = "MEDIUM"
    description: str = ""


class BenchmarkManifest(BaseModel):
    benchmark_name: str
    description: str = ""
    repository_path: str
    expected_findings: list[ExpectedFindingSpec] = Field(default_factory=list)


class CategoryMetric(BaseModel):
    category: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0


class BenchmarkEvaluationReport(BaseModel):
    benchmark_name: str
    timestamp: datetime
    total_ground_truth: int
    total_reported_findings: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    false_negative_rate: float
    dead_code_precision: float
    patch_attempts: int = 0
    patches_generated: int = 0
    patches_validated: int = 0
    patches_passed: int = 0
    patch_success_rate: float = 0.0
    test_pass_rate: float = 0.0
    regression_rate: float = 0.0
    average_review_time_seconds: float = 0.0
    estimated_cost_usd: float = 0.0
    matched_ids: list[str] = Field(default_factory=list)
    missed_ids: list[str] = Field(default_factory=list)
    per_category: list[CategoryMetric] = Field(default_factory=list)
    unmatched_findings: list[str] = Field(default_factory=list)
    report_path: str | None = None


class BenchmarkInfo(BaseModel):
    name: str
    description: str
    repository_path: str
    expected_count: int


class RunBenchmarkRequest(BaseModel):
    benchmark_name: str = "ecommerce_mini"
    validate_patches: bool = False  # Uses Docker sandbox (or opt-in local fallback)


class MutantResult(BaseModel):
    mutant_id: str
    file_path: str
    line: int
    mutation_type: str
    description: str
    status: str  # KILLED | SURVIVED | ERROR | SKIPPED


class MutationTestRequest(BaseModel):
    target_file: str | None = None
    max_mutants: int = Field(default=15, ge=1, le=50)


class MutationTestReport(BaseModel):
    sandbox_mode: str
    total_mutants: int
    killed: int
    survived: int
    errors: int
    skipped: int
    mutation_score: float
    mutants: list[MutantResult] = Field(default_factory=list)
