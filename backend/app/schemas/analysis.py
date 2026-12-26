"""Pydantic schemas for analysis jobs, configuration, findings, metrics, and Phase 3 AI auditing."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.schemas.finding import (
    FindingCategory,
    FindingSeverity,
    RemovalSafety,
    ValidationStatus,
    VerificationTier,
)

ScanMode = Literal["quick", "deep", "enterprise"]
ExplanationLevel = Literal["simple", "technical"]
SizeTier = Literal["small", "medium", "large", "monorepo"]
ModelTier = Literal["fast", "reasoning", "coding"]


class AnalysisConfig(BaseModel):
    scan_mode: ScanMode = "deep"
    enable_bug_detection: bool = True
    enable_static_analysis: bool = True
    enable_security_analysis: bool = False  # Phase 5
    enable_dead_code_analysis: bool = False  # Phase 4
    enable_optimization_analysis: bool = False  # Phase 5/optimization
    enable_ai_auditing: bool = False  # Phase 3
    use_llm: bool = True  # Only invoked when enable_ai_auditing=True AND LLM_API_KEY is configured
    max_llm_files: int = Field(default=10, ge=0, le=50)
    run_dependency_audits: bool = False  # Optional network-dependent pip-audit / npm audit (Phase 5)
    use_cache: bool = True  # Reuse deterministic results for unchanged files


class RepositoryProfile(BaseModel):
    repository_name: str
    primary_language: str | None = None
    languages: dict[str, int] = Field(default_factory=dict)
    frameworks: list[str] = Field(default_factory=list)
    size_tier: SizeTier = "small"
    total_files: int = 0
    source_files: int = 0
    test_files: int = 0
    config_files: int = 0
    total_lines: int = 0
    has_api_routes: bool = False
    has_database_models: bool = False
    has_tests: bool = False
    has_auth_surface: bool = False
    has_docker: bool = False
    has_ci: bool = False
    manifest_kinds: list[str] = Field(default_factory=list)
    entry_points: list[str] = Field(default_factory=list)
    recommended_scan_mode: ScanMode = "deep"


class KnowledgeGraphSummary(BaseModel):
    total_symbols: int = 0
    indexed_files: int = 0
    call_edges: int = 0
    import_edges: int = 0
    inheritance_edges: int = 0
    circular_dependencies: int = 0
    route_count: int = 0
    db_model_count: int = 0
    test_mapped_files: int = 0
    framework_hook_symbols: int = 0
    dynamic_import_files: int = 0
    unresolved_imports: int = 0
    completeness_note: str = ""


class AgentExecutionRecord(BaseModel):
    agent: str
    wave: int
    status: Literal["COMPLETED", "FAILED", "SKIPPED", "CACHED"]
    duration_ms: float = 0.0
    findings_count: int = 0
    cache_hits: int = 0
    error: str | None = None
    reason: str | None = None


class FindingFeedbackRequest(BaseModel):
    status: Literal["OPEN", "FALSE_POSITIVE", "ACCEPTED_RISK", "RESOLVED"]
    note: str | None = Field(default=None, max_length=500)


class ReliabilitySummaryResponse(BaseModel):
    total_repositories: int = 0
    total_analyses: int = 0
    completed_analyses: int = 0
    partial_analyses: int = 0
    failed_analyses: int = 0
    avg_duration_ms: float | None = None
    total_cache_hits: int = 0
    total_findings: int = 0
    verification_tiers: dict[str, int] = Field(default_factory=dict)
    agent_status_counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    feedback_counts: dict[str, int] = Field(default_factory=dict)
    patches_total: int = 0
    patches_validated: int = 0
    patches_passed: int = 0
    patch_pass_rate: float | None = None
    benchmark_precision: float | None = None
    benchmark_recall: float | None = None
    benchmark_f1: float | None = None
    benchmark_name: str | None = None


class PlannedAgentTask(BaseModel):
    agent: str
    wave: int = Field(ge=1, le=4)
    selected: bool
    reason: str
    relevant_files_count: int = 0
    model_tier: ModelTier | None = None
    depends_on: list[str] = Field(default_factory=list)


class AnalysisPlan(BaseModel):
    scan_mode: ScanMode
    selected_agents: list[str] = Field(default_factory=list)
    skipped_agents: list[str] = Field(default_factory=list)
    execution_waves: list[list[str]] = Field(default_factory=list)
    tasks: list[PlannedAgentTask] = Field(default_factory=list)
    tools_planned: list[str] = Field(default_factory=list)
    estimated_llm_calls: int = 0
    cache_enabled: bool = True
    knowledge_graph: KnowledgeGraphSummary | None = None


class EvidenceValidationSummary(BaseModel):
    raw_findings: int = 0
    after_dedup: int = 0
    suppressed_weak: int = 0
    corroborated_multi_source: int = 0
    downgraded_by_call_graph: int = 0
    confirmed_count: int = 0
    likely_count: int = 0
    potential_count: int = 0
    unverified_count: int = 0
    cache_hits: int = 0


class StartAnalysisRequest(BaseModel):
    repository_id: str
    config: AnalysisConfig = Field(default_factory=AnalysisConfig)
    commit_sha: str | None = Field(default=None, max_length=64)


class ToolExecutionStatus(BaseModel):
    tool: str
    available: bool
    ran: bool
    version: str | None = None
    findings_count: int = 0
    error: str | None = None


class AIAuditSummary(BaseModel):
    llm_configured: bool = False
    llm_used: bool = False
    llm_provider: str | None = None
    llm_model: str | None = None
    files_audited_deterministic: int = 0
    files_reviewed_by_llm: int = 0
    prompt_injection_alerts: int = 0
    tokens_used: int = 0
    estimated_cost_usd: float = 0.0
    authorship_note: str = (
        "CodeSentinel AI audits code quality, correctness, and maintainability — "
        "it does not claim to prove whether a human or AI authored the code."
    )


class ExplainFindingRequest(BaseModel):
    finding_id: str


class ExplainFindingResponse(BaseModel):
    finding_id: str
    used_llm: bool
    summary: str
    root_cause: str
    suggested_fix_steps: list[str] = Field(default_factory=list)
    confidence_note: str
    tokens_used: int = 0
    estimated_cost_usd: float = 0.0


class DeadCodeSummary(BaseModel):
    total_candidates: int = 0
    safe_to_remove: int = 0
    potentially_unused: int = 0
    unsafe_to_remove_protected: int = 0
    unused_imports: int = 0
    unused_variables: int = 0
    unused_functions: int = 0
    unused_classes: int = 0
    duplicate_functions: int = 0
    unreachable_blocks: int = 0
    dead_conditions: int = 0
    unused_dependencies: int = 0
    redundant_logic: int = 0
    dynamic_behavior_detected: bool = False
    dynamic_markers: list[str] = Field(default_factory=list)


class CleanupPreviewItem(BaseModel):
    file_path: str
    action: str  # remove_unused_import | remove_unreachable_code
    line_start: int
    line_end: int
    safety: RemovalSafety
    reason: str
    diff: str


class CleanupPreviewResponse(BaseModel):
    analysis_id: str
    total_safe_actions: int
    files_affected: int
    previews: list[CleanupPreviewItem] = Field(default_factory=list)
    note: str = (
        "Preview only — no repository files were modified. "
        "Automated patching and isolated validation occur in Phases 6-7."
    )


class SecuritySummary(BaseModel):
    total_issues: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    sql_injection: int = 0
    xss: int = 0
    hardcoded_secrets: int = 0
    insecure_auth: int = 0
    broken_authorization: int = 0
    insecure_deserialization: int = 0
    path_traversal: int = 0
    weak_crypto: int = 0
    sensitive_data_exposure: int = 0
    command_injection: int = 0
    tls_disabled: int = 0
    dependency_vulnerabilities: int = 0
    secrets_redacted: bool = True


class SecurityReportResponse(BaseModel):
    analysis_id: str
    repository_id: str
    overall_score: float | None = None
    risk_level: str = "LOW"  # CRITICAL | HIGH | MEDIUM | LOW | CLEAN
    summary: SecuritySummary
    tools: list[ToolExecutionStatus] = Field(default_factory=list)
    findings: list[FindingResponse] = Field(default_factory=list)


class FindingResponse(BaseModel):
    id: str
    analysis_id: str
    file_path: str
    line_start: int
    line_end: int
    category: FindingCategory
    severity: FindingSeverity
    confidence: float
    title: str
    description: str
    impact: str | None = None
    evidence: str | None = None
    recommended_fix: str | None = None
    auto_fix_available: bool = False
    validation_status: ValidationStatus = ValidationStatus.NOT_TESTED
    removal_safety: RemovalSafety | None = None
    detection_sources: list[str] = Field(default_factory=list)
    corroboration_count: int = 1
    verification_tier: VerificationTier = VerificationTier.LIKELY
    validation_decision: str | None = None
    simple_explanation: str | None = None
    technical_explanation: str | None = None
    status: str = "OPEN"
    feedback_note: str | None = None

    @field_validator("detection_sources", mode="before")
    @classmethod
    def _default_sources(cls, v: object) -> list[str]:
        return list(v) if isinstance(v, list) else []

    @field_validator("corroboration_count", mode="before")
    @classmethod
    def _default_corroboration(cls, v: object) -> int:
        return int(v) if isinstance(v, int) and v >= 1 else 1

    @field_validator("verification_tier", mode="before")
    @classmethod
    def _default_tier(cls, v: object) -> object:
        return v if v is not None else VerificationTier.LIKELY

    model_config = {"from_attributes": True}


class RepositoryMetricsResponse(BaseModel):
    analysis_id: str
    total_files: int = 0
    total_findings: int = 0
    critical_bugs: int = 0
    security_issues: int = 0
    unused_imports: int = 0
    dead_code_candidates: int = 0

    model_config = {"from_attributes": True}


class AnalysisSummaryResponse(BaseModel):
    id: str
    repository_id: str
    status: str
    commit_sha: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    overall_score: float | None = None
    error_message: str | None = None

    model_config = {"from_attributes": True}


class AnalysisDetailResponse(AnalysisSummaryResponse):
    metrics: RepositoryMetricsResponse | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)
    tools: list[ToolExecutionStatus] = Field(default_factory=list)
    ai_audit_summary: AIAuditSummary | None = None
    dead_code_summary: DeadCodeSummary | None = None
    security_summary: SecuritySummary | None = None
    scan_mode: ScanMode | None = None
    repository_profile: RepositoryProfile | None = None
    analysis_plan: AnalysisPlan | None = None
    evidence_summary: EvidenceValidationSummary | None = None
    agent_executions: list[AgentExecutionRecord] = Field(default_factory=list)
    duration_ms: float | None = None
