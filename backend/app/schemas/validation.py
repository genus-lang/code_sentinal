"""Pydantic schemas for Phase 7 hardened Docker sandbox & patch validation."""

from __future__ import annotations

from pydantic import BaseModel, Field

from app.schemas.finding import ValidationStatus


class ValidatePatchRequest(BaseModel):
    run_tests: bool = True
    run_static_analysis: bool = True
    run_security_check: bool = True
    run_edge_case_checks: bool = True
    compare_with_original: bool = True


class TestResultResponse(BaseModel):
    id: str
    patch_id: str
    test_name: str
    execution_status: str  # PASS | FAIL | ERROR | SKIPPED
    execution_time: float | None = None
    error_message: str | None = None

    model_config = {"from_attributes": True}


class ValidationCheckComparison(BaseModel):
    check_name: str
    original_status: str
    modified_status: str
    regressed: bool = False
    improved: bool = False
    detail: str = ""


class SandboxStatusResponse(BaseModel):
    docker_cli_installed: bool
    docker_daemon_running: bool
    sandbox_image: str
    sandbox_image_available: bool
    local_fallback_enabled: bool
    security_profile: dict[str, str | bool | int]
    isolation_note: str = (
        "Production note: standard Docker containers are not a complete security boundary "
        "for hostile public code. Use gVisor (--runtime=runsc) or microVMs in multi-tenant production."
    )


class PatchValidationReport(BaseModel):
    patch_id: str
    finding_id: str
    file_path: str
    sandbox_mode: str  # docker | local_trusted_dev | static_only
    docker_available: bool
    validation_status: ValidationStatus
    accepted_candidate: bool
    syntax_check_passed: bool
    static_analysis_passed: bool | None = None
    security_check_passed: bool | None = None
    tests_passed: bool | None = None
    regressions_detected: int = 0
    improvements_detected: int = 0
    uncertainty_note: str = (
        "Passing tests does not mathematically prove that a patch is correct. "
        "Review the checks executed below and require human approval before merging."
    )
    comparisons: list[ValidationCheckComparison] = Field(default_factory=list)
    test_results: list[TestResultResponse] = Field(default_factory=list)
