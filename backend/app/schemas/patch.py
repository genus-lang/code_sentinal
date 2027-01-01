"""Pydantic schemas for Phase 6 patch generation, manual edits, and human approval workflow."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

from app.schemas.finding import FindingCategory, FindingSeverity, ValidationStatus


class PatchStatus(str, Enum):
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"


class GeneratePatchRequest(BaseModel):
    use_llm: bool = True
    custom_instruction: str | None = Field(default=None, max_length=600)


class BatchGenerateFixesRequest(BaseModel):
    use_llm: bool = False  # Default deterministic-only for fast, zero-cost bulk generation
    only_safe_or_high: bool = False
    max_patches: int = Field(default=25, ge=1, le=100)


class UpdatePatchRequest(BaseModel):
    modified_code: str = Field(min_length=1, max_length=2_000_000)


class PatchDecisionRequest(BaseModel):
    note: str | None = Field(default=None, max_length=500)


class PatchResponse(BaseModel):
    id: str
    finding_id: str
    file_path: str
    line_start: int
    line_end: int
    title: str
    category: FindingCategory
    severity: FindingSeverity
    original_code: str
    modified_code: str
    diff: str
    explanation: str | None = None
    strategy: str = "deterministic"  # deterministic | llm | manual
    syntax_check_passed: bool = True
    validation_status: ValidationStatus = ValidationStatus.NOT_TESTED
    approved_by_user: bool = False
    status: PatchStatus = PatchStatus.PENDING_REVIEW
    reviewer_note: str | None = None
    created_at: datetime
    updated_at: datetime | None = None


class BatchGenerateFixesResponse(BaseModel):
    analysis_id: str
    generated_count: int
    skipped_count: int
    patches: list[PatchResponse] = Field(default_factory=list)


class PreviewApplyResponse(BaseModel):
    patch_id: str
    file_path: str
    applied_in_isolation: bool
    syntax_check_passed: bool
    original_repo_untouched: bool = True
    message: str
