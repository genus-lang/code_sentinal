"""Standardized Finding schema shared across all CodeSentinel AI agents."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class FindingCategory(str, Enum):
    BUG = "BUG"
    SECURITY = "SECURITY"
    DEAD_CODE = "DEAD_CODE"
    OPTIMIZATION = "OPTIMIZATION"
    AI_QUALITY = "AI_QUALITY"
    SYNTAX = "SYNTAX"


class FindingSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ValidationStatus(str, Enum):
    NOT_TESTED = "NOT_TESTED"
    PASSED = "PASSED"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"


class RemovalSafety(str, Enum):
    """4-tier safety classification for dead-code removal recommendations (Agent 3)."""

    SAFE_TO_REMOVE = "SAFE_TO_REMOVE"
    POTENTIALLY_UNUSED = "POTENTIALLY_UNUSED"
    UNSAFE_TO_REMOVE = "UNSAFE_TO_REMOVE"
    EXTERNALLY_REFERENCED = "EXTERNALLY_REFERENCED"


class VerificationTier(str, Enum):
    """Evidence-backed verification status distinguishing confirmed vs AI-inferred findings."""

    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    POTENTIAL = "POTENTIAL"
    UNVERIFIED = "UNVERIFIED"


class FindingSchema(BaseModel):
    """Canonical finding payload emitted by every analysis agent (Section 13)."""

    file: str
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    category: FindingCategory
    severity: FindingSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    title: str
    description: str
    impact: str = ""
    evidence: str = ""
    recommendation: str = ""
    auto_fix_available: bool = False
    validation_status: ValidationStatus = ValidationStatus.NOT_TESTED
    removal_safety: RemovalSafety | None = None
    detection_sources: list[str] = Field(default_factory=list)
    corroboration_count: int = Field(default=1, ge=1)
    verification_tier: VerificationTier = VerificationTier.LIKELY
    validation_decision: str = ""
    simple_explanation: str = ""
    technical_explanation: str = ""
