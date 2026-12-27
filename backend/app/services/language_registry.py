"""Truthful Language Capability Registry for CodeSentinel AI.

Tracks actual implemented support per language and live CLI tool availability.
Never claims full support where only partial or planned analysis exists.
"""

from __future__ import annotations

import importlib.util
import shutil
from typing import Literal

from pydantic import BaseModel, Field

SupportLevel = Literal["full", "partial", "planned", "none"]


class ToolProbe(BaseModel):
    name: str
    available: bool


class LanguageCapability(BaseModel):
    language: str
    display_name: str
    parsing: SupportLevel
    symbol_resolution: SupportLevel
    import_analysis: SupportLevel
    call_graph: SupportLevel
    static_analysis: SupportLevel
    security_analysis: SupportLevel
    ai_review: SupportLevel
    test_execution: SupportLevel
    patch_generation: SupportLevel
    patch_validation: SupportLevel
    tools: list[ToolProbe] = Field(default_factory=list)
    notes: str = ""


def _tool_available(cli_name: str, python_module: str | None = None) -> bool:
    if shutil.which(cli_name) is not None:
        return True
    if python_module is not None:
        return importlib.util.find_spec(python_module) is not None
    return False


def get_language_capabilities() -> list[LanguageCapability]:
    """Return honest capability matrix grounded in implemented analyzers & live tool probes."""
    ruff_ok = _tool_available("ruff", "ruff")
    bandit_ok = _tool_available("bandit", "bandit")
    vulture_ok = _tool_available("vulture", "vulture")
    pyright_ok = _tool_available("pyright")
    pytest_ok = _tool_available("pytest", "pytest")
    semgrep_ok = _tool_available("semgrep")
    gitleaks_ok = _tool_available("gitleaks")
    osv_ok = _tool_available("osv-scanner")
    eslint_ok = _tool_available("eslint")
    tsc_ok = _tool_available("tsc")
    clang_tidy_ok = _tool_available("clang-tidy")
    clippy_ok = _tool_available("cargo-clippy")
    golangci_ok = _tool_available("golangci-lint")
    checkstyle_ok = _tool_available("checkstyle")

    return [
        LanguageCapability(
            language="python",
            display_name="Python",
            parsing="full",
            symbol_resolution="full",
            import_analysis="full",
            call_graph="partial",
            static_analysis="full" if ruff_ok else "partial",
            security_analysis="full" if bandit_ok else "partial",
            ai_review="full",
            test_execution="full" if pytest_ok else "partial",
            patch_generation="full",
            patch_validation="partial",
            tools=[
                ToolProbe(name="ruff", available=ruff_ok),
                ToolProbe(name="bandit", available=bandit_ok),
                ToolProbe(name="vulture", available=vulture_ok),
                ToolProbe(name="pyright", available=pyright_ok),
                ToolProbe(name="pytest", available=pytest_ok),
                ToolProbe(name="semgrep", available=semgrep_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
                ToolProbe(name="osv-scanner", available=osv_ok),
            ],
            notes="Primary fully supported language via stdlib AST + Ruff + Bandit + Vulture + deterministic fixers.",
        ),
        LanguageCapability(
            language="typescript",
            display_name="TypeScript",
            parsing="full",
            symbol_resolution="partial",
            import_analysis="partial",
            call_graph="partial",
            static_analysis="partial",
            security_analysis="partial",
            ai_review="full",
            test_execution="planned",
            patch_generation="partial",
            patch_validation="planned",
            tools=[
                ToolProbe(name="eslint", available=eslint_ok),
                ToolProbe(name="tsc", available=tsc_ok),
                ToolProbe(name="semgrep", available=semgrep_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
                ToolProbe(name="osv-scanner", available=osv_ok),
            ],
            notes="Tree-sitter parsing, heuristic bug/security checks, secret scanning, and AI quality audit supported.",
        ),
        LanguageCapability(
            language="javascript",
            display_name="JavaScript",
            parsing="full",
            symbol_resolution="partial",
            import_analysis="partial",
            call_graph="partial",
            static_analysis="partial",
            security_analysis="partial",
            ai_review="full",
            test_execution="planned",
            patch_generation="partial",
            patch_validation="planned",
            tools=[
                ToolProbe(name="eslint", available=eslint_ok),
                ToolProbe(name="semgrep", available=semgrep_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
                ToolProbe(name="osv-scanner", available=osv_ok),
            ],
            notes="Tree-sitter parsing, heuristic bug/security checks, secret scanning, and AI quality audit supported.",
        ),
        LanguageCapability(
            language="go",
            display_name="Go",
            parsing="partial",
            symbol_resolution="planned",
            import_analysis="planned",
            call_graph="none",
            static_analysis="planned",
            security_analysis="partial",
            ai_review="partial",
            test_execution="planned",
            patch_generation="none",
            patch_validation="none",
            tools=[
                ToolProbe(name="golangci-lint", available=golangci_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
            ],
            notes="Secret scanning and manifest detection available; native AST/golangci-lint execution planned.",
        ),
        LanguageCapability(
            language="rust",
            display_name="Rust",
            parsing="partial",
            symbol_resolution="planned",
            import_analysis="planned",
            call_graph="none",
            static_analysis="planned",
            security_analysis="partial",
            ai_review="partial",
            test_execution="planned",
            patch_generation="none",
            patch_validation="none",
            tools=[
                ToolProbe(name="clippy", available=clippy_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
            ],
            notes="Secret scanning and Cargo.toml inspection available; native Clippy/Cargo test execution planned.",
        ),
        LanguageCapability(
            language="cpp",
            display_name="C++",
            parsing="none",
            symbol_resolution="none",
            import_analysis="none",
            call_graph="none",
            static_analysis="planned",
            security_analysis="partial",
            ai_review="partial",
            test_execution="none",
            patch_generation="none",
            patch_validation="none",
            tools=[
                ToolProbe(name="clang-tidy", available=clang_tidy_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
            ],
            notes="Secret scanning only; Clang-Tidy and Tree-sitter C++ grammar integration planned.",
        ),
        LanguageCapability(
            language="java",
            display_name="Java",
            parsing="none",
            symbol_resolution="none",
            import_analysis="none",
            call_graph="none",
            static_analysis="planned",
            security_analysis="partial",
            ai_review="partial",
            test_execution="none",
            patch_generation="none",
            patch_validation="none",
            tools=[
                ToolProbe(name="checkstyle", available=checkstyle_ok),
                ToolProbe(name="gitleaks", available=gitleaks_ok),
            ],
            notes="Secret scanning only; Checkstyle/SpotBugs integration planned.",
        ),
    ]
