"""Repository Profiler — inspects repository shape, stack, traits, and file hashes.

Runs before the Analysis Planner so CodeSentinel activates only relevant agents,
chooses appropriate tools, and enables hash-based incremental caching.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from app.schemas.analysis import RepositoryProfile, ScanMode, SizeTier
from app.schemas.repository import RepositoryContextMap

_AUTH_PATH_HINTS = ("auth", "login", "jwt", "oauth", "session", "permission", "rbac", "token", "security")


def compute_file_hashes(repo_root: Path, context_map: RepositoryContextMap) -> dict[str, str]:
    """Compute SHA-256 content hashes for indexed source/test/config files safely."""
    resolved_root = repo_root.resolve()
    hashes: dict[str, str] = {}
    for pf in context_map.files:
        if pf.role not in {"source", "test", "config", "dependency"}:
            continue
        target = (resolved_root / pf.path).resolve()
        if not target.is_file() or not target.is_relative_to(resolved_root):
            continue
        try:
            data = target.read_bytes()
        except OSError:
            continue
        hashes[pf.path] = hashlib.sha256(data).hexdigest()
    return hashes


def classify_size_tier(source_files: int, total_lines: int) -> SizeTier:
    if source_files >= 400 or total_lines >= 100_000:
        return "monorepo"
    if source_files >= 100 or total_lines >= 20_000:
        return "large"
    if source_files >= 20 or total_lines >= 2_500:
        return "medium"
    return "small"


def recommend_scan_mode(
    size_tier: SizeTier,
    has_api_routes: bool,
    has_auth_surface: bool,
    has_database_models: bool,
) -> ScanMode:
    if size_tier == "monorepo" and not (has_auth_surface or has_api_routes):
        return "quick"
    if has_auth_surface or has_database_models or has_api_routes:
        return "deep"
    return "deep" if size_tier in {"small", "medium"} else "quick"


def profile_repository(repo_root: Path, context_map: RepositoryContextMap) -> tuple[RepositoryProfile, dict[str, str]]:
    """Build a structured RepositoryProfile plus per-file SHA-256 hash map."""
    source_files = sum(1 for f in context_map.files if f.role == "source")
    test_files = sum(1 for f in context_map.files if f.role == "test")
    config_files = sum(1 for f in context_map.files if f.role in {"config", "dependency"})
    total_lines = sum(f.line_count for f in context_map.files)

    manifest_kinds = sorted({m.kind for m in context_map.manifests})
    has_docker = any(
        "dockerfile" in m.kind.lower() or "docker-compose" in m.kind.lower()
        for m in context_map.manifests
    ) or any(f.path.lower().endswith(("dockerfile", "docker-compose.yml", "docker-compose.yaml")) for f in context_map.files)

    has_ci = any(
        f.path.lower().startswith((".github/workflows/", ".gitlab-ci", ".circleci/"))
        or f.path.lower().endswith(("jenkinsfile", "azure-pipelines.yml"))
        for f in context_map.files
    )

    has_api_routes = bool(context_map.routes)
    has_database_models = bool(context_map.db_models)
    has_tests = test_files > 0 or bool(context_map.test_directories)
    has_auth_surface = any(
        any(hint in f.path.lower() for hint in _AUTH_PATH_HINTS)
        for f in context_map.files
        if f.role == "source"
    ) or any(
        any(hint in r.path.lower() or hint in r.handler.lower() for hint in _AUTH_PATH_HINTS)
        for r in context_map.routes
    )

    size_tier = classify_size_tier(source_files, total_lines)
    recommended = recommend_scan_mode(size_tier, has_api_routes, has_auth_surface, has_database_models)

    file_hashes = compute_file_hashes(repo_root, context_map)
    profile = RepositoryProfile(
        repository_name=context_map.repository_name,
        primary_language=context_map.primary_language,
        languages=dict(context_map.languages),
        frameworks=list(context_map.frameworks),
        size_tier=size_tier,
        total_files=context_map.total_files,
        source_files=source_files,
        test_files=test_files,
        config_files=config_files,
        total_lines=total_lines,
        has_api_routes=has_api_routes,
        has_database_models=has_database_models,
        has_tests=has_tests,
        has_auth_surface=has_auth_surface,
        has_docker=has_docker,
        has_ci=has_ci,
        manifest_kinds=manifest_kinds,
        entry_points=list(context_map.entry_points),
        recommended_scan_mode=recommended,
    )
    return profile, file_hashes
