"""Agent 1: Repository Understanding Agent.

Builds a structured RepositoryContextMap before any bug, security, or dead-code
review begins (Stages 1-4 of the CodeSentinel AI code-understanding pipeline).
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from collections import Counter
from pathlib import Path

from app.analyzers.ast_analyzer import analyze_python_source
from app.analyzers.dependency_analyzer import build_dependency_graph
from app.analyzers.tree_sitter_analyzer import analyze_js_ts_source
from app.core.config import Settings, get_settings
from app.core.security import (
    IGNORED_EXTENSIONS,
    is_secret_file,
    matches_gitignore,
    parse_gitignore_patterns,
    should_ignore_dir,
)
from app.schemas.repository import (
    CONTEXT_MAP_VERSION,
    FileRole,
    ManifestSummary,
    ParsedFileInfo,
    RepositoryContextMap,
    RouteEndpoint,
)
from app.services.file_classifier import evaluate_file_eligibility

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".sql": "sql",
    ".sh": "shell",
    ".ps1": "powershell",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".md": "markdown",
    ".html": "html",
    ".css": "css",
    ".scss": "scss",
}

MANIFEST_FILENAMES: dict[str, str] = {
    "package.json": "package.json",
    "requirements.txt": "requirements.txt",
    "pyproject.toml": "pyproject.toml",
    "cargo.toml": "Cargo.toml",
    "go.mod": "go.mod",
    "dockerfile": "Dockerfile",
    "docker-compose.yml": "docker-compose.yml",
    "docker-compose.yaml": "docker-compose.yml",
    "readme.md": "README.md",
    ".env.example": ".env.example",
}

ENTRY_POINT_CANDIDATES: frozenset[str] = frozenset(
    {
        "main.py",
        "app.py",
        "server.py",
        "manage.py",
        "wsgi.py",
        "asgi.py",
        "index.js",
        "index.ts",
        "server.js",
        "server.ts",
        "app.js",
        "app.ts",
        "main.ts",
        "main.js",
        "main.go",
        "main.rs",
    }
)

FRAMEWORK_SIGNATURES: dict[str, str] = {
    "fastapi": "FastAPI",
    "flask": "Flask",
    "django": "Django",
    "sqlalchemy": "SQLAlchemy",
    "pydantic": "Pydantic",
    "celery": "Celery",
    "pytest": "pytest",
    "langgraph": "LangGraph",
    "next": "Next.js",
    "react": "React",
    "vue": "Vue",
    "express": "Express",
    "fastify": "Fastify",
    "nestjs": "NestJS",
    "@nestjs/core": "NestJS",
    "tailwindcss": "Tailwind CSS",
    "prisma": "Prisma",
    "@prisma/client": "Prisma",
    "vitest": "Vitest",
    "jest": "Jest",
    "typescript": "TypeScript",
}

TEST_DIR_NAMES: frozenset[str] = frozenset({"tests", "test", "__tests__", "spec", "specs"})


def classify_file(rel_posix: str) -> tuple[FileRole, str]:
    p = Path(rel_posix)
    name_lower = p.name.lower()
    parts_lower = [part.lower() for part in p.parts]
    ext = p.suffix.lower()

    if name_lower in {"package.json", "requirements.txt", "pyproject.toml", "cargo.toml", "go.mod"}:
        return "dependency", EXTENSION_TO_LANGUAGE.get(ext, "text")
    if name_lower in {"dockerfile", "docker-compose.yml", "docker-compose.yaml", "makefile"} or name_lower.endswith(".dockerfile"):
        return "build", "dockerfile" if "docker" in name_lower else "text"
    if ext in {".md", ".rst", ".txt"} and name_lower != "requirements.txt":
        return "doc", EXTENSION_TO_LANGUAGE.get(ext, "text")
    if ext in {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg"} or name_lower.startswith(".env"):
        return "config", EXTENSION_TO_LANGUAGE.get(ext, "text")

    is_test = (
        any(part in TEST_DIR_NAMES for part in parts_lower[:-1])
        or name_lower.startswith("test_")
        or name_lower.endswith(("_test.py", ".test.js", ".test.ts", ".test.tsx", ".spec.js", ".spec.ts", ".spec.tsx"))
    )
    language = EXTENSION_TO_LANGUAGE.get(ext, "unknown")
    if is_test and language in {"python", "javascript", "typescript", "tsx", "go", "rust", "java"}:
        return "test", language
    if language in {"python", "javascript", "typescript", "tsx", "go", "rust", "java", "c", "cpp", "ruby", "php", "csharp"}:
        return "source", language
    return "other", language


def _read_source_text(path: Path) -> str:
    """Decode source files handling UTF-16 LE/BE and UTF-8 BOMs cleanly."""
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _parse_manifest(path: Path, rel_posix: str, kind: str) -> ManifestSummary:
    summary = ManifestSummary(file_path=rel_posix, kind=kind)
    try:
        text = _read_source_text(path)
    except OSError:
        return summary

    if kind == "package.json":
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                deps = data.get("dependencies")
                dev_deps = data.get("devDependencies")
                peer_deps = data.get("peerDependencies")
                opt_deps = data.get("optionalDependencies")
                summary.dependencies = sorted(deps.keys()) if isinstance(deps, dict) else []
                summary.dev_dependencies = sorted(dev_deps.keys()) if isinstance(dev_deps, dict) else []
                summary.peer_dependencies = sorted(peer_deps.keys()) if isinstance(peer_deps, dict) else []
                summary.optional_dependencies = sorted(opt_deps.keys()) if isinstance(opt_deps, dict) else []
                if data.get("name"):
                    summary.metadata["name"] = str(data["name"])
                if data.get("version"):
                    summary.metadata["version"] = str(data["version"])
        except json.JSONDecodeError:
            pass
    elif kind == "requirements.txt":
        deps: list[str] = []
        for line in text.replace("\ufeff", "").replace("\x00", "").splitlines():
            clean = line.split("#", 1)[0].strip()
            if not clean or clean.startswith("-"):
                continue
            pkg = re.split(r"[>=<!\[; ~@]", clean, maxsplit=1)[0].strip()
            if pkg:
                deps.append(pkg)
        summary.dependencies = sorted(set(deps))
    elif kind == "pyproject.toml":
        try:
            data = tomllib.loads(text)
            proj = data.get("project") if isinstance(data, dict) else None
            if isinstance(proj, dict):
                deps = []
                raw_deps = proj.get("dependencies")
                if isinstance(raw_deps, list):
                    for spec in raw_deps:
                        pkg = re.split(r"[>=<!\[; ~@]", str(spec), maxsplit=1)[0].strip()
                        if pkg:
                            deps.append(pkg)
                summary.dependencies = sorted(set(deps))
                if proj.get("name"):
                    summary.metadata["name"] = str(proj["name"])
                if proj.get("requires-python"):
                    summary.metadata["requires_python"] = str(proj["requires-python"])
        except tomllib.TOMLDecodeError:
            pass
    elif kind == "go.mod":
        mod = re.search(r"^module\s+(\S+)", text, re.MULTILINE)
        if mod:
            summary.metadata["module"] = mod.group(1)
        summary.dependencies = sorted(set(re.findall(r"^\s*([a-zA-Z0-9._\-/]+)\s+v[0-9]", text, re.MULTILINE)))
    elif kind == "Cargo.toml":
        try:
            data = tomllib.loads(text)
            if isinstance(data, dict):
                pkg = data.get("package")
                if isinstance(pkg, dict) and pkg.get("name"):
                    summary.metadata["name"] = str(pkg["name"])
                deps_tbl = data.get("dependencies")
                dev_tbl = data.get("dev-dependencies")
                summary.dependencies = sorted(deps_tbl.keys()) if isinstance(deps_tbl, dict) else []
                summary.dev_dependencies = sorted(dev_tbl.keys()) if isinstance(dev_tbl, dict) else []
        except tomllib.TOMLDecodeError:
            pass
    elif kind == "Dockerfile":
        bases = re.findall(r"^FROM\s+(\S+)", text, re.MULTILINE | re.IGNORECASE)
        if bases:
            summary.metadata["base_images"] = ", ".join(bases)
    elif kind == "README.md":
        first_line = next((ln.strip().lstrip("# ") for ln in text.splitlines() if ln.strip()), "")
        if first_line:
            summary.metadata["title"] = first_line[:160]
    elif kind == ".env.example":
        keys = [
            ln.split("=", 1)[0].strip()
            for ln in text.splitlines()
            if ln.strip() and not ln.strip().startswith("#") and "=" in ln
        ]
        summary.metadata["env_keys"] = ", ".join(keys[:30])

    return summary


class RepositoryUnderstandingAgent:
    """Coordinates Stages 1-4: classify files, parse syntax, extract symbols, map dependencies."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def analyze(self, repo_root: Path, repository_name: str) -> RepositoryContextMap:
        root = repo_root.resolve()
        gitignore_patterns = parse_gitignore_patterns(root)

        parsed_files: list[ParsedFileInfo] = []
        manifests: list[ManifestSummary] = []
        routes: list[RouteEndpoint] = []
        db_models: list[str] = []
        skipped_secret_files: list[str] = []
        excluded_non_code_files: list[str] = []
        skipped_files = 0
        lang_counts: Counter[str] = Counter()
        entry_points: list[str] = []
        test_dirs: set[str] = set()

        for dirpath, dirnames, filenames in os.walk(root):
            # Prune ignored directories in place so os.walk never descends into node_modules/.git/etc.
            dirnames[:] = sorted(d for d in dirnames if not should_ignore_dir(d))

            for filename in sorted(filenames):
                full_path = Path(dirpath) / filename
                rel_posix = full_path.relative_to(root).as_posix()

                # Block symlinks and escaping targets before checking secret names or reading content.
                if full_path.is_symlink():
                    skipped_files += 1
                    continue
                try:
                    resolved = full_path.resolve()
                    if not resolved.is_relative_to(root):
                        skipped_files += 1
                        continue
                except OSError:
                    skipped_files += 1
                    continue

                if is_secret_file(full_path) or is_secret_file(resolved):
                    skipped_secret_files.append(rel_posix)
                    continue

                if gitignore_patterns and matches_gitignore(rel_posix, gitignore_patterns):
                    skipped_files += 1
                    continue

                if full_path.suffix.lower() in IGNORED_EXTENSIONS:
                    skipped_files += 1
                    continue

                try:
                    size_bytes = full_path.stat().st_size
                except OSError:
                    skipped_files += 1
                    continue

                if size_bytes > self.settings.max_single_file_bytes:
                    skipped_files += 1
                    continue

                role, language = classify_file(rel_posix)
                name_lower = filename.lower()

                if name_lower in MANIFEST_FILENAMES:
                    manifests.append(_parse_manifest(full_path, rel_posix, MANIFEST_FILENAMES[name_lower]))

                if name_lower in ENTRY_POINT_CANDIDATES:
                    entry_points.append(rel_posix)

                parent_parts = rel_posix.split("/")[:-1]
                for idx, part in enumerate(parent_parts):
                    if part.lower() in TEST_DIR_NAMES:
                        test_dirs.add("/".join(parent_parts[: idx + 1]))

                try:
                    source = _read_source_text(full_path)
                except OSError:
                    skipped_files += 1
                    continue

                line_count = source.count("\n") + (1 if source and not source.endswith("\n") else 0)
                eligibility = evaluate_file_eligibility(rel_posix, role, language, source)
                if role in {"source", "test"} and not eligibility.eligible_for_analysis:
                    excluded_non_code_files.append(rel_posix)
                effective_role = eligibility.role
                effective_language = eligibility.language

                file_info = ParsedFileInfo(
                    path=rel_posix,
                    role=effective_role,
                    language=effective_language,
                    size_bytes=size_bytes,
                    line_count=line_count,
                    eligible_for_analysis=eligibility.eligible_for_analysis,
                    classification_reason=eligibility.reason,
                )

                if eligibility.eligible_for_analysis and effective_role in {"source", "test"}:
                    if effective_language not in {"unknown"}:
                        lang_counts[effective_language] += 1

                    if effective_language == "python":
                        py_res = analyze_python_source(source, rel_posix)
                        file_info.parser_used = "python_ast"
                        file_info.imports = py_res.imports
                        file_info.functions = py_res.functions
                        file_info.classes = py_res.classes
                        file_info.variables = py_res.variables
                        file_info.exports = py_res.exports
                        file_info.calls = py_res.calls
                        file_info.syntax_errors = py_res.syntax_errors
                        routes.extend(py_res.routes)
                        db_models.extend(py_res.db_models)
                    elif effective_language in {"javascript", "typescript", "tsx"}:
                        ts_res = analyze_js_ts_source(source, rel_posix, effective_language)
                        file_info.parser_used = ts_res.parser_used
                        file_info.imports = ts_res.imports
                        file_info.functions = ts_res.functions
                        file_info.classes = ts_res.classes
                        file_info.variables = ts_res.variables
                        file_info.exports = ts_res.exports
                        file_info.calls = ts_res.calls
                        file_info.syntax_errors = ts_res.syntax_errors
                        routes.extend(ts_res.routes)

                parsed_files.append(file_info)

        dep_graph = build_dependency_graph(parsed_files)
        frameworks = _detect_frameworks(manifests, dep_graph.external_dependencies)
        primary_language = lang_counts.most_common(1)[0][0] if lang_counts else None

        return RepositoryContextMap(
            context_version=CONTEXT_MAP_VERSION,
            repository_name=repository_name,
            root_path=str(root),
            total_files=len(parsed_files),
            skipped_files=skipped_files,
            skipped_secret_files=sorted(skipped_secret_files),
            excluded_non_code_files=sorted(excluded_non_code_files),
            primary_language=primary_language,
            languages=dict(lang_counts.most_common()),
            frameworks=frameworks,
            entry_points=sorted(entry_points),
            test_directories=sorted(test_dirs),
            routes=routes,
            db_models=sorted(set(db_models)),
            manifests=manifests,
            files=parsed_files,
            dependency_graph=dep_graph,
        )


def _detect_frameworks(
    manifests: list[ManifestSummary],
    external_deps: dict[str, list[str]],
) -> list[str]:
    tokens: set[str] = set()
    for m in manifests:
        for dep in m.dependencies + m.dev_dependencies:
            tokens.add(dep.lower())
    for deps in external_deps.values():
        for dep in deps:
            tokens.add(dep.lower())

    detected: set[str] = set()
    for sig, label in FRAMEWORK_SIGNATURES.items():
        if sig in tokens:
            detected.add(label)
    return sorted(detected)
