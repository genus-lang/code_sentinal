"""Security rules for file classification, secret avoidance, and safe repository intake."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".pyright",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "out",
        "target",
        "coverage",
        ".tox",
        ".idea",
        ".vscode",
    }
)

IGNORED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pyc",
        ".pyo",
        ".pyd",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".obj",
        ".o",
        ".a",
        ".class",
        ".jar",
        ".war",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".7z",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".svg",
        ".pdf",
        ".mp3",
        ".mp4",
        ".wav",
        ".mov",
        ".avi",
        ".mkv",
        ".webm",
        ".avif",
        ".bmp",
        ".tiff",
        ".heic",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".map",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".lockb",
    }
)

# Files treated as potentially containing secrets; skipped from content parsing.
SECRET_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "id_rsa",
    "id_rsa.*",
    "id_ed25519",
    "id_ed25519.*",
    "credentials.json",
    "service-account*.json",
    ".npmrc",
    ".pypirc",
    "secrets.yaml",
    "secrets.yml",
)

# Explicitly safe template filenames even when matching .env.*
SAFE_TEMPLATE_FILES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
    }
)

SAFE_REPO_NAME_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con", "prn", "aux", "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def is_secret_file(path: Path) -> bool:
    """Return True if a file likely stores secrets and should not be ingested."""
    name = path.name.lower()
    if name in SAFE_TEMPLATE_FILES:
        return False
    return any(fnmatch.fnmatch(name, pattern) for pattern in SECRET_FILE_PATTERNS)


def should_ignore_dir(dir_name: str) -> bool:
    return dir_name in IGNORED_DIRS


def sanitize_name(name: str, fallback: str = "repository") -> str:
    cleaned = SAFE_REPO_NAME_RE.sub("-", name.strip()).strip("-._")
    stem = cleaned.split(".", 1)[0].lower()
    if stem in _WIN_RESERVED_NAMES:
        cleaned = f"file-{cleaned}"
    return cleaned[:80] or fallback


def is_safe_relative_path(raw_path: str) -> bool:
    """Reject absolute paths, drive letters, null bytes, and parent directory traversals."""
    if not raw_path or "\x00" in raw_path:
        return False
    normalized = raw_path.replace("\\", "/")
    if normalized.startswith(("/", "~")):
        return False
    if re.match(r"^[a-zA-Z]:", normalized):
        return False
    parts = normalized.split("/")
    return ".." not in parts


def parse_gitignore_patterns(repo_root: Path) -> list[str]:
    """Load simple glob patterns from a root .gitignore file."""
    gitignore = repo_root / ".gitignore"
    if not gitignore.is_file() or gitignore.is_symlink():
        return []
    try:
        if not gitignore.resolve().is_relative_to(repo_root.resolve()):
            return []
    except OSError:
        return []
    patterns: list[str] = []
    try:
        for line in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "!")):
                continue
            patterns.append(stripped)
    except OSError:
        return []
    return patterns


def matches_gitignore(rel_posix_path: str, patterns: list[str]) -> bool:
    """Lightweight gitignore matcher supporting dir/, *.ext, and relative globs."""
    parts = rel_posix_path.split("/")
    name = parts[-1]
    for pattern in patterns:
        clean = pattern.lstrip("/")
        if clean.endswith("/"):
            dir_pat = clean.rstrip("/")
            if any(fnmatch.fnmatch(part, dir_pat) for part in parts[:-1]):
                return True
        elif "/" in clean:
            if fnmatch.fnmatch(rel_posix_path, clean):
                return True
        else:
            if fnmatch.fnmatch(name, clean) or any(
                fnmatch.fnmatch(part, clean) for part in parts[:-1]
            ):
                return True
    return False
