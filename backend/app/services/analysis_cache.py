"""Dependency-aware SHA-256 incremental analysis cache.

Caches deterministic single-file findings keyed by:
  (ruleset_version, config_fingerprint, agent_name, file_path, file_sha256)

Where `config_fingerprint` incorporates dependency lockfile hashes so any
dependency or manifest change automatically invalidates stale cached results.
Also provides `invalidate_files()` for targeted reverse-dependency invalidation.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from app.core.config import get_settings
from app.schemas.finding import FindingSchema

CACHE_RULESET_VERSION = "2027-01-v6"
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]")
_LOCKFILE_NAMES: tuple[str, ...] = (
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
)


def compute_dependency_fingerprint(file_hashes: dict[str, str]) -> str:
    """Compute a short SHA-256 fingerprint covering all dependency/lockfile hashes."""
    relevant = sorted(
        (path, digest)
        for path, digest in file_hashes.items()
        if Path(path).name in _LOCKFILE_NAMES
    )
    if not relevant:
        return "nodeps"
    hasher = hashlib.sha256()
    for path, digest in relevant:
        hasher.update(f"{path}:{digest}\n".encode())
    return hasher.hexdigest()[:16]


class AnalysisCache:
    """Per-repository JSON file-hash cache with lockfile fingerprinting & invalidation."""

    def __init__(
        self,
        repo_id: str,
        cache_dir: Path | None = None,
        config_fingerprint: str = "default",
    ) -> None:
        safe_id = _SAFE_ID_RE.sub("_", repo_id)[:120] or "default"
        base_dir = cache_dir or (get_settings().storage_dir.parent / "cache")
        self.cache_path = base_dir / f"{safe_id}.json"
        self.config_fingerprint = config_fingerprint
        self._data: dict[str, dict] = self._load()

    def _load(self) -> dict[str, dict]:
        if not self.cache_path.is_file():
            return {}
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _make_key(self, agent_name: str, file_path: str, file_hash: str) -> str:
        return f"{CACHE_RULESET_VERSION}:{self.config_fingerprint}:{agent_name}:{file_path}:{file_hash}"

    def get_file_findings(
        self,
        agent_name: str,
        file_path: str,
        file_hash: str,
    ) -> list[FindingSchema] | None:
        entry = self._data.get(self._make_key(agent_name, file_path, file_hash))
        if not isinstance(entry, dict) or "findings" not in entry:
            return None
        try:
            return [FindingSchema.model_validate(item) for item in entry["findings"]]
        except Exception:
            return None

    def set_file_findings(
        self,
        agent_name: str,
        file_path: str,
        file_hash: str,
        findings: list[FindingSchema],
    ) -> None:
        key = self._make_key(agent_name, file_path, file_hash)
        # Drop stale versions for the same (agent_name, file_path) across any config/hash.
        marker = f":{agent_name}:{file_path}:"
        for existing_key in [k for k in self._data if marker in k and k != key]:
            del self._data[existing_key]
        self._data[key] = {"findings": [f.model_dump() for f in findings]}

    def invalidate_files(self, file_paths: set[str]) -> int:
        """Delete all cached entries belonging to the given file paths (and dependents)."""
        removed = 0
        for key in list(self._data):
            if any(f":{fp}:" in key for fp in file_paths):
                del self._data[key]
                removed += 1
        return removed

    def detect_changed_files(self, agent_name: str, file_hashes: dict[str, str]) -> set[str]:
        """Return files that are new or have a different SHA-256 than cached."""
        changed: set[str] = set()
        for file_path, digest in file_hashes.items():
            if self.get_file_findings(agent_name, file_path, digest) is None:
                changed.add(file_path)
        return changed

    def get_partitioned_context(
        self,
        agent_name: str,
        file_hashes: dict[str, str],
    ) -> tuple[list[FindingSchema], set[str], int]:
        """Return (cached_findings, unchanged_files, cache_hit_count)."""
        cached_findings: list[FindingSchema] = []
        unchanged_files: set[str] = set()
        hits = 0
        for file_path, digest in file_hashes.items():
            found = self.get_file_findings(agent_name, file_path, digest)
            if found is not None:
                cached_findings.extend(found)
                unchanged_files.add(file_path)
                hits += 1
        return cached_findings, unchanged_files, hits

    def save(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._data), encoding="utf-8")
        except OSError:
            pass
