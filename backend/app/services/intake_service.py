"""Safe, universal repository intake service for ZIP archives, single files, and Git URLs.

Supports:
- GitHub, GitLab, Bitbucket, Codeberg, SourceHut, Azure DevOps, Gitea, and any public HTTPS Git host
- `owner/repo` shorthand (resolves to GitHub HTTPS)
- `git@host:owner/repo.git` SSH-style URLs (normalized to HTTPS)
- `/tree/<branch>` and `/blob/<branch>/...` URLs (auto-extracts branch!)
- Auto-detection of the remote default branch (`main`, `master`, `dev`, `develop`, etc.)
- Blob-less partial clone + sparse checkout for fast intake of huge repos (200 MB+ in seconds)
- Automatic fallback to standard shallow clone if a Git host doesn't support `--filter=blob:none`
- Private GitHub repos when `GITHUB_TOKEN` is configured (passed via Authorization header, never in URL)
- Windows long-path support (`core.longpaths=true`) and symlink disabling (`core.symlinks=false`)

Security guarantees:
- Never executes uploaded or cloned code.
- Blocks Zip Slip (path traversal), symlinks, absolute paths, and decompression bombs.
- Blocks `file://`, `http://`, embedded credentials, and SSRF targets (localhost / private / link-local IPs).
- Always stores an isolated working copy under STORAGE_DIR and strips `.git` metadata.
"""

from __future__ import annotations

import base64
import io
import ipaddress
import os
import re
import shutil
import socket
import stat
import subprocess
import uuid
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from app.core.config import Settings, get_settings
from app.core.security import (
    IGNORED_DIRS,
    IGNORED_EXTENSIONS,
    is_safe_relative_path,
    is_secret_file,
    sanitize_name,
    should_ignore_dir,
)

_PRIORITY_SOURCE_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".c",
        ".h",
        ".cpp",
        ".cc",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".swift",
        ".scala",
        ".sql",
        ".sh",
    }
)
_PRIORITY_MANIFESTS: frozenset[str] = frozenset(
    {
        "package.json",
        "requirements.txt",
        "pyproject.toml",
        "cargo.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "gemfile",
        "composer.json",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "readme.md",
        ".env.example",
        ".gitignore",
        "tsconfig.json",
    }
)
_SSH_SCP_RE = re.compile(r"^git@([A-Za-z0-9._\-]+):([A-Za-z0-9._\-/]+?)(?:\.git)?/?$")
_SHORTHAND_RE = re.compile(r"^([A-Za-z0-9._\-]+)/([A-Za-z0-9._\-]+?)(?:\.git)?/?$")
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata"}
)


class IntakeError(ValueError):
    """Raised when an upload or repository URL fails validation or safety checks."""


@dataclass(frozen=True)
class IntakeResult:
    repository_id: str
    repository_name: str
    source_type: str  # zip | file | github
    local_path: Path
    repository_url: str | None = None
    default_branch: str = "main"


class RepositoryIntakeService:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.settings.storage_dir.mkdir(parents=True, exist_ok=True)

    def _allocate_workspace(self, repo_id: str) -> Path:
        workspace = (self.settings.storage_dir / repo_id).resolve()
        workspace.mkdir(parents=True, exist_ok=False)
        return workspace

    def ingest_zip(self, zip_bytes: bytes, filename: str) -> IntakeResult:
        if not zip_bytes:
            raise IntakeError("Uploaded ZIP file is empty.")
        if len(zip_bytes) > self.settings.max_upload_bytes:
            raise IntakeError(
                f"ZIP archive exceeds maximum size of {self.settings.max_upload_size_mb} MB."
            )

        try:
            zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
        except zipfile.BadZipFile as exc:
            raise IntakeError("Uploaded file is not a valid ZIP archive.") from exc

        repo_id = str(uuid.uuid4())
        repo_name = sanitize_name(Path(filename).stem, fallback="uploaded-repo")
        workspace = self._allocate_workspace(repo_id)

        try:
            with zf:
                extracted_bytes = 0
                total_actual_bytes = 0
                extracted_count = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    unix_mode = info.external_attr >> 16
                    if stat.S_ISLNK(unix_mode):
                        raise IntakeError(f"ZIP archive contains forbidden symlink: {info.filename}")

                    if not is_safe_relative_path(info.filename):
                        raise IntakeError(f"Unsafe path detected in ZIP archive: {info.filename}")

                    rel_posix = info.filename.replace("\\", "/")
                    parts = [p for p in rel_posix.split("/") if p]
                    if any(should_ignore_dir(p) for p in parts[:-1]):
                        continue

                    if is_secret_file(Path(parts[-1])):
                        continue

                    extracted_count += 1
                    if extracted_count > self.settings.max_file_count:
                        raise IntakeError(
                            f"ZIP archive exceeds maximum file count ({self.settings.max_file_count})."
                        )

                    extracted_bytes += info.file_size
                    if extracted_bytes > self.settings.max_extracted_bytes:
                        raise IntakeError(
                            f"Extracted ZIP size exceeds limit ({self.settings.max_extracted_size_mb} MB)."
                        )

                    target = (workspace / Path(*parts)).resolve()
                    if not target.is_relative_to(workspace):
                        raise IntakeError(f"Path traversal blocked for entry: {info.filename}")

                    target.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        with zf.open(info, "r") as src, target.open("wb") as dst:
                            while chunk := src.read(65536):
                                total_actual_bytes += len(chunk)
                                if total_actual_bytes > self.settings.max_extracted_bytes:
                                    raise IntakeError("Decompressed archive exceeded total size limit.")
                                dst.write(chunk)
                    except (RuntimeError, NotImplementedError, zlib.error, zipfile.LargeZipFile) as exc:
                        raise IntakeError(f"Could not extract ZIP entry '{info.filename}': {exc}") from exc

            root_path = _unwrap_single_root_dir(workspace)
            return IntakeResult(
                repository_id=repo_id,
                repository_name=repo_name,
                source_type="zip",
                local_path=root_path,
            )
        except Exception:
            _force_rmtree(workspace)
            raise

    def ingest_single_file(self, content: bytes, filename: str) -> IntakeResult:
        if not content:
            raise IntakeError("Uploaded source file is empty.")
        if len(content) > self.settings.max_single_file_bytes:
            raise IntakeError("Uploaded source file exceeds the maximum single-file size limit.")

        raw_leaf = Path(filename.replace("\\", "/")).name
        if is_secret_file(Path(raw_leaf)):
            raise IntakeError("Secret/credential files cannot be uploaded for analysis.")
        safe_filename = sanitize_name(raw_leaf, fallback="source.txt")
        if is_secret_file(Path(safe_filename)):
            raise IntakeError("Secret/credential files cannot be uploaded for analysis.")

        repo_id = str(uuid.uuid4())
        workspace = self._allocate_workspace(repo_id)
        try:
            target = (workspace / safe_filename).resolve()
            if not target.is_relative_to(workspace):
                raise IntakeError("Invalid filename.")
            target.write_bytes(content)
            return IntakeResult(
                repository_id=repo_id,
                repository_name=Path(safe_filename).stem or safe_filename,
                source_type="file",
                local_path=workspace,
            )
        except Exception:
            _force_rmtree(workspace)
            raise

    def normalize_and_validate_git_url(self, raw_url: str) -> tuple[str, str, str | None]:
        """Normalize URL forms and return (clean_https_url, derived_name, optional_branch_hint)."""
        text = raw_url.strip()
        if not text:
            raise IntakeError("Repository URL cannot be empty.")

        # Support `owner/repo` shorthand -> GitHub HTTPS.
        shorthand = _SHORTHAND_RE.match(text)
        if shorthand and "://" not in text and not text.startswith("git@"):
            owner, repo = shorthand.group(1), shorthand.group(2)
            return f"https://github.com/{owner}/{repo}", sanitize_name(repo), None

        # Support `git@host:owner/repo.git` -> HTTPS.
        ssh_match = _SSH_SCP_RE.match(text)
        if ssh_match:
            host, path_part = ssh_match.group(1), ssh_match.group(2)
            text = f"https://{host}/{path_part}"

        parsed = urlparse(text)
        if parsed.scheme != "https":
            raise IntakeError("Only HTTPS repository URLs are permitted.")
        if parsed.username or parsed.password:
            raise IntakeError("Embedded credentials in repository URLs are not allowed.")
        if parsed.port not in {None, 443}:
            raise IntakeError("Only standard HTTPS port 443 is permitted for Git URLs.")

        host = (parsed.hostname or "").lower()
        if not host:
            raise IntakeError("Repository URL is missing a hostname.")

        _reject_ssrf_host(host)

        if not self.settings.allow_any_public_git_host and host not in self.settings.allowed_git_hosts:
            allowed = ", ".join(self.settings.allowed_git_hosts)
            raise IntakeError(f"Host '{host}' is not allowed. Permitted hosts: {allowed}.")

        path_parts = [p for p in parsed.path.split("/") if p]
        if len(path_parts) < 2:
            raise IntakeError("Repository URL must include owner/namespace and repository name.")

        branch_hint: str | None = None
        # Handle GitHub/GitLab/Gitea web URLs like `/owner/repo/tree/branch` or `/-/tree/branch`.
        if host == "github.com":
            owner, repo_part = path_parts[0], path_parts[1].removesuffix(".git")
            if len(path_parts) >= 4 and path_parts[2] in {"tree", "blob"}:
                branch_hint = path_parts[3]
            clean_url = f"https://github.com/{owner}/{repo_part}"
            derived = sanitize_name(repo_part, fallback="repository")
        elif "/-/tree/" in parsed.path or "/-/blob/" in parsed.path:
            marker = "/-/tree/" if "/-/tree/" in parsed.path else "/-/blob/"
            base_path, rest = parsed.path.split(marker, 1)
            branch_hint = rest.split("/", 1)[0] or None
            repo_part = base_path.rstrip("/").split("/")[-1].removesuffix(".git")
            clean_url = f"https://{host}{base_path.rstrip('/')}"
            derived = sanitize_name(repo_part, fallback="repository")
        else:
            # Supports nested GitLab groups, Azure DevOps (`/_git/repo`), Gitea, Codeberg, etc.
            clean_path = "/" + "/".join(path_parts)
            if clean_path.endswith("/"):
                clean_path = clean_path[:-1]
            repo_part = path_parts[-1].removesuffix(".git")
            clean_url = f"https://{host}{clean_path}"
            derived = sanitize_name(repo_part, fallback="repository")

        return clean_url, derived, branch_hint

    def validate_git_url(self, url: str) -> tuple[str, str]:
        """Backwards-compatible validator returning (clean_url, derived_repo_name)."""
        clean_url, derived, _branch = self.normalize_and_validate_git_url(url)
        return clean_url, derived

    def _base_git_args(self) -> list[str]:
        return [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "http.followRedirects=false",
            "-c",
            "core.symlinks=false",
            "-c",
            "core.longpaths=true",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.autocrlf=false",
        ]

    def _git_env_for_url(self, clean_url: str, token_override: str | None = None) -> dict[str, str]:
        env = _safe_git_env()
        host = (urlparse(clean_url).hostname or "").lower()
        token = (token_override if token_override is not None else self.settings.github_token).strip()
        if host == "github.com" and token:
            b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
            # Pass auth header via env instead of argv so tokens are not exposed in process listings.
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
            env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: Basic {b64}"
        return env

    def _detect_default_branch(self, clean_url: str, token_override: str | None = None) -> str | None:
        cmd = [*self._base_git_args(), "ls-remote", "--symref", clean_url, "HEAD"]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
                env=self._git_env_for_url(clean_url, token_override),
            )
            if proc.returncode != 0:
                return None
            match = re.search(r"ref:\s+refs/heads/(\S+)\s+HEAD", proc.stdout or "")
            return match.group(1) if match else None
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _checkout_code_only(
        self,
        clean_url: str,
        repo_dir: Path,
        git_env: dict[str, str],
        timeout: int,
        token_override: str | None = None,
    ) -> bool:
        """Select code/config/manifest files via sparse-checkout (NEVER pass --long on blob-less clones!)."""
        ls_proc = subprocess.run(
            [*self._base_git_args(), "-C", str(repo_dir), "ls-tree", "-r", "--name-only", "--full-tree", "-z", "HEAD"],
            capture_output=True,
            timeout=timeout,
            check=False,
            env=git_env,
        )
        if ls_proc.returncode != 0:
            return False

        priority_paths: list[str] = []
        secondary_paths: list[str] = []
        fallback_paths: list[str] = []

        for raw in ls_proc.stdout.split(b"\x00"):
            if not raw:
                continue
            rel_posix = raw.decode("utf-8", errors="ignore").replace("\\", "/")
            if not is_safe_relative_path(rel_posix):
                continue
            parts = [p for p in rel_posix.split("/") if p]
            if not parts or any(should_ignore_dir(p) for p in parts[:-1]):
                continue
            leaf = Path(parts[-1])
            if is_secret_file(leaf):
                continue
            ext = leaf.suffix.lower()
            if ext in IGNORED_EXTENSIONS:
                continue

            if len(fallback_paths) < 200:
                fallback_paths.append(rel_posix)
            if leaf.name.lower() in _PRIORITY_MANIFESTS or ext in _PRIORITY_SOURCE_EXTS:
                priority_paths.append(rel_posix)
            else:
                secondary_paths.append(rel_posix)

        # Prioritize real source code & manifests on massive monorepos.
        selected_paths = (priority_paths + secondary_paths)[: self.settings.max_file_count]
        if not selected_paths:
            selected_paths = fallback_paths
        if not selected_paths:
            return True  # Valid repo with only ignored media/binary assets; return cleanly.

        subprocess.run(
            ["git", "-C", str(repo_dir), "config", "core.sparseCheckout", "true"],
            capture_output=True,
            timeout=15,
            check=False,
            env=git_env,
        )
        sparse_file = repo_dir / ".git" / "info" / "sparse-checkout"
        sparse_file.parent.mkdir(parents=True, exist_ok=True)
        escaped_lines = [
            "/" + re.sub(r"([\[\]*?!\\])", r"\\\1", p).replace("#", r"\#")
            for p in selected_paths
            if "\n" not in p and "\r" not in p
        ]
        sparse_file.write_text("\n".join(escaped_lines) + "\n", encoding="utf-8")

        co_proc = subprocess.run(
            [*self._base_git_args(), "-C", str(repo_dir), "checkout", "--quiet", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env=git_env,
        )
        return co_proc.returncode == 0

    def _enforce_clone_limits_and_cleanup(self, repo_dir: Path) -> None:
        """Remove symlinks/secrets/ignored dirs and enforce file-count & extracted-byte limits."""
        resolved_root = repo_dir.resolve()
        total_files = 0
        total_bytes = 0
        for cur, dirs, files in os.walk(repo_dir):
            cur_path = Path(cur)
            dirs[:] = [d for d in dirs if d != ".git" and not should_ignore_dir(d)]
            for fname in files:
                fp = cur_path / fname
                if fp.is_symlink():
                    fp.unlink(missing_ok=True)
                    continue
                if is_secret_file(fp):
                    fp.unlink(missing_ok=True)
                    continue
                try:
                    resolved = fp.resolve()
                    if not resolved.is_relative_to(resolved_root):
                        fp.unlink(missing_ok=True)
                        continue
                    size = fp.stat().st_size
                except OSError:
                    continue
                total_files += 1
                total_bytes += size
                if total_files > self.settings.max_file_count:
                    raise IntakeError(f"Cloned repository exceeds maximum file count ({self.settings.max_file_count}).")
                if total_bytes > self.settings.max_extracted_bytes:
                    raise IntakeError(
                        f"Cloned repository exceeds maximum extracted size ({self.settings.max_extracted_size_mb} MB)."
                    )

    def ingest_git_url(
        self,
        repository_url: str,
        branch: str | None = None,
        repository_name: str | None = None,
        token_override: str | None = None,
    ) -> IntakeResult:
        clean_url, derived_name, url_branch_hint = self.normalize_and_validate_git_url(repository_url)
        requested_branch = (branch or "").strip() or url_branch_hint

        if requested_branch and (not re.match(r"^[a-zA-Z0-9._/\-]{1,120}$", requested_branch) or ".." in requested_branch):
            raise IntakeError("Invalid branch name.")

        # Auto-detect remote default branch when caller doesn't specify one.
        target_branch = requested_branch or self._detect_default_branch(clean_url, token_override) or "main"

        repo_id = str(uuid.uuid4())
        workspace = self._allocate_workspace(repo_id)
        repo_dir = workspace / "repo"
        git_env = self._git_env_for_url(clean_url, token_override)
        timeout = self.settings.git_clone_timeout_seconds

        def _clone_attempt(branch_name: str, partial: bool) -> subprocess.CompletedProcess[str]:
            cmd = [*self._base_git_args(), "clone", "--depth", "1", "--single-branch"]
            if partial:
                cmd.extend(["--filter=blob:none", "--no-checkout"])
            cmd.extend(["--branch", branch_name, "--", clean_url, str(repo_dir)])
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                env=git_env,
            )

        try:
            # Tier 1: Fast blob-less partial clone (handles 200MB-2GB repos in seconds).
            used_partial = True
            proc = _clone_attempt(target_branch, partial=True)

            # Retry with detected default branch if specified branch doesn't exist upstream.
            if proc.returncode != 0 and "not found in upstream" in (proc.stderr or "").lower():
                detected = self._detect_default_branch(clean_url, token_override)
                if detected and detected != target_branch:
                    if repo_dir.exists():
                        _force_rmtree(repo_dir)
                    target_branch = detected
                    proc = _clone_attempt(target_branch, partial=True)

            # Tier 2: Fallback to standard shallow clone if host rejects `--filter=blob:none`.
            stderr_l = (proc.stderr or "").lower()
            if proc.returncode != 0 and any(
                hint in stderr_l for hint in ("filter", "partial", "does not support", "dumb http")
            ):
                if repo_dir.exists():
                    _force_rmtree(repo_dir)
                used_partial = False
                proc = _clone_attempt(target_branch, partial=False)

            if proc.returncode != 0:
                raw_err = (proc.stderr or "Git clone failed.").strip()
                if "empty repository" in raw_err.lower():
                    raise IntakeError("Repository appears to be empty (no commits yet).")
                if "authentication failed" in raw_err.lower() or "could not read username" in raw_err.lower():
                    raise IntakeError(
                        "Repository requires authentication. Set GITHUB_TOKEN in .env for private GitHub repositories."
                    )
                raise IntakeError(f"Failed to clone repository: {raw_err[:300]}")

            if used_partial:
                ok = self._checkout_code_only(clean_url, repo_dir, git_env, timeout, token_override)
                if not ok:
                    # Final fallback: try standard shallow clone if sparse checkout failed.
                    _force_rmtree(repo_dir)
                    fb = _clone_attempt(target_branch, partial=False)
                    if fb.returncode != 0:
                        raise IntakeError(
                            f"Failed to check out source files: {(fb.stderr or '').strip()[:300]}"
                        )

            git_dir = repo_dir / ".git"
            if git_dir.exists():
                _force_rmtree(git_dir)

            self._enforce_clone_limits_and_cleanup(repo_dir)

            return IntakeResult(
                repository_id=repo_id,
                repository_name=sanitize_name(repository_name, fallback=derived_name)
                if repository_name
                else derived_name,
                source_type="github",
                local_path=repo_dir,
                repository_url=clean_url,
                default_branch=target_branch,
            )
        except subprocess.TimeoutExpired as exc:
            _force_rmtree(workspace)
            raise IntakeError(
                f"Repository clone timed out after {timeout}s. Try uploading a ZIP archive instead."
            ) from exc
        except Exception:
            _force_rmtree(workspace)
            raise


def _reject_ssrf_host(host: str) -> None:
    """Block loopback, private, link-local, multicast, and cloud-metadata IP targets."""
    if host in _BLOCKED_HOSTNAMES or host.endswith((".local", ".internal")):
        raise IntakeError(f"Host '{host}' is blocked for security reasons.")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise IntakeError(f"Private or non-routable IP host '{host}' is not allowed.")
        return

    # If DNS resolves locally, ensure it does not point to a private/loopback IP.
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            ip = ipaddress.ip_address(addr)
            if not ip.is_global:
                raise IntakeError(f"Host '{host}' resolves to a non-public IP address and is blocked.")
    except socket.gaierror:
        # Leave DNS resolution errors to git (or offline unit tests).
        pass


def _unwrap_single_root_dir(workspace: Path) -> Path:
    entries = [e for e in workspace.iterdir() if e.name not in IGNORED_DIRS]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return workspace


def _safe_git_env() -> dict[str, str]:
    allowed_keys = (
        "PATH",
        "SYSTEMROOT",
        "SystemRoot",
        "WINDIR",
        "TEMP",
        "TMP",
        "SSL_CERT_FILE",
    )
    env = {k: os.environ[k] for k in allowed_keys if k in os.environ}
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _force_rmtree(path: Path) -> None:
    def _on_error(func, p, _exc_info):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    shutil.rmtree(path, onerror=_on_error)
