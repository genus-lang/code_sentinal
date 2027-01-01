"""Hardened Docker sandbox runner for executing untrusted repository tests safely (Section 15).

Security settings enforced for every container:
- Non-root user (`10001:10001`)
- No privileged mode
- `--cap-drop ALL`
- `--security-opt no-new-privileges:true`
- `--network none`
- `--read-only` root filesystem with bounded `--tmpfs /tmp:rw,noexec,nosuid,size=...`
- `--pids-limit`, `--memory`, `--memory-swap`, `--cpus` resource caps
- `--rm` automatic container destruction
- Mounts workspace read-only (`:ro`)
- Enforces strict execution timeout and kills hung containers

NEVER falls back to host execution unless `SANDBOX_ALLOW_LOCAL_FALLBACK=true` is explicitly opted in.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings, get_settings


@dataclass(frozen=True)
class SandboxExecutionResult:
    sandbox_mode: str  # docker | local_trusted_dev | unavailable
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    error: str | None = None


@dataclass(frozen=True)
class DockerProbe:
    cli_installed: bool
    daemon_running: bool
    image_available: bool
    image: str


class DockerSandboxRunner:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def probe_docker(self) -> DockerProbe:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            return DockerProbe(
                cli_installed=False,
                daemon_running=False,
                image_available=False,
                image=self.settings.sandbox_image,
            )

        try:
            info = subprocess.run(
                [docker_bin, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            daemon_ok = info.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            daemon_ok = False

        image_ok = False
        if daemon_ok:
            try:
                img = subprocess.run(
                    [docker_bin, "image", "inspect", self.settings.sandbox_image],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                image_ok = img.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                image_ok = False

        return DockerProbe(
            cli_installed=True,
            daemon_running=daemon_ok,
            image_available=image_ok,
            image=self.settings.sandbox_image,
        )

    def security_profile(self) -> dict[str, str | bool | int]:
        return {
            "non_root_user": "10001:10001",
            "read_only_root_fs": True,
            "workspace_mount_mode": "ro",
            "network": "none",
            "cap_drop": "ALL",
            "no_new_privileges": True,
            "auto_remove": True,
            "pids_limit": self.settings.sandbox_pids_limit,
            "memory_limit": self.settings.sandbox_memory_limit,
            "cpu_limit": self.settings.sandbox_cpu_limit,
            "tmpfs_size": self.settings.sandbox_tmpfs_size,
            "timeout_seconds": self.settings.sandbox_timeout_seconds,
        }

    def build_docker_command(
        self,
        workspace_dir: Path,
        command: list[str],
        container_name: str,
    ) -> list[str]:
        """Construct the hardened `docker run` command without invoking a shell."""
        mount_src = str(workspace_dir.resolve())
        mem = self.settings.sandbox_memory_limit
        return [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--user",
            "10001:10001",
            "--read-only",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,size={self.settings.sandbox_tmpfs_size}",  # noqa: S108
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.settings.sandbox_pids_limit),
            "--memory",
            mem,
            "--memory-swap",
            mem,
            "--cpus",
            str(self.settings.sandbox_cpu_limit),
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "PYTHONUNBUFFERED=1",
            "-e",
            "HOME=/tmp",
            "-v",
            f"{mount_src}:/workspace:ro",
            "-w",
            "/workspace",
            self.settings.sandbox_image,
            *command,
        ]

    def run_in_sandbox(
        self,
        workspace_dir: Path,
        command: list[str],
        timeout_seconds: int | None = None,
        probe_override: DockerProbe | None = None,
    ) -> SandboxExecutionResult:
        """Execute a validation command inside the hardened Docker sandbox.

        If Docker daemon or sandbox image is unavailable:
        - Returns `sandbox_mode="unavailable"` by default (never runs untrusted code on host).
        - Runs in an isolated subprocess only when `SANDBOX_ALLOW_LOCAL_FALLBACK=true`.
        """
        timeout = timeout_seconds or self.settings.sandbox_timeout_seconds
        probe = probe_override if probe_override is not None else self.probe_docker()

        if probe.daemon_running and probe.image_available:
            return self._run_docker(workspace_dir, command, timeout)

        if self.settings.sandbox_allow_local_fallback:
            return self._run_local_trusted_fallback(workspace_dir, command, timeout)

        reason = (
            "Docker daemon is not running."
            if not probe.daemon_running
            else f"Sandbox image '{probe.image}' is not built locally."
        )
        return SandboxExecutionResult(
            sandbox_mode="unavailable",
            exit_code=-1,
            stdout="",
            stderr="",
            duration_seconds=0.0,
            error=(
                f"{reason} Dynamic execution skipped to protect host server. "
                "Start Docker and build docker/sandbox.Dockerfile to enable isolated test execution."
            ),
        )

    def _run_docker(
        self,
        workspace_dir: Path,
        command: list[str],
        timeout: int,
    ) -> SandboxExecutionResult:
        container_name = f"codesentinel-{uuid.uuid4().hex[:12]}"
        docker_cmd = self.build_docker_command(workspace_dir, command, container_name)
        start = time.monotonic()
        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            return SandboxExecutionResult(
                sandbox_mode="docker",
                exit_code=proc.returncode,
                stdout=(proc.stdout or "")[:8000],
                stderr=(proc.stderr or "")[:4000],
                duration_seconds=round(time.monotonic() - start, 3),
            )
        except subprocess.TimeoutExpired:
            _kill_container(container_name)
            return SandboxExecutionResult(
                sandbox_mode="docker",
                exit_code=-1,
                stdout="",
                stderr="",
                duration_seconds=round(time.monotonic() - start, 3),
                timed_out=True,
                error=f"Sandbox execution timed out after {timeout}s; container terminated.",
            )
        except OSError as exc:
            return SandboxExecutionResult(
                sandbox_mode="docker",
                exit_code=-1,
                stdout="",
                stderr="",
                duration_seconds=round(time.monotonic() - start, 3),
                error=str(exc)[:300],
            )

    def _run_local_trusted_fallback(
        self,
        workspace_dir: Path,
        command: list[str],
        timeout: int,
    ) -> SandboxExecutionResult:
        """Trusted-dev-only fallback when Docker is offline (explicit opt-in required)."""
        resolved_cmd = list(command)
        if resolved_cmd and resolved_cmd[0] == "python":
            resolved_cmd[0] = sys.executable
        elif resolved_cmd and resolved_cmd[0] == "pytest":
            resolved_cmd = [sys.executable, "-m", "pytest", *resolved_cmd[1:]]

        safe_env = {
            k: os.environ[k]
            for k in ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR")
            if k in os.environ
        }
        safe_env["PYTHONDONTWRITEBYTECODE"] = "1"
        safe_env["PYTHONUNBUFFERED"] = "1"
        safe_env["PYTHONPATH"] = str(workspace_dir.resolve())

        start = time.monotonic()
        try:
            proc = subprocess.run(
                resolved_cmd,
                cwd=str(workspace_dir.resolve()),
                env=safe_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
            return SandboxExecutionResult(
                sandbox_mode="local_trusted_dev",
                exit_code=proc.returncode,
                stdout=(proc.stdout or "")[:8000],
                stderr=(proc.stderr or "")[:4000],
                duration_seconds=round(time.monotonic() - start, 3),
            )
        except subprocess.TimeoutExpired:
            return SandboxExecutionResult(
                sandbox_mode="local_trusted_dev",
                exit_code=-1,
                stdout="",
                stderr="",
                duration_seconds=round(time.monotonic() - start, 3),
                timed_out=True,
                error=f"Execution timed out after {timeout}s.",
            )
        except OSError as exc:
            return SandboxExecutionResult(
                sandbox_mode="local_trusted_dev",
                exit_code=-1,
                stdout="",
                stderr="",
                duration_seconds=round(time.monotonic() - start, 3),
                error=str(exc)[:300],
            )


def _kill_container(container_name: str) -> None:
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        subprocess.run(
            ["docker", "rm", "-f", container_name],
            capture_output=True,
            timeout=10,
            check=False,
        )


def copy_repo_safely(src_root: Path, dst_root: Path) -> None:
    """Copy a repository into a temp workspace while skipping symlinks and ignored bulky dirs.

    Also sets readable modes (0o755 dirs, 0o644 files) so Docker's non-root UID 10001 can read mounts.
    """
    from app.core.security import should_ignore_dir

    resolved_src = src_root.resolve()
    dst_root.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        dst_root.chmod(0o755)
    for cur, dirs, files in os.walk(resolved_src, followlinks=False):
        cur_path = Path(cur)
        dirs[:] = [d for d in dirs if not should_ignore_dir(d) and not (cur_path / d).is_symlink()]
        rel_dir = cur_path.relative_to(resolved_src)
        target_dir = dst_root / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            target_dir.chmod(0o755)
        for fname in files:
            src_file = cur_path / fname
            if src_file.is_symlink():
                continue
            try:
                if not src_file.resolve().is_relative_to(resolved_src):
                    continue
                dst_file = target_dir / fname
                shutil.copyfile(src_file, dst_file)
                with contextlib.suppress(OSError):
                    dst_file.chmod(0o644)
            except OSError:
                continue
