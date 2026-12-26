"""Phase 7 test suite: hardened Docker sandbox command/security profile, ValidationAgent & API."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agents.validation_agent import ValidationAgent  # noqa: E402
from app.core import config as config_mod  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.entities import Finding, Patch  # noqa: E402
from app.sandbox.docker_runner import DockerProbe, DockerSandboxRunner  # noqa: E402
from app.schemas.finding import ValidationStatus  # noqa: E402

MATH_PY = """def divide(a, b):
    return a / b
"""

MATH_PATCHED_PY = """def divide(a, b):
    if b == 0:
        raise ValueError("Denominator cannot be zero")
    return a / b
"""

MATH_BROKEN_LOGIC_PY = """def divide(a, b):
    return a * b
"""

MATH_TEST_PY = """from calc import divide

def test_divide_normal():
    assert divide(10, 2) == 5
    assert divide(10, 5) == 2
"""


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_docker_sandbox_command_enforces_hardened_flags(tmp_path: Path):
    runner = DockerSandboxRunner(
        Settings(
            sandbox_image="codesentinel-sandbox:latest",
            sandbox_memory_limit="256m",
            sandbox_cpu_limit="0.5",
            sandbox_pids_limit=64,
            sandbox_tmpfs_size="32m",
        )
    )
    cmd = runner.build_docker_command(tmp_path, ["pytest", "-q"], "cs-test-container")
    joined = " ".join(cmd)

    assert "--rm" in cmd
    assert "--user" in cmd and "10001:10001" in cmd
    assert "--read-only" in cmd
    assert "--network" in cmd and "none" in cmd
    assert "--cap-drop" in cmd and "ALL" in cmd
    assert "--security-opt" in cmd and "no-new-privileges:true" in cmd
    assert "--pids-limit" in cmd and "64" in cmd
    assert "--memory" in cmd and "256m" in cmd
    assert "--memory-swap" in cmd and "256m" in cmd
    assert "--cpus" in cmd and "0.5" in cmd
    assert ":ro" in joined
    assert "noexec,nosuid,size=32m" in joined


def test_sandbox_never_runs_host_tests_without_explicit_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "calc.py").write_text(MATH_PY, encoding="utf-8")
    (tmp_path / "test_calc.py").write_text(MATH_TEST_PY, encoding="utf-8")

    # Default setting MUST be False so untrusted code never runs on host.
    default_settings = Settings(sandbox_allow_local_fallback=False)
    runner = DockerSandboxRunner(default_settings)
    monkeypatch.setattr(
        runner,
        "probe_docker",
        lambda: DockerProbe(cli_installed=True, daemon_running=False, image_available=False, image="cs"),
    )

    finding = Finding(
        id="f1",
        analysis_id="a1",
        file_path="calc.py",
        line_start=2,
        line_end=2,
        category="BUG",
        severity="MEDIUM",
        confidence=0.8,
        title="Potential division by zero on parameter 'b'",
        description="Unguarded division",
    )
    patch = Patch(
        id="p1",
        finding_id="f1",
        original_code=MATH_PY,
        modified_code=MATH_PATCHED_PY,
        diff="---",
    )

    agent = ValidationAgent(settings=default_settings, sandbox_runner=runner)
    outcome = agent.validate(tmp_path, patch, finding)
    assert outcome.sandbox_mode == "static_only"
    assert outcome.validation_status == ValidationStatus.PARTIAL
    assert outcome.accepted_candidate is False
    assert any(t.execution_status == "SKIPPED" for t in outcome.recorded_tests)


def test_validation_agent_accepts_good_fix_and_rejects_regression(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "calc.py").write_text(MATH_PY, encoding="utf-8")
    (tmp_path / "test_calc.py").write_text(MATH_TEST_PY, encoding="utf-8")

    dev_settings = Settings(sandbox_allow_local_fallback=True)
    runner = DockerSandboxRunner(dev_settings)
    monkeypatch.setattr(
        runner,
        "probe_docker",
        lambda: DockerProbe(cli_installed=True, daemon_running=False, image_available=False, image="cs"),
    )
    agent = ValidationAgent(settings=dev_settings, sandbox_runner=runner)

    finding = Finding(
        id="f1",
        analysis_id="a1",
        file_path="calc.py",
        line_start=2,
        line_end=2,
        category="BUG",
        severity="MEDIUM",
        confidence=0.8,
        title="Potential division by zero on parameter 'b'",
        description="Unguarded division",
    )

    # 1. Good patch: passes pytest, passes Ruff/Bandit, improves divide(10, 0) from ZeroDivisionError -> ValueError!
    good_patch = Patch(
        id="p-good",
        finding_id="f1",
        original_code=MATH_PY,
        modified_code=MATH_PATCHED_PY,
        diff="---",
    )
    good = agent.validate(tmp_path, good_patch, finding)
    assert good.sandbox_mode == "local_trusted_dev"
    assert good.validation_status == ValidationStatus.PASSED
    assert good.accepted_candidate is True
    assert good.tests_passed is True
    assert good.regressions_detected == 0
    assert good.improvements_detected >= 1
    zero_cmp = next(c for c in good.comparisons if c.check_name == "edge_divide(10,0)")
    assert zero_cmp.original_status == "FAIL"
    assert zero_cmp.modified_status == "PASS"
    assert zero_cmp.improved is True

    # 2. Regressive patch: breaks existing unit test -> MUST be rejected!
    bad_patch = Patch(
        id="p-bad",
        finding_id="f1",
        original_code=MATH_PY,
        modified_code=MATH_BROKEN_LOGIC_PY,
        diff="---",
    )
    bad = agent.validate(tmp_path, bad_patch, finding)
    assert bad.validation_status == ValidationStatus.FAILED
    assert bad.accepted_candidate is False
    assert bad.tests_passed is False
    assert bad.regressions_detected >= 1

    # 3. Syntactically broken patch fails immediately.
    syntax_patch = Patch(
        id="p-syntax",
        finding_id="f1",
        original_code=MATH_PY,
        modified_code="def divide(a, b)\n",
        diff="---",
    )
    syn = agent.validate(tmp_path, syntax_patch, finding)
    assert syn.syntax_check_passed is False
    assert syn.validation_status == ValidationStatus.FAILED
    assert syn.accepted_candidate is False

    # Original file must still be untouched!
    assert (tmp_path / "calc.py").read_text(encoding="utf-8") == MATH_PY


def test_api_phase7_validate_and_sandbox_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("SANDBOX_ALLOW_LOCAL_FALLBACK", "true")
    config_mod.get_settings.cache_clear()

    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'test.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    monkeypatch.setattr(session_mod, "engine", test_engine)
    monkeypatch.setattr(
        session_mod,
        "SessionLocal",
        sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False),
    )
    session_mod.init_db()

    app = create_app()
    client = TestClient(app)

    sb = client.get("/api/sandbox/status")
    assert sb.status_code == 200
    assert sb.json()["security_profile"]["network"] == "none"
    assert sb.json()["security_profile"]["cap_drop"] == "ALL"

    zip_bytes = _make_zip_bytes(
        {
            "proj/calc.py": MATH_PY,
            "proj/test_calc.py": MATH_TEST_PY,
        }
    )
    upload = client.post(
        "/api/repositories/upload",
        files={"file": ("proj.zip", zip_bytes, "application/zip")},
    )
    repo_id = upload.json()["id"]

    analysis_id = client.post("/api/analysis/start", json={"repository_id": repo_id}).json()["id"]
    findings = client.get(f"/api/analysis/{analysis_id}/findings").json()
    div_finding = next(f for f in findings if "division by zero" in f["title"].lower())

    patch = client.post(f"/api/findings/{div_finding['id']}/fix", json={"use_llm": False}).json()
    patch_id = patch["id"]

    val_resp = client.post(f"/api/patches/{patch_id}/validate")
    assert val_resp.status_code == 200, val_resp.text
    report = val_resp.json()
    assert report["accepted_candidate"] is True
    assert report["validation_status"] == "PASSED"
    assert report["regressions_detected"] == 0
    assert "does not mathematically prove" in report["uncertainty_note"]

    # Confirm test_results persisted and patch validation_status updated.
    persisted_tests = client.get(f"/api/patches/{patch_id}/validation").json()
    assert len(persisted_tests) >= 3
    assert client.get(f"/api/patches/{patch_id}").json()["validation_status"] == "PASSED"

    # Confirm original file on disk is still unpatched.
    stored_calc = Path(list((tmp_path / "repos").glob("**/calc.py"))[0])
    assert stored_calc.read_text(encoding="utf-8") == MATH_PY

    # 404 check.
    assert client.post("/api/patches/missing/validate").status_code == 404

    config_mod.get_settings.cache_clear()
