"""Phase 8 test suite: Precision/Recall/F1 metrics, AST mutation testing, benchmark runner & API."""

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

from app.core import config as config_mod  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.evaluation.metrics import evaluate_findings  # noqa: E402
from app.evaluation.mutation_engine import MutationTestingEngine, generate_python_mutants  # noqa: E402
from app.evaluation.runner import list_benchmarks, run_benchmark  # noqa: E402
from app.main import create_app  # noqa: E402
from app.sandbox.docker_runner import DockerProbe, DockerSandboxRunner  # noqa: E402
from app.schemas.evaluation import ExpectedFindingSpec  # noqa: E402
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity  # noqa: E402


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_metrics_precision_recall_f1_exact_math():
    expected = [
        ExpectedFindingSpec(
            id="GT-1",
            file="a.py",
            line_start=5,
            line_end=5,
            category="BUG",
            expected_keywords=["division"],
        ),
        ExpectedFindingSpec(
            id="GT-2",
            file="a.py",
            line_start=1,
            line_end=1,
            category="DEAD_CODE",
            expected_keywords=["unused import"],
        ),
        ExpectedFindingSpec(
            id="GT-3",
            file="a.py",
            line_start=20,
            line_end=20,
            category="SECURITY",
            expected_keywords=["sql injection"],
        ),
    ]
    reported = [
        # TP (GT-1)
        FindingSchema(
            file="a.py",
            line_start=5,
            line_end=5,
            category=FindingCategory.BUG,
            severity=FindingSeverity.MEDIUM,
            confidence=0.9,
            title="Potential division by zero",
            description="division risk",
        ),
        # TP (GT-2)
        FindingSchema(
            file="a.py",
            line_start=1,
            line_end=1,
            category=FindingCategory.DEAD_CODE,
            severity=FindingSeverity.LOW,
            confidence=0.95,
            title="Unused import 'os'",
            description="dead import",
        ),
        # FP (wrong / unseeded)
        FindingSchema(
            file="a.py",
            line_start=99,
            line_end=99,
            category=FindingCategory.DEAD_CODE,
            severity=FindingSeverity.LOW,
            confidence=0.7,
            title="Unused import 'phantom'",
            description="false positive",
        ),
    ]

    report = evaluate_findings("unit-test", reported, expected, review_time_seconds=0.5)
    assert report.true_positives == 2
    assert report.false_positives == 1
    assert report.false_negatives == 1
    assert report.precision == round(2 / 3, 4)
    assert report.recall == round(2 / 3, 4)
    assert report.f1_score == round(2 / 3, 4)
    assert report.dead_code_precision == 0.5
    assert report.matched_ids == ["GT-1", "GT-2"]
    assert report.missed_ids == ["GT-3"]


def test_mutation_testing_kills_and_catches_survivors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    code = """def is_adult(age):
    if age < 0:
        raise ValueError("negative")
    return age >= 18

def add(a, b):
    return a + b

def flag():
    return True
"""
    # Strong test for is_adult, weak/absent test for add and flag -> mix of KILLED & SURVIVED.
    tests = """import pytest
from mod import is_adult

def test_adult():
    assert is_adult(18) is True
    assert is_adult(17) is False
    with pytest.raises(ValueError):
        is_adult(-1)
"""
    (tmp_path / "mod.py").write_text(code, encoding="utf-8")
    (tmp_path / "test_mod.py").write_text(tests, encoding="utf-8")

    mutants = generate_python_mutants(code, "mod.py", max_mutants=10)
    mut_types = {m.mutation_type for m in mutants}
    assert "guard_removed" in mut_types
    assert "boundary_flip" in mut_types
    assert "operator_flip" in mut_types
    assert "return_flip" in mut_types

    dev_settings = Settings(sandbox_allow_local_fallback=True)
    runner = DockerSandboxRunner(dev_settings)
    monkeypatch.setattr(
        runner,
        "probe_docker",
        lambda: DockerProbe(cli_installed=True, daemon_running=False, image_available=False, image="cs"),
    )
    engine = MutationTestingEngine(settings=dev_settings, sandbox_runner=runner)
    report = engine.run(tmp_path, target_file="mod.py", max_mutants=10)

    assert report.total_mutants >= 4
    assert report.killed >= 2
    assert report.survived >= 1
    assert 0.0 < report.mutation_score < 1.0
    # Original source must remain untouched.
    assert (tmp_path / "mod.py").read_text(encoding="utf-8") == code


def test_benchmark_ecommerce_mini_runs_and_saves_report():
    benchmarks = list_benchmarks()
    assert any(b.name == "ecommerce_mini" and b.expected_count == 10 for b in benchmarks)

    report = run_benchmark("ecommerce_mini", validate_patches=False, save_report=True)
    assert report.total_ground_truth == 10
    assert report.recall >= 0.80, f"Missed too many seeded issues: {report.missed_ids}"
    assert report.patches_generated >= 4
    assert report.report_path is not None

    md_path = BACKEND_DIR.parent / "benchmark" / "reports" / "latest_report.md"
    json_path = BACKEND_DIR.parent / "benchmark" / "reports" / "latest_report.json"
    assert md_path.is_file()
    assert json_path.is_file()


def test_api_phase8_evaluation_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("SANDBOX_ALLOW_LOCAL_FALLBACK", "false")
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

    listed = client.get("/api/evaluation/benchmarks")
    assert listed.status_code == 200
    assert any(b["name"] == "ecommerce_mini" for b in listed.json())

    run_resp = client.post("/api/evaluation/run", json={"benchmark_name": "ecommerce_mini", "validate_patches": False})
    assert run_resp.status_code == 200
    assert run_resp.json()["true_positives"] >= 8

    latest = client.get("/api/evaluation/reports/latest")
    assert latest.status_code == 200
    assert latest.json()["benchmark_name"] == "ecommerce_mini"

    # Upload small repo and confirm mutation endpoint respects safe sandbox defaults.
    zip_bytes = _make_zip_bytes(
        {
            "proj/calc.py": "def is_ok(x):\n    return x >= 5\n",
            "proj/test_calc.py": "from calc import is_ok\ndef test_ok(): assert is_ok(5)\n",
        }
    )
    repo_id = client.post(
        "/api/repositories/upload",
        files={"file": ("proj.zip", zip_bytes, "application/zip")},
    ).json()["id"]

    mut = client.post(f"/api/evaluation/mutation-test/{repo_id}", json={"max_mutants": 3})
    assert mut.status_code == 200
    assert mut.json()["total_mutants"] >= 1

    # 404 checks.
    assert client.post("/api/evaluation/run", json={"benchmark_name": "does_not_exist"}).status_code == 404
    assert client.post("/api/evaluation/mutation-test/missing").status_code == 404

    config_mod.get_settings.cache_clear()
