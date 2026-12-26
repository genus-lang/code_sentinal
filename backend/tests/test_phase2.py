"""Phase 2 test suite: static analysis (Ruff), deterministic bug detectors, orchestrator, and API."""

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

from app.agents.bug_agent import BugDetectionAgent  # noqa: E402
from app.agents.orchestrator import compute_overall_score, deduplicate_and_rank  # noqa: E402
from app.agents.repository_agent import RepositoryUnderstandingAgent  # noqa: E402
from app.analyzers.static_analyzer import run_ruff  # noqa: E402
from app.core import config as config_mod  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.finding import FindingCategory, FindingSchema, FindingSeverity  # noqa: E402


BUGGY_PYTHON = """import os

balance = 100

def is_adult(age):
    return age > 18

def divide(a, b):
    return a / b

def safe_divide(a, b):
    if b == 0:
        raise ValueError("zero")
    return a / b

def bad_defaults(items=[]):
    items.append(1)
    return items

def get_username(user):
    return user.get("name").upper()

def process_payment():
    try:
        return 1 / 0
    except:
        pass

def withdraw(amount):
    global balance
    balance -= amount

def match_orders(users, orders):
    for user in users:
        for order in orders:
            if user["id"] == order["user_id"]:
                print(order)

def check_flag(x):
    if x == x:
        return True
    elif x == x:
        return False
    return None

def run_dynamic(expr):
    return eval(expr)
"""

BUGGY_JS = """function badCatch() {
  try {
    risky();
  } catch (e) {}
}

function compareLoose(a, b) {
  return a == b;
}

function nested(users, orders) {
  for (let i = 0; i < users.length; i++) {
    for (let j = 0; j < orders.length; j++) {
      if (users[i].id === orders[j].userId) return orders[j];
    }
  }
}

function dangerous(code) {
  return eval(code);
}
"""


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_ruff_runner_detects_unused_import_and_bare_except(tmp_path: Path):
    py_file = tmp_path / "sample.py"
    py_file.write_text("import os\n\ndef f():\n    try:\n        return 1\n    except:\n        pass\n", encoding="utf-8")

    findings, status = run_ruff(tmp_path)
    assert status.available is True
    assert status.ran is True
    assert any("F401" in f.title for f in findings)
    assert any("E722" in f.title for f in findings)


def test_bug_agent_detects_all_python_categories(tmp_path: Path):
    (tmp_path / "buggy.py").write_text(BUGGY_PYTHON, encoding="utf-8")
    (tmp_path / "broken.py").write_text("def oops(a, b)\n    return a + b\n", encoding="utf-8")

    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "buggy-py")
    agent = BugDetectionAgent()
    findings, tool_statuses = agent.analyze(tmp_path, ctx, run_linters=False)

    titles = " | ".join(f.title.lower() for f in findings)
    assert any(f.category == FindingCategory.SYNTAX and f.file == "broken.py" for f in findings)
    assert "age > 18" in titles
    assert "potential division by zero on parameter 'b'" in titles
    assert "literal division by zero" in titles
    assert "mutable default" in titles
    assert "attributeerror chaining" in titles
    assert "bare 'except:'" in titles
    assert "unsynchronized mutation of global state" in titles
    assert "nested loop" in titles
    assert "self-comparison" in titles
    assert "duplicate condition" in titles
    assert "eval()" in titles

    # Verify safe_divide was NOT flagged for division by zero.
    assert not any(
        "potential division by zero" in f.title.lower() and f.line_start in (11, 12, 13, 14)
        for f in findings
    )
    assert any(t.tool == "codesentinel-ast-bugs" and t.ran for t in tool_statuses)


def test_bug_agent_detects_js_ts_bugs(tmp_path: Path):
    (tmp_path / "app.js").write_text(BUGGY_JS, encoding="utf-8")
    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "buggy-js")
    findings, _ = BugDetectionAgent().analyze(tmp_path, ctx, run_linters=False)

    titles = " | ".join(f.title.lower() for f in findings)
    assert "empty catch block" in titles
    assert "loose equality" in titles
    assert "nested loop" in titles
    assert "eval" in titles


def test_deduplication_ranking_and_scoring():
    raw = [
        FindingSchema(
            file="a.py",
            line_start=5,
            line_end=5,
            category=FindingCategory.BUG,
            severity=FindingSeverity.HIGH,
            confidence=0.90,
            title="Bare 'except:' silently swallows all exceptions",
            description="AST finding",
        ),
        FindingSchema(
            file="a.py",
            line_start=5,
            line_end=5,
            category=FindingCategory.BUG,
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            title="[E722] Do not use bare `except`",
            description="Ruff finding",
        ),
        FindingSchema(
            file="b.py",
            line_start=1,
            line_end=1,
            category=FindingCategory.SYNTAX,
            severity=FindingSeverity.CRITICAL,
            confidence=1.0,
            title="Syntax error: invalid syntax",
            description="Syntax",
        ),
    ]
    ranked = deduplicate_and_rank(raw)
    assert len(ranked) == 2
    assert ranked[0].severity == FindingSeverity.CRITICAL
    assert ranked[1].confidence == 0.95
    score = compute_overall_score(ranked)
    assert score == 78.0  # 100 - 15 - 7


def test_api_analysis_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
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

    # Friendly root endpoint
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert root_resp.json()["phase"] == "12"

    # Upload buggy repo ZIP
    zip_bytes = _make_zip_bytes(
        {
            "proj/buggy.py": BUGGY_PYTHON,
            "proj/app.js": BUGGY_JS,
        }
    )
    upload = client.post(
        "/api/repositories/upload",
        files={"file": ("proj.zip", zip_bytes, "application/zip")},
    )
    assert upload.status_code == 201
    repo_id = upload.json()["id"]

    # Start analysis
    start = client.post("/api/analysis/start", json={"repository_id": repo_id})
    assert start.status_code == 201, start.text
    analysis = start.json()
    analysis_id = analysis["id"]
    assert analysis["status"] == "COMPLETED"
    assert analysis["metrics"]["total_findings"] > 0
    assert analysis["overall_score"] < 100.0
    assert any(t["tool"] == "ruff" and t["ran"] for t in analysis["tools"])

    # Status endpoint
    status_resp = client.get(f"/api/analysis/{analysis_id}")
    assert status_resp.status_code == 200
    assert status_resp.json()["id"] == analysis_id

    # Findings endpoint + severity filter
    all_findings = client.get(f"/api/analysis/{analysis_id}/findings").json()
    assert len(all_findings) == analysis["metrics"]["total_findings"]
    critical_only = client.get(f"/api/analysis/{analysis_id}/findings?severity=CRITICAL").json()
    assert all(f["severity"] == "CRITICAL" for f in critical_only)
    assert len(critical_only) >= 1

    # Metrics endpoint
    metrics = client.get(f"/api/analysis/{analysis_id}/metrics").json()
    assert metrics["analysis_id"] == analysis_id
    assert metrics["total_findings"] == len(all_findings)

    # Repository analysis history endpoint
    history = client.get(f"/api/repositories/{repo_id}/analyses").json()
    assert len(history) == 1
    assert history[0]["id"] == analysis_id

    # 404 checks
    assert client.post("/api/analysis/start", json={"repository_id": "missing"}).status_code == 404
    assert client.get("/api/analysis/missing").status_code == 404

    config_mod.get_settings.cache_clear()
