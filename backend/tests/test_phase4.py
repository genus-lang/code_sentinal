"""Phase 4 test suite: Dead Code Agent, 3-tier safety grading, Vulture, self-cleanup & API."""

from __future__ import annotations

import io
import json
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

from app.agents.dead_code_agent import DeadCodeAgent  # noqa: E402
from app.agents.repository_agent import RepositoryUnderstandingAgent  # noqa: E402
from app.core import config as config_mod  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.finding import FindingCategory, RemovalSafety  # noqa: E402

MESSY_PY = """import os
import json
import math

def used_by_other(x):
    temp_unused = 123
    return x + 1
    unreachable_line = 999
    return unreachable_line

def orphan_function():
    if False:
        return "never"
    return "hi"

def is_positive(n):
    if n > 0:
        return True
    else:
        return False

def compute_discount_a(price, rate):
    adjusted = price * (1 - rate)
    rounded = round(adjusted, 2)
    return max(0.0, rounded)

def compute_discount_b(price, rate):
    adjusted = price * (1 - rate)
    rounded = round(adjusted, 2)
    return max(0.0, rounded)

class UnusedHelperClass:
    def ping(self):
        return "pong"
"""

CALLER_PY = """from messy import used_by_other

def main():
    return used_by_other(41)
"""

DYNAMIC_PY = """import importlib

def load_plugin(name):
    return importlib.import_module(name)

def maybe_plugin():
    return "loaded dynamically"
"""

MESSY_JS = """import { unusedFn, activeFn } from "./util";

export function run() {
  return activeFn();
  const deadAfterReturn = 42;
}
"""


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_dead_code_agent_detects_all_categories_and_protects_used_symbols(tmp_path: Path):
    (tmp_path / "messy.py").write_text(MESSY_PY, encoding="utf-8")
    (tmp_path / "main.py").write_text(CALLER_PY, encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("unusedpkg>=1.0.0\npytest>=8.0.0\n", encoding="utf-8")
    (tmp_path / "app.js").write_text(MESSY_JS, encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"ghost-unused-js": "^1.0.0"}}), encoding="utf-8")

    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "messy-repo")
    agent = DeadCodeAgent()
    findings, tools, summary = agent.analyze(tmp_path, ctx, run_vulture_tool=True)

    titles = " | ".join(f.title.lower() for f in findings)
    assert "unused import 'os'" in titles
    assert "unused import 'json'" in titles
    assert "unused import 'math'" in titles
    assert "unused local variable 'temp_unused'" in titles
    assert "unreachable code after 'return'" in titles
    assert "unused function 'orphan_function()'" in titles
    assert "unused class 'unusedhelperclass'" in titles
    assert "dead condition" in titles
    assert "redundant boolean return" in titles
    assert "duplicate function 'compute_discount_b()'" in titles
    assert "unused python dependency 'unusedpkg'" in titles
    assert "unused import 'unusedfn'" in titles
    assert "unused js/ts dependency 'ghost-unused-js'" in titles

    # Cross-file reference protection: `used_by_other` MUST NOT be reported as unused!
    assert "unused function 'used_by_other()'" not in titles
    # Runtime tool `pytest` should NOT be reported as an unused dependency!
    assert "unused python dependency 'pytest'" not in titles

    assert summary.safe_to_remove >= 4
    assert summary.unsafe_to_remove_protected >= 1
    assert any(t.tool == "codesentinel-dead-code" and t.ran for t in tools)
    assert any(t.tool == "vulture" and t.ran for t in tools)


def test_dead_code_agent_downgrades_safety_on_dynamic_imports(tmp_path: Path):
    (tmp_path / "dyn.py").write_text(DYNAMIC_PY, encoding="utf-8")
    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "dyn-repo")
    findings, _tools, summary = DeadCodeAgent().analyze(tmp_path, ctx, run_vulture_tool=False)

    assert summary.dynamic_behavior_detected is True
    maybe_findings = [f for f in findings if "maybe_plugin" in f.title]
    assert len(maybe_findings) == 1
    assert maybe_findings[0].removal_safety == RemovalSafety.POTENTIALLY_UNUSED
    assert maybe_findings[0].auto_fix_available is False


def test_dead_code_agent_self_audit_our_backend_app():
    """Verify our own backend/app has zero safe-to-remove unused imports or unreachable code."""
    app_root = BACKEND_DIR / "app"
    ctx = RepositoryUnderstandingAgent().analyze(app_root, "codesentinel-app")
    findings, _tools, _summary = DeadCodeAgent().analyze(app_root, ctx, run_vulture_tool=False)

    bad = [
        f
        for f in findings
        if f.category == FindingCategory.DEAD_CODE
        and f.removal_safety == RemovalSafety.SAFE_TO_REMOVE
        and ("unused import" in f.title.lower() or "unreachable" in f.title.lower() or "dead condition" in f.title.lower())
    ]
    assert bad == [], f"Found garbage dead code in backend/app: {[(b.file, b.line_start, b.title) for b in bad]}"


def test_api_phase4_dead_code_and_cleanup_preview(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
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

    zip_bytes = _make_zip_bytes(
        {
            "proj/messy.py": MESSY_PY,
            "proj/main.py": CALLER_PY,
            "proj/requirements.txt": "unusedpkg>=1.0.0\n",
        }
    )
    upload = client.post(
        "/api/repositories/upload",
        files={"file": ("proj.zip", zip_bytes, "application/zip")},
    )
    assert upload.status_code == 201
    repo_id = upload.json()["id"]

    start = client.post(
        "/api/analysis/start",
        json={
            "repository_id": repo_id,
            "config": {
                "enable_bug_detection": True,
                "enable_static_analysis": True,
                "enable_dead_code_analysis": True,
                "enable_ai_auditing": False,
            },
        },
    )
    assert start.status_code == 201, start.text
    analysis = start.json()
    analysis_id = analysis["id"]
    assert analysis["dead_code_summary"] is not None
    assert analysis["dead_code_summary"]["unused_imports"] >= 3
    assert analysis["dead_code_summary"]["safe_to_remove"] >= 3
    assert any(t["tool"] == "codesentinel-dead-code" and t["ran"] for t in analysis["tools"])

    # Verify findings carry removal_safety and persist across GET.
    dc_findings = client.get(f"/api/analysis/{analysis_id}/findings?category=DEAD_CODE").json()
    assert len(dc_findings) >= 5
    assert any(f["removal_safety"] == "SAFE_TO_REMOVE" for f in dc_findings)
    assert client.get(f"/api/analysis/{analysis_id}").json()["dead_code_summary"] is not None

    # Non-destructive cleanup preview returns unified diffs without modifying the stored file.
    preview_resp = client.post(f"/api/analysis/{analysis_id}/dead-code/plan")
    assert preview_resp.status_code == 200
    plan = preview_resp.json()
    assert plan["total_safe_actions"] >= 3
    assert all("--- a/" in p["diff"] and "+++ b/" in p["diff"] for p in plan["previews"])

    # Confirm original file on disk was NOT mutated!
    repo_local = Path(list((tmp_path / "repos").glob("**/messy.py"))[0])
    assert "import os" in repo_local.read_text(encoding="utf-8")

    # 404 check
    assert client.post("/api/analysis/missing/dead-code/plan").status_code == 404

    config_mod.get_settings.cache_clear()
