"""Phase 6 test suite: RefactoringAgent deterministic/LLM fixers, syntax gate, approval flow & API."""

from __future__ import annotations

import ast
import io
import json
import sys
import zipfile
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agents.refactoring_agent import RefactoringAgent, apply_patch_to_isolated_copy  # noqa: E402
from app.core import config as config_mod  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.entities import Finding  # noqa: E402
from app.services.llm_client import LLMClient  # noqa: E402

SAMPLE_FIXABLE_PY = """import os
from math import sqrt, ceil

def divide(a, b):
    return a / b

def bad_defaults(items=[]):
    \"\"\"Append one.\"\"\"
    items.append(1)
    return items

def risky():
    try:
        return sqrt(4)
    except:
        pass

def check_none(val):
    return val == None

def is_pos(n):
    if n > 0:
        return True
    else:
        return False

def find_user(cursor, username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)

def load_cfg(raw):
    import yaml
    return yaml.load(raw)

def fetch(url):
    import requests
    return requests.get(url, verify=False)
"""  # noqa: S608


def _make_finding(file_path: str, line_start: int, line_end: int, title: str, category: str = "BUG") -> Finding:
    return Finding(
        id="f-test",
        analysis_id="a-test",
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        category=category,
        severity="HIGH",
        confidence=0.95,
        title=title,
        description=title,
    )


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_deterministic_python_fixers_produce_valid_ast(tmp_path: Path):
    py_file = tmp_path / "target.py"
    py_file.write_text(SAMPLE_FIXABLE_PY, encoding="utf-8")
    agent = RefactoringAgent(settings=Settings(llm_api_key=""))

    # 1. Single unused import
    c1 = agent.generate_patch(tmp_path, _make_finding("target.py", 1, 1, "Unused import 'os'", "DEAD_CODE"))
    assert "import os" not in c1.modified_code
    assert c1.syntax_check_passed

    # 2. Multi-import line removes only unused symbol
    c2 = agent.generate_patch(tmp_path, _make_finding("target.py", 2, 2, "Unused import 'ceil'", "DEAD_CODE"))
    assert "from math import sqrt\n" in c2.modified_code
    assert "ceil" not in c2.modified_code

    # 3. Division by zero guard
    c3 = agent.generate_patch(tmp_path, _make_finding("target.py", 5, 5, "Potential division by zero on parameter 'b'"))
    assert "if b == 0:" in c3.modified_code
    assert "ValueError" in c3.modified_code

    # 4. Mutable default arg preserves docstring order
    c4 = agent.generate_patch(tmp_path, _make_finding("target.py", 7, 7, "Mutable default argument in function 'bad_defaults'"))
    assert "def bad_defaults(items=None):" in c4.modified_code
    assert c4.modified_code.index('"""Append one."""') < c4.modified_code.index("if items is None:")

    # 5. Bare except
    c5 = agent.generate_patch(tmp_path, _make_finding("target.py", 15, 16, "Bare 'except:' silently swallows all exceptions"))
    assert "except Exception:" in c5.modified_code

    # 6. == None -> is None
    c6 = agent.generate_patch(tmp_path, _make_finding("target.py", 19, 19, "Use 'is None' instead of equality comparison with None"))
    assert "val is None" in c6.modified_code

    # 7. Redundant boolean return
    c7 = agent.generate_patch(tmp_path, _make_finding("target.py", 22, 25, "Redundant boolean return (can return condition directly)", "OPTIMIZATION"))
    assert "return bool(n > 0)" in c7.modified_code

    # 8. SQL injection parameterization
    c8 = agent.generate_patch(tmp_path, _make_finding("target.py", 29, 29, "SQL injection risk in database query (CWE-89)", "SECURITY"))
    assert 'query = "SELECT * FROM users WHERE username = ?"' in c8.modified_code
    assert "cursor.execute(query, (username,))" in c8.modified_code

    # 9. yaml.load -> yaml.safe_load
    c9 = agent.generate_patch(tmp_path, _make_finding("target.py", 33, 33, "Unsafe YAML deserialization via 'yaml.load()' (CWE-502)", "SECURITY"))
    assert "yaml.safe_load(raw)" in c9.modified_code

    # 10. verify=False -> verify=True
    c10 = agent.generate_patch(tmp_path, _make_finding("target.py", 37, 37, "TLS certificate verification disabled (CWE-295)", "SECURITY"))
    assert "verify=True" in c10.modified_code

    for cand in (c1, c2, c3, c4, c5, c6, c7, c8, c9, c10):
        assert cand.strategy == "deterministic"
        assert "--- a/target.py" in cand.diff
        assert "+++ b/target.py" in cand.diff
        ast.parse(cand.modified_code)

    # Confirm original file on disk was NEVER modified!
    assert py_file.read_text(encoding="utf-8") == SAMPLE_FIXABLE_PY


def test_deterministic_js_and_llm_fallback_patch(tmp_path: Path):
    js_file = tmp_path / "app.js"
    js_file.write_text("function eq(a, b) {\n  return a == b;\n}\n", encoding="utf-8")
    agent = RefactoringAgent(settings=Settings(llm_api_key=""))
    js_cand = agent.generate_patch(tmp_path, _make_finding("app.js", 2, 2, "Loose equality operator (== / !=) used"))
    assert "a === b" in js_cand.modified_code

    py_file = tmp_path / "custom.py"
    py_file.write_text("def compute(x):\n    return x * 2\n", encoding="utf-8")

    def mock_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "replacement_snippet": "def compute(x):\n    if x < 0:\n        raise ValueError('negative')\n    return x * 2",
                                    "explanation": "Guard against negative inputs.",
                                }
                            )
                        }
                    }
                ],
                "usage": {"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
            },
        )

    settings = Settings(llm_provider="openai", llm_api_key="test-key", llm_model="gpt-4o-mini")
    llm = LLMClient(settings, transport=httpx.MockTransport(mock_handler))
    llm_agent = RefactoringAgent(settings=settings, llm_client=llm)
    cand = llm_agent.generate_patch(tmp_path, _make_finding("custom.py", 1, 2, "Custom business rule bug"))
    assert cand.strategy == "llm"
    assert cand.syntax_check_passed is True
    assert "raise ValueError('negative')" in cand.modified_code

    # Isolated copy helper leaves original file intact.
    applied, ok, _msg = apply_patch_to_isolated_copy(tmp_path, "custom.py", cand.modified_code)
    assert applied and ok
    assert "negative" not in py_file.read_text(encoding="utf-8")


def test_api_phase6_patch_lifecycle_and_approval_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("LLM_API_KEY", "")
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

    zip_bytes = _make_zip_bytes({"proj/app.py": SAMPLE_FIXABLE_PY})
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
                "enable_security_analysis": True,
            },
        },
    )
    assert start.status_code == 201
    analysis_id = start.json()["id"]

    # Batch-generate deterministic fixes.
    batch_resp = client.post(
        f"/api/analysis/{analysis_id}/fixes/generate",
        json={"use_llm": False, "max_patches": 10},
    )
    assert batch_resp.status_code == 200
    batch = batch_resp.json()
    assert batch["generated_count"] >= 4

    patch_id = batch["patches"][0]["id"]
    fetched = client.get(f"/api/patches/{patch_id}")
    assert fetched.status_code == 200
    assert fetched.json()["status"] == "PENDING_REVIEW"

    # Manual edit with valid code works and resets approval.
    approved = client.post(f"/api/patches/{patch_id}/approve", json={"note": "LGTM"})
    assert approved.status_code == 200
    assert approved.json()["approved_by_user"] is True
    assert approved.json()["status"] == "APPROVED"

    edited_bad = client.put(f"/api/patches/{patch_id}", json={"modified_code": "def broken(:\n"})
    assert edited_bad.status_code == 200
    assert edited_bad.json()["syntax_check_passed"] is False
    assert edited_bad.json()["approved_by_user"] is False
    assert edited_bad.json()["status"] == "PENDING_REVIEW"

    # Approving a syntactically broken patch is blocked with 422.
    assert client.post(f"/api/patches/{patch_id}/approve").status_code == 422

    # Reject works cleanly.
    rejected = client.post(f"/api/patches/{patch_id}/reject", json={"note": "Needs rework"})
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "REJECTED"

    # Preview-apply a clean patch in isolated copy and verify original file is untouched.
    clean_patch_id = batch["patches"][1]["id"]
    preview = client.post(f"/api/patches/{clean_patch_id}/preview-apply")
    assert preview.status_code == 200
    assert preview.json()["applied_in_isolation"] is True
    assert preview.json()["syntax_check_passed"] is True
    assert preview.json()["original_repo_untouched"] is True

    stored_app_py = Path(list((tmp_path / "repos").glob("**/app.py"))[0])
    assert stored_app_py.read_text(encoding="utf-8") == SAMPLE_FIXABLE_PY

    # List patches endpoint + 404 checks.
    listed = client.get(f"/api/analysis/{analysis_id}/patches")
    assert listed.status_code == 200
    assert len(listed.json()) == batch["generated_count"]
    assert client.get("/api/patches/missing").status_code == 404
    assert client.post("/api/findings/missing/fix").status_code == 404

    config_mod.get_settings.cache_clear()
