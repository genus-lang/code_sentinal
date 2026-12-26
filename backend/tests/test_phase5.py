"""Phase 5 test suite: SecurityReviewAgent, Bandit integration, secret redaction & security-report API."""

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

from app.agents.repository_agent import RepositoryUnderstandingAgent  # noqa: E402
from app.agents.security_agent import SecurityReviewAgent  # noqa: E402
from app.core import config as config_mod  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.finding import FindingCategory, FindingSeverity  # noqa: E402

# Construct synthetic secrets dynamically so static scanners do not flag this test module.
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_API_KEY = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345"
FAKE_PASSWORD = "Sup" + "erSecretProd!99"

VULNERABLE_PY = f"""import hashlib
import logging
import os
import pickle
import subprocess
import jwt
import requests
import yaml
from fastapi import APIRouter
from markupsafe import Markup

router = APIRouter()
AWS_KEY = "{FAKE_AWS}"
OPENAI_KEY = "{FAKE_API_KEY}"
db_password = "{FAKE_PASSWORD}"

def find_user(cursor, username):
    query = f"SELECT * FROM users WHERE username = '{{username}}'"
    cursor.execute(query)

def render_bio(bio):
    return Markup(f"<p>{{bio}}</p>")

def decode_tok(token):
    return jwt.decode(token, options={{"verify_signature": False}})

@router.delete("/admin/users/{{user_id}}")
def delete_admin_user(user_id: int):
    return {{"deleted": user_id}}

def load_data(raw):
    return pickle.loads(raw)

def load_cfg(raw):
    return yaml.load(raw)

def read_upload(filename):
    return open(filename).read()

def weak_hash(val):
    return hashlib.md5(val.encode()).hexdigest()

def run_cmd(arg):
    subprocess.run(f"echo {{arg}}", shell=True)

def fetch_insecure(url):
    return requests.get(url, verify=False, timeout=5)

def log_secret(user_password):
    logging.info("user password: %s", user_password)
"""  # noqa: S608

VULNERABLE_JS = """const child_process = require("child_process");
const crypto = require("crypto");
const fs = require("fs");

function render(el, userHtml) {
  el.innerHTML = userHtml;
}

function queryUser(db, id) {
  return db.query(`SELECT * FROM users WHERE id = ${id}`);
}

function execCmd(arg) {
  return child_process.exec(`ls ${arg}`);
}

function hashVal(s) {
  return crypto.createHash("md5").update(s).digest("hex");
}

function serveFile(req) {
  return fs.readFileSync(req.query.file);
}

function readJwt(tok) {
  return jwt.decode(tok);
}

function debug(api_token) {
  console.log("Token:", api_token);
}
"""


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_security_agent_detects_all_python_and_js_vulnerabilities_and_redacts_secrets(tmp_path: Path):
    (tmp_path / "vuln.py").write_text(VULNERABLE_PY, encoding="utf-8")
    (tmp_path / "vuln.js").write_text(VULNERABLE_JS, encoding="utf-8")
    (tmp_path / ".env.example").write_text('DB_PASSWORD="changeme123"\n', encoding="utf-8")

    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "vuln-repo")
    findings, tools, summary = SecurityReviewAgent().analyze(
        tmp_path,
        ctx,
        run_external_tools=True,
        run_dependency_audits=False,
    )

    assert all(f.category == FindingCategory.SECURITY for f in findings)
    assert summary.sql_injection >= 2
    assert summary.xss >= 2
    assert summary.hardcoded_secrets >= 3
    assert summary.insecure_auth >= 2
    assert summary.broken_authorization >= 1
    assert summary.insecure_deserialization >= 2
    assert summary.path_traversal >= 2
    assert summary.weak_crypto >= 2
    assert summary.command_injection >= 2
    assert summary.tls_disabled >= 1
    assert summary.sensitive_data_exposure >= 2
    assert summary.critical_count >= 4

    # CRITICAL: raw secret values must NEVER appear anywhere in finding text/evidence.
    serialized = "\n".join(
        f"{f.title} {f.description} {f.evidence} {f.recommendation}" for f in findings
    )
    assert FAKE_AWS not in serialized
    assert FAKE_API_KEY not in serialized
    assert FAKE_PASSWORD not in serialized
    # Template .env.example should NOT trigger secret alerts.
    assert not any(f.file == ".env.example" for f in findings)

    assert any(t.tool == "codesentinel-security" and t.ran for t in tools)
    assert any(t.tool == "bandit" and t.ran for t in tools)


def test_security_agent_self_audit_clean_backend_app():
    """Verify our own backend/app has no CRITICAL security vulnerabilities detected."""
    app_root = BACKEND_DIR / "app"
    ctx = RepositoryUnderstandingAgent().analyze(app_root, "codesentinel-app")
    findings, _tools, summary = SecurityReviewAgent().analyze(
        app_root,
        ctx,
        run_external_tools=False,
    )
    critical = [f for f in findings if f.severity == FindingSeverity.CRITICAL]
    assert critical == [], f"Unexpected CRITICAL findings in backend/app: {[(c.file, c.line_start, c.title) for c in critical]}"
    assert summary.secrets_redacted is True


def test_api_phase5_security_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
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
            "proj/vuln.py": VULNERABLE_PY,
            "proj/vuln.js": VULNERABLE_JS,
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
                "enable_security_analysis": True,
                "enable_dead_code_analysis": True,
                "enable_ai_auditing": False,
            },
        },
    )
    assert start.status_code == 201, start.text
    analysis = start.json()
    analysis_id = analysis["id"]
    assert analysis["security_summary"] is not None
    assert analysis["security_summary"]["critical_count"] >= 1
    assert analysis["metrics"]["security_issues"] == analysis["security_summary"]["total_issues"]

    report_resp = client.get(f"/api/analysis/{analysis_id}/security-report")
    assert report_resp.status_code == 200
    report = report_resp.json()
    assert report["risk_level"] == "CRITICAL"
    assert report["summary"]["secrets_redacted"] is True
    assert len(report["findings"]) == report["summary"]["total_issues"]
    assert any(t["tool"] == "bandit" and t["ran"] for t in report["tools"])

    # Ensure raw secrets were never persisted or returned via the security report API.
    raw_json = report_resp.text
    assert FAKE_AWS not in raw_json
    assert FAKE_API_KEY not in raw_json
    assert FAKE_PASSWORD not in raw_json

    # 404 check
    assert client.get("/api/analysis/missing/security-report").status_code == 404

    config_mod.get_settings.cache_clear()
