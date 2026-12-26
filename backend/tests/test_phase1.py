"""Phase 1 test suite: intake security, AST/Tree-sitter parsing, dependency graph, and API."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agents.repository_agent import RepositoryUnderstandingAgent  # noqa: E402
from app.analyzers.ast_analyzer import analyze_python_source  # noqa: E402
from app.analyzers.dependency_analyzer import build_dependency_graph  # noqa: E402
from app.analyzers.tree_sitter_analyzer import analyze_js_ts_source  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.database.session import init_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.repository import ImportSymbol, ParsedFileInfo  # noqa: E402
from app.services.intake_service import IntakeError, RepositoryIntakeService  # noqa: E402

SAMPLE_REPO = Path(__file__).parent / "fixtures" / "sample_repo"


def _make_zip_bytes(entries: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_python_ast_analyzer_extracts_symbols_routes_and_models():
    source = (SAMPLE_REPO / "main.py").read_text(encoding="utf-8")
    res = analyze_python_source(source, "main.py")
    assert res.syntax_errors == []
    assert any(imp.module == "services.payment" for imp in res.imports)
    assert any(fn.name == "checkout" and fn.is_async for fn in res.functions)
    assert {(r.method, r.path) for r in res.routes} == {("POST", "/checkout"), ("GET", "/health")}

    models_src = (SAMPLE_REPO / "services" / "models.py").read_text(encoding="utf-8")
    models_res = analyze_python_source(models_src, "services/models.py")
    assert "services/models.py:Order" in models_res.db_models


def test_python_ast_analyzer_reports_syntax_error():
    bad = "def calculate(a, b)\n    return a + b\n"
    res = analyze_python_source(bad, "broken.py")
    assert len(res.syntax_errors) == 1
    assert res.syntax_errors[0].line == 1


def test_tree_sitter_js_ts_analyzer():
    source = (
        'import express from "express";\n'
        'import { helper } from "./helper";\n'
        "export class ApiService { run() {} }\n"
        "export async function handle(req: any) { return helper(req); }\n"
        'app.get("/items", handle);\n'
    )
    res = analyze_js_ts_source(source, "src/api.ts", "typescript")
    assert res.parser_used == "tree_sitter"
    assert any(i.module == "./helper" and i.is_relative for i in res.imports)
    assert any(c.name == "ApiService" and "run" in c.methods for c in res.classes)
    assert any(f.name == "handle" and f.is_async for f in res.functions)
    assert any(r.method == "GET" and r.path == "/items" for r in res.routes)
    assert "ApiService" in res.exports


def test_dependency_graph_detects_cycles():
    files = [
        ParsedFileInfo(
            path="a.py",
            role="source",
            language="python",
            size_bytes=10,
            line_count=1,
            imports=[ImportSymbol(module="b", names=["func_b"], line=1)],
        ),
        ParsedFileInfo(
            path="b.py",
            role="source",
            language="python",
            size_bytes=10,
            line_count=1,
            imports=[ImportSymbol(module="a", names=["func_a"], line=1)],
        ),
    ]
    graph = build_dependency_graph(files)
    assert len(graph.edges) == 2
    assert len(graph.circular_dependencies) == 1


def test_repository_agent_analyzes_sample_repo():
    agent = RepositoryUnderstandingAgent()
    ctx = agent.analyze(SAMPLE_REPO, "sample-repo")

    assert ctx.primary_language == "python"
    assert "FastAPI" in ctx.frameworks
    assert "SQLAlchemy" in ctx.frameworks
    assert "main.py" in ctx.entry_points
    assert "tests" in ctx.test_directories
    assert "services/models.py:Order" in ctx.db_models
    assert len(ctx.routes) == 2
    assert any(m.kind == "requirements.txt" and "fastapi" in m.dependencies for m in ctx.manifests)
    assert any(m.kind == ".env.example" for m in ctx.manifests)

    edges = {(e.source, e.target) for e in ctx.dependency_graph.edges}
    assert ("main.py", "services/payment.py") in edges
    assert ("services/payment.py", "services/models.py") in edges
    assert ("web.ts", "helper.ts") in edges


def test_zip_intake_blocks_path_traversal(tmp_path: Path):
    service = RepositoryIntakeService(Settings(storage_dir=tmp_path / "repos"))
    malicious_zip = _make_zip_bytes({"../evil.py": "print('pwned')"})
    with pytest.raises(IntakeError, match="Unsafe path"):
        service.ingest_zip(malicious_zip, "evil.zip")


def test_zip_intake_skips_secrets_and_ignored_dirs(tmp_path: Path):
    service = RepositoryIntakeService(Settings(storage_dir=tmp_path / "repos"))
    payload = _make_zip_bytes(
        {
            "myproj/app.py": "def ok():\n    return 1\n",
            "myproj/.env": "SECRET_KEY=supersecret\n",
            "myproj/.env.example": "SECRET_KEY=changeme\n",
            "myproj/node_modules/pkg/index.js": "module.exports = 1;\n",
        }
    )
    result = service.ingest_zip(payload, "myproj.zip")
    assert (result.local_path / "app.py").is_file()
    assert (result.local_path / ".env.example").is_file()
    assert not (result.local_path / ".env").exists()
    assert not (result.local_path / "node_modules").exists()


def test_git_url_validation_rejects_unsafe_urls(tmp_path: Path):
    service = RepositoryIntakeService(Settings(storage_dir=tmp_path / "repos"))
    with pytest.raises(IntakeError, match="HTTPS"):
        service.validate_git_url("http://github.com/owner/repo")
    with pytest.raises(IntakeError, match="credentials"):
        service.validate_git_url("https://user:token@github.com/owner/repo")
    with pytest.raises(IntakeError, match="blocked"):
        service.validate_git_url("https://localhost/owner/repo")
    with pytest.raises(IntakeError, match="Private or non-routable"):
        service.validate_git_url("https://127.0.0.1/owner/repo")
    with pytest.raises(IntakeError, match="Private or non-routable"):
        service.validate_git_url("https://169.254.169.254/owner/repo")
    with pytest.raises(IntakeError, match="Private or non-routable"):
        service.validate_git_url("https://10.0.0.1/owner/repo")


def test_git_url_normalization_supports_every_repo_format(tmp_path: Path):
    service = RepositoryIntakeService(Settings(storage_dir=tmp_path / "repos"))

    # owner/repo shorthand
    url, name, br = service.normalize_and_validate_git_url("tiangolo/fastapi")
    assert (url, name, br) == ("https://github.com/tiangolo/fastapi", "fastapi", None)

    # SSH SCP-style URL
    url, name, br = service.normalize_and_validate_git_url("git@github.com:octocat/hello-world.git")
    assert (url, name, br) == ("https://github.com/octocat/hello-world", "hello-world", None)

    # GitHub /tree/<branch> link
    url, name, br = service.normalize_and_validate_git_url("https://github.com/octocat/hello-world/tree/develop")
    assert (url, name, br) == ("https://github.com/octocat/hello-world", "hello-world", "develop")

    # GitLab nested group + /-/tree/<branch>
    url, name, br = service.normalize_and_validate_git_url("https://gitlab.com/org/team/app/-/tree/staging")
    assert (url, name, br) == ("https://gitlab.com/org/team/app", "app", "staging")

    # Codeberg / any public HTTPS Git host (preserves .git for servers that require it)
    url, name, br = service.normalize_and_validate_git_url("https://codeberg.org/forgejo/forgejo.git")
    assert (url, name, br) == ("https://codeberg.org/forgejo/forgejo.git", "forgejo", None)

    # Optional allowlist mode still respected when disabled
    strict_service = RepositoryIntakeService(
        Settings(storage_dir=tmp_path / "repos2", allow_any_public_git_host=False)
    )
    with pytest.raises(IntakeError, match="not allowed"):
        strict_service.validate_git_url("https://evil.example.com/owner/repo")


def test_api_upload_and_context_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    storage_dir = tmp_path / "repos"
    monkeypatch.setenv("STORAGE_DIR", str(storage_dir))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")

    # Rebuild settings and DB session cleanly against tmp_path
    from app.core import config as config_mod
    from app.database import session as session_mod
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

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
    init_db()

    app = create_app()
    client = TestClient(app)

    assert client.get("/api/health").json()["status"] == "ok"

    zip_bytes = _make_zip_bytes(
        {
            "demo/main.py": (SAMPLE_REPO / "main.py").read_text(encoding="utf-8"),
            "demo/services/payment.py": (SAMPLE_REPO / "services" / "payment.py").read_text(encoding="utf-8"),
            "demo/services/models.py": (SAMPLE_REPO / "services" / "models.py").read_text(encoding="utf-8"),
            "demo/services/__init__.py": "",
            "demo/requirements.txt": (SAMPLE_REPO / "requirements.txt").read_text(encoding="utf-8"),
        }
    )

    resp = client.post(
        "/api/repositories/upload",
        files={"file": ("demo.zip", zip_bytes, "application/zip")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    repo_id = body["id"]
    assert body["repository_name"] == "demo"
    assert body["language"] == "python"
    assert "FastAPI" in body["frameworks"]

    listed = client.get("/api/repositories")
    assert listed.status_code == 200
    assert any(r["id"] == repo_id for r in listed.json())

    ctx_resp = client.get(f"/api/repositories/{repo_id}/context")
    assert ctx_resp.status_code == 200
    ctx = ctx_resp.json()
    assert ctx["primary_language"] == "python"
    assert any(e["source"] == "main.py" and e["target"] == "services/payment.py" for e in ctx["dependency_graph"]["edges"])

    # Single file upload
    single_resp = client.post(
        "/api/repositories/upload-file",
        files={"file": ("snippet.py", b"def add(a, b):\n    return a + b\n", "text/x-python")},
    )
    assert single_resp.status_code == 201
    assert single_resp.json()["source_type"] == "file"

    # Bad zip upload
    bad_resp = client.post(
        "/api/repositories/upload",
        files={"file": ("notazip.zip", b"not-a-zip", "application/zip")},
    )
    assert bad_resp.status_code == 400

    # Missing repo
    assert client.get("/api/repositories/nonexistent").status_code == 404

    config_mod.get_settings.cache_clear()
