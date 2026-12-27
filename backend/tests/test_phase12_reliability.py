"""Phase 12 tests: separated evidence metrics, security non-suppression, KG extensions,
dependency-aware cache, agent failure isolation, feedback, language registry, and health diagnostics.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.agents.evidence_validator import EvidenceValidator
from app.agents.orchestrator import AnalysisOrchestrator
from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.database.session import SessionLocal
from app.main import app
from app.models.entities import Repository
from app.schemas.analysis import AnalysisConfig
from app.schemas.finding import (
    FindingCategory,
    FindingSchema,
    FindingSeverity,
    RemovalSafety,
    VerificationTier,
)
from app.services.analysis_cache import AnalysisCache, compute_dependency_fingerprint
from app.services.knowledge_graph import SharedKnowledgeGraph
from app.services.repository_profiler import profile_repository


def _make_repo(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
    (tmp_path / "models.py").write_text(
        "class BaseEntity:\n"
        "    pass\n\n"
        "class UserEntity(BaseEntity):\n"
        "    pass\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "import importlib\n\n"
        "def load_plugin(name):\n"
        "    return importlib.import_module(name)\n\n"
        "@app.get('/ping')\n"
        "def ping():\n"
        "    return {'ok': True}\n",
        encoding="utf-8",
    )
    return tmp_path


def test_knowledge_graph_inheritance_hooks_and_dynamic_imports(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    ctx = RepositoryUnderstandingAgent().analyze(repo, "kg-p12")
    _, hashes = profile_repository(repo, ctx)
    kg = SharedKnowledgeGraph(ctx, file_hashes=hashes, repo_root=repo)
    summary = kg.summarize()

    assert summary.inheritance_edges >= 1
    assert summary.framework_hook_symbols >= 1
    assert summary.dynamic_import_files >= 1
    assert "dynamic imports" in summary.completeness_note.lower()
    assert kg.is_referenced_externally("models.py", "BaseEntity") is True
    assert kg.is_referenced_externally("routes.py", "ping") is True


def test_evidence_validator_separates_corroboration_and_never_suppresses_security(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    ctx = RepositoryUnderstandingAgent().analyze(repo, "ev-p12")
    _, hashes = profile_repository(repo, ctx)
    kg = SharedKnowledgeGraph(ctx, file_hashes=hashes, repo_root=repo)

    raw = [
        # Two independent sources agree -> confidence stays max(0.82, 0.90) = 0.90 (no inflation!)
        FindingSchema(
            file="routes.py",
            line_start=6,
            line_end=6,
            category=FindingCategory.BUG,
            severity=FindingSeverity.HIGH,
            confidence=0.82,
            title="Bare except hides error",
            description="Catches all exceptions.",
            detection_sources=["AST_BUG_AGENT"],
        ),
        FindingSchema(
            file="routes.py",
            line_start=6,
            line_end=6,
            category=FindingCategory.BUG,
            severity=FindingSeverity.MEDIUM,
            confidence=0.90,
            title="Ruff [E722] bare except",
            description="Avoid bare except.",
            detection_sources=["RUFF"],
        ),
        # Low-confidence AI-only SECURITY finding -> MUST NOT be suppressed!
        FindingSchema(
            file="routes.py",
            line_start=3,
            line_end=4,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.HIGH,
            confidence=0.28,
            title="[LLM] Potential dynamic module loading injection",
            description="Module name may be user-controlled.",
            detection_sources=["AI_LLM_REVIEW"],
        ),
        # Dead-code candidate bound to framework hook decorator -> EXTERNALLY_REFERENCED
        FindingSchema(
            file="routes.py",
            line_start=6,
            line_end=7,
            category=FindingCategory.DEAD_CODE,
            severity=FindingSeverity.LOW,
            confidence=0.72,
            title="Unused function 'ping'",
            description="No local caller found.",
            removal_safety=RemovalSafety.SAFE_TO_REMOVE,
            detection_sources=["DEAD_CODE_AGENT"],
        ),
    ]

    validated, summary = EvidenceValidator().validate(raw, knowledge_graph=kg)
    assert summary.suppressed_weak == 0

    bare = next(f for f in validated if "bare except" in f.title.lower())
    assert bare.confidence == 0.90
    assert bare.corroboration_count == 2
    assert bare.verification_tier == VerificationTier.CONFIRMED
    assert bare.validation_decision == "CONFIRMED_CORROBORATED"

    sec = next(f for f in validated if f.category == FindingCategory.SECURITY)
    assert sec.verification_tier == VerificationTier.UNVERIFIED
    assert sec.validation_decision == "UNCERTAIN_SECURITY_REVIEW_REQUIRED"

    hook = next(f for f in validated if "ping" in f.title.lower())
    assert hook.removal_safety == RemovalSafety.EXTERNALLY_REFERENCED
    assert hook.validation_decision == "PROTECTED_EXTERNALLY_REFERENCED"
    assert hook.auto_fix_available is False


def test_dependency_fingerprint_and_cache_invalidation(tmp_path: Path) -> None:
    fp1 = compute_dependency_fingerprint({"requirements.txt": "aaa", "app.py": "111"})
    fp2 = compute_dependency_fingerprint({"requirements.txt": "bbb", "app.py": "111"})
    assert fp1 != fp2

    cache = AnalysisCache("repo-dep", cache_dir=tmp_path, config_fingerprint=fp1)
    sample = [
        FindingSchema(
            file="app.py",
            line_start=1,
            line_end=1,
            category=FindingCategory.BUG,
            severity=FindingSeverity.LOW,
            confidence=0.8,
            title="Issue",
            description="Desc",
        )
    ]
    cache.set_file_findings("bug_agent", "app.py", "111", sample)
    cache.save()

    # Different lockfile fingerprint -> cache miss!
    reloaded = AnalysisCache("repo-dep", cache_dir=tmp_path, config_fingerprint=fp2)
    _, _, hits = reloaded.get_partitioned_context("bug_agent", {"app.py": "111"})
    assert hits == 0


def test_orchestrator_isolates_agent_failure_as_partial(tmp_path: Path) -> None:
    repo_dir = _make_repo(tmp_path)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for f in repo_dir.iterdir():
            zf.write(f, arcname=f.name)

    client = TestClient(app)
    up = client.post(
        "/api/repositories/upload",
        files={"file": ("partial_test.zip", buf.getvalue(), "application/zip")},
    )
    assert up.status_code == 201
    repo_id = up.json()["id"]

    with SessionLocal() as db:
        repo = db.get(Repository, repo_id)
        assert repo is not None
        orch = AnalysisOrchestrator()
        with patch.object(orch.security_agent, "analyze", side_effect=RuntimeError("Simulated security tool crash")):
            job, _, _, _, _ = orch.run_analysis(
                db=db,
                repository=repo,
                config=AnalysisConfig(
                    scan_mode="deep",
                    enable_bug_detection=True,
                    enable_security_analysis=True,
                    use_cache=False,
                ),
            )
        assert job.status == "PARTIAL"
        assert job.duration_ms is not None and job.duration_ms >= 0
        recs = {r["agent"]: r for r in (job.agent_executions or [])}
        assert recs["security_agent"]["status"] == "FAILED"
        assert "Simulated security tool crash" in recs["security_agent"]["error"]
        assert recs["bug_agent"]["status"] == "COMPLETED"
        assert recs["evidence_validator"]["status"] == "COMPLETED"


def test_health_languages_feedback_and_reliability_endpoints(tmp_path: Path) -> None:
    client = TestClient(app)

    dh = client.get("/api/health/detailed")
    assert dh.status_code == 200
    dbody = dh.json()
    assert dbody["database"]["ok"] is True
    assert "api_key" not in str(dbody).lower()

    langs = client.get("/api/health/languages")
    assert langs.status_code == 200
    lang_map = {item["language"]: item for item in langs.json()}
    assert lang_map["python"]["parsing"] == "full"
    assert lang_map["cpp"]["parsing"] == "none"

    # Upload a repo containing a real finding and verify feedback update + reliability summary.
    bad_file = tmp_path / "bad.py"
    bad_file.write_text("import os\n\ndef f():\n    try:\n        return 1\n    except:\n        pass\n", encoding="utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.write(bad_file, arcname="bad.py")

    up = client.post(
        "/api/repositories/upload",
        files={"file": ("fb_test.zip", buf.getvalue(), "application/zip")},
    )
    assert up.status_code == 201
    run = client.post(
        "/api/analysis/start",
        json={"repository_id": up.json()["id"], "config": {"scan_mode": "deep", "enable_bug_detection": True}},
    )
    assert run.status_code == 201
    findings = client.get(f"/api/analysis/{run.json()['id']}/findings").json()
    assert findings

    fid = findings[0]["id"]
    fb = client.patch(
        f"/api/analysis/findings/{fid}/feedback",
        json={"status": "FALSE_POSITIVE", "note": "Intentional in legacy module"},
    )
    assert fb.status_code == 200
    assert fb.json()["status"] == "FALSE_POSITIVE"
    assert fb.json()["feedback_note"] == "Intentional in legacy module"

    rel = client.get("/api/analysis/reliability/summary")
    assert rel.status_code == 200
    rbody = rel.json()
    assert rbody["total_analyses"] >= 1
    assert rbody["feedback_counts"].get("FALSE_POSITIVE", 0) >= 1


def test_evidence_validator_merges_sql_injection_and_try_except_pass() -> None:
    raw = [
        FindingSchema(
            file="app.py",
            line_start=7,
            line_end=7,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.HIGH,
            confidence=0.88,
            title="[S608] Possible SQL injection vector through string-based query construction",
            description="Ruff SQL injection warning.",
            detection_sources=["RUFF"],
        ),
        FindingSchema(
            file="app.py",
            line_start=8,
            line_end=8,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.CRITICAL,
            confidence=0.95,
            title="SQL injection risk in database query (CWE-89)",
            description="Security agent SQL injection.",
            detection_sources=["SECURITY_AGENT"],
        ),
        FindingSchema(
            file="app.py",
            line_start=35,
            line_end=36,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.HIGH,
            confidence=0.88,
            title="[S110] `try`-`except`-`pass` detected, consider logging the exception",
            description="Ruff S110.",
            detection_sources=["RUFF"],
        ),
        FindingSchema(
            file="app.py",
            line_start=35,
            line_end=35,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.LOW,
            confidence=0.92,
            title="[bandit:B110] Try, Except, Pass detected. (CWE-703)",
            description="Bandit B110.",
            detection_sources=["BANDIT"],
        ),
    ]

    validated, summary = EvidenceValidator().validate(raw)
    assert summary.raw_findings == 4
    assert summary.after_dedup == 2
    assert summary.corroborated_multi_source == 2

    sqli = next(f for f in validated if "sql injection" in f.title.lower())
    assert sqli.severity == FindingSeverity.CRITICAL
    assert sqli.corroboration_count == 2
    assert sqli.verification_tier == VerificationTier.CONFIRMED

    swallow = next(f for f in validated if "except" in f.title.lower())
    assert swallow.severity == FindingSeverity.HIGH
    assert swallow.corroboration_count == 2
    assert swallow.verification_tier == VerificationTier.CONFIRMED


def test_tree_sitter_tsx_ignores_bare_ampersand_but_keeps_real_errors() -> None:
    from app.analyzers.tree_sitter_analyzer import analyze_js_ts_source

    valid_tsx = (
        "export function Demo() {\n"
        '  return (\n'
        '    <div>\n'
        '      <h1>Terms & Conditions</h1>\n'
        '      <img src="https://example.com/a.jpg?w=1080&q=80&fit=max" alt="x" />\n'
        '      <p>Match & Submission Data</p>\n'
        '    </div>\n'
        '  );\n'
        "}\n"
    )
    res_valid = analyze_js_ts_source(valid_tsx, "Demo.tsx", "tsx")
    assert res_valid.syntax_errors == []

    broken_tsx = "export function Broken() {\n  const x = ;\n  return <div>{x}</div>;\n}\n"
    res_broken = analyze_js_ts_source(broken_tsx, "Broken.tsx", "tsx")
    assert len(res_broken.syntax_errors) >= 1


def test_llm_runtime_toggle_cloud_vs_ollama(tmp_path: Path) -> None:
    from app.core.config import Settings
    from app.core.llm_runtime import (
        LLMPreferences,
        get_effective_llm_settings,
        load_llm_preferences,
        save_llm_preferences,
        validate_ollama_base_url,
    )

    prefs_file = tmp_path / "llm_preferences.json"
    base = Settings(
        llm_provider="gemini",
        llm_api_key="test-gemini-key",
        llm_model="gemini-3.5-flash-lite",
        llm_base_url="",
    )

    # Default -> keeps cloud provider untouched
    eff_cloud = get_effective_llm_settings(base, prefs_path=prefs_file)
    assert eff_cloud.llm_provider == "gemini"
    assert eff_cloud.llm_model == "gemini-3.5-flash-lite"

    # Save Ollama mode -> routes through OpenAI-compatible localhost endpoint without modifying base key
    save_llm_preferences(
        LLMPreferences(mode="ollama", ollama_base_url="http://localhost:11434/v1", ollama_model="qwen2.5-coder:3b"),
        path=prefs_file,
    )
    assert load_llm_preferences(prefs_file).mode == "ollama"
    eff_ollama = get_effective_llm_settings(base, prefs_path=prefs_file)
    assert eff_ollama.llm_provider == "openai"
    assert eff_ollama.llm_base_url == "http://localhost:11434/v1"
    assert eff_ollama.llm_model == "qwen2.5-coder:3b"
    assert eff_ollama.llm_api_key == "ollama"
    assert base.llm_api_key == "test-gemini-key"

    # Switching back -> restores cloud settings
    save_llm_preferences(LLMPreferences(mode="cloud"), path=prefs_file)
    eff_back = get_effective_llm_settings(base, prefs_path=prefs_file)
    assert eff_back.llm_provider == "gemini"
    assert eff_back.llm_api_key == "test-gemini-key"

    # Non-local plain HTTP URL rejected
    import pytest

    with pytest.raises(ValueError, match="Plain HTTP"):
        validate_ollama_base_url("http://example.com:11434/v1")

    # Groq mode routes through Groq OpenAI-compatible endpoint without overwriting Gemini key
    groq_base = Settings(
        llm_provider="gemini",
        llm_api_key="test-gemini-key",
        llm_model="gemini-3.5-flash-lite",
        groq_api_key="test-groq-key",
        groq_model="llama-3.3-70b-versatile",
        groq_base_url="https://api.groq.com/openai/v1",
    )
    save_llm_preferences(LLMPreferences(mode="groq"), path=prefs_file)
    eff_groq = get_effective_llm_settings(groq_base, prefs_path=prefs_file)
    assert eff_groq.llm_provider == "openai"
    assert eff_groq.llm_base_url == "https://api.groq.com/openai/v1"
    assert eff_groq.llm_model == "llama-3.3-70b-versatile"
    assert eff_groq.llm_api_key == "test-groq-key"
    assert groq_base.llm_api_key == "test-gemini-key"


def test_osv_scanner_normalizes_json_findings(tmp_path: Path, monkeypatch) -> None:
    import json
    import subprocess
    from app.analyzers import security_analyzer

    fake_json = json.dumps(
        {
            "results": [
                {
                    "source": {"path": str(tmp_path / "requirements.txt")},
                    "packages": [
                        {
                            "package": {"name": "requests", "version": "2.19.0"},
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-j8r2-6x86-q33q",
                                    "summary": "Unintended leak of Proxy-Authorization header",
                                    "database_specific": {"severity": "HIGH"},
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    monkeypatch.setattr(security_analyzer.shutil, "which", lambda name: "osv-scanner" if name == "osv-scanner" else None)
    monkeypatch.setattr(security_analyzer, "_get_version", lambda _cmd: "2.8.1")
    monkeypatch.setattr(
        security_analyzer.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args=args, returncode=1, stdout=fake_json, stderr=""),
    )

    findings, status = security_analyzer.run_osv_scanner(tmp_path)
    assert status.available is True
    assert status.ran is True
    assert status.findings_count == 1
    assert len(findings) == 1
    assert findings[0].file == "requirements.txt"
    assert findings[0].detection_sources == ["OSV_SCANNER"]
    assert findings[0].severity == FindingSeverity.HIGH
    assert "GHSA-j8r2-6x86-q33q" in findings[0].title


def test_file_classifier_excludes_prompt_files_and_keeps_broken_code(tmp_path: Path) -> None:
    from app.services.file_classifier import evaluate_file_eligibility

    prompt_text = (
        "Build a premium Portfolio Admin Dashboard Overview Page.\n\n"
        "Tech Stack:\n"
        "* Next.js 15\n"
        "* TypeScript\n"
        "* Tailwind CSS\n"
    )

    # 1. Inside pasted_text/ with .tsx extension -> excluded
    r1 = evaluate_file_eligibility(
        "frontend/src/imports/pasted_text/admin-dashboard-overview.tsx",
        "source",
        "tsx",
        prompt_text,
    )
    assert r1.eligible_for_analysis is False
    assert r1.role == "doc"
    assert "pasted_text" in r1.reason

    # 2. Misnamed prose/prompt file outside special directory -> excluded by content heuristic
    r2 = evaluate_file_eligibility(
        "frontend/src/notes/dashboard-spec.tsx",
        "source",
        "tsx",
        prompt_text,
    )
    assert r2.eligible_for_analysis is False
    assert r2.role == "doc"

    # 3. Genuine broken TSX/JS/PY code -> STILL eligible for syntax analysis!
    broken_tsx = (
        'import * as React from "react";\n'
        "function Nav({ className, children, = true }) {\n"
        "  return <div>{children}</div>;\n"
        "}\n"
    )
    r3 = evaluate_file_eligibility("src/nav.tsx", "source", "tsx", broken_tsx)
    assert r3.eligible_for_analysis is True
    assert r3.role == "source"

    r4 = evaluate_file_eligibility("src/broken.py", "source", "python", "def broken(:\n    pass\n")
    assert r4.eligible_for_analysis is True
    assert r4.role == "source"

    # 4. End-to-end via RepositoryUnderstandingAgent
    pt_dir = tmp_path / "src" / "imports" / "pasted_text"
    pt_dir.mkdir(parents=True)
    (pt_dir / "prompt.tsx").write_text(prompt_text, encoding="utf-8")
    (tmp_path / "src" / "real_broken.tsx").write_text(broken_tsx, encoding="utf-8")

    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "elig-test")
    assert "src/imports/pasted_text/prompt.tsx" in ctx.excluded_non_code_files
    prompt_info = next(f for f in ctx.files if f.path == "src/imports/pasted_text/prompt.tsx")
    assert prompt_info.eligible_for_analysis is False
    assert prompt_info.syntax_errors == []

    broken_info = next(f for f in ctx.files if f.path == "src/real_broken.tsx")
    assert broken_info.eligible_for_analysis is True
    assert len(broken_info.syntax_errors) >= 1


def test_ai_auditor_recognizes_peer_and_optional_js_dependencies(tmp_path: Path) -> None:
    import json

    from app.agents.ai_auditor_agent import AICodeQualityAuditor

    (tmp_path / "frontend").mkdir()
    (tmp_path / "frontend" / "package.json").write_text(
        json.dumps(
            {
                "name": "web",
                "dependencies": {"clsx": "^2.0.0"},
                "peerDependencies": {"react": "18.3.1", "react-dom": "18.3.1"},
                "optionalDependencies": {"fsevents": "^2.3.0"},
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "frontend" / "App.tsx").write_text(
        'import React from "react";\n'
        'import { createRoot } from "react-dom/client";\n'
        'import clsx from "clsx";\n'
        'import missingPkg from "definitely-fake-pkg-xyz";\n'
        "export const App = () => <div className={clsx('a')}>{String(Boolean(createRoot) && Boolean(missingPkg))}</div>;\n",
        encoding="utf-8",
    )

    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "peer-dep-test")
    findings, _, _ = AICodeQualityAuditor().analyze(tmp_path, ctx, use_llm=False)
    undeclared_titles = [f.title for f in findings if "undeclared" in f.title.lower()]

    assert not any("'react'" in t for t in undeclared_titles)
    assert not any("'react-dom'" in t for t in undeclared_titles)
    assert any("'definitely-fake-pkg-xyz'" in t for t in undeclared_titles)


def test_llm_findings_tag_provenance_cap_confidence_and_filter_env_tokens() -> None:
    from app.agents.ai_auditor_agent import _validate_llm_findings
    from app.agents.security_agent import SecurityReviewAgent

    ts_source = (
        "const pat = process.env.GITHUB_PAT;\n"
        "if (!pat) return res.status(401).json({ error: 'missing' });\n"
        "await axios.post('https://api.github.com/graphql', { query }, {\n"
        "  headers: { Authorization: `bearer ${pat}` }\n"
        "});\n"
        "await axios.get('https://example.com', {\n"
        "  headers: { 'Content-Type': 'application/json' }\n"
        "});\n"
        "app.get('/admin', (req, res) => res.json({ users: db.users }));\n"
    )
    llm_payload = {
        "findings": [
            # 1. False positive: pat comes from process.env.GITHUB_PAT -> dropped
            {
                "file": "backend/src/index.ts",
                "line_start": 4,
                "line_end": 4,
                "category": "SECURITY",
                "severity": "CRITICAL",
                "confidence": 1.0,
                "title": "Insecure API Token Usage",
                "description": "Token sent in request header.",
                "evidence": "Authorization: `bearer ${pat}`",
            },
            # 2. Hallucinated header on Content-Type line -> dropped
            {
                "file": "backend/src/index.ts",
                "line_start": 7,
                "line_end": 7,
                "category": "SECURITY",
                "severity": "CRITICAL",
                "confidence": 1.0,
                "title": "Insecure API Token Usage",
                "description": "Header exposes token.",
                "evidence": "Authorization: 'Content-Type': 'application/json'",
            },
            # 3. Genuine contextual security finding -> kept, tagged AI_LLM_REVIEW, capped <= 0.72
            {
                "file": "backend/src/index.ts",
                "line_start": 9,
                "line_end": 9,
                "category": "SECURITY",
                "severity": "HIGH",
                "confidence": 1.0,
                "title": "Missing authentication middleware on /admin",
                "description": "Admin route returns all users without auth check.",
                "evidence": "app.get('/admin', ...)",
            },
        ]
    }
    raw = _validate_llm_findings(llm_payload, "backend/src/index.ts", 9, source_text=ts_source)
    assert len(raw) == 1
    assert raw[0].detection_sources == ["AI_LLM_REVIEW"]
    assert raw[0].confidence <= 0.72

    validated, _ = EvidenceValidator().validate(raw)
    assert len(validated) == 1
    assert validated[0].detection_sources == ["AI_LLM_REVIEW"]
    assert validated[0].validation_decision != "CONFIRMED_DETERMINISTIC"

    # Storage key-name constant must NOT be flagged as a hardcoded credential.
    storage_js = (
        "const ACCESS_TOKEN_KEY = 'portfolio_admin_access';\n"
        "localStorage.setItem(ACCESS_TOKEN_KEY, tok);\n"
    )
    sec_findings = SecurityReviewAgent()._scan_secrets(storage_js, "auth.ts")
    assert sec_findings == []

    # Real hardcoded secret MUST still be flagged.
    sample_hardcoded = "const API_SECRET = 's9K2mP8qR4tW7yZ1xC3vB5nN';\n"
    sec_real = SecurityReviewAgent()._scan_secrets(sample_hardcoded, "config.ts")
    assert len(sec_real) == 1

    # Negative case: recycled Authorization/pat evidence attributed to JWT auth middleware lines must be rejected.
    middleware_src = (
        "const pat = process.env.GITHUB_PAT;\n"
        "app.post('/api/:collection', async (req, res) => {\n"
        "  if (collection !== 'messages') {\n"
        "    return authenticateToken(req, res, async () => {\n"
        "      const docRef = await db.collection(collection).add(req.body);\n"
        "      res.status(201).json({ id: docRef.id });\n"
        "    });\n"
        "  }\n"
        "});\n"
    )
    recycled_payload = {
        "findings": [
            {
                "file": "backend/src/index.ts",
                "line_start": 4,
                "line_end": 5,
                "category": "SECURITY",
                "severity": "CRITICAL",
                "confidence": 1.0,
                "title": "Insecure API Token Usage",
                "description": "Token exposed in request headers.",
                "evidence": "Line 4: `Authorization: `bearer ${pat}`",
            }
        ]
    }
    assert _validate_llm_findings(recycled_payload, "backend/src/index.ts", 9, source_text=middleware_src) == []


def test_llm_error_handling_grounding_checks_enclosing_try_catch() -> None:
    from app.agents.ai_auditor_agent import _validate_llm_findings

    ts_code = (
        "app.post('/api/github', async (req, res) => {\n"
        "  try {\n"
        "    const query = `query { user { name } }`;\n"
        "    const response = await axios.post('https://api.github.com/graphql', { query });\n"
        "    let totalStars = 0;\n"
        "    try {\n"
        "      const starsRes = await axios.post('https://api.github.com/graphql', { query });\n"
        "      totalStars = starsRes.data.stars;\n"
        "    } catch (e) {\n"
        "      console.error('Failed to compute total stars');\n"
        "    }\n"
        "    res.json({ data: response.data, totalStars });\n"
        "  } catch (error: any) {\n"
        "    res.status(500).json({ error: error.message });\n"
        "  }\n"
        "});\n"
        "app.get('/unguarded', async (req, res) => {\n"
        "  const data = await axios.get('https://example.com');\n"
        "  res.json(data.data);\n"
        "});\n"
    )
    payload = {
        "findings": [
            # 1. Outer try/catch covers line 4 -> MUST be rejected
            {
                "file": "backend/src/index.ts",
                "line_start": 4,
                "line_end": 4,
                "category": "BUG",
                "severity": "HIGH",
                "confidence": 0.9,
                "title": "Axios request without error handling",
                "description": "The axios.post call lacks error handling.",
                "evidence": "The `axios.post` calls in lines 4 and 7 do not include error handling.",
            },
            # 2. Inner try/catch covers line 7 -> MUST be rejected
            {
                "file": "backend/src/index.ts",
                "line_start": 7,
                "line_end": 7,
                "category": "BUG",
                "severity": "MEDIUM",
                "confidence": 0.9,
                "title": "Axios request without error handling",
                "description": "Missing try/catch around axios.post.",
                "evidence": "await axios.post(...)",
            },
            # 3. Truly unguarded axios.get on line 18 -> MUST be kept!
            {
                "file": "backend/src/index.ts",
                "line_start": 18,
                "line_end": 18,
                "category": "BUG",
                "severity": "HIGH",
                "confidence": 0.9,
                "title": "Axios request without error handling",
                "description": "No error handling around axios.get.",
                "evidence": "const data = await axios.get('https://example.com');",
            },
        ]
    }
    res = _validate_llm_findings(payload, "backend/src/index.ts", len(ts_code.splitlines()), source_text=ts_code)
    assert len(res) == 1
    assert res[0].line_start == 18
    assert res[0].detection_sources == ["AI_LLM_REVIEW"]
    assert res[0].confidence <= 0.72


def test_llm_public_api_request_pat_exposure_false_positive_rejected() -> None:
    from app.agents.ai_auditor_agent import _validate_llm_findings

    public_graphql = (
        "app.post('/api/stats/leetcode/graphql', async (req, res) => {\n"
        "  try {\n"
        "    const { username } = req.body;\n"
        "    const response = await axios.post(\n"
        "      'https://leetcode.com/graphql',\n"
        "      { query, variables: { username } },\n"
        "      { headers: { 'Content-Type': 'application/json', 'Referer': 'https://leetcode.com' } }\n"
        "    );\n"
        "    res.json(response.data);\n"
        "  } catch (error: any) {\n"
        "    res.status(500).json({ error: error.message });\n"
        "  }\n"
        "});\n"
        "app.get('/admin/users', async (req, res) => {\n"
        "  const rows = await db.collection('users').get();\n"
        "  res.json(rows);\n"
        "});\n"
    )
    payload = {
        "findings": [
            # 1. Public unauthenticated LeetCode request falsely accused of exposing a PAT -> MUST be rejected
            {
                "file": "backend/src/index.ts",
                "line_start": 4,
                "line_end": 8,
                "category": "SECURITY",
                "severity": "HIGH",
                "confidence": 0.9,
                "title": "Insecure API Call",
                "description": "This external request exposes a PAT.",
                "evidence": "headers: { 'Content-Type': 'application/json', 'Referer': 'https://leetcode.com' }",
            },
            # 2. Genuine 'missing authentication' finding on /admin/users -> MUST be kept!
            {
                "file": "backend/src/index.ts",
                "line_start": 14,
                "line_end": 17,
                "category": "SECURITY",
                "severity": "HIGH",
                "confidence": 0.85,
                "title": "Missing authentication on admin route",
                "description": "Route exposes user records without authentication.",
                "evidence": "app.get('/admin/users', ...)",
            },
        ]
    }
    res = _validate_llm_findings(payload, "backend/src/index.ts", len(public_graphql.splitlines()), source_text=public_graphql)
    assert len(res) == 1
    assert res[0].line_start == 14
    assert res[0].detection_sources == ["AI_LLM_REVIEW"]


def test_placeholder_marker_detection_ignores_css_jsx_and_vars(tmp_path: Path) -> None:
    from app.agents.ai_auditor_agent import AICodeQualityAuditor

    negative_tsx = (
        '"use client";\n'
        'import * as React from "react";\n'
        'const placeholder = "Search commands...";\n'
        "export function CommandInput({ className }: { className?: string }) {\n"
        '  const css = "input::placeholder { color: gray; }";\n'
        "  // Style the input placeholder text subtly\n"
        "  return (\n"
        "    <input\n"
        '      placeholder="Enter your email"\n'
        '      className={`placeholder:text-muted-foreground ${className ?? ""} ${css} ${placeholder}`}\n'
        "    />\n"
        "  );\n"
        "}\n"
    )
    (tmp_path / "command.tsx").write_text(negative_tsx, encoding="utf-8")

    positive_ts = (
        "// TODO: implement authentication\n"
        "/* FIXME: handle expired session */\n"
        "// PLACEHOLDER: wire real billing API\n"
        "export function charge() {\n"
        '  throw new Error("Not implemented");\n'
        "}\n"
    )
    (tmp_path / "billing.ts").write_text(positive_ts, encoding="utf-8")

    ctx = RepositoryUnderstandingAgent().analyze(tmp_path, "placeholder-bench")
    findings, _, _ = AICodeQualityAuditor().analyze(tmp_path, ctx, use_llm=False)

    cmd_findings = [f for f in findings if f.file == "command.tsx" and "incomplete implementation" in f.title.lower()]
    assert cmd_findings == []

    bill_titles = [f.title.lower() for f in findings if f.file == "billing.ts"]
    assert any("todo" in t for t in bill_titles)
    assert any("fixme" in t for t in bill_titles)
    assert any("placeholder" in t for t in bill_titles)
    assert any("not implemented" in t for t in bill_titles)


def test_aliased_ts_imports_and_secret_corroboration(tmp_path: Path) -> None:
    from app.analyzers.tree_sitter_analyzer import analyze_js_ts_source

    ts_src = (
        "import { v2 as cloudinary } from 'cloudinary';\n"
        "import { Tooltip as RechartsTooltip, UnusedIcon } from 'recharts';\n"
        "cloudinary.config({});\n"
        "export const Chart = () => <RechartsTooltip />;\n"
    )
    parsed = analyze_js_ts_source(ts_src, "Chart.tsx", "tsx")
    all_imported = [n for imp in parsed.imports for n in imp.names]
    assert "cloudinary" in all_imported
    assert "v2" not in all_imported
    assert "RechartsTooltip" in all_imported
    assert "Tooltip" not in all_imported
    assert "UnusedIcon" in all_imported

    # SECURITY_AGENT + GITLEAKS on the same line merge into 1 corroborated finding.
    raw = [
        FindingSchema(
            file="firebase.ts",
            line_start=8,
            line_end=8,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.CRITICAL,
            confidence=0.97,
            title="Hardcoded secret exposed: Google API Key (CWE-798)",
            description="Matched Google API Key.",
            detection_sources=["SECURITY_AGENT"],
        ),
        FindingSchema(
            file="firebase.ts",
            line_start=8,
            line_end=8,
            category=FindingCategory.SECURITY,
            severity=FindingSeverity.CRITICAL,
            confidence=0.95,
            title="[gitleaks:gcp-api-key] Hardcoded secret detected",
            description="Gitleaks matched gcp-api-key.",
            detection_sources=["GITLEAKS"],
        ),
    ]
    validated, summary = EvidenceValidator().validate(raw)
    assert summary.after_dedup == 1
    assert summary.corroborated_multi_source == 1
    assert validated[0].corroboration_count == 2
    assert validated[0].validation_decision == "CONFIRMED_CORROBORATED"
