"""Tests for the upgraded multi-agent architecture:
- Repository Profiler
- Shared Repository Knowledge Graph
- Analysis Planner
- Evidence Validator (corroboration, call-graph guard, weak suppression, dual explanations)
- Model routing tiers in LLMClient
- File-hash incremental AnalysisCache
- /api/analysis/plan dry-run endpoint and persisted evidence metadata
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.agents.analysis_planner import build_analysis_plan
from app.agents.evidence_validator import EvidenceValidator
from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.core.config import Settings
from app.schemas.analysis import AnalysisConfig
from app.schemas.finding import (
    FindingCategory,
    FindingSchema,
    FindingSeverity,
    RemovalSafety,
    VerificationTier,
)
from app.services.analysis_cache import AnalysisCache
from app.services.knowledge_graph import SharedKnowledgeGraph
from app.services.llm_client import LLMClient
from app.services.repository_profiler import profile_repository


def _create_mini_repo(tmp_path: Path) -> Path:
    (tmp_path / "auth.py").write_text(
        "def login(user):\n"
        "    if not validate_user(user):\n"
        "        raise ValueError('invalid')\n"
        "    return withdraw(user['balance'], 10)\n\n"
        "def validate_user(user):\n"
        "    return user is not None\n",
        encoding="utf-8",
    )
    (tmp_path / "payment.py").write_text(
        "def withdraw(balance, amount):\n"
        "    return balance - amount\n\n"
        "def unused_helper():\n"
        "    return 42\n",
        encoding="utf-8",
    )
    (tmp_path / "test_payment.py").write_text(
        "from payment import withdraw\n\n"
        "def test_withdraw():\n"
        "    assert withdraw(10, 4) == 6\n",
        encoding="utf-8",
    )
    return tmp_path


def test_profiler_and_knowledge_graph(tmp_path: Path) -> None:
    repo = _create_mini_repo(tmp_path)
    ctx = RepositoryUnderstandingAgent().analyze(repo, "mini-py")
    profile, file_hashes = profile_repository(repo, ctx)

    assert profile.primary_language == "python"
    assert profile.size_tier == "small"
    assert profile.has_auth_surface is True
    assert profile.has_tests is True
    assert "auth.py" in file_hashes
    assert "payment.py" in file_hashes

    kg = SharedKnowledgeGraph(ctx, file_hashes=file_hashes)
    summary = kg.summarize()
    assert summary.indexed_files >= 3
    assert summary.total_symbols >= 4
    assert summary.call_edges >= 1
    assert "test_payment.py" in kg.tests_for_file.get("payment.py", [])

    has_guard, callers = kg.has_upstream_validation_caller("payment.py", 2)
    assert has_guard is True
    assert any("login" in c for c in callers)


def test_analysis_planner_selects_relevant_agents(tmp_path: Path) -> None:
    repo = _create_mini_repo(tmp_path)
    ctx = RepositoryUnderstandingAgent().analyze(repo, "mini-py")
    profile, hashes = profile_repository(repo, ctx)
    kg = SharedKnowledgeGraph(ctx, file_hashes=hashes)

    # Quick mode skips AI auditor when LLM is unconfigured/expensive
    quick_plan = build_analysis_plan(
        profile=profile,
        config=AnalysisConfig(
            scan_mode="quick",
            enable_bug_detection=True,
            enable_security_analysis=True,
            enable_dead_code_analysis=False,
            enable_ai_auditing=True,
        ),
        knowledge_graph=kg,
        llm_configured=False,
    )
    assert "bug_agent" in quick_plan.selected_agents
    assert "security_agent" in quick_plan.selected_agents
    assert "dead_code_agent" in quick_plan.skipped_agents
    assert "ai_auditor" in quick_plan.skipped_agents
    assert "ruff" in quick_plan.tools_planned
    assert "bandit" in quick_plan.tools_planned
    assert "npm-audit" not in quick_plan.tools_planned
    assert "evidence_validator" in quick_plan.selected_agents

    # Enterprise mode enables extended secret scanning
    ent_plan = build_analysis_plan(
        profile=profile,
        config=AnalysisConfig(
            scan_mode="enterprise",
            enable_bug_detection=True,
            enable_security_analysis=True,
            enable_dead_code_analysis=True,
            enable_ai_auditing=True,
            use_llm=True,
        ),
        knowledge_graph=kg,
        llm_configured=True,
    )
    assert "gitleaks" in ent_plan.tools_planned
    assert "vulture" in ent_plan.tools_planned
    assert ent_plan.estimated_llm_calls > 0
    assert len(ent_plan.execution_waves) == 3


def test_evidence_validator_corroboration_suppression_and_explanations(tmp_path: Path) -> None:
    repo = _create_mini_repo(tmp_path)
    ctx = RepositoryUnderstandingAgent().analyze(repo, "mini-py")
    _, hashes = profile_repository(repo, ctx)
    kg = SharedKnowledgeGraph(ctx, file_hashes=hashes)

    raw = [
        # Duplicate reported by both AST and Ruff -> must corroborate & merge sources
        FindingSchema(
            file="payment.py",
            line_start=2,
            line_end=2,
            category=FindingCategory.BUG,
            severity=FindingSeverity.HIGH,
            confidence=0.82,
            title="Bare except clause hides errors",
            description="Catches all exceptions.",
            detection_sources=["AST_BUG_AGENT"],
        ),
        FindingSchema(
            file="payment.py",
            line_start=2,
            line_end=2,
            category=FindingCategory.BUG,
            severity=FindingSeverity.MEDIUM,
            confidence=0.9,
            title="Ruff [E722] bare except",
            description="Do not use bare except.",
            detection_sources=["RUFF"],
        ),
        # Ultra-weak AI-only guess -> must be suppressed
        FindingSchema(
            file="payment.py",
            line_start=1,
            line_end=1,
            category=FindingCategory.BUG,
            severity=FindingSeverity.LOW,
            confidence=0.25,
            title="[LLM] Possible subtle style mismatch",
            description="Maybe weird naming.",
            detection_sources=["AI_LLM_REVIEW"],
        ),
        # AI missing-validation hint with upstream caller validation -> downgraded + CALL_GRAPH source
        FindingSchema(
            file="payment.py",
            line_start=2,
            line_end=2,
            category=FindingCategory.BUG,
            severity=FindingSeverity.MEDIUM,
            confidence=0.78,
            title="[LLM] Missing input validation on amount",
            description="No check on amount.",
            detection_sources=["AI_LLM_REVIEW"],
        ),
        # Dead code symbol referenced externally by test_payment.py -> protected
        FindingSchema(
            file="payment.py",
            line_start=1,
            line_end=2,
            category=FindingCategory.DEAD_CODE,
            severity=FindingSeverity.LOW,
            confidence=0.7,
            title="Unused function 'withdraw'",
            description="Appears unused locally.",
            removal_safety=RemovalSafety.SAFE_TO_REMOVE,
            detection_sources=["DEAD_CODE_AGENT"],
        ),
    ]

    validator = EvidenceValidator()
    validated, summary = validator.validate(raw, knowledge_graph=kg, cache_hits=2)

    assert summary.raw_findings == 5
    assert summary.suppressed_weak == 1
    assert summary.corroborated_multi_source == 1
    assert summary.downgraded_by_call_graph >= 1
    assert summary.cache_hits == 2

    bare = next(f for f in validated if "bare except" in f.title.lower())
    assert set(bare.detection_sources) >= {"AST_BUG_AGENT", "RUFF"}
    assert bare.verification_tier == VerificationTier.CONFIRMED
    assert bare.simple_explanation
    assert bare.technical_explanation

    ai_val = next(f for f in validated if "validation on amount" in f.title.lower())
    assert "CALL_GRAPH" in ai_val.detection_sources
    assert ai_val.confidence < 0.78

    dead = next(f for f in validated if "withdraw" in f.title.lower())
    assert dead.removal_safety == RemovalSafety.EXTERNALLY_REFERENCED
    assert dead.auto_fix_available is False


def test_model_routing_tiers() -> None:
    settings = Settings(
        llm_provider="openai",
        llm_api_key="test-key",
        llm_model="gpt-4o-mini",
        llm_fast_model="gpt-4.1-nano",
        llm_reasoning_model="o3-mini",
        llm_coding_model="gpt-4.1",
    )
    client = LLMClient(settings=settings)
    assert client.resolve_model_for_tier("fast") == "gpt-4.1-nano"
    assert client.resolve_model_for_tier("reasoning") == "o3-mini"
    assert client.resolve_model_for_tier("coding") == "gpt-4.1"
    assert client.for_tier("coding").model == "gpt-4.1"
    assert client.resolve_model_for_tier("unknown") == "gpt-4o-mini"


def test_analysis_cache_hit_and_invalidation(tmp_path: Path) -> None:
    cache = AnalysisCache("repo-123", cache_dir=tmp_path)
    sample = [
        FindingSchema(
            file="a.py",
            line_start=1,
            line_end=1,
            category=FindingCategory.BUG,
            severity=FindingSeverity.LOW,
            confidence=0.8,
            title="Test finding",
            description="Desc",
        )
    ]
    cache.set_file_findings("bug_agent", "a.py", "hash-v1", sample)
    cache.save()

    reloaded = AnalysisCache("repo-123", cache_dir=tmp_path)
    cached, unchanged, hits = reloaded.get_partitioned_context("bug_agent", {"a.py": "hash-v1", "b.py": "hash-b"})
    assert hits == 1
    assert unchanged == {"a.py"}
    assert len(cached) == 1

    # Hash change invalidates cache entry
    cached2, unchanged2, hits2 = reloaded.get_partitioned_context("bug_agent", {"a.py": "hash-v2"})
    assert hits2 == 0
    assert not unchanged2
    assert not cached2


def test_api_analysis_plan_and_evidence_persistence(tmp_path: Path, monkeypatch) -> None:
    import io
    import zipfile

    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from app.core import config as config_mod
    from app.core import llm_runtime
    from app.database import session as session_mod
    from app.main import create_app

    db_dir = tmp_path / "env"
    db_dir.mkdir()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_dir / 'test.db'}")
    monkeypatch.setenv("STORAGE_DIR", str(db_dir / "repos"))
    monkeypatch.setattr(llm_runtime, "_PREFS_PATH", db_dir / "llm_preferences.json")
    config_mod.get_settings.cache_clear()
    test_engine = create_engine(
        f"sqlite:///{db_dir / 'test.db'}",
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

    repo = _create_mini_repo(tmp_path)
    # Create a tiny ZIP and upload via API
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for f in repo.iterdir():
            if f.is_file():
                zf.write(f, arcname=f.name)
    buf.seek(0)

    client = TestClient(create_app())
    up = client.post(
        "/api/repositories/upload",
        files={"file": ("mini_arch.zip", buf.getvalue(), "application/zip")},
    )
    assert up.status_code == 201
    repo_id = up.json()["id"]

    plan_resp = client.post(
        "/api/analysis/plan",
        json={
            "repository_id": repo_id,
            "config": {"scan_mode": "deep", "enable_security_analysis": True},
        },
    )
    assert plan_resp.status_code == 200
    body = plan_resp.json()
    assert body["profile"]["primary_language"] == "python"
    assert "bug_agent" in body["plan"]["selected_agents"]
    assert "security_agent" in body["plan"]["selected_agents"]
    assert "evidence_validator" in body["plan"]["selected_agents"]

    run_resp = client.post(
        "/api/analysis/start",
        json={
            "repository_id": repo_id,
            "config": {
                "scan_mode": "deep",
                "enable_bug_detection": True,
                "enable_security_analysis": True,
                "enable_dead_code_analysis": True,
                "use_cache": True,
            },
        },
    )
    assert run_resp.status_code == 201
    detail = run_resp.json()
    assert detail["scan_mode"] == "deep"
    assert detail["repository_profile"]["primary_language"] == "python"
    assert detail["analysis_plan"]["selected_agents"]
    assert detail["evidence_summary"] is not None

    # Second run on unchanged repo should hit incremental file-hash cache
    run_resp_2 = client.post(
        "/api/analysis/start",
        json={
            "repository_id": repo_id,
            "config": {
                "scan_mode": "deep",
                "enable_bug_detection": True,
                "enable_security_analysis": True,
                "enable_dead_code_analysis": True,
                "use_cache": True,
            },
        },
    )
    assert run_resp_2.status_code == 201
    assert run_resp_2.json()["evidence_summary"]["cache_hits"] > 0
