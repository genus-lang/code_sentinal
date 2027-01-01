"""Database engine and session management (PostgreSQL-ready, SQLite default for local dev)."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.core.config import get_settings


class Base(DeclarativeBase):
    pass


def _build_engine():
    settings = get_settings()
    is_sqlite = settings.database_url.startswith("sqlite")
    connect_args = {"check_same_thread": False, "timeout": 15} if is_sqlite else {}
    eng = create_engine(
        settings.database_url,
        connect_args=connect_args,
        pool_pre_ping=not is_sqlite,
        future=True,
    )
    if is_sqlite:
        @event.listens_for(eng, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
    return eng


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    """Create all tables and apply safe additive column checks for existing dev SQLite DBs."""
    # Import models so metadata is fully populated before create_all.
    from app.models import entities  # noqa: F401

    Base.metadata.create_all(bind=engine)
    _ensure_additive_columns()


def _ensure_additive_columns() -> None:
    """Add new nullable columns if migrating from an earlier phase dev SQLite DB."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        if "analysis_jobs" in tables:
            existing = {col["name"] for col in inspector.get_columns("analysis_jobs")}
            if "tool_statuses" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN tool_statuses JSON"))
            if "ai_audit_summary" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN ai_audit_summary JSON"))
            if "dead_code_summary" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN dead_code_summary JSON"))
            if "security_summary" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN security_summary JSON"))
            if "scan_mode" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN scan_mode VARCHAR(20)"))
            if "repository_profile" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN repository_profile JSON"))
            if "analysis_plan" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN analysis_plan JSON"))
            if "evidence_summary" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN evidence_summary JSON"))
            if "agent_executions" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN agent_executions JSON"))
            if "duration_ms" not in existing:
                conn.execute(text("ALTER TABLE analysis_jobs ADD COLUMN duration_ms FLOAT"))
        if "findings" in tables:
            f_cols = {col["name"] for col in inspector.get_columns("findings")}
            if "removal_safety" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN removal_safety VARCHAR(32)"))
            if "detection_sources" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN detection_sources JSON"))
            if "corroboration_count" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN corroboration_count INTEGER DEFAULT 1"))
            if "verification_tier" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN verification_tier VARCHAR(20)"))
            if "validation_decision" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN validation_decision VARCHAR(255)"))
            if "simple_explanation" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN simple_explanation TEXT"))
            if "technical_explanation" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN technical_explanation TEXT"))
            if "feedback_note" not in f_cols:
                conn.execute(text("ALTER TABLE findings ADD COLUMN feedback_note TEXT"))
        if "patches" in tables:
            p_cols = {col["name"] for col in inspector.get_columns("patches")}
            if "explanation" not in p_cols:
                conn.execute(text("ALTER TABLE patches ADD COLUMN explanation TEXT"))
            if "strategy" not in p_cols:
                conn.execute(text("ALTER TABLE patches ADD COLUMN strategy VARCHAR(32) DEFAULT 'deterministic'"))
            is_pg = engine.dialect.name == "postgresql"
            if "syntax_check_passed" not in p_cols:
                default_true = "TRUE" if is_pg else "1"
                conn.execute(text(f"ALTER TABLE patches ADD COLUMN syntax_check_passed BOOLEAN DEFAULT {default_true}"))
            if "status" not in p_cols:
                conn.execute(text("ALTER TABLE patches ADD COLUMN status VARCHAR(32) DEFAULT 'PENDING_REVIEW'"))
            if "reviewer_note" not in p_cols:
                conn.execute(text("ALTER TABLE patches ADD COLUMN reviewer_note TEXT"))
            if "updated_at" not in p_cols:
                dt_type = "TIMESTAMP WITH TIME ZONE" if is_pg else "DATETIME"
                conn.execute(text(f"ALTER TABLE patches ADD COLUMN updated_at {dt_type}"))


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
