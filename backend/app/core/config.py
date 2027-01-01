"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CodeSentinel AI"
    app_env: str = "development"
    debug: bool = False
    secret_key: str = ""  # Loaded from SECRET_KEY env var; required in production.

    # Defaults to local SQLite for frictionless dev; swap to postgresql+psycopg://... for prod.
    database_url: str = "sqlite:///./storage/codesentinel.db"
    redis_url: str = "redis://localhost:6379/0"

    storage_dir: Path = Path("./storage/repos")
    max_upload_size_mb: int = 50
    max_extracted_size_mb: int = 200
    max_file_count: int = 5000
    max_single_file_bytes: int = 2 * 1024 * 1024  # 2 MB per source file

    # Allowed Git intake settings (blocks file://, http://, credentials, and private/SSRF IPs)
    allow_any_public_git_host: bool = True
    allowed_git_hosts: tuple[str, ...] = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht")
    git_clone_timeout_seconds: int = 120

    # Phase 9/10: GitHub integration (OAuth App + linked account + optional env fallback)
    github_token: str = ""
    github_webhook_secret: str = ""
    github_client_id: str = ""
    github_client_secret: str = ""
    github_oauth_redirect_uri: str = "http://127.0.0.1:8000/api/github/oauth/callback"
    frontend_url: str = "http://localhost:3000"
    github_api_base: str = "https://api.github.com"
    github_timeout_seconds: int = 30

    # Phase 7: Hardened Docker sandbox limits (NEVER execute untrusted code on host by default)
    sandbox_image: str = "codesentinel-sandbox:latest"
    sandbox_timeout_seconds: int = 30
    sandbox_memory_limit: str = "512m"
    sandbox_cpu_limit: str = "1.0"
    sandbox_pids_limit: int = 128
    sandbox_tmpfs_size: str = "64m"
    sandbox_allow_local_fallback: bool = False  # Opt-in ONLY for trusted local dev/tests when Docker is offline

    # Phase 3: Provider-independent LLM settings (optional — deterministic auditing runs without a key)
    llm_provider: str = "openai"  # openai | anthropic | gemini | disabled
    llm_api_key: str = ""
    llm_model: str = "gpt-4o-mini"
    # Optional task-tiered model routing (each falls back to llm_model when unset)
    llm_fast_model: str = ""       # Summarizing, categorization
    llm_reasoning_model: str = ""  # Deep logic / security review
    llm_coding_model: str = ""     # Targeted patch generation
    llm_base_url: str = ""  # Optional override (e.g., OpenRouter, Ollama, vLLM)
    llm_timeout_seconds: int = 45
    llm_max_context_chars: int = 24000
    llm_max_files_per_review: int = 10
    llm_temperature: float = 0.1

    # Optional Groq fast-inference provider (OpenAI-compatible free tier)
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    groq_base_url: str = "https://api.groq.com/openai/v1"

    @property
    def groq_enabled(self) -> bool:
        return bool(self.groq_api_key.strip())

    @property
    def llm_enabled(self) -> bool:
        return self.llm_provider.lower() not in {"", "disabled", "none"} and bool(self.llm_api_key.strip())

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def max_extracted_bytes(self) -> int:
        return self.max_extracted_size_mb * 1024 * 1024

    @model_validator(mode="after")
    def _validate_production_secrets(self) -> "Settings":
        if self.app_env.strip().lower() == "production" and not self.secret_key.strip():
            raise ValueError("SECRET_KEY must be set when APP_ENV=production.")
        return self

    def ensure_dirs(self) -> None:
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        if self.database_url.startswith("sqlite:///"):
            db_path = Path(self.database_url.removeprefix("sqlite:///"))
            if db_path.parent != Path("."):
                db_path.parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings
