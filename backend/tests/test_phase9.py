"""Phase 9 test suite: GitHub client, PR creator approval gate, automated PR reviewer & webhook HMAC."""

from __future__ import annotations

import base64
import hashlib
import hmac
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

from app.core import config as config_mod  # noqa: E402
from app.core.config import Settings  # noqa: E402
from app.database import session as session_mod  # noqa: E402
from app.github.client import GitHubClient, parse_owner_repo  # noqa: E402
from app.github.pr_reviewer import (  # noqa: E402
    PullRequestReviewer,
    parse_added_lines_from_patch,
    verify_webhook_signature,
)
from app.main import create_app  # noqa: E402


def _make_zip_bytes(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_parse_owner_repo_and_webhook_hmac():
    assert parse_owner_repo("https://github.com/octocat/hello-world.git") == ("octocat", "hello-world")
    assert parse_owner_repo("https://github.com/octocat/hello-world") == ("octocat", "hello-world")
    assert parse_owner_repo("https://gitlab.com/octocat/hello-world") is None
    assert parse_owner_repo(None) is None

    secret = "unit-test-" + "webhook-secret"
    body = b'{"action":"opened"}'
    sig = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    assert verify_webhook_signature(body, sig, secret) is True
    assert verify_webhook_signature(body + b" ", sig, secret) is False
    assert verify_webhook_signature(body, "sha1=bad", secret) is False
    assert verify_webhook_signature(body, None, secret) is False
    assert verify_webhook_signature(body, sig, "") is False


def test_parse_added_lines_from_patch():
    patch = (
        "@@ -1,4 +1,5 @@\n"
        " def a():\n"
        "-    return 1\n"
        "+    return 1 / 0\n"
        " \n"
        "+# added line\n"
        " def b():\n"
    )
    assert parse_added_lines_from_patch(patch) == {2, 4}


def test_pr_reviewer_filters_to_changed_lines_and_posts_review():
    # Line 1 has unused import (legacy, UNTOUCHED). Line 6 has bare except (ADDED in PR!).
    pr_file_content = (
        "import os\n"
        "\n"
        "def old_fn():\n"
        "    return 1\n"
        "\n"
        "def new_fn():\n"
        "    try:\n"
        "        return 2\n"
        "    except:\n"
        "        pass\n"
    )
    diff_patch = (
        "@@ -4,1 +4,7 @@\n"
        "     return 1\n"
        "+\n"
        "+def new_fn():\n"
        "+    try:\n"
        "+        return 2\n"
        "+    except:\n"
        "+        pass\n"
    )
    posted_payload: dict = {}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/repos/acme/demo/pulls/42":
            return httpx.Response(200, json={"number": 42, "head": {"sha": "abc123head"}})
        if req.url.path == "/repos/acme/demo/pulls/42/files":
            return httpx.Response(
                200,
                json=[{"filename": "service.py", "status": "modified", "patch": diff_patch}],
            )
        if req.url.path == "/repos/acme/demo/contents/service.py":
            b64 = base64.b64encode(pr_file_content.encode("utf-8")).decode("ascii")
            return httpx.Response(200, json={"content": b64})
        if req.url.path == "/repos/acme/demo/pulls/42/reviews" and req.method == "POST":
            posted_payload.update(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json={"html_url": "https://github.com/acme/demo/pull/42#pullrequestreview-1"})
        return httpx.Response(404, json={"message": "not found"})

    settings = Settings(github_token="ghp_" + "testtoken123456")
    gh = GitHubClient(settings, transport=httpx.MockTransport(handler))
    reviewer = PullRequestReviewer(settings=settings, github_client=gh)

    review = reviewer.review_pull_request("acme", "demo", 42, post_comments=True)
    assert review.posted_to_github is True
    assert review.review_url is not None
    assert review.files_reviewed == 1
    assert review.total_findings_on_diff >= 1
    # Ensure untouched legacy unused import on line 1 was NOT posted as a PR comment!
    assert all(c.line >= 5 for c in review.comments)
    assert posted_payload["commit_id"] == "abc123head"
    assert posted_payload["event"] == "COMMENT"
    assert len(posted_payload["comments"]) == len(review.comments)


def test_api_phase9_pr_creation_approval_gate_and_webhook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("GITHUB_TOKEN", "")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "whsec_unit_test")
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

    status_resp = client.get("/api/github/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["token_configured"] is False
    assert status_resp.json()["webhook_secret_configured"] is True
    assert "whsec_unit_test" not in status_resp.text

    # Upload repo + analyze + generate patch
    zip_bytes = _make_zip_bytes({"proj/app.py": "def divide(a, b):\n    return a / b\n"})
    repo_id = client.post(
        "/api/repositories/upload",
        files={"file": ("proj.zip", zip_bytes, "application/zip")},
    ).json()["id"]
    analysis_id = client.post("/api/analysis/start", json={"repository_id": repo_id}).json()["id"]
    findings = client.get(f"/api/analysis/{analysis_id}/findings").json()
    div_id = next(f["id"] for f in findings if "division" in f["title"].lower())
    patch_id = client.post(f"/api/findings/{div_id}/fix", json={"use_llm": False}).json()["id"]

    # Unapproved patch MUST be refused with 422!
    blocked = client.post(
        f"/api/github/{analysis_id}/pull-request",
        json={"owner": "acme", "repo": "proj", "dry_run": True},
    )
    assert blocked.status_code == 422

    # Approve patch -> dry-run PR succeeds without token!
    assert client.post(f"/api/patches/{patch_id}/approve").status_code == 200

    # Refuses committing directly to base branch.
    same_branch = client.post(
        f"/api/github/{analysis_id}/pull-request",
        json={"owner": "acme", "repo": "proj", "base_branch": "main", "branch_name": "main", "dry_run": True},
    )
    assert same_branch.status_code == 400

    dry = client.post(
        f"/api/github/{analysis_id}/pull-request",
        json={"owner": "acme", "repo": "proj", "dry_run": True},
    )
    assert dry.status_code == 200
    assert dry.json()["dry_run"] is True
    assert dry.json()["files_changed"] == 1
    assert dry.json()["branch_name"].startswith("codesentinel/fixes-")

    # Webhook signature enforcement
    bad_wh = client.post(
        "/api/github/webhook",
        content=b"{}",
        headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=wrong"},
    )
    assert bad_wh.status_code == 401

    ping_body = json.dumps({"zen": "keep it simple"}).encode("utf-8")
    ping_sig = "sha256=" + hmac.new(b"whsec_unit_test", ping_body, hashlib.sha256).hexdigest()
    good_ping = client.post(
        "/api/github/webhook",
        content=ping_body,
        headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": ping_sig},
    )
    assert good_ping.status_code == 200
    assert good_ping.json()["accepted"] is True

    pr_body = json.dumps({"action": "opened", "pull_request": {"number": 7}, "repository": {"full_name": "acme/proj"}}).encode("utf-8")
    pr_sig = "sha256=" + hmac.new(b"whsec_unit_test", pr_body, hashlib.sha256).hexdigest()
    good_pr = client.post(
        "/api/github/webhook",
        content=pr_body,
        headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": pr_sig},
    )
    assert good_pr.status_code == 200
    assert "PR #7" in good_pr.json()["message"]

    config_mod.get_settings.cache_clear()


def test_token_crypto_oauth_state_and_account_linking(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from app.core.token_crypto import (
        decrypt_token,
        encrypt_token,
        generate_oauth_state,
        verify_oauth_state,
    )

    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("GITHUB_CLIENT_ID", "client-id-123")
    monkeypatch.setenv("GITHUB_CLIENT_SECRET", "client-sec-" + "xyz")
    config_mod.get_settings.cache_clear()

    # Fernet round-trip & HMAC OAuth CSRF state
    raw_tok = "ghp_" + "RoundTripSecretToken999"
    enc = encrypt_token(raw_tok)
    assert raw_tok not in enc
    assert decrypt_token(enc) == raw_tok
    assert decrypt_token("corrupted") is None

    state = generate_oauth_state()
    assert verify_oauth_state(state) is True
    assert verify_oauth_state(state + "tamper") is False
    assert verify_oauth_state(None) is False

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

    # Mock GitHub /user & /user/repos responses
    def fake_get_user(_self):
        return (
            {
                "id": 4242,
                "login": "linkeddev",
                "name": "Linked Developer",
                "avatar_url": "https://avatars.githubusercontent.com/u/4242",
                "html_url": "https://github.com/linkeddev",
                "email": "dev@example.com",
            },
            ["repo", "read:user"],
        )

    def fake_list_repos(_self, per_page=100, page=1):
        return [
            {
                "id": 101,
                "name": "private-api",
                "full_name": "linkeddev/private-api",
                "owner": {"login": "linkeddev"},
                "description": "Private backend",
                "html_url": "https://github.com/linkeddev/private-api",
                "clone_url": "https://github.com/linkeddev/private-api.git",
                "default_branch": "main",
                "language": "Python",
                "private": True,
                "stargazers_count": 3,
                "updated_at": "2026-12-26T00:00:00Z",
            }
        ]

    monkeypatch.setattr(GitHubClient, "get_authenticated_user", fake_get_user)
    monkeypatch.setattr(GitHubClient, "list_user_repositories", fake_list_repos)

    app = create_app()
    client = TestClient(app)

    # OAuth start URL includes client_id & signed state
    oauth_resp = client.get("/api/github/oauth/start?json=true")
    assert oauth_resp.status_code == 200
    assert "client_id=client-id-123" in oauth_resp.json()["auth_url"]
    assert "state=" in oauth_resp.json()["auth_url"]

    # Callback with bad state redirects cleanly with error
    bad_cb = client.get("/api/github/oauth/callback?code=abc&state=invalid", follow_redirects=False)
    assert bad_cb.status_code == 302
    assert "github=error" in bad_cb.headers["location"]

    # Link via PAT -> encrypted in DB, raw token NEVER returned!
    link = client.post("/api/github/connection/token", json={"token": raw_tok})
    assert link.status_code == 200
    assert link.json()["connected"] is True
    assert link.json()["account"]["login"] == "linkeddev"
    assert raw_tok not in link.text

    # Browse linked repos (including private!)
    repos = client.get("/api/github/repos?visibility=private")
    assert repos.status_code == 200
    assert len(repos.json()) == 1
    assert repos.json()[0]["full_name"] == "linkeddev/private-api"

    # Disconnect wipes connection
    disc = client.delete("/api/github/connection")
    assert disc.status_code == 200
    assert disc.json()["connected"] is False
    assert client.get("/api/github/repos").status_code == 401

    config_mod.get_settings.cache_clear()


def test_github_device_flow_pending_mismatch_and_connected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("GITHUB_CLIENT_ID", "Ov23liTestClientId")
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

    monkeypatch.setattr(
        GitHubClient,
        "start_device_flow",
        lambda _self, client_id, scope="repo read:user user:email": {
            "device_code": "devcode-123456",
            "user_code": "ABCD-1234",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 5,
        },
    )

    poll_seq = iter(
        [
            {"error": "authorization_pending"},
            {"access_token": "gho_" + "DeviceFlowSecretToken1", "scope": "repo,read:user"},
            {"access_token": "gho_" + "DeviceFlowSecretToken2", "scope": "repo,read:user"},
        ]
    )
    monkeypatch.setattr(GitHubClient, "poll_device_token", lambda _self, client_id, device_code: next(poll_seq))
    monkeypatch.setattr(
        GitHubClient,
        "get_authenticated_user",
        lambda _self: (
            {
                "id": 999,
                "login": "realuser",
                "name": "Real User",
                "avatar_url": "https://avatars.githubusercontent.com/u/999",
                "html_url": "https://github.com/realuser",
            },
            ["repo", "read:user"],
        ),
    )

    app = create_app()
    client = TestClient(app)

    start = client.post("/api/github/device/start", json={"github_username": "@realuser"})
    assert start.status_code == 200
    assert start.json()["user_code"] == "ABCD-1234"
    assert start.json()["expected_username"] == "realuser"

    # 1. Pending
    p1 = client.post("/api/github/device/poll", json={"device_code": "devcode-123456", "expected_username": "realuser"})
    assert p1.status_code == 200
    assert p1.json()["status"] == "pending"

    # 2. Username mismatch guard
    p2 = client.post("/api/github/device/poll", json={"device_code": "devcode-123456", "expected_username": "otheruser"})
    assert p2.status_code == 200
    assert p2.json()["status"] == "mismatch"

    # 3. Matching user -> connected & raw token NEVER exposed!
    p3 = client.post("/api/github/device/poll", json={"device_code": "devcode-123456", "expected_username": "realuser"})
    assert p3.status_code == 200
    assert p3.json()["status"] == "connected"
    assert p3.json()["connection"]["account"]["login"] == "realuser"
    assert p3.json()["connection"]["account"]["auth_method"] == "oauth_device"
    assert "DeviceFlowSecretToken" not in p3.text

    config_mod.get_settings.cache_clear()


def test_github_issue_creation_batch_and_auto_pr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from app.models.entities import AnalysisJob, Finding, Repository

    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "IssueAutoPrTestToken")
    config_mod.get_settings.cache_clear()

    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'test.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    monkeypatch.setattr(session_mod, "engine", test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    monkeypatch.setattr(session_mod, "SessionLocal", TestSession)
    session_mod.init_db()

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("import os\n\ndef hello():\n    return 'hi'\n", encoding="utf-8")

    with TestSession() as db:
        repo = Repository(
            id="repo-gh-1",
            repository_name="demo",
            repository_url="https://github.com/octo/demo",
            source_type="github",
            local_path=str(repo_dir),
            default_branch="main",
            total_files=1,
        )
        job = AnalysisJob(
            id="job-gh-1",
            repository_id=repo.id,
            status="COMPLETED",
        )
        f1 = Finding(
            id="find-gh-1",
            analysis_id=job.id,
            file_path="app.py",
            line_start=1,
            line_end=1,
            category="DEAD_CODE",
            severity="HIGH",
            confidence=0.95,
            title="Unused import 'os'",
            description="Module 'os' is imported but never used.",
            status="OPEN",
        )
        f2 = Finding(
            id="find-gh-2",
            analysis_id=job.id,
            file_path="app.py",
            line_start=3,
            line_end=4,
            category="SECURITY",
            severity="CRITICAL",
            confidence=0.92,
            title="Example critical issue",
            description="Needs review.",
            status="OPEN",
        )
        db.add_all([repo, job, f1, f2])
        db.commit()

    created_issues: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        GitHubClient,
        "create_issue",
        lambda _self, owner, repo, title, body, labels=None: (
            created_issues.append((owner, repo, title)) or (len(created_issues), f"https://github.com/{owner}/{repo}/issues/{len(created_issues)}")
        ),
    )
    monkeypatch.setattr(GitHubClient, "get_branch_sha", lambda _self, owner, repo, branch: "abc123")
    monkeypatch.setattr(GitHubClient, "create_branch", lambda _self, owner, repo, branch_name, from_sha: {"ref": branch_name})
    monkeypatch.setattr(GitHubClient, "get_file_sha", lambda _self, owner, repo, file_path, ref: "sha1")
    monkeypatch.setattr(GitHubClient, "commit_file", lambda _self, owner, repo, file_path, content, message, branch, existing_sha=None: "commit1")
    monkeypatch.setattr(
        GitHubClient,
        "create_pull_request",
        lambda _self, owner, repo, title, body, head, base: (77, f"https://github.com/{owner}/{repo}/pull/77"),
    )

    app = create_app()
    client = TestClient(app)

    # Dry-run single issue
    dry_iss = client.post("/api/github/findings/find-gh-1/issue", json={"dry_run": True})
    assert dry_iss.status_code == 200
    assert dry_iss.json()["dry_run"] is True
    assert "https://github.com/octo/demo/blob/main/app.py#L1" in dry_iss.json()["body"]

    # Live single issue
    live_iss = client.post("/api/github/findings/find-gh-1/issue", json={})
    assert live_iss.status_code == 200
    assert live_iss.json()["issue_number"] == 1
    assert live_iss.json()["issue_url"] == "https://github.com/octo/demo/issues/1"

    # Batch create issues (capped at 1)
    batch = client.post("/api/github/job-gh-1/issues", json={"min_severity": "HIGH", "max_issues": 1})
    assert batch.status_code == 200
    assert batch.json()["created_count"] == 1
    assert batch.json()["skipped_count"] == 1

    # Refuse base branch on auto-pr
    bad_pr = client.post("/api/github/findings/find-gh-1/auto-pr", json={"branch_name": "main"})
    assert bad_pr.status_code == 400

    # Live one-click Fix & Open PR
    auto_pr = client.post("/api/github/findings/find-gh-1/auto-pr", json={"use_llm": False})
    assert auto_pr.status_code == 200
    body = auto_pr.json()
    assert body["pull_request_number"] == 77
    assert body["pull_request_url"] == "https://github.com/octo/demo/pull/77"
    assert body["branch_name"].startswith("codesentinel/fix-")
    assert body["commit_sha"] == "commit1"

    config_mod.get_settings.cache_clear()


def test_github_connection_hides_undecryptable_token_and_maps_401(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from app.core.token_crypto import decrypt_token
    from app.github.client import GitHubAPIError
    from app.models.entities import GitHubConnection

    monkeypatch.setenv("STORAGE_DIR", str(tmp_path / "repos"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'test.db'}")
    monkeypatch.setenv("SECRET_KEY", "current-secret-key-value-123456")
    config_mod.get_settings.cache_clear()

    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'test.db'}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    monkeypatch.setattr(session_mod, "engine", test_engine)
    TestSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    monkeypatch.setattr(session_mod, "SessionLocal", TestSession)
    session_mod.init_db()

    # Insert a row encrypted with an unknown key -> decrypt_token returns None
    with TestSession() as db:
        db.add(
            GitHubConnection(
                github_user_id="1",
                login="ghost",
                auth_method="oauth_device",
                scopes=["repo"],
                encrypted_token="not-a-valid-fernet-token",  # noqa: S106
            )
        )
        db.commit()

    assert decrypt_token("not-a-valid-fernet-token") is None

    app = create_app()
    client = TestClient(app)

    conn = client.get("/api/github/connection")
    assert conn.status_code == 200
    assert conn.json()["connected"] is False

    # Revoked/expired GitHub token on /repos returns 401 (not 502)
    monkeypatch.setenv("GITHUB_TOKEN", "gho_" + "ExpiredTokenExample")
    config_mod.get_settings.cache_clear()
    monkeypatch.setattr(
        GitHubClient,
        "list_user_repositories",
        lambda _self, per_page=100, page=1: (_ for _ in ()).throw(
            GitHubAPIError("GitHub API returned HTTP 401 for GET /user/repos.")
        ),
    )
    repos = client.get("/api/github/repos")
    assert repos.status_code == 401
    assert "expired" in repos.json()["detail"].lower()

    config_mod.get_settings.cache_clear()
