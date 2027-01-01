"""GitHub integration API routes: OAuth account linking, PAT linking, repo picker, PR creation & review."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import quote, urlencode

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.agents.refactoring_agent import PatchGenerationError, RefactoringAgent
from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.core.config import get_settings
from app.core.token_crypto import (
    decrypt_token,
    encrypt_token,
    generate_oauth_state,
    verify_oauth_state,
)
from app.database.session import get_db
from app.github.client import GitHubAPIError, GitHubClient, parse_owner_repo
from app.github.pr_reviewer import PullRequestReviewer, verify_webhook_signature
from app.models.entities import AnalysisJob, Finding, GitHubConnection, Patch, Repository
from app.schemas.finding import ValidationStatus
from app.schemas.github import (
    AutoFixPullRequestRequest,
    AutoFixPullRequestResponse,
    BatchCreateIssuesRequest,
    BatchCreateIssuesResponse,
    ConnectGitHubTokenRequest,
    CreateIssueRequest,
    CreateIssueResponse,
    CreatePullRequestRequest,
    CreatePullRequestResponse,
    GitHubAccountProfile,
    GitHubConnectionResponse,
    GitHubRemoteRepo,
    GitHubStatusResponse,
    ImportGitHubRepoRequest,
    PollDeviceFlowRequest,
    PollDeviceFlowResponse,
    PullRequestFileChange,
    PullRequestReviewResponse,
    ReviewPullRequestRequest,
    StartDeviceFlowRequest,
    StartDeviceFlowResponse,
    WebhookResponse,
)

from app.schemas.patch import PatchStatus
from app.schemas.repository import RepositoryDetailResponse
from app.services.intake_service import IntakeError, RepositoryIntakeService

_SAFE_CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{6,100}$")
router = APIRouter(prefix="/github", tags=["github"])


def _get_active_connection(db: Session) -> GitHubConnection | None:
    conn = db.scalars(
        select(GitHubConnection).order_by(GitHubConnection.connected_at.desc())
    ).first()
    if conn is not None and not decrypt_token(conn.encrypted_token):
        return None
    return conn


def resolve_github_token(db: Session) -> str | None:
    """Return the linked account's decrypted token if present, otherwise env GITHUB_TOKEN."""
    conn = _get_active_connection(db)
    if conn is not None:
        token = decrypt_token(conn.encrypted_token)
        if token:
            return token
    env_tok = get_settings().github_token.strip()
    return env_tok or None


def _to_profile(conn: GitHubConnection) -> GitHubAccountProfile:
    return GitHubAccountProfile(
        github_user_id=conn.github_user_id,
        login=conn.login,
        name=conn.name,
        avatar_url=conn.avatar_url,
        html_url=conn.html_url,
        email=conn.email,
        auth_method=conn.auth_method,
        scopes=list(conn.scopes or []),
        connected_at=conn.connected_at.isoformat(),
    )


def _save_connection(
    db: Session,
    user_data: dict,
    token: str,
    auth_method: str,
    scopes: list[str],
) -> GitHubConnection:
    # Single active linked GitHub account per local workspace.
    db.execute(delete(GitHubConnection))
    conn = GitHubConnection(
        github_user_id=str(user_data.get("id") or ""),
        login=str(user_data.get("login") or ""),
        name=user_data.get("name"),
        avatar_url=user_data.get("avatar_url"),
        html_url=user_data.get("html_url"),
        email=user_data.get("email"),
        auth_method=auth_method,
        scopes=scopes,
        encrypted_token=encrypt_token(token),
    )
    db.add(conn)
    db.commit()
    db.refresh(conn)
    return conn


@router.get("/status", response_model=GitHubStatusResponse)
def get_github_status(db: Session = Depends(get_db)) -> GitHubStatusResponse:
    """Report GitHub integration status without exposing any secrets."""
    settings = get_settings()
    conn = _get_active_connection(db)
    oauth_ok = bool(settings.github_client_id.strip() and settings.github_client_secret.strip())
    effective_token = bool(resolve_github_token(db))
    return GitHubStatusResponse(
        token_configured=effective_token,
        webhook_secret_configured=bool(settings.github_webhook_secret.strip()),
        oauth_configured=oauth_ok,
        account_connected=conn is not None,
        api_base=settings.github_api_base,
    )


def _connection_payload(db: Session) -> GitHubConnectionResponse:
    settings = get_settings()
    conn = _get_active_connection(db)
    cid = settings.github_client_id.strip()
    oauth_ok = bool(cid and settings.github_client_secret.strip())
    return GitHubConnectionResponse(
        connected=conn is not None,
        oauth_configured=oauth_ok,
        device_flow_configured=bool(cid),
        env_token_configured=bool(settings.github_token.strip()),
        account=_to_profile(conn) if conn else None,
    )


@router.get("/connection", response_model=GitHubConnectionResponse)
def get_github_connection(db: Session = Depends(get_db)) -> GitHubConnectionResponse:
    """Return the linked GitHub account profile (never exposes raw access tokens)."""
    return _connection_payload(db)


@router.post("/connection/token", response_model=GitHubConnectionResponse)
def connect_github_with_token(
    request: ConnectGitHubTokenRequest,
    db: Session = Depends(get_db),
) -> GitHubConnectionResponse:
    """Verify a GitHub Personal Access Token live against /user and link the account securely."""
    settings = get_settings()
    token = request.token.strip()
    client = GitHubClient(settings, token_override=token)
    try:
        user_data, scopes = client.get_authenticated_user()
    except GitHubAPIError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    _save_connection(db, user_data, token, auth_method="pat", scopes=scopes)
    return _connection_payload(db)


@router.delete("/connection", response_model=GitHubConnectionResponse)
def disconnect_github(db: Session = Depends(get_db)) -> GitHubConnectionResponse:
    """Unlink the connected GitHub account and wipe its encrypted token from the database."""
    db.execute(delete(GitHubConnection))
    db.commit()
    return _connection_payload(db)


@router.post("/device/start", response_model=StartDeviceFlowResponse)
def start_github_device_flow(request: StartDeviceFlowRequest) -> StartDeviceFlowResponse:
    """Start GitHub Device Authorization Flow so users approve linking directly on github.com."""
    settings = get_settings()
    client_id = (request.client_id or "").strip() or settings.github_client_id.strip()
    if not client_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "A GitHub OAuth App Client ID is required to ask GitHub for authorization. "
                "Create one at github.com/settings/applications/new with 'Enable Device Flow' checked, "
                "then paste the Client ID here (or set GITHUB_CLIENT_ID in .env)."
            ),
        )
    if not _SAFE_CLIENT_ID_RE.match(client_id):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid GitHub OAuth Client ID format.")

    expected_user = (request.github_username or "").strip().lstrip("@") or None
    client = GitHubClient(settings, token_override="")
    try:
        data = client.start_device_flow(client_id=client_id)
    except GitHubAPIError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return StartDeviceFlowResponse(
        device_code=str(data["device_code"]),
        user_code=str(data["user_code"]),
        verification_uri=str(data.get("verification_uri") or "https://github.com/login/device"),
        expires_in=int(data.get("expires_in") or 900),
        interval=int(data.get("interval") or 5),
        expected_username=expected_user,
    )


@router.post("/device/poll", response_model=PollDeviceFlowResponse)
def poll_github_device_flow(
    request: PollDeviceFlowRequest,
    db: Session = Depends(get_db),
) -> PollDeviceFlowResponse:
    """Poll GitHub once until the user authorizes CodeSentinel AI on github.com/login/device."""
    settings = get_settings()
    client_id = (request.client_id or "").strip() or settings.github_client_id.strip()
    if not client_id or not _SAFE_CLIENT_ID_RE.match(client_id):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Valid GitHub OAuth Client ID required.")

    client = GitHubClient(settings, token_override="")
    try:
        data = client.poll_device_token(client_id=client_id, device_code=request.device_code.strip())
    except GitHubAPIError as exc:
        return PollDeviceFlowResponse(status="error", message=str(exc))

    access_token = str(data.get("access_token") or "")
    if not access_token:
        err = str(data.get("error") or "authorization_pending")
        if err == "authorization_pending":
            return PollDeviceFlowResponse(status="pending", message="Waiting for you to authorize on GitHub...")
        if err == "slow_down":
            return PollDeviceFlowResponse(
                status="slow_down",
                message="Polling adjusted per GitHub rate guidance.",
                interval=int(data.get("interval") or 10),
            )
        if err == "expired_token":
            return PollDeviceFlowResponse(status="expired", message="Verification code expired. Please request a new code.")
        if err == "access_denied":
            return PollDeviceFlowResponse(status="denied", message="Authorization was declined on GitHub.")
        return PollDeviceFlowResponse(
            status="error",
            message=str(data.get("error_description") or err),
        )

    # Fetch verified account profile from GitHub.
    authed = GitHubClient(settings, token_override=access_token)
    try:
        user_data, header_scopes = authed.get_authenticated_user()
    except GitHubAPIError as exc:
        return PollDeviceFlowResponse(status="error", message=str(exc))

    actual_login = str(user_data.get("login") or "")
    expected = (request.expected_username or "").strip().lstrip("@")
    if expected and actual_login.lower() != expected.lower():
        return PollDeviceFlowResponse(
            status="mismatch",
            message=(
                f"You entered GitHub ID '@{expected}', but authorized '@{actual_login}'. "
                "Please sign into the matching account on GitHub and try again."
            ),
        )

    raw_scopes = str(data.get("scope") or "")
    oauth_scopes = [s.strip() for s in raw_scopes.split(",") if s.strip()]
    scopes = sorted(set(oauth_scopes or header_scopes))
    _save_connection(db, user_data, access_token, auth_method="oauth_device", scopes=scopes)
    return PollDeviceFlowResponse(
        status="connected",
        message=f"GitHub account @{actual_login} linked successfully.",
        connection=_connection_payload(db),
    )


@router.get("/oauth/start")
def start_github_oauth(
    json_mode: bool = Query(default=False, alias="json"),
    next_path: str = Query(default="/repositories", alias="next"),
):
    """Initiate GitHub OAuth 2.0 authorization with an HMAC-signed CSRF state token."""
    settings = get_settings()
    client_id = settings.github_client_id.strip()
    client_secret = settings.github_client_secret.strip()
    if not client_id or not client_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "GitHub OAuth App is not configured on the server. Set GITHUB_CLIENT_ID and "
                "GITHUB_CLIENT_SECRET in .env, or connect directly with a Personal Access Token."
            ),
        )
    state = generate_oauth_state()
    params = urlencode(
        {
            "client_id": client_id,
            "redirect_uri": settings.github_oauth_redirect_uri,
            "scope": "repo read:user user:email",
            "state": state,
        }
    )
    auth_url = f"https://github.com/login/oauth/authorize?{params}"
    if json_mode:
        return {"auth_url": auth_url, "next": next_path}
    return RedirectResponse(url=auth_url, status_code=status.HTTP_302_FOUND)


@router.get("/oauth/callback")
def github_oauth_callback(
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: Session = Depends(get_db),
):
    """Handle GitHub OAuth callback, verify CSRF state, save encrypted token, and redirect back to UI."""
    settings = get_settings()
    frontend = settings.frontend_url.rstrip("/")

    if error:
        return RedirectResponse(
            url=f"{frontend}/repositories?{urlencode({'github': 'error', 'reason': error})}",
            status_code=status.HTTP_302_FOUND,
        )
    if not code or not verify_oauth_state(state):
        return RedirectResponse(
            url=f"{frontend}/repositories?{urlencode({'github': 'error', 'reason': 'invalid_state'})}",
            status_code=status.HTTP_302_FOUND,
        )

    try:
        anon_client = GitHubClient(settings, token_override="")
        access_token, oauth_scopes = anon_client.exchange_oauth_code(
            client_id=settings.github_client_id.strip(),
            client_secret=settings.github_client_secret.strip(),
            code=code,
            redirect_uri=settings.github_oauth_redirect_uri,
        )
        authed_client = GitHubClient(settings, token_override=access_token)
        user_data, header_scopes = authed_client.get_authenticated_user()
        scopes = sorted(set(oauth_scopes or header_scopes))
        _save_connection(db, user_data, access_token, auth_method="oauth", scopes=scopes)
    except GitHubAPIError as exc:
        return RedirectResponse(
            url=f"{frontend}/repositories?{urlencode({'github': 'error', 'reason': str(exc)[:120]})}",
            status_code=status.HTTP_302_FOUND,
        )

    return RedirectResponse(
        url=f"{frontend}/repositories?github=connected",
        status_code=status.HTTP_302_FOUND,
    )


@router.get("/repos", response_model=list[GitHubRemoteRepo])
def list_linked_github_repos(
    q: str = Query(default=""),
    visibility: str = Query(default="all"),  # all | public | private
    db: Session = Depends(get_db),
) -> list[GitHubRemoteRepo]:
    """List repositories from the user's linked GitHub account (public & private)."""
    token = resolve_github_token(db)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Connect your GitHub account first to browse repositories.",
        )
    client = GitHubClient(token_override=token)
    try:
        raw_repos = client.list_user_repositories(per_page=100, page=1)
    except GitHubAPIError as exc:
        if "HTTP 401" in str(exc):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Your GitHub authorization expired or was revoked. Please disconnect and reconnect your GitHub account.",
            ) from exc
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    query = q.strip().lower()
    vis = visibility.strip().lower()
    out: list[GitHubRemoteRepo] = []
    for item in raw_repos:
        is_priv = bool(item.get("private"))
        if vis == "public" and is_priv:
            continue
        if vis == "private" and not is_priv:
            continue
        full_name = str(item.get("full_name") or "")
        desc = item.get("description")
        lang = item.get("language")
        if query and query not in full_name.lower() and query not in str(desc or "").lower() and query not in str(lang or "").lower():
            continue
        owner_obj = item.get("owner") or {}
        out.append(
            GitHubRemoteRepo(
                id=int(item.get("id") or 0),
                name=str(item.get("name") or ""),
                full_name=full_name,
                owner=str(owner_obj.get("login") or full_name.split("/")[0]),
                description=str(desc) if desc else None,
                html_url=str(item.get("html_url") or ""),
                clone_url=str(item.get("clone_url") or item.get("html_url") or ""),
                default_branch=str(item.get("default_branch") or "main"),
                language=str(lang) if lang else None,
                private=is_priv,
                stargazers_count=int(item.get("stargazers_count") or 0),
                updated_at=str(item.get("updated_at") or "") or None,
            )
        )
    return out


@router.post("/repos/import", response_model=RepositoryDetailResponse, status_code=status.HTTP_201_CREATED)
def import_linked_github_repo(
    request: ImportGitHubRepoRequest,
    db: Session = Depends(get_db),
) -> RepositoryDetailResponse:
    """Clone a repository selected from the user's linked GitHub account (works for private repos)."""
    token = resolve_github_token(db)
    intake_service = RepositoryIntakeService()
    try:
        intake = intake_service.ingest_git_url(
            repository_url=request.clone_url,
            branch=request.branch,
            repository_name=request.repository_name or request.full_name.split("/")[-1],
            token_override=token,
        )
    except IntakeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    context_map = RepositoryUnderstandingAgent().analyze(intake.local_path, intake.repository_name)
    repo = Repository(
        id=intake.repository_id,
        repository_name=intake.repository_name,
        repository_url=intake.repository_url,
        source_type="github",
        local_path=str(intake.local_path),
        default_branch=intake.default_branch,
        language=context_map.primary_language,
        languages=list(context_map.languages.keys()),
        frameworks=context_map.frameworks,
        context_map=context_map.model_dump(),
        total_files=context_map.total_files,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    return RepositoryDetailResponse.model_validate(repo)


@router.post("/{analysis_id}/pull-request", response_model=CreatePullRequestResponse)
def create_pull_request_from_approved_patches(
    analysis_id: str,
    request: CreatePullRequestRequest | None = None,
    db: Session = Depends(get_db),
) -> CreatePullRequestResponse:
    """Create a branch and open a GitHub PR containing ONLY human-approved patches."""
    req = request or CreatePullRequestRequest()
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
    repo = db.get(Repository, job.repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    owner, repo_name = req.owner, req.repo
    if not owner or not repo_name:
        parsed = parse_owner_repo(repo.repository_url)
        if parsed is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Specify 'owner' and 'repo' or connect a GitHub repository URL.",
            )
        owner, repo_name = parsed

    stmt = (
        select(Patch, Finding)
        .join(Finding, Patch.finding_id == Finding.id)
        .where(
            Finding.analysis_id == analysis_id,
            Patch.approved_by_user.is_(True),
            Patch.status == PatchStatus.APPROVED.value,
        )
    )
    if req.patch_ids:
        stmt = stmt.where(Patch.id.in_(req.patch_ids))
    rows = db.execute(stmt).all()
    if not rows:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="No human-approved patches available for PR creation. Approve at least one patch first.",
        )

    branch_name = req.branch_name or f"codesentinel/fixes-{analysis_id[:8]}"
    if branch_name == req.base_branch:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refusing to commit directly to the base branch. Use a separate feature branch.",
        )

    title = req.title or f"CodeSentinel AI: Apply {len(rows)} approved code fix(es)"
    summary_lines = [
        "Automated pull request generated by **CodeSentinel AI** containing only human-approved patches.",
        "",
        "### Included Fixes",
    ]
    summary_lines.extend(
        f"- `{f.file_path}:{f.line_start}` — {f.title} (validation: `{p.validation_status}`)"
        for p, f in rows
    )
    body = req.body or "\n".join(summary_lines)

    if req.dry_run:
        return CreatePullRequestResponse(
            dry_run=True,
            owner=owner,
            repo=repo_name,
            base_branch=req.base_branch,
            branch_name=branch_name,
            title=title,
            body=body,
            files_changed=len(rows),
            changes=[
                PullRequestFileChange(
                    patch_id=p.id,
                    finding_title=f.title,
                    file_path=f.file_path,
                )
                for p, f in rows
            ],
        )

    token = resolve_github_token(db)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Link your GitHub account (or set GITHUB_TOKEN) to create Pull Requests. Use dry_run=true to preview.",
        )

    # Prevent multiple full-file patches targeting the same file from silently overwriting each other.
    seen_files: set[str] = set()
    dup_files: list[str] = []
    for _p, f in rows:
        norm_path = f.file_path.replace("\\", "/").lstrip("/")
        if norm_path in seen_files and norm_path not in dup_files:
            dup_files.append(norm_path)
        seen_files.add(norm_path)
    if dup_files:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Multiple approved patches target the same file ({', '.join(dup_files)}). "
                "Keep only one approved patch per file (or merge manually) before opening a single PR."
            ),
        )

    client = GitHubClient(token_override=token)
    try:
        base_sha = client.get_branch_sha(owner, repo_name, req.base_branch)
        client.create_branch(owner, repo_name, branch_name, base_sha)

        changes: list[PullRequestFileChange] = []
        for p, f in rows:
            existing_sha = client.get_file_sha(owner, repo_name, f.file_path, branch_name)
            commit_sha = client.commit_file(
                owner=owner,
                repo=repo_name,
                file_path=f.file_path,
                content=p.modified_code,
                message=f"fix: {f.title[:100]}",
                branch=branch_name,
                existing_sha=existing_sha,
            )
            changes.append(
                PullRequestFileChange(
                    patch_id=p.id,
                    finding_title=f.title,
                    file_path=f.file_path,
                    commit_sha=commit_sha,
                )
            )

        pr_number, pr_url = client.create_pull_request(
            owner=owner,
            repo=repo_name,
            title=title,
            body=body,
            head=branch_name,
            base=req.base_branch,
        )
    except GitHubAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return CreatePullRequestResponse(
        dry_run=False,
        owner=owner,
        repo=repo_name,
        base_branch=req.base_branch,
        branch_name=branch_name,
        title=title,
        body=body,
        pull_request_number=pr_number,
        pull_request_url=pr_url,
        files_changed=len(changes),
        changes=changes,
    )


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _build_github_blob_url(
    owner: str,
    repo: str,
    ref: str,
    file_path: str,
    line_start: int,
    line_end: int,
) -> str:
    enc_ref = "/".join(quote(seg, safe="") for seg in (ref or "main").split("/") if seg)
    enc_path = "/".join(quote(seg, safe="") for seg in file_path.replace("\\", "/").lstrip("/").split("/") if seg)
    anchor = f"#L{line_start}-L{line_end}" if line_end > line_start else f"#L{line_start}"
    return f"https://github.com/{quote(owner, safe='')}/{quote(repo, safe='')}/blob/{enc_ref}/{enc_path}{anchor}"


def _build_finding_issue_body(
    finding: Finding,
    owner: str,
    repo: str,
    ref: str,
) -> str:
    line_link = _build_github_blob_url(owner, repo, ref, finding.file_path, finding.line_start, finding.line_end)
    line_label = (
        f"{finding.line_start}-{finding.line_end}"
        if finding.line_end > finding.line_start
        else str(finding.line_start)
    )
    sections = [
        f"Automated issue created by **CodeSentinel AI** for a `{finding.severity}` `{finding.category}` finding.",
        "",
        f"- **Location**: [`{finding.file_path}:{line_label}`]({line_link})",
        f"- **Confidence**: {round(finding.confidence * 100)}%",
        f"- **Verification Tier**: `{finding.verification_tier or 'LIKELY'}`",
    ]
    if finding.detection_sources:
        sections.append(f"- **Sources**: {', '.join(f'`{s}`' for s in finding.detection_sources)}")
    sections.extend(["", "### Summary", finding.description or finding.title])
    if finding.impact:
        sections.extend(["", "### Potential Impact", finding.impact])
    if finding.evidence:
        sections.extend(["", "### Evidence", "```", finding.evidence.strip(), "```"])
    if finding.recommended_fix:
        sections.extend(["", "### Recommended Fix", finding.recommended_fix])
    return "\n".join(sections)


def _resolve_repo_owner_name(
    repo: Repository,
    req_owner: str | None,
    req_repo: str | None,
) -> tuple[str, str]:
    o = (req_owner or "").strip()
    r = (req_repo or "").strip()
    if o and r:
        return o, r
    parsed = parse_owner_repo(repo.repository_url)
    if parsed is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Specify 'owner' and 'repo' or connect a GitHub repository URL.",
        )
    return parsed


@router.post("/findings/{finding_id}/issue", response_model=CreateIssueResponse)
def create_issue_for_finding(
    finding_id: str,
    request: CreateIssueRequest | None = None,
    db: Session = Depends(get_db),
) -> CreateIssueResponse:
    """Create a GitHub Issue directly from a single CodeSentinel AI finding."""
    req = request or CreateIssueRequest()
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    job = db.get(AnalysisJob, finding.analysis_id)
    repo = db.get(Repository, job.repository_id) if job else None
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    owner, repo_name = _resolve_repo_owner_name(repo, req.owner, req.repo)
    ref = job.commit_sha or repo.default_branch or "main"
    title = req.title or f"[{finding.severity}] {finding.title}"[:240]
    body = req.body or _build_finding_issue_body(finding, owner, repo_name, ref)

    if req.dry_run:
        return CreateIssueResponse(
            dry_run=True,
            owner=owner,
            repo=repo_name,
            finding_id=finding.id,
            title=title,
            body=body,
        )

    token = resolve_github_token(db)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Connect your GitHub account first to create Issues. Use dry_run=true to preview.",
        )

    client = GitHubClient(token_override=token)
    try:
        issue_number, issue_url = client.create_issue(
            owner=owner,
            repo=repo_name,
            title=title,
            body=body,
            labels=req.labels or None,
        )
    except GitHubAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return CreateIssueResponse(
        dry_run=False,
        owner=owner,
        repo=repo_name,
        finding_id=finding.id,
        title=title,
        body=body,
        issue_number=issue_number,
        issue_url=issue_url,
    )


@router.post("/{analysis_id}/issues", response_model=BatchCreateIssuesResponse)
def batch_create_issues(
    analysis_id: str,
    request: BatchCreateIssuesRequest | None = None,
    db: Session = Depends(get_db),
) -> BatchCreateIssuesResponse:
    """Create GitHub Issues in batch for selected or high-severity findings in an analysis."""
    req = request or BatchCreateIssuesRequest()
    job = db.get(AnalysisJob, analysis_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Analysis job not found.")
    repo = db.get(Repository, job.repository_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    owner, repo_name = _resolve_repo_owner_name(repo, req.owner, req.repo)
    ref = job.commit_sha or repo.default_branch or "main"

    stmt = select(Finding).where(Finding.analysis_id == analysis_id)
    if req.finding_ids:
        stmt = stmt.where(Finding.id.in_(req.finding_ids))
    findings = list(db.scalars(stmt).all())

    if not req.finding_ids:
        threshold = _SEVERITY_ORDER.get(req.min_severity, 1)
        findings = [f for f in findings if _SEVERITY_ORDER.get(f.severity, 4) <= threshold and f.status == "OPEN"]

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 4), -f.confidence, f.file_path, f.line_start))
    selected = findings[: req.max_issues]
    skipped = max(len(findings) - len(selected), 0)

    if not req.dry_run:
        token = resolve_github_token(db)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Connect your GitHub account first to create Issues. Use dry_run=true to preview.",
            )
        client = GitHubClient(token_override=token)
    else:
        client = None

    created: list[CreateIssueResponse] = []
    for finding in selected:
        title = f"[{finding.severity}] {finding.title}"[:240]
        body = _build_finding_issue_body(finding, owner, repo_name, ref)
        if client is None:
            created.append(
                CreateIssueResponse(
                    dry_run=True,
                    owner=owner,
                    repo=repo_name,
                    finding_id=finding.id,
                    title=title,
                    body=body,
                )
            )
            continue
        try:
            issue_number, issue_url = client.create_issue(
                owner=owner,
                repo=repo_name,
                title=title,
                body=body,
            )
        except GitHubAPIError as exc:
            raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
        created.append(
            CreateIssueResponse(
                dry_run=False,
                owner=owner,
                repo=repo_name,
                finding_id=finding.id,
                title=title,
                body=body,
                issue_number=issue_number,
                issue_url=issue_url,
            )
        )

    return BatchCreateIssuesResponse(
        dry_run=req.dry_run,
        owner=owner,
        repo=repo_name,
        created_count=len(created),
        skipped_count=skipped,
        issues=created,
    )


@router.post("/findings/{finding_id}/auto-pr", response_model=AutoFixPullRequestResponse)
def auto_fix_and_create_pr(
    finding_id: str,
    request: AutoFixPullRequestRequest | None = None,
    db: Session = Depends(get_db),
) -> AutoFixPullRequestResponse:
    """One-click flow: generate a syntax-verified fix for a finding, commit to a new branch, and open a PR."""
    req = request or AutoFixPullRequestRequest()
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    job = db.get(AnalysisJob, finding.analysis_id)
    repo = db.get(Repository, job.repository_id) if job else None
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    owner, repo_name = _resolve_repo_owner_name(repo, req.owner, req.repo)
    base_branch = (req.base_branch or repo.default_branch or "main").strip()
    branch_name = (req.branch_name or f"codesentinel/fix-{finding.id[:8]}").strip()
    if branch_name == base_branch:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Refusing to commit directly to the base branch. Use a separate feature branch.",
        )

    # Reuse an existing syntax-valid, non-rejected, non-failed patch for this finding, or generate a new one.
    existing_patch = db.scalars(
        select(Patch)
        .where(
            Patch.finding_id == finding.id,
            Patch.syntax_check_passed.is_(True),
            Patch.status != PatchStatus.REJECTED.value,
            Patch.validation_status != ValidationStatus.FAILED.value,
        )
        .order_by(Patch.created_at.desc())
    ).first()

    if existing_patch is None:
        try:
            candidate = RefactoringAgent().generate_patch(
                repo_root=Path(repo.local_path),
                finding=finding,
                use_llm=req.use_llm,
            )
        except PatchGenerationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
        if not candidate.syntax_check_passed:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Generated candidate patch failed syntax verification; refusing to open PR.",
            )
        patch = Patch(
            finding_id=finding.id,
            original_code=candidate.original_code,
            modified_code=candidate.modified_code,
            diff=candidate.diff,
            explanation=candidate.explanation,
            strategy=candidate.strategy,
            syntax_check_passed=True,
            validation_status=ValidationStatus.NOT_TESTED.value,
            approved_by_user=False,
            status=PatchStatus.PENDING_REVIEW.value,
        )
        db.add(patch)
        db.flush()
    else:
        patch = existing_patch

    line_link = _build_github_blob_url(
        owner, repo_name, job.commit_sha or base_branch, finding.file_path, finding.line_start, finding.line_end
    )
    title = f"fix: {finding.title}"[:180]
    body_lines = [
        "Automated pull request generated by **CodeSentinel AI** after user confirmation.",
        "",
        f"- **Finding**: [{finding.file_path}:{finding.line_start}]({line_link})",
        f"- **Severity / Category**: `{finding.severity}` / `{finding.category}`",
        f"- **Strategy**: `{patch.strategy or 'deterministic'}`",
    ]
    if patch.explanation:
        body_lines.extend(["", "### Fix Explanation", patch.explanation])
    if finding.description:
        body_lines.extend(["", "### Original Finding", finding.description])
    body = "\n".join(body_lines)

    if req.dry_run:
        db.commit()
        db.refresh(patch)
        return AutoFixPullRequestResponse(
            dry_run=True,
            owner=owner,
            repo=repo_name,
            finding_id=finding.id,
            patch_id=patch.id,
            strategy=patch.strategy or "deterministic",
            base_branch=base_branch,
            branch_name=branch_name,
            title=title,
            file_path=finding.file_path,
        )

    token = resolve_github_token(db)
    if not token:
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Connect your GitHub account first to open Pull Requests.",
        )

    client = GitHubClient(token_override=token)
    try:
        base_sha = client.get_branch_sha(owner, repo_name, base_branch)
        try:
            client.create_branch(owner, repo_name, branch_name, base_sha)
        except GitHubAPIError as exc:
            if "HTTP 422" not in str(exc):
                raise
            # Branch already exists from a previous attempt; retry with a short unique suffix.
            branch_name = f"{branch_name}-{patch.id[:4]}"
            client.create_branch(owner, repo_name, branch_name, base_sha)

        existing_sha = client.get_file_sha(owner, repo_name, finding.file_path, branch_name)
        commit_sha = client.commit_file(
            owner=owner,
            repo=repo_name,
            file_path=finding.file_path,
            content=patch.modified_code,
            message=title,
            branch=branch_name,
            existing_sha=existing_sha,
        )
        pr_number, pr_url = client.create_pull_request(
            owner=owner,
            repo=repo_name,
            title=title,
            body=body,
            head=branch_name,
            base=base_branch,
        )
    except GitHubAPIError as exc:
        db.commit()
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    # Mark approved only after GitHub API calls succeed.
    patch.approved_by_user = True
    patch.status = PatchStatus.APPROVED.value
    finding.status = "APPROVED_FIX"
    db.commit()
    db.refresh(patch)

    return AutoFixPullRequestResponse(
        dry_run=False,
        owner=owner,
        repo=repo_name,
        finding_id=finding.id,
        patch_id=patch.id,
        strategy=patch.strategy or "deterministic",
        base_branch=base_branch,
        branch_name=branch_name,
        title=title,
        pull_request_number=pr_number,
        pull_request_url=pr_url,
        file_path=finding.file_path,
        commit_sha=commit_sha,
    )


@router.post("/pull-request/review", response_model=PullRequestReviewResponse)
def review_github_pull_request(
    request: ReviewPullRequestRequest,
    db: Session = Depends(get_db),
) -> PullRequestReviewResponse:
    """Analyze a GitHub Pull Request diff and optionally post inline review comments."""
    token = resolve_github_token(db)
    gh_client = GitHubClient(token_override=token or "")
    reviewer = PullRequestReviewer(github_client=gh_client)
    try:
        return reviewer.review_pull_request(
            owner=request.owner,
            repo=request.repo,
            pull_number=request.pull_number,
            post_comments=request.post_comments,
            max_comments=request.max_comments,
        )
    except GitHubAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post("/webhook", response_model=WebhookResponse)
async def handle_github_webhook(
    request: Request,
    x_github_event: str = Header(default="unknown"),
    x_hub_signature_256: str | None = Header(default=None),
) -> WebhookResponse:
    """Verify GitHub HMAC-SHA256 webhook signature and acknowledge supported PR events."""
    settings = get_settings()
    secret = settings.github_webhook_secret.strip()
    raw_body = await request.body()
    if len(raw_body) > 2 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Webhook payload exceeds 2 MB limit.",
        )

    if not verify_webhook_signature(raw_body, x_hub_signature_256, secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing GitHub webhook signature.",
        )

    try:
        payload = json.loads(raw_body or b"{}")
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Malformed JSON payload.") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Webhook payload must be a JSON object.")

    action = payload.get("action")
    if x_github_event == "ping":
        return WebhookResponse(accepted=True, event="ping", action=action, message="Webhook verified successfully.")

    if x_github_event == "pull_request" and action in {"opened", "synchronize", "reopened"}:
        pr_obj = payload.get("pull_request")
        repo_obj = payload.get("repository")
        pr_num = pr_obj.get("number") if isinstance(pr_obj, dict) else None
        repo_full = repo_obj.get("full_name", "unknown") if isinstance(repo_obj, dict) else "unknown"
        return WebhookResponse(
            accepted=True,
            event="pull_request",
            action=action,
            message=f"Acknowledged PR #{pr_num} on {repo_full}. Trigger POST /api/github/pull-request/review to run review.",
        )

    return WebhookResponse(
        accepted=True,
        event=x_github_event,
        action=action,
        message=f"Event '{x_github_event}' acknowledged (no action triggered).",
    )
