"""Pydantic schemas for Phase 9 GitHub integration, PR creation, and automated PR review."""

from __future__ import annotations

from pydantic import BaseModel, Field


class GitHubStatusResponse(BaseModel):
    token_configured: bool
    webhook_secret_configured: bool
    oauth_configured: bool = False
    account_connected: bool = False
    api_base: str
    required_permissions: list[str] = Field(
        default_factory=lambda: ["contents:write (for PR branches)", "pull_requests:write (for PRs & reviews)"]
    )


class GitHubAccountProfile(BaseModel):
    github_user_id: str
    login: str
    name: str | None = None
    avatar_url: str | None = None
    html_url: str | None = None
    email: str | None = None
    auth_method: str  # oauth | pat
    scopes: list[str] = Field(default_factory=list)
    connected_at: str


class GitHubConnectionResponse(BaseModel):
    connected: bool
    oauth_configured: bool
    device_flow_configured: bool = False
    env_token_configured: bool
    account: GitHubAccountProfile | None = None


class StartDeviceFlowRequest(BaseModel):
    github_username: str | None = Field(default=None, max_length=100)
    client_id: str | None = Field(default=None, max_length=100)


class StartDeviceFlowResponse(BaseModel):
    device_code: str
    user_code: str
    verification_uri: str
    expires_in: int
    interval: int
    expected_username: str | None = None


class PollDeviceFlowRequest(BaseModel):
    device_code: str = Field(min_length=6, max_length=200)
    client_id: str | None = Field(default=None, max_length=100)
    expected_username: str | None = Field(default=None, max_length=100)


class PollDeviceFlowResponse(BaseModel):
    status: str  # pending | slow_down | connected | expired | denied | mismatch | error
    message: str = ""
    interval: int | None = None
    connection: GitHubConnectionResponse | None = None


class ConnectGitHubTokenRequest(BaseModel):
    token: str = Field(min_length=10, max_length=300)


class GitHubRemoteRepo(BaseModel):
    id: int
    name: str
    full_name: str
    owner: str
    description: str | None = None
    html_url: str
    clone_url: str
    default_branch: str
    language: str | None = None
    private: bool = False
    stargazers_count: int = 0
    updated_at: str | None = None


class ImportGitHubRepoRequest(BaseModel):
    full_name: str = Field(min_length=3, max_length=220)
    clone_url: str = Field(min_length=10, max_length=500)
    branch: str | None = Field(default=None, max_length=120)
    repository_name: str | None = Field(default=None, max_length=200)


class CreatePullRequestRequest(BaseModel):
    owner: str | None = Field(default=None, max_length=100)
    repo: str | None = Field(default=None, max_length=120)
    base_branch: str = Field(default="main", min_length=1, max_length=100)
    branch_name: str | None = Field(default=None, max_length=120)
    title: str | None = Field(default=None, max_length=200)
    body: str | None = Field(default=None, max_length=5000)
    patch_ids: list[str] = Field(default_factory=list)  # Empty = include all APPROVED patches
    dry_run: bool = False  # Preview PR plan without calling GitHub API


class PullRequestFileChange(BaseModel):
    patch_id: str
    finding_title: str
    file_path: str
    commit_sha: str | None = None


class CreatePullRequestResponse(BaseModel):
    dry_run: bool
    owner: str
    repo: str
    base_branch: str
    branch_name: str
    title: str
    body: str
    pull_request_number: int | None = None
    pull_request_url: str | None = None
    files_changed: int
    changes: list[PullRequestFileChange] = Field(default_factory=list)


class ReviewPullRequestRequest(BaseModel):
    owner: str = Field(min_length=1, max_length=100)
    repo: str = Field(min_length=1, max_length=120)
    pull_number: int = Field(ge=1)
    post_comments: bool = False
    max_comments: int = Field(default=20, ge=1, le=50)


class PRInlineComment(BaseModel):
    path: str
    line: int
    side: str = "RIGHT"
    severity: str
    category: str
    title: str
    body: str


class PullRequestReviewResponse(BaseModel):
    owner: str
    repo: str
    pull_number: int
    head_sha: str
    files_reviewed: int
    total_findings_on_diff: int
    posted_to_github: bool = False
    review_url: str | None = None
    summary: str
    comments: list[PRInlineComment] = Field(default_factory=list)


class WebhookResponse(BaseModel):
    accepted: bool
    event: str
    action: str | None = None
    message: str


class CreateIssueRequest(BaseModel):
    owner: str | None = Field(default=None, max_length=100)
    repo: str | None = Field(default=None, max_length=120)
    title: str | None = Field(default=None, max_length=240)
    body: str | None = Field(default=None, max_length=10000)
    labels: list[str] = Field(default_factory=list)
    dry_run: bool = False


class CreateIssueResponse(BaseModel):
    dry_run: bool
    owner: str
    repo: str
    finding_id: str
    title: str
    body: str
    issue_number: int | None = None
    issue_url: str | None = None


class BatchCreateIssuesRequest(BaseModel):
    owner: str | None = Field(default=None, max_length=100)
    repo: str | None = Field(default=None, max_length=120)
    finding_ids: list[str] = Field(default_factory=list)
    min_severity: str = Field(default="HIGH", pattern="^(CRITICAL|HIGH|MEDIUM|LOW|INFO)$")
    max_issues: int = Field(default=10, ge=1, le=25)
    dry_run: bool = False


class BatchCreateIssuesResponse(BaseModel):
    dry_run: bool
    owner: str
    repo: str
    created_count: int
    skipped_count: int
    issues: list[CreateIssueResponse] = Field(default_factory=list)


class AutoFixPullRequestRequest(BaseModel):
    owner: str | None = Field(default=None, max_length=100)
    repo: str | None = Field(default=None, max_length=120)
    base_branch: str | None = Field(default=None, max_length=100)
    branch_name: str | None = Field(default=None, max_length=120)
    use_llm: bool = True
    dry_run: bool = False


class AutoFixPullRequestResponse(BaseModel):
    dry_run: bool
    owner: str
    repo: str
    finding_id: str
    patch_id: str
    strategy: str
    base_branch: str
    branch_name: str
    title: str
    pull_request_number: int | None = None
    pull_request_url: str | None = None
    file_path: str
    commit_sha: str | None = None
