"""Minimal GitHub REST API client using httpx (injectable transport for testing).

Security guarantees:
- Never logs or includes the token in exception messages.
- Enforces HTTPS on non-local API base URLs and strict request timeouts.
- Refuses invalid owner/repo/branch identifiers.
"""

from __future__ import annotations

import base64
import re
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from app.core.config import Settings, get_settings
from app.core.security import is_safe_relative_path

_SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9._\-]{1,100}$")
_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")


class GitHubAPIError(RuntimeError):
    """Raised on GitHub API failures or invalid configuration."""


def parse_owner_repo(repository_url: str | None) -> tuple[str, str] | None:
    """Extract (owner, repo) from a GitHub HTTPS repository URL."""
    if not repository_url:
        return None
    parsed = urlparse(repository_url.strip())
    if (parsed.hostname or "").lower() != "github.com":
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        return None
    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    if _SAFE_IDENT_RE.match(owner) and _SAFE_IDENT_RE.match(repo):
        return owner, repo
    return None


def validate_branch_name(branch: str) -> str:
    if not _SAFE_BRANCH_RE.match(branch) or ".." in branch or branch.startswith("/"):
        raise GitHubAPIError("Invalid Git branch name.")
    return branch


class GitHubClient:
    def __init__(
        self,
        settings: Settings | None = None,
        transport: httpx.BaseTransport | None = None,
        token_override: str | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.token = (token_override if token_override is not None else self.settings.github_token).strip()
        self.api_base = self.settings.github_api_base.strip().rstrip("/")
        self.timeout = self.settings.github_timeout_seconds
        self._transport = transport

        parsed = urlparse(self.api_base)
        is_local_http = parsed.scheme == "http" and (parsed.hostname or "") in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not is_local_http:
            raise GitHubAPIError("GitHub API base URL must use HTTPS.")

    @property
    def is_configured(self) -> bool:
        return bool(self.token)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "CodeSentinel-AI/0.9.0",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
        require_auth: bool = False,
    ) -> Any:
        if require_auth and not self.is_configured:
            raise GitHubAPIError("GITHUB_TOKEN is not configured.")
        url = f"{self.api_base}{path}"
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
                resp = client.request(
                    method,
                    url,
                    headers=self._headers(),
                    json=json_body,
                    params=params,
                )
                resp.raise_for_status()
                if not resp.content:
                    return {}
                try:
                    return resp.json()
                except ValueError as exc:
                    raise GitHubAPIError(f"GitHub API returned invalid JSON for {method} {path}.") from exc
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            raise GitHubAPIError(f"GitHub API returned HTTP {status} for {method} {path}.") from exc
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise GitHubAPIError(f"GitHub API request failed: {exc}") from exc

    def _check_repo(self, owner: str, repo: str) -> None:
        if not _SAFE_IDENT_RE.match(owner) or not _SAFE_IDENT_RE.match(repo):
            raise GitHubAPIError("Invalid GitHub owner or repository name.")

    def get_branch_sha(self, owner: str, repo: str, branch: str) -> str:
        self._check_repo(owner, repo)
        validate_branch_name(branch)
        data = self._request("GET", f"/repos/{owner}/{repo}/git/ref/heads/{branch}")
        sha = ((data.get("object") or {}).get("sha")) if isinstance(data, dict) else None
        if not sha:
            raise GitHubAPIError(f"Could not resolve HEAD SHA for branch '{branch}'.")
        return str(sha)

    def create_branch(self, owner: str, repo: str, branch_name: str, from_sha: str) -> dict[str, Any]:
        self._check_repo(owner, repo)
        validate_branch_name(branch_name)
        return self._request(
            "POST",
            f"/repos/{owner}/{repo}/git/refs",
            json_body={"ref": f"refs/heads/{branch_name}", "sha": from_sha},
            require_auth=True,
        )

    def _encode_repo_path(self, file_path: str) -> str:
        rel = file_path.replace("\\", "/").lstrip("/")
        if not is_safe_relative_path(rel):
            raise GitHubAPIError("Invalid repository file path.")
        return "/".join(quote(seg, safe="") for seg in rel.split("/") if seg)

    def get_file_sha(self, owner: str, repo: str, file_path: str, ref: str) -> str | None:
        self._check_repo(owner, repo)
        encoded_path = self._encode_repo_path(file_path)
        try:
            data = self._request(
                "GET",
                f"/repos/{owner}/{repo}/contents/{encoded_path}",
                params={"ref": ref},
            )
            return str(data["sha"]) if isinstance(data, dict) and data.get("sha") else None
        except GitHubAPIError:
            return None

    def get_file_content(self, owner: str, repo: str, file_path: str, ref: str) -> str:
        self._check_repo(owner, repo)
        encoded_path = self._encode_repo_path(file_path)
        data = self._request(
            "GET",
            f"/repos/{owner}/{repo}/contents/{encoded_path}",
            params={"ref": ref},
        )
        raw_b64 = str(data.get("content") or "") if isinstance(data, dict) else ""
        if not raw_b64:
            raise GitHubAPIError(f"No readable content returned for {file_path}.")
        return base64.b64decode(raw_b64).decode("utf-8", errors="ignore")

    def commit_file(
        self,
        owner: str,
        repo: str,
        file_path: str,
        content: str,
        message: str,
        branch: str,
        existing_sha: str | None = None,
    ) -> str | None:
        self._check_repo(owner, repo)
        validate_branch_name(branch)
        encoded_path = self._encode_repo_path(file_path)
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        payload: dict[str, Any] = {
            "message": message,
            "content": encoded,
            "branch": branch,
        }
        if existing_sha:
            payload["sha"] = existing_sha
        data = self._request(
            "PUT",
            f"/repos/{owner}/{repo}/contents/{encoded_path}",
            json_body=payload,
            require_auth=True,
        )
        commit_info = data.get("commit") if isinstance(data, dict) else None
        return str(commit_info["sha"]) if isinstance(commit_info, dict) and commit_info.get("sha") else None

    def create_pull_request(
        self,
        owner: str,
        repo: str,
        title: str,
        body: str,
        head: str,
        base: str,
    ) -> tuple[int, str]:
        self._check_repo(owner, repo)
        validate_branch_name(head)
        validate_branch_name(base)
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/pulls",
            json_body={
                "title": title,
                "body": body,
                "head": head,
                "base": base,
            },
            require_auth=True,
        )
        number = int(data.get("number") or 0)
        html_url = str(data.get("html_url") or "")
        return number, html_url

    def create_issue(
        self,
        owner: str,
        repo: str,
        title: str,
        body: str,
        labels: list[str] | None = None,
    ) -> tuple[int, str]:
        self._check_repo(owner, repo)
        payload: dict[str, Any] = {
            "title": title,
            "body": body,
        }
        if labels:
            payload["labels"] = labels
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/issues",
            json_body=payload,
            require_auth=True,
        )
        number = int(data.get("number") or 0)
        html_url = str(data.get("html_url") or "")
        return number, html_url

    def get_pull_request(self, owner: str, repo: str, pull_number: int) -> dict[str, Any]:
        self._check_repo(owner, repo)
        return self._request("GET", f"/repos/{owner}/{repo}/pulls/{pull_number}")

    def list_pull_request_files(self, owner: str, repo: str, pull_number: int) -> list[dict[str, Any]]:
        self._check_repo(owner, repo)
        data = self._request("GET", f"/repos/{owner}/{repo}/pulls/{pull_number}/files", params={"per_page": 100})
        return data if isinstance(data, list) else []

    def create_pull_request_review(
        self,
        owner: str,
        repo: str,
        pull_number: int,
        commit_sha: str,
        body: str,
        comments: list[dict[str, Any]],
    ) -> str | None:
        self._check_repo(owner, repo)
        payload: dict[str, Any] = {
            "commit_id": commit_sha,
            "body": body,
            "event": "COMMENT",
            "comments": comments,
        }
        data = self._request(
            "POST",
            f"/repos/{owner}/{repo}/pulls/{pull_number}/reviews",
            json_body=payload,
            require_auth=True,
        )
        return str(data.get("html_url")) if isinstance(data, dict) and data.get("html_url") else None

    def get_authenticated_user(self) -> tuple[dict[str, Any], list[str]]:
        """Validate the configured token and return (user_profile_dict, oauth_scopes)."""
        if not self.is_configured:
            raise GitHubAPIError("GitHub token is not configured.")
        url = f"{self.api_base}/user"
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
                resp = client.get(url, headers=self._headers())
                resp.raise_for_status()
                raw_scopes = resp.headers.get("X-OAuth-Scopes") or ""
                scopes = [s.strip() for s in raw_scopes.split(",") if s.strip()]
                return resp.json(), scopes
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status == 401:
                raise GitHubAPIError("Invalid or expired GitHub token (HTTP 401).") from exc
            raise GitHubAPIError(f"GitHub API returned HTTP {status} while verifying account.") from exc
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise GitHubAPIError(f"Could not reach GitHub API: {exc}") from exc

    def list_user_repositories(self, per_page: int = 100, page: int = 1) -> list[dict[str, Any]]:
        """Return repositories accessible to the authenticated GitHub user (public & private)."""
        data = self._request(
            "GET",
            "/user/repos",
            params={
                "affiliation": "owner,collaborator,organization_member",
                "sort": "updated",
                "direction": "desc",
                "per_page": min(max(per_page, 1), 100),
                "page": max(page, 1),
            },
            require_auth=True,
        )
        return data if isinstance(data, list) else []

    def exchange_oauth_code(
        self,
        client_id: str,
        client_secret: str,
        code: str,
        redirect_uri: str,
    ) -> tuple[str, list[str]]:
        """Exchange an OAuth authorization code for a GitHub user access token."""
        oauth_exchange_url = "https://github.com/login/oauth/access_token"
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
                resp = client.post(
                    oauth_exchange_url,
                    headers={"Accept": "application/json"},
                    json={
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "code": code,
                        "redirect_uri": redirect_uri,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
        except (httpx.HTTPStatusError, httpx.TimeoutException, httpx.TransportError) as exc:
            raise GitHubAPIError(f"OAuth token exchange failed: {exc}") from exc

        access_token = str(data.get("access_token") or "")
        if not access_token:
            err = str(data.get("error_description") or data.get("error") or "Missing access token.")
            raise GitHubAPIError(f"GitHub OAuth error: {err}")
        scopes = [s.strip() for s in str(data.get("scope") or "").split(",") if s.strip()]
        return access_token, scopes

    def start_device_flow(self, client_id: str, scope: str = "repo read:user user:email") -> dict[str, Any]:
        """Request a GitHub Device Authorization code (`github.com/login/device`)."""
        device_url = "https://github.com/login/device/code"
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
                resp = client.post(
                    device_url,
                    headers={"Accept": "application/json"},
                    json={"client_id": client_id, "scope": scope},
                )
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            raise GitHubAPIError(f"GitHub refused Device Flow request (HTTP {exc.response.status_code}). Check Client ID and ensure 'Enable Device Flow' is checked on your GitHub OAuth App.") from exc
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            raise GitHubAPIError(f"Could not reach GitHub Device Flow endpoint: {exc}") from exc

        if not data.get("device_code") or not data.get("user_code"):
            err = str(data.get("error_description") or data.get("error") or "Missing device code.")
            raise GitHubAPIError(f"GitHub Device Flow error: {err}")
        return data

    def poll_device_token(self, client_id: str, device_code: str) -> dict[str, Any]:
        """Poll GitHub once for the user's Device Flow authorization result."""
        poll_url = "https://github.com/login/oauth/access_token"
        try:
            with httpx.Client(timeout=self.timeout, transport=self._transport) as client:
                resp = client.post(
                    poll_url,
                    headers={"Accept": "application/json"},
                    json={
                        "client_id": client_id,
                        "device_code": device_code,
                        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    },
                )
                resp.raise_for_status()
                return resp.json()
        except (httpx.HTTPStatusError, httpx.TimeoutException, httpx.TransportError) as exc:
            raise GitHubAPIError(f"Failed while polling GitHub authorization: {exc}") from exc
