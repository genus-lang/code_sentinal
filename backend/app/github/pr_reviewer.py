"""Automated Pull Request Reviewer & webhook signature verification (Phase 9 / Section 20E).

Analyzes only the lines added/modified in a GitHub Pull Request diff so developers
receive concise, actionable inline review comments without legacy-code noise.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import shutil
import tempfile
from pathlib import Path

from app.agents.ai_auditor_agent import AICodeQualityAuditor
from app.agents.bug_agent import BugDetectionAgent
from app.agents.dead_code_agent import DeadCodeAgent
from app.agents.orchestrator import deduplicate_and_rank
from app.agents.repository_agent import RepositoryUnderstandingAgent
from app.agents.security_agent import SecurityReviewAgent
from app.core.config import Settings, get_settings
from app.github.client import GitHubAPIError, GitHubClient
from app.schemas.finding import FindingSchema
from app.schemas.github import PRInlineComment, PullRequestReviewResponse

_HUNK_HEADER_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(?P<start>\d+)(?:,(?P<count>\d+))?\s+@@")
_REVIEWABLE_EXTS = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")


def verify_webhook_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """Validate GitHub `X-Hub-Signature-256` using constant-time HMAC-SHA256 comparison."""
    if not secret or not signature_header:
        return False
    if not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def parse_added_lines_from_patch(patch_text: str | None) -> set[int]:
    """Return the set of RIGHT-side line numbers added or modified in a unified diff patch."""
    if not patch_text:
        return set()
    added: set[int] = set()
    right_line = 0
    in_hunk = False

    for raw in patch_text.splitlines():
        header = _HUNK_HEADER_RE.match(raw)
        if header:
            right_line = int(header.group("start"))
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw.startswith("+"):
            added.add(right_line)
            right_line += 1
        elif raw.startswith(("-", "\\")):
            continue
        else:
            right_line += 1
    return added


def format_inline_comment(finding: FindingSchema) -> str:
    """Render a concise Markdown inline PR review comment."""
    lines = [
        f"**[{finding.severity.value} | {finding.category.value}]** {finding.title}",
        "",
        finding.description,
    ]
    if finding.impact:
        lines.extend(["", f"**Impact:** {finding.impact}"])
    if finding.recommendation:
        lines.extend(["", f"**Suggested Fix:** {finding.recommendation}"])
    return "\n".join(lines)


class PullRequestReviewer:
    def __init__(
        self,
        settings: Settings | None = None,
        github_client: GitHubClient | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.github = github_client or GitHubClient(self.settings)

    def review_pull_request(
        self,
        owner: str,
        repo: str,
        pull_number: int,
        post_comments: bool = False,
        max_comments: int = 20,
    ) -> PullRequestReviewResponse:
        pr = self.github.get_pull_request(owner, repo, pull_number)
        head_sha = str(((pr.get("head") or {}).get("sha")) or "")
        if not head_sha:
            raise GitHubAPIError(f"Could not determine head commit SHA for PR #{pull_number}.")
        pr_files = self.github.list_pull_request_files(owner, repo, pull_number)

        added_lines_by_file: dict[str, set[int]] = {}
        skipped_files: list[str] = []
        tmp_dir = Path(tempfile.mkdtemp(prefix="codesentinel_pr_"))
        try:
            files_reviewed = 0
            for entry in pr_files:
                status_str = str(entry.get("status") or "")
                filename = str(entry.get("filename") or "").replace("\\", "/")
                if status_str == "removed" or not filename.endswith(_REVIEWABLE_EXTS):
                    continue
                if filename.startswith("/") or ".." in filename.split("/"):
                    continue
                added = parse_added_lines_from_patch(entry.get("patch"))
                if not added:
                    continue
                try:
                    content = self.github.get_file_content(owner, repo, filename, head_sha)
                except GitHubAPIError:
                    skipped_files.append(filename)
                    continue
                target = (tmp_dir / filename).resolve()
                if not target.is_relative_to(tmp_dir.resolve()):
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                added_lines_by_file[filename] = added
                files_reviewed += 1

            diff_findings: list[FindingSchema] = []
            if files_reviewed > 0:
                ctx = RepositoryUnderstandingAgent(self.settings).analyze(tmp_dir, f"{owner}/{repo}#PR{pull_number}")
                raw: list[FindingSchema] = []
                bug_f, _ = BugDetectionAgent().analyze(tmp_dir, ctx, run_linters=True)
                raw.extend(bug_f)
                sec_f, _, _ = SecurityReviewAgent().analyze(tmp_dir, ctx, run_external_tools=True)
                raw.extend(sec_f)
                dc_f, _, _ = DeadCodeAgent().analyze(tmp_dir, ctx, run_vulture_tool=False)
                raw.extend(dc_f)
                ai_f, _, _ = AICodeQualityAuditor(self.settings).analyze(tmp_dir, ctx, existing_findings=raw, use_llm=False)
                raw.extend(ai_f)

                deduped = deduplicate_and_rank(raw)
                for f in deduped:
                    touched = added_lines_by_file.get(f.file)
                    if not touched:
                        continue
                    # Keep finding only if its start/range intersects lines added/modified in the PR.
                    if any(ln in touched for ln in range(f.line_start, f.line_end + 1)):
                        diff_findings.append(f)

            comments: list[PRInlineComment] = []
            for f in diff_findings[:max_comments]:
                touched = added_lines_by_file[f.file]
                anchor_line = next(
                    (ln for ln in range(f.line_start, f.line_end + 1) if ln in touched),
                    f.line_start,
                )
                comments.append(
                    PRInlineComment(
                        path=f.file,
                        line=anchor_line,
                        side="RIGHT",
                        severity=f.severity.value,
                        category=f.category.value,
                        title=f.title,
                        body=format_inline_comment(f),
                    )
                )

            if not comments:
                summary = f"CodeSentinel AI reviewed {files_reviewed} changed file(s) and found no issues on modified lines."
            else:
                summary = (
                    f"CodeSentinel AI reviewed {files_reviewed} changed file(s) and flagged "
                    f"{len(diff_findings)} issue(s) on modified lines (posting {len(comments)} inline comment(s))."
                )
            if skipped_files:
                summary += f" Skipped {len(skipped_files)} unreadable file(s)."

            posted = False
            review_url: str | None = None
            if post_comments and comments and head_sha:
                gh_comments = [
                    {"path": c.path, "line": c.line, "side": c.side, "body": c.body}
                    for c in comments
                ]
                review_url = self.github.create_pull_request_review(
                    owner=owner,
                    repo=repo,
                    pull_number=pull_number,
                    commit_sha=head_sha,
                    body=summary,
                    comments=gh_comments,
                )
                posted = True

            return PullRequestReviewResponse(
                owner=owner,
                repo=repo,
                pull_number=pull_number,
                head_sha=head_sha,
                files_reviewed=files_reviewed,
                total_findings_on_diff=len(diff_findings),
                posted_to_github=posted,
                review_url=review_url,
                summary=summary,
                comments=comments,
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
