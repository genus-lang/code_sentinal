import type { FindingCategory, FindingSeverity } from "./types";

export function cn(...classes: Array<string | false | null | undefined>): string {
  return classes.filter(Boolean).join(" ");
}

export function normalizeIsoUtc(iso: string): string {
  const s = iso.trim();
  if (!s) return s;
  if (/[zZ]$|[+\-]\d{2}:\d{2}$/.test(s)) return s;
  return `${s.replace(" ", "T")}Z`;
}

export function safeHttpsUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const date = new Date(normalizeIsoUtc(iso));
  if (Number.isNaN(date.getTime())) return "—";
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return date.toLocaleDateString();
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatPercent(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

export function categoryLabel(cat: FindingCategory | string): string {
  const map: Record<string, string> = {
    BUG: "Bug",
    SECURITY: "Security",
    DEAD_CODE: "Dead Code",
    OPTIMIZATION: "Performance",
    AI_QUALITY: "AI Code Quality",
    SYNTAX: "Syntax",
  };
  return map[cat] ?? cat;
}

export function severityLabel(sev: FindingSeverity | string): string {
  const map: Record<string, string> = {
    CRITICAL: "Critical",
    HIGH: "High",
    MEDIUM: "Medium",
    LOW: "Low",
    INFO: "Info",
  };
  return map[sev] ?? sev;
}

export function isToolDetected(title: string): boolean {
  return (
    title.startsWith("[") ||
    title.includes("CWE-") ||
    title.toLowerCase().includes("unused import") ||
    title.toLowerCase().includes("syntax error") ||
    title.toLowerCase().includes("bare 'except:'")
  );
}

export function scoreColorClass(score: number | null | undefined): string {
  if (score === null || score === undefined) return "text-fg-muted";
  if (score >= 85) return "text-success";
  if (score >= 65) return "text-medium";
  if (score >= 40) return "text-high";
  return "text-critical";
}

export function buildGitHubBlobUrl(params: {
  repositoryUrl: string | null | undefined;
  ref?: string | null;
  filePath: string;
  lineStart?: number | null;
  lineEnd?: number | null;
}): string | null {
  const rawUrl = params.repositoryUrl?.trim();
  if (!rawUrl) return null;

  let owner = "";
  let repo = "";

  const sshMatch = rawUrl.match(/^git@github\.com:([^/]+)\/(.+?)(?:\.git)?\/?$/i);
  if (sshMatch) {
    owner = sshMatch[1];
    repo = sshMatch[2];
  } else {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.hostname.toLowerCase() !== "github.com") return null;
      const parts = parsed.pathname.split("/").filter(Boolean);
      if (parts.length < 2) return null;
      owner = parts[0];
      repo = parts[1].replace(/\.git$/i, "");
    } catch {
      return null;
    }
  }

  if (!owner || !repo) return null;

  const ref = (params.ref?.trim() || "main")
    .split("/")
    .map(encodeURIComponent)
    .join("/");
  const cleanPath = params.filePath
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .split("/")
    .filter(Boolean)
    .map(encodeURIComponent)
    .join("/");
  if (!cleanPath) return null;

  let anchor = "";
  const start = params.lineStart ?? 0;
  const end = params.lineEnd ?? start;
  if (start > 0) {
    anchor = end > start ? `#L${start}-L${end}` : `#L${start}`;
  }

  return `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/blob/${ref}/${cleanPath}${anchor}`;
}
