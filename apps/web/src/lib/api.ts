import type {
  AnalysisConfig,
  AnalysisDetail,
  AnalysisPlanPreviewResponse,
  AnalysisSummary,
  AutoFixPullRequestResponse,
  BatchCreateIssuesResponse,
  BatchGenerateFixesResponse,
  BenchmarkEvaluationReport,
  BenchmarkInfo,
  CreateIssueResponse,
  CreatePullRequestResponse,
  DetailedHealthResponse,
  ExplainFindingResponse,
  Finding,
  FindingCategory,
  FindingFeedbackRequest,
  FindingSeverity,
  VerificationTier,
  GitHubConnectionResponse,
  GitHubRemoteRepo,
  GitHubStatus,
  HealthResponse,
  LanguageCapability,
  LLMMode,
  LLMStatusResponse,
  MutationTestReport,
  Patch,
  PatchStatus,
  PatchValidationReport,
  PollDeviceFlowResponse,
  PullRequestReviewResponse,
  ReliabilitySummaryResponse,
  Repository,
  RepositoryDetail,
  SandboxStatus,
  StartDeviceFlowResponse,
  TestResult,
} from "./types";

export const API_BASE =
  (process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function formatApiDetail(detail: unknown, fallback: string): string {
  if (typeof detail === "string" && detail.trim()) return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    const msgs = detail
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object" && "msg" in item) {
          const obj = item as { loc?: unknown[]; msg?: unknown };
          const loc = Array.isArray(obj.loc) ? obj.loc.slice(1).join(".") : "";
          const msg = String(obj.msg ?? "").trim();
          return loc ? `${loc}: ${msg}` : msg;
        }
        return "";
      })
      .filter(Boolean);
    if (msgs.length > 0) return msgs.join("; ");
  }
  return fallback;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...init?.headers,
    },
    cache: "no-store",
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const data = (await res.json()) as { detail?: unknown };
      message = formatApiDetail(data.detail, message);
    } catch {
      // keep default status error message
    }
    throw new ApiError(message, res.status);
  }

  return (await res.json()) as T;
}

export function uploadWithProgress<T>(
  path: string,
  file: File,
  onProgress?: (pct: number) => void,
  signal?: AbortSignal,
): Promise<T> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new ApiError("Upload cancelled.", 0));
      return;
    }

    const xhr = new XMLHttpRequest();
    const formData = new FormData();
    formData.append("file", file);

    const onAbort = () => xhr.abort();
    const cleanup = () => {
      if (signal) signal.removeEventListener("abort", onAbort);
    };

    xhr.open("POST", `${API_BASE}${path}`);

    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) {
        onProgress(Math.round((ev.loaded / ev.total) * 100));
      }
    };

    xhr.onload = () => {
      cleanup();
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          resolve(JSON.parse(xhr.responseText) as T);
        } catch {
          reject(new ApiError("Invalid JSON response from server.", xhr.status));
        }
      } else {
        let msg = `Upload failed (${xhr.status})`;
        try {
          const err = JSON.parse(xhr.responseText) as { detail?: unknown };
          msg = formatApiDetail(err.detail, msg);
        } catch {
          // ignore parse error
        }
        reject(new ApiError(msg, xhr.status));
      }
    };

    xhr.onerror = () => {
      cleanup();
      reject(new ApiError("Network error during upload.", 0));
    };
    xhr.onabort = () => {
      cleanup();
      reject(new ApiError("Upload cancelled.", 0));
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }

    xhr.send(formData);
  });
}

export const api = {
  health: () => request<HealthResponse>("/api/health"),
  getDetailedHealth: () => request<DetailedHealthResponse>("/api/health/detailed"),
  getLanguageCapabilities: () => request<LanguageCapability[]>("/api/health/languages"),
  getReliabilitySummary: () => request<ReliabilitySummaryResponse>("/api/analysis/reliability/summary"),
  updateFindingFeedback: (findingId: string, payload: FindingFeedbackRequest) =>
    request<Finding>(`/api/analysis/findings/${encodeURIComponent(findingId)}/feedback`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  // Repositories
  listRepositories: () => request<Repository[]>("/api/repositories"),
  getRepository: (id: string) => request<RepositoryDetail>(`/api/repositories/${encodeURIComponent(id)}`),
  connectRepository: (payload: {
    repository_url: string;
    branch?: string;
    repository_name?: string;
  }) =>
    request<RepositoryDetail>("/api/repositories/connect", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  uploadZip: (file: File, onProgress?: (pct: number) => void, signal?: AbortSignal) =>
    uploadWithProgress<RepositoryDetail>("/api/repositories/upload", file, onProgress, signal),
  uploadSingleFile: (file: File, onProgress?: (pct: number) => void, signal?: AbortSignal) =>
    uploadWithProgress<RepositoryDetail>("/api/repositories/upload-file", file, onProgress, signal),
  listRepositoryAnalyses: (repositoryId: string) =>
    request<AnalysisSummary[]>(`/api/repositories/${repositoryId}/analyses`),

  // Analysis
  previewAnalysisPlan: (repositoryId: string, config: AnalysisConfig) =>
    request<AnalysisPlanPreviewResponse>("/api/analysis/plan", {
      method: "POST",
      body: JSON.stringify({ repository_id: repositoryId, config }),
    }),
  startAnalysis: (repositoryId: string, config: AnalysisConfig, commitSha?: string) =>
    request<AnalysisDetail>("/api/analysis/start", {
      method: "POST",
      body: JSON.stringify({
        repository_id: repositoryId,
        config,
        commit_sha: commitSha || undefined,
      }),
    }),
  getAnalysis: (analysisId: string) => request<AnalysisDetail>(`/api/analysis/${analysisId}`),
  getFindings: (
    analysisId: string,
    filters?: {
      category?: FindingCategory;
      severity?: FindingSeverity;
      verification_tier?: VerificationTier;
      file_path?: string;
    },
  ) => {
    const params = new URLSearchParams();
    if (filters?.category) params.set("category", filters.category);
    if (filters?.severity) params.set("severity", filters.severity);
    if (filters?.verification_tier) params.set("verification_tier", filters.verification_tier);
    if (filters?.file_path) params.set("file_path", filters.file_path);
    const qs = params.toString();
    return request<Finding[]>(`/api/analysis/${analysisId}/findings${qs ? `?${qs}` : ""}`);
  },
  explainFinding: (analysisId: string, findingId: string) =>
    request<ExplainFindingResponse>(`/api/analysis/${analysisId}/explain`, {
      method: "POST",
      body: JSON.stringify({ finding_id: findingId }),
    }),

  // Patches & Validation
  generatePatch: (findingId: string, payload?: { use_llm?: boolean; custom_instruction?: string }) =>
    request<Patch>(`/api/findings/${findingId}/fix`, {
      method: "POST",
      body: JSON.stringify({ use_llm: payload?.use_llm ?? true, custom_instruction: payload?.custom_instruction }),
    }),
  batchGenerateFixes: (analysisId: string, payload?: { use_llm?: boolean; max_patches?: number }) =>
    request<BatchGenerateFixesResponse>(`/api/analysis/${analysisId}/fixes/generate`, {
      method: "POST",
      body: JSON.stringify({ use_llm: payload?.use_llm ?? false, max_patches: payload?.max_patches ?? 25 }),
    }),
  listPatches: (analysisId: string, status?: PatchStatus) =>
    request<Patch[]>(`/api/analysis/${analysisId}/patches${status ? `?status=${status}` : ""}`),
  getPatch: (patchId: string) => request<Patch>(`/api/patches/${patchId}`),
  updatePatch: (patchId: string, modifiedCode: string) =>
    request<Patch>(`/api/patches/${patchId}`, {
      method: "PUT",
      body: JSON.stringify({ modified_code: modifiedCode }),
    }),
  approvePatch: (patchId: string, note?: string) =>
    request<Patch>(`/api/patches/${patchId}/approve`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  rejectPatch: (patchId: string, note?: string) =>
    request<Patch>(`/api/patches/${patchId}/reject`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
  validatePatch: (patchId: string) =>
    request<PatchValidationReport>(`/api/patches/${patchId}/validate`, {
      method: "POST",
      body: JSON.stringify({
        run_tests: true,
        run_static_analysis: true,
        run_security_check: true,
        run_edge_case_checks: true,
        compare_with_original: true,
      }),
    }),
  getPatchValidationResults: (patchId: string) =>
    request<TestResult[]>(`/api/patches/${patchId}/validation`),

  // Sandbox
  getSandboxStatus: () => request<SandboxStatus>("/api/sandbox/status"),

  // LLM Provider Toggle & Encrypted API Keys (Gemini / Groq / Local Ollama)
  getLLMStatus: () => request<LLMStatusResponse>("/api/llm/status"),
  setLLMMode: (payload: { mode: LLMMode; ollama_model?: string; ollama_base_url?: string }) =>
    request<LLMStatusResponse>("/api/llm/mode", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  saveLLMKey: (payload: { provider: "gemini" | "groq"; api_key: string; model?: string }) =>
    request<LLMStatusResponse>("/api/llm/keys", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteLLMKey: (provider: "gemini" | "groq") =>
    request<LLMStatusResponse>(`/api/llm/keys/${encodeURIComponent(provider)}`, {
      method: "DELETE",
    }),

  // GitHub
  getGitHubStatus: () => request<GitHubStatus>("/api/github/status"),
  getGitHubConnection: () => request<GitHubConnectionResponse>("/api/github/connection"),
  connectGitHubToken: (token: string) =>
    request<GitHubConnectionResponse>("/api/github/connection/token", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  disconnectGitHub: () =>
    request<GitHubConnectionResponse>("/api/github/connection", {
      method: "DELETE",
    }),
  getGitHubOAuthUrl: () =>
    request<{ auth_url: string; next: string }>("/api/github/oauth/start?json=true"),
  startGitHubDeviceFlow: (payload: { github_username?: string; client_id?: string }) =>
    request<StartDeviceFlowResponse>("/api/github/device/start", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  pollGitHubDeviceFlow: (payload: {
    device_code: string;
    client_id?: string;
    expected_username?: string;
  }) =>
    request<PollDeviceFlowResponse>("/api/github/device/poll", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listLinkedGitHubRepos: (params?: { q?: string; visibility?: "all" | "public" | "private" }) => {
    const qs = new URLSearchParams();
    if (params?.q) qs.set("q", params.q);
    if (params?.visibility && params.visibility !== "all") qs.set("visibility", params.visibility);
    const suffix = qs.toString();
    return request<GitHubRemoteRepo[]>(`/api/github/repos${suffix ? `?${suffix}` : ""}`);
  },
  importLinkedGitHubRepo: (payload: {
    full_name: string;
    clone_url: string;
    branch?: string;
    repository_name?: string;
  }) =>
    request<RepositoryDetail>("/api/github/repos/import", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  createPullRequest: (
    analysisId: string,
    payload: {
      owner?: string;
      repo?: string;
      base_branch: string;
      branch_name?: string;
      title?: string;
      body?: string;
      patch_ids?: string[];
      dry_run: boolean;
    },
  ) =>
    request<CreatePullRequestResponse>(`/api/github/${analysisId}/pull-request`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  createGitHubIssue: (
    findingId: string,
    payload?: {
      owner?: string;
      repo?: string;
      title?: string;
      body?: string;
      labels?: string[];
      dry_run?: boolean;
    },
  ) =>
    request<CreateIssueResponse>(`/api/github/findings/${findingId}/issue`, {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),
  batchCreateGitHubIssues: (
    analysisId: string,
    payload?: {
      owner?: string;
      repo?: string;
      finding_ids?: string[];
      min_severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
      max_issues?: number;
      dry_run?: boolean;
    },
  ) =>
    request<BatchCreateIssuesResponse>(`/api/github/${analysisId}/issues`, {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),
  autoFixAndCreatePR: (
    findingId: string,
    payload?: {
      owner?: string;
      repo?: string;
      base_branch?: string;
      branch_name?: string;
      use_llm?: boolean;
      dry_run?: boolean;
    },
  ) =>
    request<AutoFixPullRequestResponse>(`/api/github/findings/${findingId}/auto-pr`, {
      method: "POST",
      body: JSON.stringify(payload ?? {}),
    }),
  reviewPullRequest: (payload: {
    owner: string;
    repo: string;
    pull_number: number;
    post_comments: boolean;
  }) =>
    request<PullRequestReviewResponse>("/api/github/pull-request/review", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Evaluation / Benchmarks
  listBenchmarks: () => request<BenchmarkInfo[]>("/api/evaluation/benchmarks"),
  runBenchmark: (benchmarkName: string, validatePatches = false) =>
    request<BenchmarkEvaluationReport>("/api/evaluation/run", {
      method: "POST",
      body: JSON.stringify({ benchmark_name: benchmarkName, validate_patches: validatePatches }),
    }),
  getLatestBenchmarkReport: () =>
    request<BenchmarkEvaluationReport>("/api/evaluation/reports/latest"),
  runMutationTest: (repositoryId: string, maxMutants = 12) =>
    request<MutationTestReport>(`/api/evaluation/mutation-test/${repositoryId}`, {
      method: "POST",
      body: JSON.stringify({ max_mutants: maxMutants }),
    }),
};
