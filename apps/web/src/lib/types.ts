export type FindingCategory =
  | "BUG"
  | "SECURITY"
  | "DEAD_CODE"
  | "OPTIMIZATION"
  | "AI_QUALITY"
  | "SYNTAX";

export type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export type ValidationStatus = "NOT_TESTED" | "PASSED" | "FAILED" | "PARTIAL";

export type RemovalSafety =
  | "SAFE_TO_REMOVE"
  | "POTENTIALLY_UNUSED"
  | "UNSAFE_TO_REMOVE"
  | "EXTERNALLY_REFERENCED";

export type VerificationTier = "CONFIRMED" | "LIKELY" | "POTENTIAL" | "UNVERIFIED";

export type ScanMode = "quick" | "deep" | "enterprise";

export type ExplanationLevel = "simple" | "technical";

export type PatchStatus = "PENDING_REVIEW" | "APPROVED" | "REJECTED";

export interface HealthResponse {
  status: string;
  service: string;
  phase: string;
}

export interface Repository {
  id: string;
  repository_name: string;
  repository_url: string | null;
  source_type: string;
  default_branch: string;
  language: string | null;
  languages: string[];
  frameworks: string[];
  total_files: number;
  created_at: string;
}

export interface DependencyEdge {
  source: string;
  target: string;
  imported_names: string[];
}

export interface RepositoryContextMap {
  repository_name: string;
  root_path: string;
  total_files: number;
  skipped_files: number;
  skipped_secret_files: string[];
  primary_language: string | null;
  languages: Record<string, number>;
  frameworks: string[];
  entry_points: string[];
  test_directories: string[];
  routes: Array<{ file: string; line: number; method: string; path: string; handler: string }>;
  db_models: string[];
  dependency_graph: {
    nodes: string[];
    edges: DependencyEdge[];
    external_dependencies: Record<string, string[]>;
    circular_dependencies: string[][];
  };
}

export interface RepositoryDetail extends Repository {
  context_map: RepositoryContextMap | null;
}

export interface AnalysisConfig {
  scan_mode?: ScanMode;
  enable_bug_detection: boolean;
  enable_static_analysis: boolean;
  enable_security_analysis: boolean;
  enable_dead_code_analysis: boolean;
  enable_optimization_analysis: boolean;
  enable_ai_auditing: boolean;
  use_llm: boolean;
  max_llm_files: number;
  run_dependency_audits: boolean;
  use_cache?: boolean;
}

export interface RepositoryProfile {
  repository_name: string;
  primary_language: string | null;
  languages: Record<string, number>;
  frameworks: string[];
  size_tier: "small" | "medium" | "large" | "monorepo";
  total_files: number;
  source_files: number;
  test_files: number;
  config_files: number;
  total_lines: number;
  has_api_routes: boolean;
  has_database_models: boolean;
  has_tests: boolean;
  has_auth_surface: boolean;
  has_docker: boolean;
  has_ci: boolean;
  manifest_kinds: string[];
  entry_points: string[];
  recommended_scan_mode: ScanMode;
}

export interface KnowledgeGraphSummary {
  total_symbols: number;
  indexed_files: number;
  call_edges: number;
  import_edges: number;
  inheritance_edges?: number;
  circular_dependencies: number;
  route_count: number;
  db_model_count: number;
  test_mapped_files: number;
  framework_hook_symbols?: number;
  dynamic_import_files?: number;
  unresolved_imports?: number;
  completeness_note?: string;
}

export interface PlannedAgentTask {
  agent: string;
  wave: number;
  selected: boolean;
  reason: string;
  relevant_files_count: number;
  model_tier: "fast" | "reasoning" | "coding" | null;
  depends_on: string[];
}

export interface AnalysisPlan {
  scan_mode: ScanMode;
  selected_agents: string[];
  skipped_agents: string[];
  execution_waves: string[][];
  tasks: PlannedAgentTask[];
  tools_planned: string[];
  estimated_llm_calls: number;
  cache_enabled: boolean;
  knowledge_graph: KnowledgeGraphSummary | null;
}

export interface AnalysisPlanPreviewResponse {
  repository_id: string;
  profile: RepositoryProfile;
  plan: AnalysisPlan;
}

export interface DetailedHealthResponse {
  status: string;
  service: string;
  phase: string;
  database: { ok: boolean; dialect: string; error: string | null };
  llm: {
    configured: boolean;
    provider: string | null;
    default_model: string | null;
    fast_model_set: boolean;
    reasoning_model_set: boolean;
    coding_model_set: boolean;
  };
  sandbox: {
    cli_installed: boolean;
    daemon_running: boolean;
    image_available: boolean;
    image: string;
    local_fallback_allowed: boolean;
  };
}

export type LLMMode = "cloud" | "groq" | "ollama";

export interface LLMStatusResponse {
  active_mode: LLMMode;
  active_provider: string | null;
  active_model: string | null;
  cloud_configured: boolean;
  cloud_provider: string | null;
  cloud_model: string | null;
  cloud_source?: "saved" | "env" | "none";
  cloud_key_hint?: string | null;
  groq_configured?: boolean;
  groq_model?: string | null;
  groq_source?: "saved" | "env" | "none";
  groq_key_hint?: string | null;
  ollama_base_url: string;
  ollama_model: string;
  ollama: {
    running: boolean;
    models: string[];
    error: string | null;
  };
}

export type SupportLevel = "full" | "partial" | "planned" | "none";

export interface LanguageCapability {
  language: string;
  display_name: string;
  parsing: SupportLevel;
  symbol_resolution: SupportLevel;
  import_analysis: SupportLevel;
  call_graph: SupportLevel;
  static_analysis: SupportLevel;
  security_analysis: SupportLevel;
  ai_review: SupportLevel;
  test_execution: SupportLevel;
  patch_generation: SupportLevel;
  patch_validation: SupportLevel;
  tools: Array<{ name: string; available: boolean }>;
  notes: string;
}

export interface AgentExecutionRecord {
  agent: string;
  wave: number;
  status: "COMPLETED" | "FAILED" | "SKIPPED" | "CACHED";
  duration_ms: number;
  findings_count: number;
  cache_hits: number;
  error: string | null;
  reason: string | null;
}

export interface ReliabilitySummaryResponse {
  total_repositories: number;
  total_analyses: number;
  completed_analyses: number;
  partial_analyses: number;
  failed_analyses: number;
  avg_duration_ms: number | null;
  total_cache_hits: number;
  total_findings: number;
  verification_tiers: Record<string, number>;
  agent_status_counts: Record<string, Record<string, number>>;
  feedback_counts: Record<string, number>;
  patches_total: number;
  patches_validated: number;
  patches_passed: number;
  patch_pass_rate: number | null;
  benchmark_precision: number | null;
  benchmark_recall: number | null;
  benchmark_f1: number | null;
  benchmark_name: string | null;
}

export interface FindingFeedbackRequest {
  status: "OPEN" | "FALSE_POSITIVE" | "ACCEPTED_RISK" | "RESOLVED";
  note?: string;
}

export interface EvidenceValidationSummary {
  raw_findings: number;
  after_dedup: number;
  suppressed_weak: number;
  corroborated_multi_source: number;
  downgraded_by_call_graph: number;
  confirmed_count: number;
  likely_count: number;
  potential_count: number;
  unverified_count: number;
  cache_hits: number;
}

export interface ToolExecutionStatus {
  tool: string;
  available: boolean;
  ran: boolean;
  version: string | null;
  findings_count: number;
  error: string | null;
}

export interface AIAuditSummary {
  llm_configured: boolean;
  llm_used: boolean;
  llm_provider: string | null;
  llm_model: string | null;
  files_audited_deterministic: number;
  files_reviewed_by_llm: number;
  prompt_injection_alerts: number;
  tokens_used: number;
  estimated_cost_usd: number;
  authorship_note: string;
}

export interface DeadCodeSummary {
  total_candidates: number;
  safe_to_remove: number;
  potentially_unused: number;
  unsafe_to_remove_protected: number;
  unused_imports: number;
  unused_variables: number;
  unused_functions: number;
  unused_classes: number;
  duplicate_functions: number;
  unreachable_blocks: number;
  dead_conditions: number;
  unused_dependencies: number;
  redundant_logic: number;
  dynamic_behavior_detected: boolean;
  dynamic_markers: string[];
}

export interface SecuritySummary {
  total_issues: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  sql_injection: number;
  xss: number;
  hardcoded_secrets: number;
  insecure_auth: number;
  broken_authorization: number;
  insecure_deserialization: number;
  path_traversal: number;
  weak_crypto: number;
  sensitive_data_exposure: number;
  command_injection: number;
  tls_disabled: number;
  dependency_vulnerabilities: number;
  secrets_redacted: boolean;
}

export interface RepositoryMetrics {
  analysis_id: string;
  total_files: number;
  total_findings: number;
  critical_bugs: number;
  security_issues: number;
  unused_imports: number;
  dead_code_candidates: number;
}

export interface AnalysisSummary {
  id: string;
  repository_id: string;
  status: string;
  commit_sha: string | null;
  started_at: string | null;
  completed_at: string | null;
  overall_score: number | null;
  error_message: string | null;
}

export interface AnalysisDetail extends AnalysisSummary {
  metrics: RepositoryMetrics | null;
  severity_counts: Record<string, number>;
  category_counts: Record<string, number>;
  tools: ToolExecutionStatus[];
  ai_audit_summary: AIAuditSummary | null;
  dead_code_summary: DeadCodeSummary | null;
  security_summary: SecuritySummary | null;
  scan_mode?: ScanMode | null;
  repository_profile?: RepositoryProfile | null;
  analysis_plan?: AnalysisPlan | null;
  evidence_summary?: EvidenceValidationSummary | null;
  agent_executions?: AgentExecutionRecord[];
  duration_ms?: number | null;
}

export interface Finding {
  id: string;
  analysis_id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  category: FindingCategory;
  severity: FindingSeverity;
  confidence: number;
  title: string;
  description: string;
  impact: string | null;
  evidence: string | null;
  recommended_fix: string | null;
  auto_fix_available: boolean;
  validation_status: ValidationStatus;
  removal_safety: RemovalSafety | null;
  detection_sources?: string[];
  corroboration_count?: number;
  verification_tier?: VerificationTier;
  validation_decision?: string | null;
  simple_explanation?: string | null;
  technical_explanation?: string | null;
  status: string;
  feedback_note?: string | null;
}

export interface ExplainFindingResponse {
  finding_id: string;
  used_llm: boolean;
  summary: string;
  root_cause: string;
  suggested_fix_steps: string[];
  confidence_note: string;
  tokens_used: number;
  estimated_cost_usd: number;
}

export interface Patch {
  id: string;
  finding_id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  title: string;
  category: FindingCategory;
  severity: FindingSeverity;
  original_code: string;
  modified_code: string;
  diff: string;
  explanation: string | null;
  strategy: string;
  syntax_check_passed: boolean;
  validation_status: ValidationStatus;
  approved_by_user: boolean;
  status: PatchStatus;
  reviewer_note: string | null;
  created_at: string;
  updated_at: string | null;
}

export interface BatchGenerateFixesResponse {
  analysis_id: string;
  generated_count: number;
  skipped_count: number;
  patches: Patch[];
}

export interface TestResult {
  id: string;
  patch_id: string;
  test_name: string;
  execution_status: string;
  execution_time: number | null;
  error_message: string | null;
}

export interface ValidationCheckComparison {
  check_name: string;
  original_status: string;
  modified_status: string;
  regressed: boolean;
  improved: boolean;
  detail: string;
}

export interface PatchValidationReport {
  patch_id: string;
  finding_id: string;
  file_path: string;
  sandbox_mode: string;
  docker_available: boolean;
  validation_status: ValidationStatus;
  accepted_candidate: boolean;
  syntax_check_passed: boolean;
  static_analysis_passed: boolean | null;
  security_check_passed: boolean | null;
  tests_passed: boolean | null;
  regressions_detected: number;
  improvements_detected: number;
  uncertainty_note: string;
  comparisons: ValidationCheckComparison[];
  test_results: TestResult[];
}

export interface SandboxStatus {
  docker_cli_installed: boolean;
  docker_daemon_running: boolean;
  sandbox_image: string;
  sandbox_image_available: boolean;
  local_fallback_enabled: boolean;
  security_profile: Record<string, string | boolean | number>;
  isolation_note: string;
}

export interface GitHubStatus {
  token_configured: boolean;
  webhook_secret_configured: boolean;
  oauth_configured: boolean;
  account_connected: boolean;
  api_base: string;
  required_permissions: string[];
}

export interface GitHubAccountProfile {
  github_user_id: string;
  login: string;
  name: string | null;
  avatar_url: string | null;
  html_url: string | null;
  email: string | null;
  auth_method: "oauth" | "pat" | string;
  scopes: string[];
  connected_at: string;
}

export interface GitHubConnectionResponse {
  connected: boolean;
  oauth_configured: boolean;
  device_flow_configured: boolean;
  env_token_configured: boolean;
  account: GitHubAccountProfile | null;
}

export interface StartDeviceFlowResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  expires_in: number;
  interval: number;
  expected_username: string | null;
}

export interface PollDeviceFlowResponse {
  status: "pending" | "slow_down" | "connected" | "expired" | "denied" | "mismatch" | "error" | string;
  message: string;
  interval: number | null;
  connection: GitHubConnectionResponse | null;
}

export interface GitHubRemoteRepo {
  id: number;
  name: string;
  full_name: string;
  owner: string;
  description: string | null;
  html_url: string;
  clone_url: string;
  default_branch: string;
  language: string | null;
  private: boolean;
  stargazers_count: number;
  updated_at: string | null;
}

export interface CreatePullRequestResponse {
  dry_run: boolean;
  owner: string;
  repo: string;
  base_branch: string;
  branch_name: string;
  title: string;
  body: string;
  pull_request_number: number | null;
  pull_request_url: string | null;
  files_changed: number;
  changes: Array<{
    patch_id: string;
    finding_title: string;
    file_path: string;
    commit_sha: string | null;
  }>;
}

export interface CreateIssueResponse {
  dry_run: boolean;
  owner: string;
  repo: string;
  finding_id: string;
  title: string;
  body: string;
  issue_number: number | null;
  issue_url: string | null;
}

export interface BatchCreateIssuesResponse {
  dry_run: boolean;
  owner: string;
  repo: string;
  created_count: number;
  skipped_count: number;
  issues: CreateIssueResponse[];
}

export interface AutoFixPullRequestResponse {
  dry_run: boolean;
  owner: string;
  repo: string;
  finding_id: string;
  patch_id: string;
  strategy: string;
  base_branch: string;
  branch_name: string;
  title: string;
  pull_request_number: number | null;
  pull_request_url: string | null;
  file_path: string;
  commit_sha: string | null;
}

export interface PRInlineComment {
  path: string;
  line: number;
  side: string;
  severity: string;
  category: string;
  title: string;
  body: string;
}

export interface PullRequestReviewResponse {
  owner: string;
  repo: string;
  pull_number: number;
  head_sha: string;
  files_reviewed: number;
  total_findings_on_diff: number;
  posted_to_github: boolean;
  review_url: string | null;
  summary: string;
  comments: PRInlineComment[];
}

export interface BenchmarkInfo {
  name: string;
  description: string;
  repository_path: string;
  expected_count: number;
}

export interface CategoryMetric {
  category: string;
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface BenchmarkEvaluationReport {
  benchmark_name: string;
  timestamp: string;
  total_ground_truth: number;
  total_reported_findings: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  false_negative_rate: number;
  dead_code_precision: number;
  patch_attempts: number;
  patches_generated: number;
  patches_validated: number;
  patches_passed: number;
  patch_success_rate: number;
  test_pass_rate: number;
  regression_rate: number;
  average_review_time_seconds: number;
  estimated_cost_usd: number;
  matched_ids: string[];
  missed_ids: string[];
  per_category: CategoryMetric[];
  unmatched_findings: string[];
  report_path: string | null;
}

export interface MutationTestReport {
  sandbox_mode: string;
  total_mutants: number;
  killed: number;
  survived: number;
  errors: number;
  skipped: number;
  mutation_score: number;
  mutants: Array<{
    mutant_id: string;
    file_path: string;
    line: number;
    mutation_type: string;
    description: string;
    status: string;
  }>;
}
