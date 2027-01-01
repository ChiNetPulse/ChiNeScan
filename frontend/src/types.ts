export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Verdict = 'leads_found' | 'no_matches_with_gaps' | 'no_matches_in_scope' | 'scan_failed';
export type EvidenceKind = 'confirmed_artifact' | 'pattern_match' | 'reference_only' | 'context_only';
export type ScoreEvidence = { file: string; line_numbers: number[]; code_excerpt: string | null };
export type ScoreContribution = { signal_id: string; description: string; raw_count: number; effective_count: number; weight: number; adjustment: string; contribution: number; evidence: ScoreEvidence[] };
export type CodePatternRisk = { score: number | null; confidence: string; signals: string[]; disclaimer: string; name: string; direction: string; interpretation: string; algorithm_version: string | null; contributions: ScoreContribution[]; coverage_limitations: string[]; confidence_rationale: string | null };
export type ModuleCapability = { name: string; status: 'available' | 'partial' | 'planned'; does_today: string; not_assessed: string[]; authorization_guards: string[] };
export type ModuleScore = { module: string; score: number | null; checks_completed: number; checks_total: number; checks_not_assessed: number; coverage_fraction: number; coverage_penalty: number; finding_penalty: number; findings: { severity: string; severity_weight: number; confidence: number; original_confidence?: number; score_factor?: number; age_days: number; decay_factor: number; penalty: number; explanation: string; finding_id?: string; assessment_bucket?: string | null; excluded_reason?: string | null }[]; score_ledger?: { kind: string; label: string; points: number | null; detail?: string }[]; score_ledger_total?: number | null; formula: string; why_this_score: string; inputs?: { module?: string; checks_completed?: number; checks_total?: number; findings?: { severity: string; confidence: number; age_days: number }[]; not_assessed_checks?: string[]; reason?: string } };
export type DashboardAlert = { alert_id: string; fingerprint: string; rule_id: string; title: string; description: string; severity: Severity; module: string; state: 'open' | 'acknowledged' | 'snoozed' | 'resolved'; created_at: string; updated_at: string; acknowledged_at: string | null; snoozed_until: string | null; resolved_at: string | null; occurrence_count: number };
export type FindingExplanation = { version: string; classification_policy_version?: string | null; observed: string | null; match_reason: string | null; established: string[]; inferred: string[]; severity_rationale: string | null; confidence_rationale: string | null; exposure_rationale: string | null; attack_prerequisites: string[]; conditional_impact: string | null; controls_considered: string[]; false_positive_considerations: string[]; verification_steps: string[]; remediation_rationale: string | null; limitations: string[]; ruleset_version: string | null };
export type ChainJob = { job_id: string; status: 'queued'|'running'|'succeeded'|'failed'|'interrupted'; created_at: string; scan_id: string|null; error: string|null };
export type ChainLabel = { address: string; chain: string; category: string; name: string; source: string; date: string };
export type ChainNode = { address: string; depth: number; category?: string; label?: ChainLabel };
export type ChainEdge = { chain: string; tx_hash: string; block_time: number; sender: string|null; receiver: string; asset: string; amount: string; kind: string };
export type ChainGraph = { scan_id: string; chain: string; nodes: ChainNode[]; edges: ChainEdge[]; findings?: Array<{ finding_id: string; title: string; rule_id: string; location: string|null; evidence: EvidenceKind|null; confidence: string }> };
export type ChainInfo = { name: string; family: string; native_asset: string; credential_configured: boolean };
export type Scan = {
  scan_id: string;
  started_at: string;
  finished_at: string | null;
  status: string;
  scanner: string;
  project_types: string[];
  finding_count: number;
  verdict?: 'leads_found' | 'no_matches_with_gaps' | 'no_matches_in_scope' | 'scan_failed' | null;
  coverage_gap_count?: number;
  finding_ids?: string[];
  coverage?: { examined: Record<string, number>; excluded?: Record<string, number>; gaps: Array<{ code: string; reason: string; count: number }>; languages_detected?: Record<string, number> | null; files_scanned_by_language?: Record<string, number> | null; language_analyzer_status?: Record<string, string> | null; not_assessed?: string[]; framework_hints?: string[] } | null;
  code_assessment?: { files_scanned: number; files_excluded: number; excluded_paths: string[]; vibe_coding_risk?: CodePatternRisk | null } | null;
  failures?: Record<string, string>;
  scope_statement?: string;
  framework_hints?: string[];
  framework_hints_inferred?: boolean;
  not_covered?: NotCoveredItem[];
  triage_summary?: TriageSummary | null;
  assessment_report?: AssessmentReport;
};
export type TriageBucket = 'worth_fixing' | 'verify_before_changing' | 'probably_low_risk';
export type FindingTriage = {
  bucket: TriageBucket;
  reasons: string[];
  verify_first: string;
  patch_safety: { safe_to_apply_blindly: boolean; reason: string };
  file?: string;
  edge_function?: string;
};
export type NotCoveredItem = {
  id: string;
  title: string;
  framework: string;
  commands: string[];
  note: string;
  inferred?: boolean;
};
export type TriageSummary = {
  worth_fixing: number;
  verify_before_changing: number;
  probably_low_risk: number;
  not_covered: number;
};
export type AssessmentItem = {
  rule_id: string;
  headline: string;
  severity: Severity;
  confidence: string;
  confidence_explanation?: string;
  bucket: TriageBucket;
  priority_rank: number;
  why_it_matters: string;
  fix_steps: string[];
  verify_steps: string[];
  effort: 'S' | 'M' | 'L';
  patch_safety: { safe_to_apply_blindly: boolean; reason: string };
  locations: Array<{ file: string; line_numbers: number[] }>;
  also_matched: string[];
  edge_function: string;
  problems?: Array<{
    rule_id: string;
    headline: string;
    bucket: TriageBucket;
    confidence: string;
    confidence_explanation?: string;
    reason_codes?: string[];
    why_it_matters: string;
    fix_steps: string[];
    verify_steps: string[];
    effort: 'S' | 'M' | 'L';
    patch_safety: { safe_to_apply_blindly: boolean; reason: string };
    locations: Array<{ file: string; line_numbers: number[] }>;
  }>;
};
export type AssessmentReport = {
  scope_statement: string;
  fix_list: AssessmentItem[];
  check_before_changing: AssessmentItem[];
  no_action_needed: Array<{
    reason: string;
    count: number;
    rule_id?: string;
    headline?: string;
    reason_codes?: string[];
    locations?: Array<{ file: string; line_numbers: number[] }>;
  }>;
  low_risk_summary?: { items: number; by_reason: Record<string, number> };
  triage_partition?: {
    unfiltered_findings: number;
    partition_total: number;
    by_bucket: Partial<Record<TriageBucket, number>>;
  };
  suppression_audit?: {
    demoted_findings: number;
    by_reason_rule_path: Array<{
      reason_code: string;
      rule_id: string;
      path_pattern: string;
      count: number;
    }>;
  };
  not_covered: NotCoveredItem[];
  controls_inventory: Array<{ function: string; controls: Record<string, string> }>;
};
export type FindingAssessment = {
  severity: Severity;
  confidence: string;
  verdict: string;
  bucket: TriageBucket;
  priority_rank: number;
  headline: string;
  why_it_matters: string;
  fix_steps: string[];
  verify_steps: string[];
  effort: 'S' | 'M' | 'L';
  reasons: string[];
  verify_first: string;
  patch_safety: { safe_to_apply_blindly: boolean; reason: string };
};
export type Finding = {
  finding_id: string;
  title: string;
  severity: Severity;
  category: string;
  confidence: string;
  verdict?: 'confirmed' | 'likely' | 'lead';
  scanner: string;
  rule_id: string;
  contributing_rule_ids?: string[];
  description?: string;
  location?: string | null;
  line_numbers?: number[];
  code_excerpt?: string | null;
  remediation?: string | null;
  cwe_ids?: string[];
  exposure?: string;
  source?: string;
  tags?: string[];
  evidence?: EvidenceKind | null;
  explanation?: FindingExplanation | null;
  entry_point?: { file: string; line: number; excerpt?: string | null } | null;
  source_location?: { file: string; line: number; excerpt?: string | null } | null;
  sink_location?: { file: string; line: number; excerpt?: string | null } | null;
  controls_considered?: string[];
  exploitability_conditions?: string[];
  project_impact?: string | null;
  remediation_before?: string | null;
  remediation_after?: string | null;
  verification_step?: string | null;
  why_not_higher?: string | null;
  what_would_raise_it?: string | null;
  assessment?: FindingAssessment;
  triage?: FindingTriage | null;
};

export type WebsiteAuditResult = {
  scan_id: string;
  target: string;
  authorization_id: string;
  status: string;
  http_status: number | null;
  https_reachable: boolean;
  https_failure_reason: string | null;
  https_banner: string | null;
  headers: Record<string, string>;
  findings: Finding[];
  redirect_chain: Array<{ url: string; status: number; location: string | null; headers: Record<string, string> }>;
  cookies: Array<{
    name: string; secure: boolean; httponly: boolean; samesite: string | null;
    prefix_correct: boolean; domain_scope: { type: string; domain: string };
    persistent: boolean; max_age: number | null; expires: string | null; missing_flags: string[];
  }>;
  checks: Record<string, WebsiteAuditCheck>;
  http_redirect: Record<string, unknown>;
  hsts_policy: Record<string, unknown>;
  robots_txt: Record<string, unknown>;
  security_txt: Record<string, unknown>;
  deferred_checks: string[];
};

export type WebsiteAuditCheck = {
  status: 'passed' | 'failed' | 'not assessed' | 'skipped-with-reason' | string;
  reason: string;
};

export type SSLAnalysisResult = {
  scan_id: string;
  target: string;
  port: number;
  authorization_id: string;
  status: string;
  certificate_expires_at: string | null;
  issuer: string | null;
  subject: string | null;
  subject_alt_names: string[];
  protocol_version: string | null;
  cipher_name: string | null;
  cipher_bits: number | null;
  chain_valid: boolean;
  chain_error: string | null;
  findings: Finding[];
};
export type Page<T> = { items: T[]; total: number; total_stored?: number; limit: number; offset: number };
export type Organization = { id: string; name: string; slug: string; status: string; owner_user_id: string; role: string; membership_id?: string; created_at: string; updated_at: string };
export type OrganizationMember = { id: string; organization_id: string; user_id: string; role: string; status: string; email_normalized: string; display_name: string; created_at: string; updated_at: string };
export type OrganizationInvitation = { id: string; organization_id: string; email_normalized: string; role: string; invited_by_user_id?: string; status: string; expires_at: string; accepted_at?: string | null; revoked_at?: string | null; created_at: string; token?: string };
export type TotpStatus = { totp_enabled: boolean; recovery_codes_remaining: number };
export type Client = { id: string; organization_id: string; name: string; description: string | null; status: string; created_at: string; updated_at: string };
export type Engagement = { id: string; organization_id: string; client_id: string | null; name: string; description: string; status: string; created_at: string; updated_at: string };
export type EngagementAssignment = { id: string; organization_id: string; engagement_id: string; user_id: string; role: string; status: string; email_normalized?: string; display_name?: string; created_at: string; updated_at: string };
export type EngagementAsset = { id: string; asset_type: 'domain' | 'ip' | 'cidr' | 'url' | 'repository' | 'log_evidence' | 'malware_evidence' | 'chain_address'; target: string; status: string; description: string | null };
export type RepositoryAsset = { id: string; organization_id: string; engagement_id: string; description: string | null; status: string; binding_id: string | null; snapshot_id: string | null; snapshot_sha256: string | null; size_bytes: number | null; manifest_version: number | null; scanner_version: string | null; snapshot_created_at: string | null; snapshot_status: string | null; delete_after: string | null; legal_hold: boolean | number | null; attestation_id: string | null; authorization_id: string | null; scope_revision_id: string | null; attestation_version: string | null; attested_at: string | null };
export type RegisteredLocalProject = { project_registry_id: string; display_label: string };
export type RepositoryQuota = { used_bytes: number; reserved_bytes: number; organization_limit_bytes: number; snapshot_limit_bytes: number; available_bytes: number };
export type RepositoryRetention = { snapshot_id: string; status: string; size_bytes: number; created_at: string; delete_after: string | null; legal_hold: boolean; retention_state: 'held' | 'engagement_active' | 'retained' | 'job_active' | 'eligible' };
export type ScopeRuleRecord = { asset_id: string; effect: 'include' | 'exclude'; match_mode: string; techniques: string[]; target_snapshot: string; asset_type_snapshot: string };
export type ScopeRevisionRecord = { id: string; revision: number; status: 'draft' | 'published'; created_by: string; approved_by: string | null; change_summary: string; rules: ScopeRuleRecord[] };
export type AuthorizationRecord = { id: string; authorization_reference: string; authorizing_party: string; permitted_techniques: string[]; effective_at: string; expires_at: string; status: 'active' | 'revoked'; scope_revision_id: string; document: { id: string; filename: string; sha256: string; size_bytes: number } | null };
export type ApprovalRecord = { id: string; target: string; technique: string; action_class: string; decision: string; expires_at: string; requester_user_id: string; approver_user_id: string | null; request_digest: string };
export type Overview = {
  scan_count: number;
  finding_count: number;
  findings_by_severity: Record<Severity, number>;
    findings_by_verdict: Record<'confirmed' | 'likely' | 'lead', number>;
    top_fix_first: Array<{ title: string; severity: Severity; location: string }>;
  recent_scans: Scan[];
};
export type CaseRecord = { record_type: string; record_id: string; source: string; title: string; severity: Severity | null; sample_id?: string | null; completeness?: string | null };
export type CaseNote = { note_id: string; body: string; created_at: string; author_label: string | null };
export type CaseTimelineItem = { item_id: string; category: string; description: string; event_occurred_at: string | null; case_activity_at: string | null };
export type CaseData = {
  case: { case_id: string; title: string; description: string; status: string; severity: Severity; created_at: string; updated_at: string; scan_ids: string[]; notes: CaseNote[] };
  links: Array<{ record_type: string; record_id: string; source: string; linked_at: string | null }>;
  records: CaseRecord[]; timeline: CaseTimelineItem[]; warnings: string[];
  counts_by_severity: Record<Severity, number>;
};
export type CaseSummary = Pick<CaseData['case'], 'case_id' | 'title' | 'description' | 'status' | 'severity' | 'created_at' | 'updated_at'> & { note_count: number; linked_record_count: number };
export type CodeProject = { project_id: string; display_name: string };
export type CodeJob = { job_id: string; project_id: string; project_name: string; status: 'queued' | 'running' | 'succeeded' | 'failed' | 'interrupted'; created_at: string; started_at: string | null; finished_at: string | null; scan_id: string | null; error: string | null; warning?: string | null };
export type ProjectSummary = { project_id: string; project_identity_id?: string; source_version?: number; name: string; kind: 'local' | 'github' | 'upload'; configured_by: 'ui' | 'dashboard' | 'file'; origin_label: string; created_at: string; last_scan: string | null; last_scan_refs: string[]; source_status?: 'available' | 'expired' | 'cleaning' | 'unavailable'; source_expires_at?: string | null; origin_url?: string; commit_sha?: string; fetched_at?: string };
export type ApprovedFolder = ProjectSummary & { log_location_id?: string };
export type FolderPreview = { directory_id: string; name: string; resolved_path: string };
export type GitHubImportPreview = { preview_id: string; url: string; ref: string | null; fetch_depth: number; submodules: boolean; lfs: boolean; max_bytes: number; max_files: number; max_projects: number; timeout_seconds: number; blob_limit_bytes: number; expires_in_seconds: number; git_metadata_allowance_bytes: number };
export type GitHubImportJob = { job_id: string; status: 'queued' | 'running' | 'verifying' | 'succeeded' | 'failed' | 'cancelled' | 'incomplete'; phase: string; error_code: string | null; message: string | null; commit_sha: string | null; fetched_at: string | null; file_count: number | null; total_bytes: number | null; project_id: string | null };
export type GitHubImportCapabilities = { enabled: boolean; git_available: boolean; max_bytes: number; max_files: number; max_projects: number; timeout_seconds: number };
export type ProjectLogLocation = { location_id: string; project_id: string; name: string; scope: 'project' | 'external'; created_at: string };
export type ProjectLogSuggestion = { suggestion_id: string; label: string; unsupported: boolean };
export type ProjectLogJob = LogJob & { project_id?: string; location_ids?: string[] };
export type ProjectMalwareJob = { job_id: string; project_id: string; status: 'queued' | 'running' | 'succeeded' | 'partial' | 'failed'; profile: 'builtin_static'; created_at: string; started_at?: string | null; finished_at?: string | null; scan_id?: string | null; finding_count?: number; files_seen?: number; skipped_counts?: Record<string, number>; coverage_notes?: string[]; error_code?: string; error?: string };
export type MalwareHostHint = { virtualized: boolean | 'unknown'; confidence: 'low' };
export type ProjectDetail = ProjectSummary & { recent_jobs: CodeJob[]; malware_jobs: ProjectMalwareJob[]; findings_count: number; findings: Finding[]; linked_cases: Array<{ case_id: string; title: string; status: string; severity: Severity; updated_at: string }>; recent_scans: Array<{ scan_id: string; status: string; finding_count: number; skipped_counts: Record<string, number> }>; log_locations: ProjectLogLocation[]; log_alerts: Array<{ alert_id: string; title: string; severity: string }>; log_events: Array<{ event_id: string; occurred_at: string; summary: string; sha256?: string | null; file_hashes: string[] }>; log_timeline: Array<{ entry_id: string; occurred_at: string; description: string }> };
export type FsDirectory = { directory_id: string; name: string; selectable: boolean };
export type FsPage = { directory_id: string; name: string; selectable: boolean; breadcrumbs: FsDirectory[]; items: FsDirectory[]; next_cursor: string | null; truncated: boolean };
export type LogSource = { source_id: string; display_name: string };
export type LogEvidence = { asset_id: string; snapshot_id: string; label: string; source_format: string; sha256: string; size_bytes: number; file_count: number; manifest_version?: number; created_at?: string; status: 'available' | 'missing' | 'corrupt' | 'deleted'; legal_hold?: boolean | number; deletion_eligible?: boolean; target?: string; retention?: string };
export type LogSourceRegistryStatus = { status: 'ok' | 'missing' | 'unreadable' | 'invalid' | 'empty'; reason: string };
export type LogJob = { job_id: string; source_id: string; source_name: string; status: 'queued' | 'running' | 'succeeded' | 'partial' | 'failed' | 'interrupted'; created_at: string; started_at: string | null; finished_at: string | null; scan_id: string | null; event_count: number; alert_count: number; error_count: number; error: string | null; error_code?: string | null; diagnostics: string[]; project_id?: string | null; location_ids?: string[]; skipped_counts?: Record<string, number> };
export type LogEvent = { event_id: string; occurred_at: string; kind: string; summary: string; source: string; source_ip: string | null; destination_ip: string | null; user: string | null; host: string | null; process: string | null; url: string | null; event_outcome: string | null; mitre_attack_techniques: string[] };
export type LogAlert = { alert_id: string; title: string; description: string; severity: Severity; confidence: string; rule_id: string; event_ids: string[]; indicator_ids: string[]; mitre_attack_techniques: string[] };
export type LogTimeline = { entry_id: string; occurred_at: string; description: string; event_id: string | null; scan_id: string | null };
export type MalwareSample = { registry_id: string | null; display_name: string; state: 'registered' | 'managed' | 'unavailable'; source_available: boolean; source_size_bytes: number | null; sample_id: string | null; sha256: string | null; managed_size_bytes: number | null; availability: string | null };
export type MalwareJob = { job_id: string; sample_id: string; status: 'queued' | 'running' | 'succeeded' | 'failed' | 'interrupted'; created_at: string; started_at: string | null; finished_at: string | null; analysis_id: string | null; warning: string | null; analysis_status: 'complete' | 'partial' | null };
export type MalwareAnalysis = { analysis_id: string; sample_id: string; profile: string; status: 'complete' | 'partial'; created_at: string; size_bytes: number; hashes: Record<string, string>; file_type: string; architecture: string | null; printable_string_count: number; indicator_count: number; indicators: Array<{ kind: string; value: string }>; warnings: string[]; archive_findings?: Array<{ id: string; rule_id: string; severity: string; confidence: number; entry_path: string; explanation: string }>; engines: Record<string, Record<string, string | boolean>>; entropy_bits_per_byte: number | null; section_entropy: Array<{ section: string; entropy_bits_per_byte: number }>; timestamp_utc: string | null; imports: string[]; suspicious_api_combinations: string[]; verdict: 'clean-no-indicators' | 'suspicious' | 'likely-malicious'; verdict_label?: string; verdict_evidence: string[]; verdict_caveat: string; evidence_note: string };
export type MalwareCapability = { execution_available: boolean; diagnostic: string; historical_views_available: boolean };
export type ExecutionJob = {
  id: string; organization_id: string; engagement_id: string; requester_user_id: string;
  asset_id: string; target: string; asset_type: string; technique: string;
  action_class: string; scope_revision_id: string; authorization_id: string;
  approval_id: string | null; policy_decision_id: string; request_digest: string;
  status: 'queued' | 'claimed' | 'running' | 'completed' | 'blocked' | 'cancelled' | 'failed' | 'reconciliation_required';
  created_at: string; expires_at: string; started_at: string | null; finished_at: string | null;
  claimed_at?: string | null; worker_id?: string | null; lease_generation?: number; attempt_number?: number;
  scan_id: string | null; error_code: string | null;
  approval_consumed_at?: string | null; result_summary?: Record<string, unknown> | null;
  cancellation_requested_at: string | null; cancellation_requested_by: string | null;
  cancellation_observed_at: string | null;
};
export type NmapScanResult = {
  profile: string; target: string; nmap_version: string; host_count: number; port_count: number;
  finished_at: string; hosts: Array<{ address: string; address_type: 'ipv4' | 'ipv6'; status: string; hostnames: string[]; ports: Array<{ port: number; protocol: string; state: string; service: string | null; product: string | null; version: string | null }> }>;
};
export type ExecutionQuota = {
  organization_id: string;
  queued_jobs: number;
  active_jobs: number;
  total_reserved_jobs: number;
  reconciliation_required_jobs: number;
  limits: {
    per_org_active_limit: number;
    per_org_queued_limit: number;
    default_job_deadline_seconds: number;
    max_queue_wait_seconds: number;
  };
};
export type GlobalExecutionDiagnostics = {
  global_queued_jobs: number;
  global_active_jobs: number;
  global_reserved_jobs: number;
  reconciliation_required_jobs: number;
  active_by_workload: Record<string, number>;
  workers: Array<{ worker_id: string; status: string; last_heartbeat_at: number | null }>;
  limits: Record<string, unknown>;
};
export type MalwareEvidence = {
  asset_id: string;
  snapshot_id: string;
  original_filename: string;
  sha256: string;
  size_bytes: number;
  status: 'available' | 'missing' | 'corrupt' | 'deleted';
  classification: string;
  legal_hold?: boolean | number;
  created_at?: string;
};
export type ExecutionProvenance = {
  execution: {
    job_id: string; organization_id: string; engagement_id: string; requester_user_id: string;
    target: string; target_type: string; technique: string; action_class: string;
    scope_revision_id: string; authorization_id: string; authorization_document_sha256: string | null;
    request_digest: string; approval_id: string | null;
    approval_consumption_outcome: 'not_required' | 'consumed' | 'not_consumed';
    approval_consumed_at: string | null; created_at: string; started_at: string | null;
    finished_at: string | null; outcome: ExecutionJob['status']; scan_id: string | null;
  };
  execution_context: Record<string, unknown>;
  results: Array<{ record_type: 'scan' | 'finding' | 'evidence' | 'artifact' | 'report'; record_id: string; linked_at: string }>;
};
export type Phase6Status = {
  platform: string;
  profile: string;
  policy_version: string;
  hardened_enforced: boolean;
  required_controls: string[];
  enforced_controls: string[];
  unavailable_controls: string[];
};

export type TokenBalance = {
  symbol: string;
  balance: string;
  contract_address?: string;
};

export type WalletBalance = {
  chain: string;
  chain_label: string;
  chain_id: number;
  symbol: string;
  balance: string;
  balance_wei: string;
  explorer_url: string;
  token_balances?: TokenBalance[];
  confirmed_balance?: string | null;
  unconfirmed_balance?: string | null;
};

export type WalletTransaction = {
  hash: string;
  timestamp: string;
  from: string;
  to: string;
  value: string;
  symbol: string;
  fee: string;
  status: 'success' | 'failed' | 'unconfirmed';
  direction: 'in' | 'out' | 'self';
  block: number;
  explorer_url: string;
  tx_type?: 'native' | 'erc20' | 'trc20' | 'spl';
};

export type WalletTxPage = {
  chain: string;
  address: string;
  page: number;
  page_size: number;
  has_more: boolean;
  items: WalletTransaction[];
};

export type ChainWalletResult = {
  balance: WalletBalance;
  transactions: WalletTxPage;
};

export type WalletLookupResult = {
  address: string;
  family: string;
  queried_chain: string | null;
  chains: ChainWalletResult[];
  warnings: string[];
  cached: boolean;
};

export type WalletWatchEntry = {
  id: string;
  address: string;
  family: string;
  label: string;
  last_seen_tx_hash: string | null;
  last_seen_timestamp: string | null;
  last_checked_at: string | null;
  created_at: string;
};

export type WalletWatchCheckResult = {
  entry: WalletWatchEntry;
  balances: WalletBalance[];
  new_transactions: WalletTransaction[];
  has_new_activity: boolean;
  warnings: string[];
};
export type Phase6Policy = { id: string; retention_days: number; status: string; effective_at: string; evidence_category: string | null; engagement_id: string | null };
export type Phase6Hold = { id: string; reason: string; status: 'active' | 'released'; created_at: string; released_at: string | null; record_count: number };
export type Phase6AuditEvent = { id: string; action: string; resource_type: string; resource_id: string | null; details: Record<string, unknown>; occurred_at: string };
