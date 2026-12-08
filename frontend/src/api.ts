import type { ApprovedFolder, CaseData, CaseSummary, CodeJob, CodeProject, Finding, FolderPreview, ModuleCapability, Overview, Page, Scan, LogSource, LogEvidence, LogSourceRegistryStatus, LogJob, LogAlert, LogEvent, LogTimeline, MalwareAnalysis, MalwareCapability, MalwareJob, MalwareSample, ProjectDetail, ProjectSummary, ProjectLogLocation, ProjectLogSuggestion, ProjectLogJob, ProjectMalwareJob, MalwareHostHint, FsDirectory, FsPage, GitHubImportCapabilities, GitHubImportPreview, GitHubImportJob, ChainInfo, ChainJob, ChainGraph, DashboardAlert, ModuleScore, Organization, OrganizationInvitation, OrganizationMember, TotpStatus, Client, Engagement, EngagementAssignment, EngagementAsset, ScopeRevisionRecord, AuthorizationRecord, ApprovalRecord, ExecutionJob, ExecutionProvenance, RepositoryAsset, RegisteredLocalProject, RepositoryQuota, RepositoryRetention, ExecutionQuota, GlobalExecutionDiagnostics, MalwareEvidence, Phase6Status, Phase6Policy, Phase6Hold, Phase6AuditEvent, WebsiteAuditResult, SSLAnalysisResult, NmapScanResult } from './types';

export function safeLocalUrl(value: unknown): string | null {
  if (typeof value !== 'string' || value.trim() !== value || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return null;
  if (/^[a-z][a-z0-9+.-]*:/i.test(value)) return null;
  try {
    const parsed = new URL(value, window.location.origin);
    if (parsed.origin !== window.location.origin || !['http:', 'https:'].includes(parsed.protocol)) return null;
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return null;
  }
}

let csrfToken = '';
let organizationContext = '';
export function setCsrfToken(token: string) { csrfToken = token; }
export function setOrganizationContext(organizationId: string) { organizationContext = organizationId; }

const configuredApiBase = (import.meta.env.VITE_API_BASE_URL ?? '').trim().replace(/\/$/, '');

export function apiUrl(path: string): string {
  if (!configuredApiBase) return path;
  if (!path.startsWith('/')) throw new Error('API paths must be absolute paths.');
  return `${configuredApiBase}${path}`;
}

export function apiRequest(path: string, init?: RequestInit): Promise<Response> {
  return fetch(apiUrl(path), {
    ...init,
    credentials: configuredApiBase ? 'include' : 'same-origin',
  });
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body) headers.set('Content-Type', 'application/json');
  if (init?.method && init.method !== 'GET' && csrfToken) headers.set('X-CSRF-Token', csrfToken);
  if (organizationContext) headers.set('X-ChiNeScan-Organization-Id', organizationContext);
  const response = await apiRequest(path, {
    ...init,
    headers,
  });
  if (response.status === 401) {
    if (path === '/api/auth/login') {
      const detail = await response.json().catch(() => ({}));
      if (detail.detail && typeof detail.detail === 'object') {
        throw new ApiError(
          typeof detail.detail.message === 'string' ? detail.detail.message : 'Invalid email or password.',
          typeof detail.detail.code === 'string' ? detail.detail.code : undefined,
          response.status,
        );
      }
      throw new ApiError(typeof detail.detail === 'string' ? detail.detail : 'Invalid email or password.', undefined, response.status);
    }
    throw new UnauthorizedError();
  }
  if (!response.ok) {
    const detail = await response.json().catch(() => ({}));
    const code = typeof detail.detail?.code === 'string' ? detail.detail.code : undefined;
    const message = typeof detail.detail === 'string'
      ? detail.detail
      : typeof detail.detail?.message === 'string' ? detail.detail.message
      : response.status === 413 ? 'This upload batch is too large. The batch will be retried only after it is split.'
      : [502, 503, 504].includes(response.status) ? 'The local assessment service is temporarily unavailable. Please retry.'
      : response.status === 429 ? 'Too many requests. Please wait briefly and retry.'
      : 'The request could not be completed.';
    throw new ApiError(message, code, response.status, response.headers.get('Retry-After'));
  }
  return response.json() as Promise<T>;
}

export class UnauthorizedError extends Error {}
export class ApiError extends Error {
  constructor(message: string, readonly code?: string, readonly status?: number, readonly retryAfter?: string | null) { super(message); }
}
export const api = {
  websiteAudit: (body: { target: string; operator: string; assert_ownership: true }) => request<WebsiteAuditResult>('/api/website-auditor/scans', { method: 'POST', body: JSON.stringify(body) }),
  sslAnalysis: (body: { hostname: string; port: number; operator: string; assert_ownership: true }) => request<SSLAnalysisResult>('/api/ssl-analyzer/scans', { method: 'POST', body: JSON.stringify(body) }),
  phase6Status: (org: string) => request<Phase6Status>(`/api/organizations/${encodeURIComponent(org)}/phase6/status`),
  phase6Policies: (org: string) => request<{ items: Phase6Policy[] }>(`/api/organizations/${encodeURIComponent(org)}/phase6/retention/policies`),
  createPhase6Policy: (org: string, body: { retention_days: number; engagement_id?: string; evidence_category?: string }) => request<{ id: string }>(`/api/organizations/${encodeURIComponent(org)}/phase6/retention/policies`, { method: 'POST', body: JSON.stringify(body) }),
  phase6Holds: (org: string) => request<{ items: Phase6Hold[] }>(`/api/organizations/${encodeURIComponent(org)}/phase6/legal-holds`),
  createPhase6Hold: (org: string, body: { reason: string; records: Array<[string, string]>; engagement_id?: string }) => request<{ id: string }>(`/api/organizations/${encodeURIComponent(org)}/phase6/legal-holds`, { method: 'POST', body: JSON.stringify(body) }),
  releasePhase6Hold: (org: string, id: string) => request<{ id: string; status: string }>(`/api/organizations/${encodeURIComponent(org)}/phase6/legal-holds/${encodeURIComponent(id)}/release`, { method: 'POST', body: '{}' }),
  phase6RetentionJobs: (org: string) => request<{ items: Array<Record<string, unknown>> }>(`/api/organizations/${encodeURIComponent(org)}/phase6/retention/jobs`),
  phase6Audit: (org: string) => request<{ items: Phase6AuditEvent[] }>(`/api/organizations/${encodeURIComponent(org)}/phase6/retention/audit`),
  repositoryProjects: (org: string, engagement: string) => request<{ items: RegisteredLocalProject[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories/projects`),
  repositoryAssets: (org: string, engagement: string) => request<{ items: RepositoryAsset[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories`),
  repositoryQuota: (org: string, engagement: string) => request<RepositoryQuota>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories/quota`),
  repositoryRetention: (org: string, engagement: string) => request<{ items: RepositoryRetention[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories/retention`),
  createRepositoryAsset: (org: string, engagement: string, body: { description?: string }) => request<RepositoryAsset>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories`, { method: 'POST', body: JSON.stringify(body) }),
  repositoryAttestationText: (org: string, engagement: string) => request<{ version: string; text: string }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories/attestation`),
  bindRepositoryAsset: (org: string, engagement: string, asset: string, body: { project_registry_id: string; authorization_id: string; scope_revision_id: string; attestation_text: string }) => request<RepositoryAsset>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories/${encodeURIComponent(asset)}/bind`, { method: 'POST', body: JSON.stringify(body) }),
  startRepositoryAssessment: (org: string, engagement: string, body: { asset_id: string; idempotency_key: string }) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/repositories/executions`, { method: 'POST', body: JSON.stringify(body) }),
  logEvidence: (org: string, engagement: string) => request<{ items: LogEvidence[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/log-evidence`),
  logEvidenceSources: (org: string, engagement: string) => request<{ items: LogSource[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/log-evidence/sources`).then((result) => result.items),
  registerLogEvidence: (org: string, engagement: string, body: { source_id: string; label: string }) => request<LogEvidence>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/log-evidence`, { method: 'POST', body: JSON.stringify(body) }),
  startGovernedLogAnalysis: (org: string, engagement: string, asset_id: string, idempotency_key: string) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/log-evidence/${encodeURIComponent(asset_id)}/executions`, { method: 'POST', body: JSON.stringify({ idempotency_key }) }),
  holdLogEvidence: (org: string, engagement: string, asset_id: string, reason: string) => request<void>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/log-evidence/${encodeURIComponent(asset_id)}/hold`, { method: 'POST', body: JSON.stringify({ reason }) }),
  deleteLogEvidence: (org: string, engagement: string, asset_id: string) => request<void>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/log-evidence/${encodeURIComponent(asset_id)}`, { method: 'DELETE' }),
  engagementAssets: (org: string, engagement: string) => request<{ items: EngagementAsset[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/assets`),
  createEngagementAsset: (org: string, engagement: string, body: { asset_type: string; target: string; description?: string }) => request<EngagementAsset>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/assets`, { method: 'POST', body: JSON.stringify(body) }),
  updateEngagementAsset: (org: string, engagement: string, id: string, body: { status?: string; description?: string }) => request<EngagementAsset>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/assets/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(body) }),
  scopeRevisions: (org: string, engagement: string) => request<{ items: ScopeRevisionRecord[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/scope/revisions`),
  createScopeRevision: (org: string, engagement: string, body: { change_summary: string; rules: Array<{ asset_id: string; effect: string; match_mode: string; techniques: string[] }> }) => request<ScopeRevisionRecord>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/scope/revisions`, { method: 'POST', body: JSON.stringify(body) }),
  publishScopeRevision: (org: string, engagement: string, id: string) => request<ScopeRevisionRecord>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/scope/revisions/${encodeURIComponent(id)}/publish`, { method: 'POST', body: '{}' }),
  authorizationRecords: (org: string, engagement: string) => request<{ items: AuthorizationRecord[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/authorizations`),
  createAuthorizationRecord: (org: string, engagement: string, body: { scope_revision_id: string; authorization_reference: string; authorizing_party: string; permitted_techniques: string[]; effective_at: string; expires_at: string }) => request<AuthorizationRecord>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/authorizations`, { method: 'POST', body: JSON.stringify(body) }),
  revokeAuthorizationRecord: (org: string, engagement: string, id: string) => request<AuthorizationRecord>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/authorizations/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: '{}' }),
  approvalRequests: (org: string, engagement: string) => request<{ items: ApprovalRecord[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/approvals`),
  createApprovalRequest: (org: string, engagement: string, body: { asset_type: string; target: string; technique: string }) => request<ApprovalRecord>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/approvals`, { method: 'POST', body: JSON.stringify(body) }),
  decideApprovalRequest: (org: string, engagement: string, id: string, decision: 'approved' | 'denied', reason = '') => request<ApprovalRecord>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/approvals/${encodeURIComponent(id)}/decision`, { method: 'POST', body: JSON.stringify({ decision, reason }) }),
  evaluateEngagementPolicy: (org: string, engagement: string, body: { asset_type: string; target: string; technique: string; approval_id?: string }) => request<Record<string, unknown>>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/policy/evaluate`, { method: 'POST', body: JSON.stringify(body) }),
  startGovernedDomainAssessment: (org: string, engagement: string, body: { asset_id: string; approval_id?: string; idempotency_key: string }) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/executions/domain`, { method: 'POST', body: JSON.stringify(body) }),
  governedExecutions: (org: string, engagement: string) => request<{ items: ExecutionJob[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/executions`),
  nmapStatus: () => request<{ integration: string; enabled: boolean; configuration_ready: boolean; readiness_code: string | null; readiness_reasons: string[]; profiles: string[]; target_types: string[]; hostname_targets_supported: boolean }>('/api/integrations/nmap/status'),
  nucleiStatus: () => request<{ integration: string; enabled: boolean; configuration_ready: boolean; readiness_code: string | null; profiles: Array<{ id: string; name: string; description: string }>; approved_templates: string[]; target_types: string[] }>('/api/integrations/nuclei/status'),
  nmapProfiles: (org: string, engagement: string) => request<{ enabled: boolean; profiles: Array<{ name: string; description: string; max_ports: number; external_operations: boolean }> }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/nmap/profiles`),
  startNmapExecution: (org: string, engagement: string, body: { asset_id: string; profile: string; ports: number[]; approval_id?: string; idempotency_key: string }) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/nmap/executions`, { method: 'POST', body: JSON.stringify(body) }),
  nmapResult: (org: string, engagement: string, jobId: string) => request<{ result: NmapScanResult }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/nmap/executions/${encodeURIComponent(jobId)}/result`),
  nucleiProfiles: (org: string, engagement: string) => request<{ enabled: boolean; profiles: Array<{ id: string; name: string; description: string }>; approved_templates: string[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/nuclei/profiles`),
  governedExecution: (org: string, engagement: string, id: string) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/executions/${encodeURIComponent(id)}`),
  governedExecutionProvenance: (org: string, engagement: string, id: string) => request<ExecutionProvenance>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/executions/${encodeURIComponent(id)}/provenance`),
  cancelGovernedExecution: (org: string, engagement: string, id: string) => request<ExecutionJob & { cancellation_outcome: 'requested' | 'completed'; idempotent: boolean }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/executions/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: '{}' }),
  executionQuota: (org: string, engagement: string) => request<ExecutionQuota>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/executions/quota`),
  executionResourceDiagnostics: () => request<GlobalExecutionDiagnostics>('/api/diagnostics/execution-resources'),
  malwareEvidence: (org: string, engagement: string) => request<{ items: MalwareEvidence[] }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/malware-evidence`),
  registerMalwareEvidence: (org: string, engagement: string, body: { source_registry_id: string; classification?: string }) => request<MalwareEvidence>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/malware-evidence`, { method: 'POST', body: JSON.stringify(body) }),
  startGovernedMalwareTriage: (org: string, engagement: string, asset_id: string, idempotency_key: string) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/malware-evidence/${encodeURIComponent(asset_id)}/executions`, { method: 'POST', body: JSON.stringify({ idempotency_key }) }),
  holdMalwareEvidence: (org: string, engagement: string, asset_id: string, reason: string) => request<void>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/malware-evidence/${encodeURIComponent(asset_id)}/hold`, { method: 'POST', body: JSON.stringify({ reason }) }),
  deleteMalwareEvidence: (org: string, engagement: string, asset_id: string) => request<void>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/malware-evidence/${encodeURIComponent(asset_id)}`, { method: 'DELETE' }),
  startGovernedChainImport: (org: string, engagement: string, body: { asset_id: string; chain: string; seed: string; depth: number; idempotency_key: string }) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/chain-traces/imports`, { method: 'POST', body: JSON.stringify(body) }),
  startGovernedChainProviderLookup: (org: string, engagement: string, body: { asset_id: string; approval_id: string; idempotency_key: string }) => request<ExecutionJob>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/chain-traces/provider-lookups`, { method: 'POST', body: JSON.stringify(body) }),
  engagementAudit: (org: string, engagement: string) => request<{ items: Array<{ action: string; decision: string | null; reason_code: string | null; occurred_at: string }> }>(`/api/organizations/${encodeURIComponent(org)}/engagements/${encodeURIComponent(engagement)}/audit`),
  dashboardScores: () => request<ModuleScore[]>('/api/dashboard/scores'),
  alerts: (includeResolved = false) => request<DashboardAlert[]>(`/api/alerts?limit=100&include_resolved=${includeResolved}`),
  acknowledgeAlert: (id: string) => request<DashboardAlert>(`/api/alerts/${encodeURIComponent(id)}/acknowledge`, { method: 'POST', body: '{}' }),
  snoozeAlert: (id: string, until: string) => request<DashboardAlert>(`/api/alerts/${encodeURIComponent(id)}/snooze`, { method: 'POST', body: JSON.stringify({ until }) }),
  resolveAlert: (id: string) => request<DashboardAlert>(`/api/alerts/${encodeURIComponent(id)}/resolve`, { method: 'POST', body: '{}' }),
  modules: () => request<ModuleCapability[]>('/api/modules'),
  chainChains: () => request<ChainInfo[]>('/api/chain/chains'),
  chainStart: (body: { address: string; chain: string; depth: number; min_amount: string; allow_network: boolean; import_text?: string; import_format?: 'csv'|'json' }) => request<ChainJob>('/api/chain/jobs', { method: 'POST', body: JSON.stringify(body) }),
  chainJobs: () => request<Page<ChainJob>>('/api/chain/jobs?limit=50&offset=0'),
  chainJob: (id: string) => request<ChainJob>(`/api/chain/jobs/${encodeURIComponent(id)}`),
  chainGraph: (id: string) => request<ChainGraph>(`/api/chain/traces/${encodeURIComponent(id)}/graph`),
  chainExportUrl: (id: string, fmt: string) => `/api/chain/traces/${encodeURIComponent(id)}/export/${encodeURIComponent(fmt)}`,
  session: () => request<{ authenticated: boolean; email_masked: string | null; signup_available: boolean }>('/api/auth/session'),
  currentUser: () => request<{ id: string; email_normalized: string; display_name: string; status: string; created_at: string }>('/api/auth/me'),
  organizations: () => request<{ items: Organization[] }>('/api/organizations'),
  createOrganization: (name: string, slug: string) => request<Organization>('/api/organizations', { method: 'POST', body: JSON.stringify({ name, slug }) }),
  organizationClients: (id: string) => request<{ items: Client[] }>(`/api/organizations/${encodeURIComponent(id)}/clients`),
  createOrganizationClient: (id: string, name: string, description: string) => request<Client>(`/api/organizations/${encodeURIComponent(id)}/clients`, { method: 'POST', body: JSON.stringify({ name, description }) }),
  organizationMembers: (id: string) => request<{ items: OrganizationMember[] }>(`/api/organizations/${encodeURIComponent(id)}/members`),
  addOrganizationMember: (id: string, user_id: string, role: string) => request<OrganizationMember>(`/api/organizations/${encodeURIComponent(id)}/members`, { method: 'POST', body: JSON.stringify({ user_id, role }) }),
  updateOrganizationMember: (id: string, user_id: string, changes: { role?: string; status?: string }) => request<OrganizationMember>(`/api/organizations/${encodeURIComponent(id)}/members/${encodeURIComponent(user_id)}`, { method: 'PATCH', body: JSON.stringify(changes) }),
  organizationInvitations: (id: string) => request<{ items: OrganizationInvitation[] }>(`/api/organizations/${encodeURIComponent(id)}/invitations`),
  createOrganizationInvitation: (id: string, email: string, role: string) => request<OrganizationInvitation>(`/api/organizations/${encodeURIComponent(id)}/invitations`, { method: 'POST', body: JSON.stringify({ email, role }) }),
  revokeOrganizationInvitation: (id: string, invitationId: string) => request<{ status: string }>(`/api/organizations/${encodeURIComponent(id)}/invitations/${encodeURIComponent(invitationId)}/revoke`, { method: 'POST', body: '{}' }),
  organizationEngagements: (id: string) => request<{ items: Engagement[] }>(`/api/organizations/${encodeURIComponent(id)}/engagements`),
  createOrganizationEngagement: (id: string, name: string, description: string, client_id: string | null) => request<Engagement>(`/api/organizations/${encodeURIComponent(id)}/engagements`, { method: 'POST', body: JSON.stringify({ name, description, client_id }) }),
  engagementAssignments: (organization_id: string, engagement_id: string) => request<{ items: EngagementAssignment[] }>(`/api/organizations/${encodeURIComponent(organization_id)}/engagements/${encodeURIComponent(engagement_id)}/assignments`),
  createEngagementAssignment: (organization_id: string, engagement_id: string, user_id: string, role: string) => request<EngagementAssignment>(`/api/organizations/${encodeURIComponent(organization_id)}/engagements/${encodeURIComponent(engagement_id)}/assignments`, { method: 'POST', body: JSON.stringify({ user_id, role }) }),
  updateEngagementAssignment: (organization_id: string, engagement_id: string, user_id: string, status: string) => request<EngagementAssignment>(`/api/organizations/${encodeURIComponent(organization_id)}/engagements/${encodeURIComponent(engagement_id)}/assignments/${encodeURIComponent(user_id)}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
  csrf: () => request<{ csrf_token: string }>('/api/auth/csrf'),
  login: (email: string, password: string, totp_code?: string) => request<{ email: string; csrf_token: string }>('/api/auth/login', {
    method: 'POST', body: JSON.stringify(totp_code ? { email, password, totp_code } : { email, password }),
  }),
  signup: (email: string, password: string) => request<{ email: string; csrf_token: string }>('/api/auth/signup', {
    method: 'POST', body: JSON.stringify({ email, password }),
  }),
  acceptInvitation: (token: string, password?: string, display_name?: string) => request<{ email: string; csrf_token: string; organization_id: string; role: string }>('/api/auth/invitations/accept', {
    method: 'POST', body: JSON.stringify({ token, ...(password ? { password } : {}), ...(display_name ? { display_name } : {}) }),
  }),
  changePassword: (current_password: string, new_password: string) => request<{ status: string; csrf_token: string }>('/api/auth/password/change', {
    method: 'POST', body: JSON.stringify({ current_password, new_password }),
  }),
  totpStatus: () => request<TotpStatus>('/api/auth/totp'),
  totpEnroll: () => request<{ secret: string; otpauth_uri: string }>('/api/auth/totp/enroll', { method: 'POST', body: '{}' }),
  totpConfirm: (code: string) => request<{ totp_enabled: boolean; recovery_codes: string[] }>('/api/auth/totp/confirm', { method: 'POST', body: JSON.stringify({ code }) }),
  totpDisable: (code: string) => request<{ totp_enabled: boolean }>('/api/auth/totp/disable', { method: 'POST', body: JSON.stringify({ code }) }),
  totpRegenerateRecoveryCodes: (code: string) => request<{ recovery_codes: string[] }>('/api/auth/totp/recovery-codes', { method: 'POST', body: JSON.stringify({ code }) }),
  forgotPassword: (email: string) => request<{ status: string }>('/api/auth/forgot-password', { method: 'POST', body: JSON.stringify({ email }) }),
  resetPassword: (email: string, token: string, password: string) => request<{ status: string }>('/api/auth/reset-password', { method: 'POST', body: JSON.stringify({ email, token, password }) }),
  logout: () => request<{ status: string }>('/api/auth/logout', { method: 'POST' }),
  overview: () => request<Overview>('/api/overview'),
  scans: (offset: number, status: string, scanner = '') => {
    const query = new URLSearchParams({ limit: '20', offset: String(offset), sort: 'started_at', order: 'desc' });
    if (status) query.set('status', status);
    if (scanner) query.set('scanner', scanner);
    return request<Page<Scan>>(`/api/scans?${query}`);
  },
  scan: (id: string) => request<Scan & { finding_ids: string[] }>(`/api/scans/${encodeURIComponent(id)}`),
  importScanityReport: (id: string, reportText: string) => request<{ scan_id: string; imported: number; source: 'scanity' }>(`/api/scans/${encodeURIComponent(id)}/external-reports`, { method: 'POST', body: reportText }),
  findings: (offset: number, severity: string) => {
    const query = new URLSearchParams({ limit: '20', offset: String(offset), sort: 'severity', order: 'desc' });
    if (severity) query.set('severity', severity);
    return request<Page<Finding>>(`/api/findings?${query}`);
  },
  finding: (id: string) => request<Finding>(`/api/findings/${encodeURIComponent(id)}`),
  codeProjects: () => request<CodeProject[]>('/api/code/projects'),
  folderPickerRoots: () => request<{ items: FsDirectory[] }>('/api/fs/picker-roots'),
  folderPickerList: (directoryId: string, cursor?: string | null) => {
    const query = new URLSearchParams({ directory_id: directoryId, limit: '100' });
    if (cursor) query.set('cursor', cursor);
    return request<FsPage>(`/api/fs/picker-list?${query}`);
  },
  folderPickerPreview: (directoryId: string) => request<FolderPreview>(`/api/fs/picker-preview?${new URLSearchParams({ directory_id: directoryId })}`),
  approveFolder: (directoryId: string, name: string, purpose: 'project' | 'logs' | 'malware' = 'project') => request<ApprovedFolder>('/api/projects/approve-folder', {
    method: 'POST', body: JSON.stringify({ directory_id: directoryId, name, approved: true, purpose }),
  }),
  uploadFolder: (name: string, files: Array<{ path: string; content_base64: string }>) => request<ApprovedFolder & { file_count?: number; excluded_count?: number }>('/api/projects/upload-folder', {
    method: 'POST', body: JSON.stringify({ name, approved: true, files }),
  }),
  createUploadSession: (name: string, expected_file_count: number, expected_total_bytes: number) => request<{ upload_id: string; expires_at: string; batch_limit_bytes: number }>('/api/projects/upload-sessions', {
    method: 'POST', body: JSON.stringify({ name, approved: true, expected_file_count, expected_total_bytes }),
  }),
  uploadBatch: (uploadId: string, index: number, files: Array<{ path: string; content_base64: string }>) => request<{ upload_id: string; batch: number }>('/api/projects/upload-sessions/' + encodeURIComponent(uploadId) + '/batches/' + index, {
    method: 'PUT', body: JSON.stringify({ files }),
  }),
  completeUploadSession: (uploadId: string) => request<ApprovedFolder & { file_count?: number; excluded_count?: number }>('/api/projects/upload-sessions/' + encodeURIComponent(uploadId) + '/complete', {
    method: 'POST', body: '{}',
  }),
  cancelUploadSession: (uploadId: string) => request<void>('/api/projects/upload-sessions/' + encodeURIComponent(uploadId), { method: 'DELETE' }),
  fsRoots: (capability: 'project_directory' | 'log_location') => request<{ items: FsDirectory[] }>(`/api/fs/roots?${new URLSearchParams({ capability })}`),
  fsList: (capability: 'project_directory' | 'log_location', directoryId: string, cursor?: string | null) => {
    const query = new URLSearchParams({ capability, directory_id: directoryId, limit: '100' });
    if (cursor) query.set('cursor', cursor);
    return request<FsPage>(`/api/fs/list?${query}`);
  },
  projects: () => request<ProjectSummary[]>('/api/projects'),
  githubImportCapabilities: () => request<GitHubImportCapabilities>('/api/github/status'),
  previewGitHubImport: (url: string, ref?: string) => request<GitHubImportPreview>('/api/github/previews', { method: 'POST', body: JSON.stringify({ url, ref: ref || null }) }),
  startGitHubImport: (preview_id: string, name: string, replacement?: { replace_project_id: string; replace_confirmation: string }) => request<GitHubImportJob>('/api/github/imports', { method: 'POST', body: JSON.stringify({ preview_id, name, ...replacement }) }),
  githubImportJob: (jobId: string) => request<GitHubImportJob>(`/api/github/imports/${encodeURIComponent(jobId)}`),
  cancelGitHubImport: (jobId: string) => request<GitHubImportJob>(`/api/github/imports/${encodeURIComponent(jobId)}/cancel`, { method: 'POST', body: '{}' }),
  project: (id: string) => request<ProjectDetail>(`/api/projects/${encodeURIComponent(id)}`),
  addProject: (name: string, directory_id: string) => request<ProjectSummary>('/api/projects', { method: 'POST', body: JSON.stringify({ name, directory_id }) }),
  removeProject: (id: string, confirmation: string) => request<{ status: string }>(`/api/projects/${encodeURIComponent(id)}`, { method: 'DELETE', body: JSON.stringify({ confirmation }) }),
  projectBrowse: (id: string, directoryId?: string) => request<{ directory_id: string; name: string; selectable?: boolean; breadcrumbs?: FsDirectory[]; items?: FsDirectory[]; next_cursor?: string | null; truncated?: boolean }>(`/api/projects/${encodeURIComponent(id)}/browse${directoryId ? `?directory_id=${encodeURIComponent(directoryId)}` : ''}`),
  projectLogLocations: (id: string) => request<ProjectLogLocation[]>(`/api/projects/${encodeURIComponent(id)}/log-locations`),
  addProjectLogLocation: (id: string, name: string, directory_id: string, scope: 'project' | 'external' = 'project') => request<ProjectLogLocation>(`/api/projects/${encodeURIComponent(id)}/log-locations`, { method: 'POST', body: JSON.stringify({ name, directory_id, scope }) }),
  removeProjectLogLocation: (id: string, location: string, confirmation: string) => request<{ status: string }>(`/api/projects/${encodeURIComponent(id)}/log-locations/${encodeURIComponent(location)}`, { method: 'DELETE', body: JSON.stringify({ confirmation }) }),
  projectLogSuggestions: (id: string) => request<{ items: ProjectLogSuggestion[]; visited: number; partial: boolean }>(`/api/projects/${encodeURIComponent(id)}/log-suggestions`, { method: 'POST', body: '{}' }),
  confirmProjectLogSuggestion: (id: string, suggestion_id: string, name: string) => request<ProjectLogLocation>(`/api/projects/${encodeURIComponent(id)}/log-suggestions/confirm`, { method: 'POST', body: JSON.stringify({ suggestion_id, name }) }),
  startProjectLogJob: (id: string, location_ids?: string[]) => request<ProjectLogJob>(`/api/projects/${encodeURIComponent(id)}/log-jobs`, { method: 'POST', body: JSON.stringify({ location_ids }) }),
  malwareHostHint: () => request<MalwareHostHint>('/api/malware/host-hint'),
  acknowledgeProjectMalwareRisk: (projectId: string) => request<{ token: string; expires_at: string }>('/api/malware/acknowledgements', { method: 'POST', body: JSON.stringify({ project_id: projectId, confirmed: true }) }),
  startProjectMalwareJob: (projectId: string, acknowledgement_token: string) => request<ProjectMalwareJob>(`/api/projects/${encodeURIComponent(projectId)}/malware-jobs`, { method: 'POST', body: JSON.stringify({ acknowledgement_token, profile: 'builtin_static' }) }),
  projectMalwareJob: (projectId: string, jobId: string) => request<ProjectMalwareJob>(`/api/projects/${encodeURIComponent(projectId)}/malware-jobs/${encodeURIComponent(jobId)}`),
  startProjectCodeJob: (id: string) => request<CodeJob>(`/api/projects/${encodeURIComponent(id)}/code-jobs`, { method: 'POST', body: '{}' }),
  codeJobs: () => request<Page<CodeJob>>('/api/code/jobs?limit=50&offset=0'),
  codeJob: (id: string) => request<CodeJob>(`/api/code/jobs/${encodeURIComponent(id)}`),
  startCodeJob: (project_id: string) => request<CodeJob>('/api/code/jobs', { method: 'POST', body: JSON.stringify({ project_id }) }),
  malwareCapability: () => request<MalwareCapability>('/api/malware/capability'),
  malwareSamples: () => request<MalwareSample[]>('/api/malware/samples'),
  malwareJobs: () => request<Page<MalwareJob>>('/api/malware/jobs?limit=50&offset=0'),
  startMalwareRegistryJob: (registry_id: string) => request<MalwareJob>('/api/malware/jobs', { method: 'POST', body: JSON.stringify({ registry_id, profile: 'builtin_static' }) }),
  startManagedMalwareJob: (sample_id: string) => request<MalwareJob>('/api/malware/jobs', { method: 'POST', body: JSON.stringify({ sample_id, profile: 'builtin_static' }) }),
  malwareJob: (id: string) => request<MalwareJob>(`/api/malware/jobs/${encodeURIComponent(id)}`),
  malwareAnalysis: (id: string) => request<MalwareAnalysis>(`/api/malware/analyses/${encodeURIComponent(id)}`),
  logSources: () => request<LogSource[]>('/api/log/sources'),
  logSourcesStatus: () => request<LogSourceRegistryStatus>('/api/log/sources/status'),
  logJobs: () => request<Page<LogJob>>('/api/log/jobs?limit=50&offset=0'),
  logJob: (id: string) => request<LogJob>(`/api/log/jobs/${encodeURIComponent(id)}`),
  startLogJob: (source_id: string) => request<LogJob>('/api/log/jobs', { method: 'POST', body: JSON.stringify({ source_id }) }),
  logAlerts: (scan: string, offset = 0, severity = '') => { const query = new URLSearchParams({ limit: '20', offset: String(offset) }); if (severity) query.set('severity', severity); return request<Page<LogAlert>>(`/api/log/analyses/${encodeURIComponent(scan)}/alerts?${query}`); },
  logAlert: (scan: string, id: string) => request<LogAlert>(`/api/log/analyses/${encodeURIComponent(scan)}/alerts/${encodeURIComponent(id)}`),
  logEvents: (scan: string, offset = 0, source = '') => { const query = new URLSearchParams({ limit: '20', offset: String(offset) }); if (source) query.set('source', source); return request<Page<LogEvent>>(`/api/log/analyses/${encodeURIComponent(scan)}/events?${query}`); },
  logEvent: (scan: string, id: string) => request<LogEvent>(`/api/log/analyses/${encodeURIComponent(scan)}/events/${encodeURIComponent(id)}`),
  logTimeline: (scan: string, offset = 0) => request<Page<LogTimeline>>(`/api/log/analyses/${encodeURIComponent(scan)}/timeline?limit=20&offset=${offset}`),
  cases: (offset = 0, status = '', severity = '') => {
    const query = new URLSearchParams({ limit: '20', offset: String(offset), sort: 'updated_at', order: 'desc' });
    if (status) query.set('status', status); if (severity) query.set('severity', severity);
    return request<Page<CaseSummary>>(`/api/cases?${query}`);
  },
  case: (id: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}`),
  createCase: (scan_id: string, title: string, description: string, severity: string) => request<CaseData>('/api/cases', { method: 'POST', body: JSON.stringify({ scan_id, title: title || null, description, severity }) }),
  addCaseNote: (id: string, body: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}/notes`, { method: 'POST', body: JSON.stringify({ body }) }),
  updateCaseStatus: (id: string, status: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}/status`, { method: 'POST', body: JSON.stringify({ status }) }),
  linkCaseRecord: (id: string, record_type: string, record_id: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}/links`, { method: 'POST', body: JSON.stringify({ record_type, record_id }) }),
};
