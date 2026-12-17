import type { ApprovedFolder, CaseData, CaseSummary, CodeJob, CodeProject, Finding, FolderPreview, ModuleCapability, Overview, Page, Scan, LogSource, LogSourceRegistryStatus, LogJob, LogAlert, LogEvent, LogTimeline, MalwareAnalysis, MalwareCapability, MalwareJob, MalwareSample, ProjectDetail, ProjectSummary, ProjectLogLocation, ProjectLogSuggestion, ProjectLogJob, ProjectMalwareJob, MalwareHostHint, FsDirectory, FsPage, GitHubImportCapabilities, GitHubImportPreview, GitHubImportJob, ChainInfo, ChainJob, ChainGraph, DashboardAlert, ModuleScore, TotpStatus, WebsiteAuditResult, SSLAnalysisResult, NmapScanResult, WalletLookupResult, WalletWatchEntry, WalletWatchCheckResult } from './types';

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
export function setCsrfToken(token: string) { csrfToken = token; }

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
export type PlatformInvitationDelivery = {
  id: string;
  invitation_url?: string;
  invitation_path?: string;
  invitation_token?: string;
};
export const api = {
  websiteAudit: (body: { target: string; operator: string; assert_ownership: true }) => request<WebsiteAuditResult>('/api/website-auditor/scans', { method: 'POST', body: JSON.stringify(body) }),
  sslAnalysis: (body: { hostname: string; port: number; operator: string; assert_ownership: true }) => request<SSLAnalysisResult>('/api/ssl-analyzer/scans', { method: 'POST', body: JSON.stringify(body) }),
  walletLookup: (params: { address: string; chain?: string; page?: number; page_size?: number }) => {
    const query = new URLSearchParams({ address: params.address });
    if (params.chain) query.set('chain', params.chain);
    if (params.page) query.set('page', String(params.page));
    if (params.page_size) query.set('page_size', String(params.page_size));
    return request<WalletLookupResult>(`/api/wallet/lookup?${query.toString()}`);
  },
  walletWatchlist: () => request<{ items: WalletWatchEntry[] }>('/api/wallet/watchlist'),
  walletWatchAdd: (body: { address: string; label?: string; last_seen_tx_hash?: string | null; last_seen_timestamp?: string | null }) =>
    request<WalletWatchEntry>('/api/wallet/watchlist', { method: 'POST', body: JSON.stringify(body) }),
  walletWatchRename: (id: string, label: string) =>
    request<WalletWatchEntry>(`/api/wallet/watchlist/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ label }) }),
  walletWatchDelete: (id: string) =>
    request<void>(`/api/wallet/watchlist/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  walletWatchCheck: (id: string) =>
    request<WalletWatchCheckResult>(`/api/wallet/watchlist/${encodeURIComponent(id)}/check`, { method: 'POST', body: '{}' }),
  nmapStatus: () => request<{ integration: string; enabled: boolean; configuration_ready: boolean; readiness_code: string | null; readiness_reasons: string[]; profiles: string[]; target_types: string[]; hostname_targets_supported: boolean }>('/api/integrations/nmap/status'),
  nmapProfiles: () => request<{ profiles: Array<{ name: string; description: string; max_ports: number; external_operations: boolean }> }>('/api/nmap/profiles'),
  nmapScan: (body: { target: string; profile: string; ports: number[]; authorization_confirmed: boolean }) => request<{ id: string; result: NmapScanResult }>('/api/nmap/scans', { method: 'POST', body: JSON.stringify(body) }),
  nucleiStatus: () => request<{ integration: string; enabled: boolean; configuration_ready: boolean; readiness_code: string | null; profiles: Array<{ id: string; name: string; description: string }>; approved_templates: string[]; target_types: string[] }>('/api/integrations/nuclei/status'),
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
  currentUser: () => request<{ id: string; email_normalized: string; display_name: string; status: string; created_at: string; platform_role: 'superuser' | 'partner' | 'user'; plan: 'free' | 'premium' | 'unlimited' }>('/api/auth/me'),
  csrf: () => request<{ csrf_token: string }>('/api/auth/csrf'),
  login: (email: string, password: string, totp_code?: string) => request<{ email: string; csrf_token: string }>('/api/auth/login', {
    method: 'POST', body: JSON.stringify(totp_code ? { email, password, totp_code } : { email, password }),
  }),
  signup: (email: string, password: string) => request<{ email: string; csrf_token: string }>('/api/auth/signup', {
    method: 'POST', body: JSON.stringify({ email, password, token: new URLSearchParams(window.location.hash.slice(1)).get('token') ?? window.location.hash.slice(1) }),
  }),
  acceptInvitation: (token: string, email: string, password: string) => request<{ email: string; csrf_token: string; role: 'user' | 'partner' }>('/api/auth/invitations/accept', {
    method: 'POST', body: JSON.stringify({ token, email, password }),
  }),
  platformUsers: () => request<{ items: Array<{ id: string; email_normalized: string; display_name: string; platform_role: 'superuser' | 'partner' | 'user'; plan: 'free' | 'premium' | 'unlimited'; usage: { month_utc: string; modules: Record<string, { used: number; active: number }> }; status: string; created_at: string; last_login: string | null }> }>('/api/auth/users'),
  myUsage: () => request<{ plan: 'free' | 'premium' | 'unlimited'; usage: { month_utc: string; modules: Record<string, { used: number; active: number }> }; limits: { free_code_scans_per_month: number; free_code_max_upload_bytes: number; free_code_max_files_per_upload: number; free_code_concurrent_jobs: number; free_code_retention_days: number } }>('/api/auth/usage'),
  updateUserPlan: (id: string, plan: 'free' | 'premium') => request<{ id: string; plan: 'free' | 'premium' }>('/api/auth/users/' + encodeURIComponent(id) + '/plan', { method: 'PATCH', body: JSON.stringify({ plan }) }),
  platformInvitations: () => request<{ items: Array<{ id: string; email_normalized: string; platform_role: 'partner' | 'user'; expires_at: string; used_at: string | null; revoked_at: string | null; created_at: string }> }>('/api/auth/invitations'),
  createPlatformInvitation: (email: string, role: 'partner' | 'user') => request<PlatformInvitationDelivery>('/api/auth/invitations/' + role, { method: 'POST', body: JSON.stringify({ email }) }),
  updatePlatformRole: (id: string, platform_role: 'partner' | 'user') => request<{ id: string }>('/api/auth/users/' + encodeURIComponent(id) + '/role', { method: 'PATCH', body: JSON.stringify({ platform_role }) }),
  updateAccountStatus: (id: string, status: 'active' | 'disabled') => request<{ id: string }>('/api/auth/users/' + encodeURIComponent(id) + '/status', { method: 'PATCH', body: JSON.stringify({ status }) }),
  revokePlatformInvitation: (id: string) => request<{ id: string }>('/api/auth/invitations/' + encodeURIComponent(id) + '/revoke', { method: 'POST', body: '{}' }),
  resendPlatformInvitation: (id: string) => request<PlatformInvitationDelivery>('/api/auth/invitations/' + encodeURIComponent(id) + '/resend', { method: 'POST', body: '{}' }),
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
  scans: (offset: number, status: string, scanner = '', limit = 20) => {
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset), sort: 'started_at', order: 'desc' });
    if (status) query.set('status', status);
    if (scanner) query.set('scanner', scanner);
    return request<Page<Scan>>(`/api/scans?${query}`);
  },
  scan: (id: string) => request<Scan & { finding_ids: string[] }>(`/api/scans/${encodeURIComponent(id)}`),
  importScanityReport: (id: string, reportText: string) => request<{ scan_id: string; imported: number; source: 'scanity' }>(`/api/scans/${encodeURIComponent(id)}/external-reports`, { method: 'POST', body: reportText }),
  findings: (offset: number, severity: string, limit = 20) => {
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset), sort: 'severity', order: 'desc' });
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
  cases: (offset = 0, status = '', severity = '', limit = 20) => {
    const query = new URLSearchParams({ limit: String(limit), offset: String(offset), sort: 'updated_at', order: 'desc' });
    if (status) query.set('status', status); if (severity) query.set('severity', severity);
    return request<Page<CaseSummary>>(`/api/cases?${query}`);
  },
  case: (id: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}`),
  createCase: (scan_id: string, title: string, description: string, severity: string) => request<CaseData>('/api/cases', { method: 'POST', body: JSON.stringify({ scan_id, title: title || null, description, severity }) }),
  addCaseNote: (id: string, body: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}/notes`, { method: 'POST', body: JSON.stringify({ body }) }),
  updateCaseStatus: (id: string, status: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}/status`, { method: 'POST', body: JSON.stringify({ status }) }),
  linkCaseRecord: (id: string, record_type: string, record_id: string) => request<CaseData>(`/api/cases/${encodeURIComponent(id)}/links`, { method: 'POST', body: JSON.stringify({ record_type, record_id }) }),
};
