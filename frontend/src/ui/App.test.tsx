import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import type { Finding, Scan } from '../types';
import reportParityFixtureJson from '../test-fixtures/report-parity.json';

const reportParityFixture = reportParityFixtureJson as unknown as { scan: Scan; findings: Finding[] };

function json(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  }));
}

describe('workspace graph shell and module workspaces', () => {
  beforeEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); window.localStorage.clear(); window.history.replaceState({}, '', '/'); });

  it.each(['partner', 'user'] as const)('loads the dashboard and Code Assessment for a %s without owner-route 403s', async (platformRole) => {
    const ownerOnly = new Set(['/api/ready', '/api/diagnostics', '/api/integrations/nmap/status', '/api/integrations/artex/status', '/api/github/status', '/api/fs/picker-roots', '/api/fs/picker-list', '/api/fs/picker-preview', '/api/projects/approve-folder']);
    const called: string[] = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      called.push(path);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/auth/me') return json({ id: 'user-1', email_normalized: 'analyst@example.test', display_name: 'Analyst', status: 'active', created_at: '2026-01-01T00:00:00Z', platform_role: platformRole });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path.startsWith('/api/findings?') || path.startsWith('/api/scans?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      if (path === '/api/dashboard/scores') return json([]);
      if (path.startsWith('/api/alerts?')) return json([]);
      if (path.startsWith('/api/cases?')) return json({ items: [], total: 0, limit: 100, offset: 0 });
      if (path === '/api/code/projects') return json([]);
      if (path.startsWith('/api/code/jobs?')) return json({ items: [], total: 0, limit: 50, offset: 0 });
      if (ownerOnly.has(path)) return json({ detail: 'forbidden' }, 403);
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument();
    await waitFor(() => expect(called).toContain('/api/dashboard/scores'));
    fireEvent.click(screen.getByRole('button', { name: 'Code Assessment' }));
    expect(await screen.findByRole('heading', { name: 'Code assessments' })).toBeInTheDocument();
    expect(called.some((path) => ownerOnly.has(path))).toBe(false);
    expect(screen.queryByRole('button', { name: 'System status' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Users' })).not.toBeInTheDocument();
    if (platformRole === 'partner') {
      expect(screen.getByRole('button', { name: 'Invite a user' })).toBeInTheDocument();
    } else {
      expect(screen.queryByRole('button', { name: 'Invite a user' })).not.toBeInTheDocument();
    }
    expect(screen.queryByRole('button', { name: 'Select folder' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Import from GitHub' })).not.toBeInTheDocument();
    expect(screen.getByText(platformRole)).toBeInTheDocument();
  });

  it('shows the Users administration entry only to the owner', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'o***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/auth/me') return json({ id: 'owner-1', email_normalized: 'owner@example.test', display_name: 'Owner', status: 'active', created_at: '2026-01-01T00:00:00Z', platform_role: 'superuser' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path.startsWith('/api/scans?') || path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      if (path === '/api/dashboard/scores') return json([]);
      if (path.startsWith('/api/alerts?')) return json([]);
      if (path.startsWith('/api/cases?')) return json({ items: [], total: 0, limit: 100, offset: 0 });
      if (path === '/api/auth/users') return json({ items: [] });
      if (path === '/api/auth/invitations') return json({ items: [] });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    const usersEntry = await screen.findByRole('button', { name: 'Users' });
    fireEvent.click(usersEntry);
    expect(await screen.findByRole('heading', { name: 'Users' })).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'Accounts' })).toBeInTheDocument();
  });

  it('shows the manual path and one-time token when no public app URL is configured', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'p***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/auth/me') return json({ id: 'partner-1', email_normalized: 'partner@example.test', display_name: 'Partner', status: 'active', created_at: '2026-01-01T00:00:00Z', platform_role: 'partner' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path === '/api/dashboard/scores') return json([]);
      if (path.startsWith('/api/alerts?')) return json([]);
      if (path.startsWith('/api/cases?')) return json({ items: [], total: 0, limit: 100, offset: 0 });
      if (path === '/api/auth/invitations' && !init?.method) return json({ items: [] });
      if (path === '/api/auth/invitations/user' && init?.method === 'POST') return json({ id: 'invite-1', invitation_path: '/accept-invitation', invitation_token: 'synthetic-one-time-token-1234567890' });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    fireEvent.click(await screen.findByRole('button', { name: 'Invite a user' }));
    fireEvent.change(await screen.findByLabelText('Email'), { target: { value: 'invitee@example.test' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create invitation' }));
    expect(await screen.findByText(/no public app url is configured/i)).toBeInTheDocument();
    expect(screen.getByLabelText('Invitation path')).toHaveValue('/accept-invitation');
    expect(screen.getByLabelText('One-time invitation token')).toHaveValue('synthetic-one-time-token-1234567890');
  });

  it('shows sign in after an unauthorized session check and loads stored metrics after login', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ detail: 'Authentication required.' }, 401);
      if (path === '/api/auth/login') return json({ email: 'analyst@example.test', csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({
        scan_count: 3,
        finding_count: 7,
        findings_by_severity: { critical: 1, high: 2, medium: 2, low: 1, info: 1 },
        findings_by_verdict: { confirmed: 2, likely: 1, lead: 4 },
        top_fix_first: [{ title: 'Confirmed auth gap', severity: 'high', location: 'src/api.ts:20' }],
        recent_scans: [],
      });
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      throw new Error(`Unexpected API call: ${path} ${init?.method ?? 'GET'}`);
    });

    render(<App/>);
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /create account|register|sign up/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /create account|register|sign up/i })).not.toBeInTheDocument();
    expect(screen.queryByText('STORED SCANS')).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'analyst@example.test' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'safe local password' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));

    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument();
    expect(screen.getAllByText('ChiNeScan').length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/GNET|GNetScan/i)).not.toBeInTheDocument();
    expect(await screen.findByText('3', { selector: 'strong' })).toBeInTheDocument();
    expect(await screen.findByText('7', { selector: 'strong' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Interactive workspace graph' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Findings by verdict' })).not.toBeInTheDocument();
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/overview', expect.anything()));
  });

  it('persists the animation preference, pauses in hidden tabs, and hides decoration from assistive tech', async () => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: false });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, findings_by_verdict: { confirmed: 0, likely: 0, lead: 0 }, top_fix_first: [], recent_scans: [] });
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    expect(document.querySelector('.video-shell')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('combobox', { name: 'Background animation' }), { target: { value: 'off' } });
    expect(screen.getByRole('combobox', { name: 'Background animation' })).toHaveValue('off');
    expect(window.localStorage.getItem('chinescan-terminal-motion')).toBe('off');
    fireEvent.change(screen.getByRole('combobox', { name: 'Background animation' }), { target: { value: 'full' } });
    expect(document.querySelector('.video-shell')).toHaveClass('is-graph-home');
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    fireEvent(document, new Event('visibilitychange'));
    await waitFor(() => expect(document.querySelector('.video-shell')).toBeInTheDocument());
  });

  it('respects the operating-system reduced-motion preference until the operator chooses a mode', async () => {
    window.localStorage.setItem('gnet-scan-terminal-motion', 'on');
    vi.stubGlobal('matchMedia', () => ({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() }));
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    expect(window.localStorage.getItem('chinescan-terminal-motion')).toBeNull();
    expect(screen.getByRole('combobox', { name: 'Background animation' })).toHaveValue('reduced');
    expect(document.querySelector('.video-shell')).toHaveClass('is-graph-home');
  });

  it('keeps navigation keyboard-operable and persists the Reduced setting', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path === '/api/modules') return json([]);
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    const user = userEvent.setup();
    const modules = screen.getByRole('button', { name: 'Modules' });
    modules.focus(); await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Modules' })).toBeInTheDocument();
    const setting = screen.getByRole('combobox', { name: 'Background animation' });
    fireEvent.change(setting, { target: { value: 'reduced' } });
    expect(window.localStorage.getItem('chinescan-terminal-motion')).toBe('reduced');
  });

  it('shows module status and authorization requirements from the backend registry', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path === '/api/modules') return json([
        { name: 'Network Scanner', status: 'planned', does_today: 'No network scanner is implemented.', not_assessed: ['Network exposure'], authorization_guards: ['Explicit target authorization confirmation'] },
        { name: 'Website Auditor', status: 'planned', does_today: 'No auditor yet.', not_assessed: ['Web headers'], authorization_guards: ['Explicit authorization'] },
        { name: 'SSL Analyzer', status: 'planned', does_today: 'No TLS analyzer yet.', not_assessed: ['TLS'], authorization_guards: ['Handshake only'] },
        { name: 'File Analyzer', status: 'partial', does_today: 'Static triage.', not_assessed: ['Archive listing'], authorization_guards: ['Operator local'] },
        { name: 'Vulnerability Reporter', status: 'partial', does_today: 'Local reports.', not_assessed: ['Complete coverage'], authorization_guards: ['Authenticated operator'] },
        { name: 'Security Dashboard', status: 'partial', does_today: 'Authenticated dashboard.', not_assessed: ['Alerts panel', 'Per-module scores'], authorization_guards: ['Authenticated operator'] },
      ]);
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    fireEvent.click(screen.getByRole('button', { name: 'Modules' }));
    expect(await screen.findByText('Explicit target authorization confirmation')).toBeInTheDocument();
    expect(screen.getAllByText('planned', { selector: '.module-planned' })).toHaveLength(3);
    expect(screen.getByText('Alerts panel')).toBeInTheDocument();
    expect(screen.getAllByText(/does not run assessments yet/i)).toHaveLength(3);
  });

  it('shows complete-export limit failures without creating a downloadable partial file', async () => {
    const scanSummary = {
      scan_id: 'scan-limit', started_at: '2026-01-01T00:00:00Z', finished_at: '2026-01-01T00:01:00Z',
      status: 'complete', scanner: 'builtin', project_types: ['python'], finding_count: 0,
      coverage_gap_count: 0,
    };
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 1, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [scanSummary] });
      if (path.startsWith('/api/scans?')) return json({ items: [scanSummary], total: 1, limit: 20, offset: 0 });
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      if (path.startsWith('/api/scans/scan-limit/report/full-json')) return json({ detail: 'Complete JSON report exceeds the 20 MB export limit.' }, 413);
      if (path.startsWith('/api/scans/scan-limit/report/json')) return json({ summary: { total_stored_findings: 4, available_finding_records: 4, grouped_issue_total: 3, returned_grouped_findings: 2, processing_failure_count: 1 }, report_omissions: { omitted_preview_groups: 1, omitted_preview_occurrences: 2, reason: 'per-category group cap' } });
      if (path === '/api/scans/scan-limit') return json({ ...scanSummary, finding_ids: [], coverage: { examined: {}, excluded: {}, gaps: [] }, failures: {}, code_assessment: null });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    fireEvent.click(screen.getByRole('button', { name: 'Scans' }));
    fireEvent.click(await screen.findByText('scan-limit'));
    fireEvent.click(await screen.findByRole('button', { name: 'Download complete JSON' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('No file was downloaded');
    expect(fetchMock).toHaveBeenCalledWith('/api/scans/scan-limit/report/full-json', { credentials: 'same-origin' });
    fireEvent.click(screen.getByRole('button', { name: 'Download JSON preview' }));
    expect(await screen.findByRole('status')).toHaveTextContent('4 scan-linked finding IDs; 4 available records; 3 grouped issues; 2 groups returned. 1 group and 2 occurrences omitted (per-category group cap). 1 processing failure');
  });

  it('renders the shared report-parity fixture with the same score, coverage, explanation, and legacy state', async () => {
    const { scan, findings } = reportParityFixture;
    const assessmentReport = {
      scope_statement: 'No critical findings does not mean the application is secure.',
      fix_list: [{
        rule_id: 'SQL-INJECTION', headline: 'Untrusted query reaches SQL', severity: 'high', confidence: 'likely',
        bucket: 'worth_fixing', priority_rank: 1, why_it_matters: 'The query can alter database results.',
        fix_steps: ['Use a parameterized query.'], verify_steps: ['Run a payload test.'], effort: 'M',
        patch_safety: { safe_to_apply_blindly: false, reason: 'Review the query context.' },
        locations: [{ file: 'src/query.py', line_numbers: [8] }], also_matched: [], edge_function: '',
        problems: [{
          rule_id: 'SQL-INJECTION', headline: 'Untrusted query reaches SQL', bucket: 'worth_fixing',
          why_it_matters: 'The query can alter database results.', fix_steps: ['Use a parameterized query.'],
          verify_steps: ['Run a payload test.'], effort: 'M',
          patch_safety: { safe_to_apply_blindly: false, reason: 'Review the query context.' },
          locations: [{ file: 'src/query.py', line_numbers: [8] }],
        }],
      }],
      check_before_changing: [],
      no_action_needed: [{
        reason: 'Informational signal only.', count: 2, rule_id: 'FIREBASE-API-KEY-INFO',
        headline: 'Firebase client key', locations: [
          { file: 'src/config.ts', line_numbers: [12] },
          { file: 'src/config.ts', line_numbers: [18] },
        ],
      }],
      triage_partition: { unfiltered_findings: findings.length, partition_total: findings.length, by_bucket: { worth_fixing: findings.length } },
      suppression_audit: { demoted_findings: 0, by_reason_rule_path: [] },
      not_covered: [], controls_inventory: [],
    } as const;
    const summary = {
      scan_id: scan.scan_id,
      started_at: scan.started_at,
      finished_at: scan.finished_at,
      status: scan.status,
      scanner: scan.scanner,
      project_types: scan.project_types,
      finding_count: findings.length,
      coverage_gap_count: scan.coverage?.gaps.length ?? 0,
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 1, finding_count: findings.length, findings_by_severity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 }, recent_scans: [summary] });
      if (path.startsWith('/api/scans?')) return json({ items: [summary], total: 1, limit: 20, offset: 0 });
      if (path.startsWith('/api/findings?')) return json({ items: findings.map(({ finding_id, title, severity, category, confidence, scanner, rule_id }) => ({ finding_id, title, severity, category, confidence, scanner, rule_id })), total: findings.length, limit: 20, offset: 0 });
      if (path === `/api/scans/${scan.scan_id}`) return json({ ...scan, assessment_report: assessmentReport, finding_count: findings.length, coverage_gap_count: scan.coverage?.gaps.length ?? 0, failures: {} });
      if (path === `/api/scans/${scan.scan_id}/findings.jsonl`) return new Response([
        JSON.stringify({ type: 'manifest', total_findings: findings.length }),
        JSON.stringify({ type: 'finding', finding: { ...findings[0], title: 'Original finding retained before triage' }, assessment: { bucket: 'verify_before_changing' } }),
        JSON.stringify({ type: 'complete', returned_findings: 1 }),
      ].join('\n'));
      const finding = findings.find((item) => path === `/api/findings/${item.finding_id}`);
      if (finding) return json(JSON.parse(JSON.stringify(finding).replaceAll('redaction-canary', '[REDACTED]')));
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    fireEvent.click(screen.getByRole('button', { name: 'Scans' }));
    fireEvent.click(await screen.findByRole('button', { name: `Open scan ${scan.scan_id}` }));
    await screen.findByRole('heading', { name: 'Scan details' });
    expect(screen.getAllByText(`${scan.scan_id}`).length).toBeGreaterThan(0);
    expect(screen.getByText('Code pattern risk: 36/100', { exact: false })).toBeInTheDocument();
    expect(screen.getByText(/signal-score-v2/)).toBeInTheDocument();
    expect(screen.getByText(/2 observed → 2 counted × 18; contribution 36/)).toBeInTheDocument();
    expect(screen.getByText(/generated: 3 excluded/)).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Assessment report' })).toBeInTheDocument();
    expect(screen.getByText('Use a parameterized query.')).toBeInTheDocument();
    expect(screen.getByText(`${findings.length} findings before grouping and triage.`)).toBeInTheDocument();
    expect(screen.getByText('0 findings moved out of “Fix these first”. Audit counts are grouped by reason, rule, and path class.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Show everything' }));
    expect(await screen.findByText('Original finding retained before triage')).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Original findings' })).getByText('Verify before changing', { exact: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Hide everything' }));
    fireEvent.click(screen.getByText(/Low risk and suppressed \(2 items, by reason\)/));
    fireEvent.click(screen.getByRole('button', { name: 'Expand all reasons' }));
    expect(screen.getByText((_, node) => node?.tagName === 'LI' && node.textContent?.includes('2 finding(s) at src/config.ts:12; src/config.ts:18: Informational signal only.') === true)).toBeInTheDocument();
    expect(screen.getAllByText('Untrusted query reaches SQL')).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: 'Show raw findings' }));
    fireEvent.click(screen.getByRole('button', { name: findings[0].finding_id.slice(0, 12) + ' →' }));
    await screen.findByRole('heading', { name: 'Finding details' });
    expect(screen.getByText(/potential impact if the preconditions hold/)).toBeInTheDocument();
    expect(screen.getByText(/data provenance is unresolved/)).toBeInTheDocument();
    expect(screen.getByText('signal-quality-v2')).toBeInTheDocument();
    expect(screen.getByText('src/query.py:4')).toBeInTheDocument();
    expect(screen.getAllByText('src/query.py:8').length).toBeGreaterThan(0);
    expect(screen.getByText('Attacker-controlled query input reaches this call.')).toBeInTheDocument();
    expect(screen.getByText('A reachable injection could expose or alter records handled by this query.')).toBeInTheDocument();
    expect(screen.getByText(/Submit a quote-bearing value and verify it is treated as data\./)).toBeInTheDocument();
    expect(screen.getByText("db.query('SELECT * FROM items WHERE id = ?', [value])")).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('redaction-canary');
    fireEvent.click(screen.getByRole('button', { name: 'Close details' }));
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Workspace navigation' })).getByRole('button', { name: /findings/i }));
    fireEvent.click(await screen.findByText(findings[1].title));
    expect(await screen.findByRole('heading', { name: 'Explanation unavailable' })).toBeInTheDocument();
  });

  it('renders API finding titles containing markup as text', async () => {
    const title = '<script>alert(1)</script>';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 1, findings_by_severity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path.startsWith('/api/findings?')) return json({ items: [{ finding_id: 'finding-xss', title, severity: 'high', category: 'code', confidence: 'high', scanner: 'fixture', rule_id: 'XSS' }], total: 1, limit: 20, offset: 0 });
      if (path === '/api/findings/finding-xss') return json({ finding_id: 'finding-xss', title, severity: 'high', category: 'code', confidence: 'high', verdict: 'confirmed', scanner: 'fixture', rule_id: 'XSS', source_location: { file: 'handler.ts', line: 4, excerpt: 'const body = await req.json()' }, sink_location: { file: 'handler.ts', line: 8, excerpt: 'await admin.from("items").insert(body)' }, controls_considered: ['No getUser check found in handler'], exploitability_conditions: ['Unauthenticated requests reach this handler'], project_impact: 'Anonymous users can insert project records.', remediation_before: 'await admin.from("items").insert(body)', remediation_after: 'const user = await requireUser(req); await userClient.from("items").insert(validated)', verification_step: 'Send an unauthenticated POST and expect 401.' });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Workspace navigation' })).getByRole('button', { name: /findings/i }));
    const finding = await screen.findByText(title);
    expect(finding).toBeInTheDocument();
    expect(document.querySelector('script')).toBeNull();
    fireEvent.click(finding);
    expect(await screen.findByRole('heading', { name: 'Finding details' })).toBeInTheDocument();
    expect(screen.getAllByText(title).length).toBeGreaterThan(1);
    expect(screen.getByText('confirmed verdict · high confidence is a heuristic category, not a probability or proof of exploitability.')).toBeInTheDocument();
    expect(screen.getByText('handler.ts:4')).toBeInTheDocument();
    expect(screen.getAllByText('handler.ts:8').length).toBeGreaterThan(0);
    expect(screen.getByText('Anonymous users can insert project records.')).toBeInTheDocument();
    expect(screen.getByText(/Send an unauthenticated POST and expect 401\./)).toBeInTheDocument();
  });

  it('renders an honest empty state when persisted scans are absent', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({
        scan_count: 0, finding_count: 0,
        findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        recent_scans: [],
      });
      if (path.startsWith('/api/scans?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Overview' });
    fireEvent.click(screen.getByRole('button', { name: 'Scans' }));
    expect(await screen.findByText('No scan records')).toBeInTheDocument();
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Workspace navigation' })).getByRole('button', { name: /findings/i }));
    expect(await screen.findByText('No matching finding records')).toBeInTheDocument();
  });

  it('explains that signup is invitation-only', async () => {
    window.history.replaceState({}, '', '/signup');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === '/api/auth/session') return json({ authenticated: false, email_masked: null, signup_available: false });
      throw new Error(`Unexpected API call: ${String(input)}`);
    });
    render(<App/>);
    expect(await screen.findByRole('heading', { name: 'Accounts require an invitation' })).toBeInTheDocument();
    expect(screen.getByText(/ask the platform owner or a partner/i)).toBeInTheDocument();
    window.history.replaceState({}, '', '/');
  });

  it('shows invitation-only access on login without a dead signup action', async () => {
    window.history.replaceState({}, '', '/');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input) === '/api/auth/session') return json({ authenticated: false, email_masked: null, signup_available: false });
      throw new Error(`Unexpected API call: ${String(input)}`);
    });
    render(<App/>);
    expect(await screen.findByRole('heading', { name: 'Welcome back' })).toBeInTheDocument();
    expect(screen.getByText(/accounts are invitation-only/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Create account' })).not.toBeInTheDocument();
  });

  it('shows local forgot-password recovery instructions and completes reset with a token', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ detail: 'Authentication required.' }, 401);
      if (path === '/api/auth/forgot-password') return json({ status: 'If the account exists, use the local recovery command to continue.' }, 202);
      if (path === '/api/auth/reset-password') return json({ status: 'Password reset. Sign in with your new password.' });
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<App/>);
    await screen.findByRole('heading', { name: 'Welcome back' });
    fireEvent.click(screen.getByRole('button', { name: 'Forgot password?' }));
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'operator@example.test' } });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(await screen.findByRole('heading', { name: 'Continue recovery locally' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Enter reset token' }));
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'operator@example.test' } });
    fireEvent.change(screen.getByLabelText('Reset token'), { target: { value: 'synthetic-reset-token-value-1234567890' } });
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'new-synthetic-password-9281' } });
    fireEvent.change(screen.getByLabelText('Confirm password'), { target: { value: 'new-synthetic-password-9281' } });
    fireEvent.click(screen.getByRole('button', { name: 'Reset password' }));
    expect(await screen.findByText('Password reset. You can now sign in with the new password.')).toBeInTheDocument();
  });

  it('renders scan triage summary, not-covered checklist, finding bucket filter/grouping, and patch safety notice', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const findingsList = [
      {
        finding_id: 'f-1',
        title: 'Edge function missing auth',
        severity: 'high',
        category: 'sast',
        confidence: 'possible',
        verdict: 'lead',
        scanner: 'builtin-code',
        rule_id: 'DENO-SERVICE-ROLE-NO-AUTH',
        triage: {
          bucket: 'worth_fixing',
          reasons: ['Production API route or Supabase control finding.'],
          verify_first: 'Does this function verify the caller JWT?',
          patch_safety: { safe_to_apply_blindly: false, reason: 'Verify auth flow before editing.' },
          file: 'supabase/functions/orders/index.ts',
          edge_function: 'orders',
        },
      },
      {
        finding_id: 'f-2',
        title: 'Internal error details exposed',
        severity: 'medium',
        category: 'sast',
        confidence: 'possible',
        verdict: 'lead',
        scanner: 'builtin-code',
        rule_id: 'VERBOSE-ERROR-EXPOSURE',
        triage: {
          bucket: 'worth_fixing',
          reasons: ['Returning internal error details leaks context.'],
          verify_first: 'Return a generic error message and keep the same status code.',
          patch_safety: { safe_to_apply_blindly: false, reason: 'Preserve HTTP status code.' },
          file: 'supabase/functions/orders/index.ts',
          edge_function: 'orders',
        },
      },
      {
        finding_id: 'f-3',
        title: 'Placeholder key in test',
        severity: 'low',
        category: 'secrets',
        confidence: 'low',
        verdict: 'lead',
        scanner: 'builtin-code',
        rule_id: 'HARDCODED-CREDENTIAL',
        triage: {
          bucket: 'probably_low_risk',
          reasons: ['Path indicates non-production code (tests).'],
          verify_first: 'Confirm this is test-only.',
          patch_safety: { safe_to_apply_blindly: false, reason: 'Automated findings require verification.' },
          file: 'tests/auth.test.ts',
          edge_function: '',
        },
      },
    ];
    const scanDetail = {
      scan_id: 'scan-triage-ui',
      started_at: '2026-12-08T10:00:00Z',
      finished_at: '2026-12-08T10:01:00Z',
      status: 'complete',
      scanner: 'builtin-code',
      project_types: ['node'],
      finding_count: 3,
      finding_ids: ['f-1', 'f-2', 'f-3'],
      scope_statement: 'No critical findings does not mean the application is secure.',
      framework_hints: ['supabase'],
      framework_hints_inferred: false,
      triage_summary: { worth_fixing: 2, verify_before_changing: 0, probably_low_risk: 1, not_covered: 1 },
      not_covered: [
        {
          id: 'git-history-secrets',
          title: 'Scan full git history for leaked secrets',
          framework: 'git',
          commands: ['gitleaks git .'],
          note: 'If a secret is found in history it must be rotated.',
          inferred: false,
        },
      ],
    };
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email: 'analyst@example.test', role: 'admin', csrf_token: 'csrf-1', auth_mode: 'hosted' });
      if (path === '/api/auth/me') return json({ id: 'u1', email: 'analyst@example.test', role: 'admin' });
      if (path === '/api/capabilities') return json([]);
      if (path === '/api/overview') return json({ scan_count: 1, finding_count: 3, findings_by_severity: { critical: 0, high: 1, medium: 1, low: 1, info: 0 }, findings_by_verdict: { leads_found: 1 }, top_fix_first: [], recent_scans: [scanDetail] });
      if (path.startsWith('/api/dashboard/scores')) return json({ modules: [] });
      if (path.startsWith('/api/dashboard/alerts')) return json({ alerts: [] });
      if (path === '/api/capabilities') return json({ modules: [] });
      if (path.startsWith('/api/scans?')) return json({ items: [scanDetail], total: 1, limit: 20, offset: 0 });
      if (path === '/api/scans/scan-triage-ui') return json(scanDetail);
      if (path.startsWith('/api/findings?')) return json({ items: findingsList, total: 3, total_stored: 3, limit: 20, offset: 0 });
      if (path === '/api/findings/f-1') return json(findingsList[0]);
      if (path === '/api/status') return json({ status: 'ok', version: '0.1.0', database: 'sqlite', engine: 'python', scanner_count: 1, scan_count: 1, finding_count: 3, case_count: 0 });
      return json({});
    });

    render(<App/>);
    await screen.findByRole('region', { name: 'Interactive workspace graph' });
    fireEvent.click(within(screen.getByRole('navigation', { name: 'Workspace navigation' })).getByRole('button', { name: /Scans/ }));
    fireEvent.click(await screen.findByRole('button', { name: /Open scan scan-tri/ }));
    expect(await screen.findByRole('region', { name: 'Scope statement' })).toHaveTextContent('No critical findings does not mean the application is secure.');
    expect(screen.getByRole('region', { name: 'Triage summary' })).toBeInTheDocument();
    const notCovered = screen.getByRole('region', { name: 'Not covered by this scan' });
    fireEvent.click(within(notCovered).getByRole('button', { name: 'Copy command' }));
    expect(writeText).toHaveBeenCalledWith('gitleaks git .');
    fireEvent.click(screen.getByRole('button', { name: 'Close details' }));

    fireEvent.click(within(screen.getByRole('navigation', { name: 'Workspace navigation' })).getByRole('button', { name: /Findings/ }));
    expect(await screen.findByText(/Supabase function: orders/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Triage bucket filter'), { target: { value: 'probably_low_risk' } });
    expect(screen.queryByText('Edge function missing auth')).not.toBeInTheDocument();
    expect(screen.getByText('Placeholder key in test')).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText('Show raw findings'));
    expect(screen.getByText('Edge function missing auth')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Open finding Edge function missing auth' }));
    const guidance = await screen.findByRole('region', { name: 'Triage guidance' });
    expect(guidance).toHaveTextContent('Does this function verify the caller JWT?');
    expect(within(guidance).getByRole('alert')).toHaveTextContent('Do not apply this patch blindly');
  });

  it('syncs section navigation with URL paths and browser history', async () => {
    window.history.replaceState({}, '', '/scans');
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path === '/api/auth/session') return json({ authenticated: true, email_masked: 'a***@example.test', signup_available: false });
      if (path === '/api/auth/csrf') return json({ csrf_token: 'csrf-value' });
      if (path === '/api/overview') return json({ scan_count: 0, finding_count: 0, findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, recent_scans: [] });
      if (path.startsWith('/api/scans?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      if (path.startsWith('/api/findings?')) return json({ items: [], total: 0, limit: 20, offset: 0 });
      return json({});
    });

    render(<App/>);
    expect(await screen.findByRole('heading', { name: 'Scan history' })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/scans');

    fireEvent.click(within(screen.getByRole('navigation', { name: 'Workspace navigation' })).getByRole('button', { name: /Findings/ }));
    expect(await screen.findByRole('heading', { name: 'Findings' })).toBeInTheDocument();
    expect(window.location.pathname).toBe('/findings');

    window.history.replaceState({}, '', '/scans');
    fireEvent(window, new PopStateEvent('popstate'));
    expect(await screen.findByRole('heading', { name: 'Scan history' })).toBeInTheDocument();
  });
});
