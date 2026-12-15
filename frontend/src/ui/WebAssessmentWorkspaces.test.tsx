import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { setCsrfToken } from '../api';
import { SSLAnalyzerWorkspace, WebsiteAuditorWorkspace } from './WebAssessmentWorkspaces';

const finding = {
  finding_id: 'finding-1', title: 'HTTPS response omits HSTS', severity: 'low', category: 'web',
  confidence: 'possible', scanner: 'builtin-website-auditor', rule_id: 'DAS-HTTPS-001',
  description: 'HSTS is missing.',
};

function reply(body: unknown, status = 201) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const emptyScans = { items: [], total: 0, limit: 20, offset: 0 };

describe('Website Auditor and SSL Analyzer workspaces', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setCsrfToken('test-csrf-token');
  });

  it('submits an authorized website URL with CSRF and renders the audit result', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).includes('/api/scans?')
      ? reply(emptyScans)
      : reply({
        scan_id: 'scan-1', target: 'example.com', authorization_id: 'auth-1', status: 'complete',
        http_status: 200, https_reachable: true, https_failure_reason: null, https_banner: null,
        headers: { 'content-type': 'text/html' }, findings: [finding],
        redirect_chain: [{ url: 'https://example.com/', status: 308, location: 'https://www.example.com/', headers: { server: 'test' } }],
        cookies: [{ name: 'sessionid', secure: true, httponly: true, samesite: 'lax', prefix_correct: true, domain_scope: { type: 'host-only', domain: 'example.com' }, persistent: false, max_age: null, expires: null, missing_flags: [] }],
        checks: { csp: { status: 'passed', reason: 'Evaluated on final response.' }, cookies: { status: 'passed', reason: 'Values excluded.' } },
        http_redirect: { status: 'passed', http_status: 301, redirects_to_https: true },
        hsts_policy: { adequate: true, max_age: 31536000, include_subdomains: true, preload: true },
        robots_txt: { present: true, sitemaps: ['https://example.com/sitemap.xml'], sensitive_disallows: ['/admin/'] },
        security_txt: { present: true, contacts: ['mailto:security@example.com'], expires: '2030-01-01', expired: false },
        deferred_checks: ['TLS redirect behavior'],
      }));
    render(<WebsiteAuditorWorkspace onUnauthorized={vi.fn()} />);
    expect(screen.getByText(/Checks security headers, redirects, cookies, robots\.txt, and security\.txt on the authorized site root\./)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('Target URL or hostname'), { target: { value: 'https://example.com/' } });
    fireEvent.change(screen.getByLabelText('Operator name'), { target: { value: 'Analyst' } });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Run Website Audit' }));

    expect(await screen.findByRole('region', { name: 'Website audit result' })).toBeInTheDocument();
    expect(screen.getByText('example.com')).toBeInTheDocument();
    expect(screen.getByText('200')).toBeInTheDocument();
    expect(screen.getByText('Status code')).toBeInTheDocument();
    expect(screen.getByText('301')).toBeInTheDocument();
    expect(screen.getByText('Result')).toBeInTheDocument();
    expect(screen.getByText('HTTP to HTTPS redirect')).toBeInTheDocument();
    expect(screen.getByText('HSTS max age')).toBeInTheDocument();
    expect(screen.getByText('HSTS policy adequate')).toBeInTheDocument();
    expect(screen.getByText('HSTS is missing.')).toBeInTheDocument();
    expect(screen.getByText('TLS redirect behavior')).toBeInTheDocument();
    expect(screen.getByText('https://www.example.com/')).toBeInTheDocument();
    expect(screen.getByText('sessionid')).toBeInTheDocument();
    expect(screen.getByText('/admin/')).toBeInTheDocument();
    expect(screen.getByText(/Evaluated on final response\./)).toBeInTheDocument();
    const [url] = fetchSpy.mock.calls[0];
    const postCall = fetchSpy.mock.calls.find(([requestUrl]) => String(requestUrl).includes('/api/website-auditor/scans'));
    expect(String(url)).toBe('/api/scans?limit=20&offset=0&sort=started_at&order=desc&scanner=builtin-website-auditor');
    expect(postCall).toBeDefined();
    expect(new Headers(postCall?.[1]?.headers).get('X-CSRF-Token')).toBe('test-csrf-token');
    expect(JSON.parse(String(postCall?.[1]?.body))).toEqual({ target: 'https://example.com/', operator: 'Analyst', assert_ownership: true });
  });

  it('shows the classified HTTPS-not-reached banner at the top of the result', async () => {
    const banner = 'HTTPS could not be reached from the scanner. Header checks were not assessed. This is not a finding about the site. Reason: connection refused.';
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).includes('/api/scans?')
      ? reply(emptyScans)
      : reply({
        scan_id: 'scan-unreachable', target: 'example.com', authorization_id: 'auth-1', status: 'partial',
        http_status: null, https_reachable: false, https_failure_reason: 'connection refused', https_banner: banner,
        headers: {}, findings: [], deferred_checks: [], redirect_chain: [], cookies: [],
        checks: { hsts: { status: 'not assessed', reason: 'The HTTPS request to the site did not complete (connection refused), so security headers could not be evaluated.' } },
        http_redirect: { status: 'passed', http_status: 301 }, hsts_policy: {}, robots_txt: {}, security_txt: {},
      }));
    render(<WebsiteAuditorWorkspace onUnauthorized={vi.fn()} />);
    fireEvent.change(screen.getByLabelText('Target URL or hostname'), { target: { value: 'https://example.com/' } });
    fireEvent.change(screen.getByLabelText('Operator name'), { target: { value: 'Analyst' } });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Run Website Audit' }));
    expect(await screen.findByText(banner)).toBeInTheDocument();
  });

  it('submits SSL details using the default port and renders certificate and TLS fields', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).includes('/api/scans?')
      ? reply(emptyScans)
      : reply({
        scan_id: 'scan-2', target: 'example.com', port: 443, authorization_id: 'auth-2', status: 'complete',
        certificate_expires_at: '2030-01-01T00:00:00Z', issuer: 'Example CA', subject: 'CN=example.com',
        subject_alt_names: ['example.com', 'www.example.com'], protocol_version: 'TLSv1.3',
        cipher_name: 'TLS_AES_128_GCM_SHA256', cipher_bits: 128, chain_valid: true, chain_error: null, findings: [],
      }));
    render(<SSLAnalyzerWorkspace onUnauthorized={vi.fn()} />);
    fireEvent.change(screen.getByLabelText('Hostname'), { target: { value: 'example.com' } });
    fireEvent.change(screen.getByLabelText('Operator name'), { target: { value: 'Analyst' } });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Run SSL Analysis' }));

    expect(await screen.findByRole('region', { name: 'SSL analysis result' })).toBeInTheDocument();
    expect(screen.getByText('Example CA')).toBeInTheDocument();
    expect(screen.getByText('TLSv1.3')).toBeInTheDocument();
    expect(screen.getByText('TLS_AES_128_GCM_SHA256 (128 bits)')).toBeInTheDocument();
    expect(screen.getByText('example.com, www.example.com')).toBeInTheDocument();
  });

  it('shows backend validation errors verbatim', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).includes('/api/scans?')
      ? reply(emptyScans)
      : reply({ detail: 'Website Auditor checks only the site root' }, 403));
    render(<WebsiteAuditorWorkspace onUnauthorized={vi.fn()} />);
    fireEvent.change(screen.getByLabelText('Target URL or hostname'), { target: { value: 'https://example.com/private' } });
    fireEvent.change(screen.getByLabelText('Operator name'), { target: { value: 'Analyst' } });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Run Website Audit' }));

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Website Auditor checks only the site root'));
  });
});
