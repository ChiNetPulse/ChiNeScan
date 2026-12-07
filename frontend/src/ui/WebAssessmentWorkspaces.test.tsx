import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { setCsrfToken } from '../api';
import { WebAssessmentWorkspaces } from './WebAssessmentWorkspaces';

const result = {
  scan_id: 'scan-web-1', target: 'https://example.test/', status: 'complete', http_status: 200,
  headers: { 'content-security-policy': "default-src 'self'" }, findings: [],
  redirect_chain: [{ url: 'https://example.test/', status: 308, location: 'https://www.example.test/', headers: { server: 'example' } }],
  cookies: [{ name: 'sid', secure: true, httponly: true, samesite: 'lax', prefix_correct: true, domain_scope: { type: 'host-only', domain: 'example.test' }, persistent: false, max_age: null, expires: null, missing_flags: [] }],
  checks: { csp: { status: 'passed', reason: 'Final response checked.' } },
  http_redirect: { status: 'passed' }, hsts_policy: { adequate: true },
  robots_txt: { present: true, sitemaps: ['https://example.test/sitemap.xml'], sensitive_disallows: ['/admin/'] },
  security_txt: { present: true, contacts: ['mailto:security@example.test'], expires: '2027-01-01', expired: false },
  deferred_checks: ['Active templates'],
};

describe('website assessment workspace', () => {
  beforeEach(() => { vi.restoreAllMocks(); setCsrfToken('csrf-test'); });

  it('requires explicit authorization and renders the persisted audit details without cookie values', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify(result), { status: 201, headers: { 'Content-Type': 'application/json' } }),
    );
    render(<WebAssessmentWorkspaces onUnauthorized={vi.fn()} />);
    const start = screen.getByRole('button', { name: 'Run website audit' });
    expect(start).toBeDisabled();
    fireEvent.change(screen.getByLabelText('Root hostname or URL'), { target: { value: 'https://example.test/' } });
    expect(start).toBeDisabled();
    fireEvent.click(screen.getByLabelText('I own or am explicitly authorized to assess this website.'));
    fireEvent.click(start);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(
      '/api/website-auditor/scans',
      expect.objectContaining({ method: 'POST', body: JSON.stringify({ target: 'https://example.test/', assert_ownership: true }) }),
    ));
    expect(await screen.findByRole('heading', { name: 'Redirect chain' })).toBeInTheDocument();
    expect(screen.getByText('https://www.example.test/')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Cookies' })).toBeInTheDocument();
    expect(screen.getByText('sid')).toBeInTheDocument();
    expect(screen.queryByText(/secret-cookie-value/)).not.toBeInTheDocument();
    expect(screen.getByText('/admin/')).toBeInTheDocument();
    expect(screen.getByText('Active templates')).toBeInTheDocument();
  });
});
