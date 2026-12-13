import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ScannerWorkspace } from './ScannerWorkspace';

function response(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
}
const readiness = { integration: 'Nmap', enabled: true, configuration_ready: true, readiness_code: null, readiness_reasons: [], profiles: ['host_discovery'], target_types: ['ip', 'cidr'], hostname_targets_supported: false };
const profile = { name: 'host_discovery', description: 'Identify approved live hosts', max_ports: 0, external_operations: true };

function mockBase() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const path = String(input);
    if (path.endsWith('/nmap/status')) return response(readiness);
    if (path.endsWith('/nmap/profiles')) return response({ profiles: [profile] });
    throw new Error(`Unexpected API call: ${path}`);
  });
}

describe('Network Scanner workspace', () => {
  beforeEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('shows disabled readiness without scan controls', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => String(input).endsWith('/nmap/status')
      ? response({ ...readiness, enabled: false, configuration_ready: false, readiness_reasons: ['nmap_disabled'] })
      : response({ profiles: [profile] }));
    render(<ScannerWorkspace onUnauthorized={vi.fn()} isOwner />);
    expect(await screen.findByText('Disabled by administrator')).toBeInTheDocument();
    expect(screen.getByText('nmap_disabled')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Run Nmap scan' })).not.toBeInTheDocument();
  });

  it('does not request owner-only readiness for a partner scanner view', async () => {
    const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const path = String(input);
      if (path.endsWith('/nmap/profiles')) return response({ profiles: [profile] });
      if (path.endsWith('/nmap/status')) return response({ detail: 'forbidden' }, 403);
      throw new Error(`Unexpected API call: ${path}`);
    });
    render(<ScannerWorkspace onUnauthorized={vi.fn()} />);
    expect(await screen.findByText(/Scanner readiness is controlled by the owner/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run Nmap scan' })).toBeInTheDocument();
    expect(fetch.mock.calls.some(([input]) => String(input).endsWith('/nmap/status'))).toBe(false);
  });

  it('requires confirmation and submits a per-scan authorization acknowledgement', async () => {
    const fetch = mockBase();
    render(<ScannerWorkspace onUnauthorized={vi.fn()} isOwner />);
    fireEvent.change(await screen.findByLabelText('Authorized public IP or CIDR'), { target: { value: '8.8.8.8' } });
    expect(screen.getByRole('button', { name: 'Run Nmap scan' })).toBeDisabled();
    fireEvent.click(screen.getByLabelText('I am authorized to scan this exact target.'));
    fetch.mockImplementation((input, init) => {
      if (String(input).endsWith('/nmap/scans')) {
        expect(JSON.parse(String(init?.body))).toMatchObject({ target: '8.8.8.8', authorization_confirmed: true });
        return response({ id: 'record-1', result: { profile: 'host_discovery', target: '8.8.8.8', nmap_version: '7.95', host_count: 0, port_count: 0, finished_at: '2026-01-01T00:00:00Z', hosts: [] } });
      }
      return String(input).endsWith('/nmap/status') ? response(readiness) : response({ profiles: [profile] });
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Nmap scan' }));
    expect(await screen.findByText(/Nmap 7.95/)).toBeInTheDocument();
  });

  it('shows safe server errors', async () => {
    mockBase().mockImplementation((input) => String(input).endsWith('/nmap/status')
      ? response(readiness)
      : String(input).endsWith('/nmap/profiles')
        ? response({ profiles: [profile] })
        : response({ detail: { code: 'target_authorization_required', message: 'Confirm authorization for this exact target before scanning.' } }, 422));
    render(<ScannerWorkspace onUnauthorized={vi.fn()} isOwner />);
    fireEvent.change(await screen.findByLabelText('Authorized public IP or CIDR'), { target: { value: '8.8.8.8' } });
    fireEvent.click(screen.getByLabelText('I am authorized to scan this exact target.'));
    fireEvent.click(screen.getByRole('button', { name: 'Run Nmap scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Confirm authorization for this exact target');
  });
});
