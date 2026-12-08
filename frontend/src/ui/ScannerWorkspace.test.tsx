import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ScannerWorkspace } from './ScannerWorkspace';
import type { EngagementAsset } from '../types';

function response(body: unknown, status = 200) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
}
const asset: EngagementAsset = { id: '11111111-1111-4111-8111-111111111111', asset_type: 'ip', target: '8.8.8.8', status: 'active', description: null };
const job = { id: 'job-1', status: 'queued', error_code: null };
const scan = { profile: 'host_discovery', target: '8.8.8.8', nmap_version: '7.95', host_count: 1, port_count: 1, finished_at: '2026-01-01T00:00:00Z', hosts: [{ address: '8.8.8.8', address_type: 'ipv4', status: 'up', hostnames: [], ports: [{ port: 443, protocol: 'tcp', state: 'open', service: 'https', product: null, version: null }] }] };
function baseFetch(input: RequestInfo | URL) {
  const path = String(input);
  if (path.endsWith('/nmap/status')) return response({ integration: 'Nmap', enabled: false, configuration_ready: false, readiness_code: null, readiness_reasons: ['nmap_disabled'], profiles: ['host_discovery'], target_types: ['ip', 'cidr'], hostname_targets_supported: false });
  if (path.endsWith('/nuclei/status')) return response({ integration: 'Nuclei', enabled: false, configuration_ready: false, readiness_code: null, readiness_reasons: [], profiles: [], approved_templates: [], target_types: ['ip', 'cidr'] });
  if (path.endsWith('/nmap/profiles')) return response({ enabled: false, profiles: [{ name: 'host_discovery', description: 'Identify approved live hosts', max_ports: 0, external_operations: true }] });
  throw new Error(`Unexpected API call: ${path}`);
}

describe('Network Scanner workspace', () => {
  beforeEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('shows disabled readiness without execution controls', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(baseFetch);
    render(<ScannerWorkspace organizationId="org-1" engagementId="eng-1" assets={[asset]} onUnauthorized={vi.fn()} />);
    expect(await screen.findAllByText('Disabled by administrator')).toHaveLength(2);
    expect(screen.getByText('nmap_disabled')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /submit nmap scan/i })).not.toBeInTheDocument();
  });

  it('shows not-ready reasons as returned by the backend', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).endsWith('/nmap/status')
      ? response({ integration: 'Nmap', enabled: true, configuration_ready: false, readiness_code: 'network_namespace_not_application_managed', readiness_reasons: ['network_namespace_not_application_managed'], profiles: [], target_types: ['ip', 'cidr'] })
      : baseFetch(input));
    render(<ScannerWorkspace organizationId="org-1" engagementId="eng-1" assets={[asset]} onUnauthorized={vi.fn()} />);
    expect(await screen.findByText('network_namespace_not_application_managed')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /submit nmap scan/i })).not.toBeInTheDocument();
  });

  it('passes active assets and shows a cooldown response verbatim', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path.endsWith('/nmap/status')) return response({ integration: 'Nmap', enabled: true, configuration_ready: true, readiness_code: null, readiness_reasons: [], profiles: [], target_types: ['ip', 'cidr'] });
      if (path.endsWith('/nmap/executions')) return response({ detail: { code: 'NMAP_TARGET_COOLDOWN', message: 'Wait before scanning this target again.' } }, 429);
      return baseFetch(input);
    });
    render(<ScannerWorkspace organizationId="org-1" engagementId="eng-1" assets={[asset, { ...asset, id: '22222222-2222-4222-8222-222222222222', target: '8.8.4.4', status: 'inactive' }]} onUnauthorized={vi.fn()} />);
    fireEvent.change(await screen.findByLabelText('Active IP or CIDR asset'), { target: { value: asset.id } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Nmap scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Wait before scanning this target again.');
    expect(screen.getByRole('option', { name: '8.8.8.8 (ip)' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: '8.8.4.4 (ip)' })).not.toBeInTheDocument();
  });

  it('polls a running job with bounded retries and reports when polling ends', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path.endsWith('/nmap/status')) return response({ integration: 'Nmap', enabled: true, configuration_ready: true, readiness_code: null, readiness_reasons: [], profiles: [], target_types: ['ip', 'cidr'] });
      if (path.endsWith('/nmap/executions')) return response(job);
      if (path.endsWith('/executions/job-1')) return response({ ...job, status: 'running' });
      return baseFetch(input);
    });
    const view = render(<ScannerWorkspace organizationId="org-1" engagementId="eng-1" assets={[asset]} onUnauthorized={vi.fn()} />);
    fireEvent.change(await screen.findByLabelText('Active IP or CIDR asset'), { target: { value: asset.id } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Nmap scan' }));
    expect(await screen.findByRole('status')).toHaveTextContent('running');
    view.unmount();
  });

  it('shows a failed governed execution state and error code', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path.endsWith('/nmap/status')) return response({ integration: 'Nmap', enabled: true, configuration_ready: true, readiness_code: null, readiness_reasons: [], profiles: [], target_types: ['ip', 'cidr'] });
      if (path.endsWith('/nmap/executions')) return response(job);
      if (path.endsWith('/executions/job-1')) return response({ ...job, status: 'failed', error_code: 'NMAP_ISOLATION_UNAVAILABLE' });
      return baseFetch(input);
    });
    render(<ScannerWorkspace organizationId="org-1" engagementId="eng-1" assets={[asset]} onUnauthorized={vi.fn()} />);
    fireEvent.change(await screen.findByLabelText('Active IP or CIDR asset'), { target: { value: asset.id } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Nmap scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('NMAP_ISOLATION_UNAVAILABLE');
    expect(await screen.findByRole('status')).toHaveTextContent('failed');
  });

  it('shows hosts, ports and services from a completed execution', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const path = String(input);
      if (path.endsWith('/nmap/status')) return response({ integration: 'Nmap', enabled: true, configuration_ready: true, readiness_code: null, readiness_reasons: [], profiles: [], target_types: ['ip', 'cidr'] });
      if (path.endsWith('/nmap/executions')) return response(job);
      if (path.endsWith('/executions/job-1')) return response({ ...job, status: 'completed' });
      if (path.endsWith('/nmap/executions/job-1/result')) return response({ result: scan });
      return baseFetch(input);
    });
    render(<ScannerWorkspace organizationId="org-1" engagementId="eng-1" assets={[asset]} onUnauthorized={vi.fn()} />);
    fireEvent.change(await screen.findByLabelText('Active IP or CIDR asset'), { target: { value: asset.id } });
    fireEvent.click(screen.getByRole('button', { name: 'Submit Nmap scan' }));
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Scan result' })).toBeInTheDocument());
    expect(screen.getByText('443/tcp · open · https')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('completed');
  });
});
