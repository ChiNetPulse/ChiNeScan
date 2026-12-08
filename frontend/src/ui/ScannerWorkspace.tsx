import { useEffect, useMemo, useRef, useState } from 'react';
import { api, UnauthorizedError } from '../api';
import type { EngagementAsset, ExecutionJob, NmapScanResult } from '../types';

type ScannerStatus = {
  integration: string;
  enabled: boolean;
  configuration_ready: boolean;
  readiness_code: string | null;
  readiness_reasons?: string[];
  profiles: unknown[];
  approved_templates?: string[];
  target_types: string[];
};
type NmapProfile = { name: string; description: string; max_ports: number; external_operations: boolean };

export function ScannerWorkspace({
  organizationId,
  engagementId,
  assets = [],
  onUnauthorized,
}: {
  organizationId: string;
  engagementId: string;
  assets?: EngagementAsset[];
  onUnauthorized: () => void;
}) {
  const [statuses, setStatuses] = useState<ScannerStatus[]>([]);
  const [profiles, setProfiles] = useState<NmapProfile[]>([]);
  const [error, setError] = useState('');
  const [assetId, setAssetId] = useState('');
  const [profile, setProfile] = useState('host_discovery');
  const [portsText, setPortsText] = useState('');
  const [job, setJob] = useState<ExecutionJob | null>(null);
  const [jobState, setJobState] = useState<'idle' | 'running' | 'failed' | 'completed'>('idle');
  const [result, setResult] = useState<NmapScanResult | null>(null);
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  const nmap = statuses.find((status) => status.integration === 'Nmap');
  const activeTargets = useMemo(
    () => assets.filter((asset) => asset.status === 'active' && ['ip', 'cidr'].includes(asset.asset_type)),
    [assets],
  );
  useEffect(() => () => { mounted.current = false; }, []);

  useEffect(() => {
    let active = true;
    setStatuses([]);
    setProfiles([]);
    setError('');
    setJob(null);
    setJobState('idle');
    setResult(null);
    if (!organizationId || !engagementId) return () => { active = false; };
    Promise.all([api.nmapStatus(), api.nucleiStatus(), api.nmapProfiles(organizationId, engagementId)])
      .then(([nmapStatus, nucleiStatus, profileList]) => {
        if (!active) return;
        setStatuses([nmapStatus, nucleiStatus]);
        setProfiles(profileList.profiles);
        setProfile((current) => profileList.profiles.some((item) => item.name === current)
          ? current
          : profileList.profiles[0]?.name ?? 'host_discovery');
      })
      .catch((reason: unknown) => {
        if (reason instanceof UnauthorizedError) onUnauthorized();
        else if (active) setError(reason instanceof Error ? reason.message : 'Scanner status unavailable.');
      });
    return () => { active = false; };
  }, [organizationId, engagementId, onUnauthorized]);

  async function monitor(jobId: string) {
    setJobState('running');
    const waits = [500, 1000, 2000, 4000, 8000, 8000, 8000, 8000];
    try {
      for (const wait of waits) {
        await new Promise((resolve) => window.setTimeout(resolve, wait));
        if (!mounted.current) return;
        const current = await api.governedExecution(organizationId, engagementId, jobId);
        if (!mounted.current) return;
        setJob(current);
        if (['failed', 'blocked', 'cancelled', 'reconciliation_required'].includes(current.status)) {
          setJobState('failed');
          setError(current.error_code ?? `Nmap execution ${current.status}.`);
          return;
        }
        if (current.status === 'completed') {
          const evidence = await api.nmapResult(organizationId, engagementId, jobId);
          const envelope = evidence as unknown as { result?: NmapScanResult; payload?: { result?: NmapScanResult } };
          const scan = envelope.result ?? envelope.payload?.result;
          if (!scan) throw new Error('The completed Nmap result did not contain a scan result.');
          setResult(scan);
          setJobState('completed');
          return;
        }
      }
      setError('Nmap execution is still running. Check Governed Jobs for its latest status.');
    } catch (reason) {
      if (!mounted.current) return;
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof Error ? reason.message : 'Nmap result is not available yet.');
    }
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setResult(null);
    setJob(null);
    setBusy(true);
    const ports = portsText.trim() ? portsText.split(',').map((value) => Number(value.trim())) : [];
    if (ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) {
      setError('Ports must be comma-separated integers from 1 to 65535.');
      setBusy(false);
      return;
    }
    try {
      const created = await api.startNmapExecution(organizationId, engagementId, {
        asset_id: assetId,
        profile,
        ports,
        idempotency_key: `nmap-${window.crypto.randomUUID()}`,
      });
      setJob(created);
      void monitor(created.id);
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof Error ? reason.message : 'Nmap request failed.');
    } finally {
      setBusy(false);
    }
  }

  if (!organizationId || !engagementId) {
    return <section className="panel-card" aria-label="Network Scanner"><h3>Network Scanner</h3><p className="muted-copy">Select an active organization and engagement to inspect scanner readiness.</p></section>;
  }
  const canRun = Boolean(nmap?.enabled && nmap.configuration_ready);
  return (
    <section className="panel-card" aria-label="Governed scanner workspace">
      <div className="panel-header-row"><div><h3>Network Scanner</h3><p className="muted-copy">Nmap runs only against active IP or CIDR assets admitted by engagement scope and authorization.</p></div><span className="status-pill status-completed">Governed</span></div>
      {error && <div className="alert-error" role="alert">{error}</div>}
      {nmap && <article className="panel-card" aria-label="Nmap readiness">
        <h4>Nmap readiness</h4>
        <p><strong>{!nmap.enabled ? 'Disabled by administrator' : canRun ? 'Ready for governed admission' : 'Enabled but blocked'}</strong></p>
        {!canRun && (nmap.readiness_reasons?.length ? <ul>{nmap.readiness_reasons.map((reason) => <li key={reason}><code>{reason}</code></li>)}</ul> : nmap.readiness_code && <p><code>{nmap.readiness_code}</code></p>)}
      </article>}
      {canRun && <form className="panel-card" onSubmit={(event) => void submit(event)}>
        <h4>Submit an authorized scan</h4>
        <label htmlFor="nmap-asset">Active IP or CIDR asset</label>
        <select id="nmap-asset" required value={assetId} onChange={(event) => setAssetId(event.target.value)}>
          <option value="">Select asset</option>
          {activeTargets.map((asset) => <option key={asset.id} value={asset.id}>{asset.target} ({asset.asset_type})</option>)}
        </select>
        {activeTargets.length === 0 && <p className="muted-copy">No active IP or CIDR assets are available in this engagement.</p>}
        <label htmlFor="nmap-profile">Profile</label>
        <select id="nmap-profile" value={profile} onChange={(event) => setProfile(event.target.value)}>{profiles.map((item) => <option key={item.name} value={item.name}>{item.name} — {item.description}</option>)}</select>
        <label htmlFor="nmap-ports">Optional TCP ports (comma-separated)</label>
        <input id="nmap-ports" value={portsText} onChange={(event) => setPortsText(event.target.value)} placeholder="443, 8443" />
        <button type="submit" disabled={busy || !assetId || jobState === 'running'}>{busy ? 'Submitting…' : 'Submit Nmap scan'}</button>
      </form>}
      {job && <p role="status">Job {job.id}: {jobState === 'running' ? 'running' : jobState}</p>}
      {result && <section aria-label="Nmap scan result"><h4>Scan result</h4><p>{result.host_count} hosts · {result.port_count} ports · Nmap {result.nmap_version}</p>{result.hosts.map((host) => <article className="panel-card" key={host.address}><h5>{host.address} · {host.status}</h5>{host.ports.length ? <ul>{host.ports.map((port) => <li key={`${port.protocol}:${port.port}`}>{port.port}/{port.protocol} · {port.state}{port.service ? ` · ${port.service}` : ''}{port.product ? ` · ${port.product}` : ''}{port.version ? ` ${port.version}` : ''}</li>)}</ul> : <p>No ports were reported.</p>}</article>)}</section>}
      <details><summary>Other governed scanner status</summary><div className="meta-grid">{statuses.filter((status) => status.integration !== 'Nmap').map((status) => <article key={status.integration} className="panel-card"><h4>{status.integration}</h4><p>{status.enabled ? (status.configuration_ready ? 'Ready' : 'Enabled but blocked') : 'Disabled by administrator'}</p>{status.readiness_code && <code>{status.readiness_code}</code>}</article>)}</div></details>
    </section>
  );
}
