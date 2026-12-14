import { useEffect, useState } from 'react';
import { api, UnauthorizedError } from '../api';
import type { NmapScanResult } from '../types';

type Props = { onUnauthorized: () => void; isOwner?: boolean };
type Profile = { name: string; description: string; max_ports: number };

export function ScannerWorkspace({ onUnauthorized, isOwner = false }: Props) {
  const [status, setStatus] = useState<Awaited<ReturnType<typeof api.nmapStatus>> | null>(null);
  const [profiles, setProfiles] = useState<Profile[]>([]);
  const [target, setTarget] = useState('');
  const [profile, setProfile] = useState('host_discovery');
  const [portsText, setPortsText] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [result, setResult] = useState<NmapScanResult | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    Promise.all([isOwner ? api.nmapStatus() : Promise.resolve(null), api.nmapProfiles()]).then(([readiness, profileList]) => {
      if (!active) return;
      setStatus(readiness);
      setProfiles(profileList.profiles);
      setProfile(profileList.profiles[0]?.name ?? 'host_discovery');
    }).catch((reason: unknown) => {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else if (active) setError(reason instanceof Error ? reason.message : 'Nmap readiness is unavailable.');
    });
    return () => { active = false; };
  }, [onUnauthorized, isOwner]);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(''); setResult(null); setBusy(true);
    const ports = portsText.trim() ? portsText.split(',').map((value) => Number(value.trim())) : [];
    if (ports.some((port) => !Number.isInteger(port) || port < 1 || port > 65535)) {
      setError('Ports must be comma-separated integers from 1 to 65535.'); setBusy(false); return;
    }
    try {
      const response = await api.nmapScan({ target: target.trim(), profile, ports, authorization_confirmed: confirmed });
      setResult(response.result);
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof Error ? reason.message : 'Nmap scan failed.');
    } finally { setBusy(false); }
  }

  const canRun = isOwner ? Boolean(status?.enabled && status.configuration_ready) : profiles.length > 0;
  return <section className="panel" aria-label="Network Scanner">
    <div className="panel-heading"><div><h2>Network Scanner</h2><p>Run a bounded Nmap profile against an explicitly authorized public IP or CIDR target.</p></div></div>
    {status && <article className="panel-card" aria-label="Nmap readiness"><h3>Nmap readiness</h3><p>{!status.enabled ? 'Disabled by administrator' : canRun ? 'Ready' : 'Enabled but blocked'}</p>{!canRun && status.readiness_reasons.length > 0 && <ul>{status.readiness_reasons.map((reason) => <li key={reason}><code>{reason}</code></li>)}</ul>}</article>}
    {!isOwner && <p role="status">Scanner readiness is controlled by the owner. The server checks enabled state, target authorization, and execution safeguards before each scan.</p>}
    {error && <div role="alert" className="alert-error">{error}</div>}
    {canRun && <form className="panel-card" onSubmit={(event) => void submit(event)}>
      <label htmlFor="nmap-target">Authorized public IP or CIDR</label><input id="nmap-target" required maxLength={2048} value={target} onChange={(event) => { setTarget(event.target.value); setConfirmed(false); }} placeholder="203.0.113.10" />
      <label htmlFor="nmap-profile">Profile</label><select id="nmap-profile" value={profile} onChange={(event) => setProfile(event.target.value)}>{profiles.map((item) => <option key={item.name} value={item.name}>{item.name} — {item.description}</option>)}</select>
      <label htmlFor="nmap-ports">Optional TCP ports</label><input id="nmap-ports" value={portsText} onChange={(event) => setPortsText(event.target.value)} placeholder="443, 8443" />
      <label><input type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} required /> I am authorized to scan this exact target.</label>
      <button type="submit" disabled={busy || !confirmed}>{busy ? 'Scanning…' : 'Run Nmap scan'}</button>
    </form>}
    {result && <section aria-label="Nmap scan result"><h3>Scan result</h3><p>{result.target} · {result.host_count} hosts · {result.port_count} ports · Nmap {result.nmap_version}</p>{result.hosts.map((host) => <article className="panel-card" key={host.address}><h4>{host.address} · {host.status}</h4>{host.ports.length ? <ul>{host.ports.map((port) => <li key={`${port.protocol}:${port.port}`}>{port.port}/{port.protocol} · {port.state}{port.service ? ` · ${port.service}` : ''}{port.product ? ` · ${port.product}` : ''}{port.version ? ` ${port.version}` : ''}</li>)}</ul> : <p>No ports were reported.</p>}</article>)}</section>}
  </section>;
}
