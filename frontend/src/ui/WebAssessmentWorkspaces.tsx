import { useEffect, useState } from 'react';
import { api, ApiError, UnauthorizedError } from '../api';
import type { Finding, Scan, SSLAnalysisResult, WebsiteAuditResult } from '../types';

export function WebsiteAuditorWorkspace({ onUnauthorized }: { onUnauthorized: () => void }) {
  const [target, setTarget] = useState('');
  const [operator, setOperator] = useState('');
  const [assertOwnership, setAssertOwnership] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<WebsiteAuditResult | null>(null);
  const [recentScans, setRecentScans] = useState<Scan[]>([]);
  const [refreshRecent, setRefreshRecent] = useState(0);

  useEffect(() => {
    let active = true;
    api.scans(0, '', 'builtin-website-auditor').then((page) => {
      if (active) setRecentScans(page.items);
    }).catch((reason: unknown) => {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    });
    return () => { active = false; };
  }, [onUnauthorized, refreshRecent]);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setResult(null);
    setBusy(true);
    try {
      setResult(await api.websiteAudit({ target: target.trim(), operator: operator.trim(), assert_ownership: true }));
      setRefreshRecent((value) => value + 1);
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof ApiError || reason instanceof Error ? reason.message : 'Website assessment failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="workspace-stack">
      <section className="panel-card" aria-label="Website Auditor">
        <div><h2>Website Auditor</h2><p>Checks security headers, redirects, cookies, robots.txt, and security.txt on the authorized site root.</p></div>
        <form className="security-assessment-form" onSubmit={submit}>
          <label>Target URL or hostname<input aria-label="Target URL or hostname" value={target} onChange={(event) => setTarget(event.target.value)} required maxLength={2048} placeholder="https://example.com/" /><small>Enter a hostname or the site root URL only; paths beyond / are rejected.</small></label>
          <label>Operator name<input aria-label="Operator name" value={operator} onChange={(event) => setOperator(event.target.value)} required maxLength={100} /></label>
          <label className="security-assertion"><input type="checkbox" checked={assertOwnership} onChange={(event) => setAssertOwnership(event.target.checked)} /> I am authorized to assess this target</label>
          {!assertOwnership && <p className="security-help">An ownership assertion is required to submit. Authorization document upload is not available in this page.</p>}
          {error && <div className="alert-error" role="alert"><strong>Assessment request failed</strong><p>{error}</p></div>}
          <button className="primary-button" type="submit" disabled={busy || !assertOwnership}>{busy ? 'Assessing website…' : 'Run Website Audit'}</button>
          {busy && <p role="status">The request is running. This assessment completes in the current request.</p>}
        </form>
      </section>
      {result && <WebsiteAuditResultView result={result} />}
      <RecentScans scans={recentScans} />
    </div>
  );
}

export function SSLAnalyzerWorkspace({ onUnauthorized }: { onUnauthorized: () => void }) {
  const [hostname, setHostname] = useState('');
  const [port, setPort] = useState('443');
  const [operator, setOperator] = useState('');
  const [assertOwnership, setAssertOwnership] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<SSLAnalysisResult | null>(null);
  const [recentScans, setRecentScans] = useState<Scan[]>([]);
  const [refreshRecent, setRefreshRecent] = useState(0);

  useEffect(() => {
    let active = true;
    api.scans(0, '', 'builtin-ssl-analyzer').then((page) => {
      if (active) setRecentScans(page.items);
    }).catch((reason: unknown) => {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    });
    return () => { active = false; };
  }, [onUnauthorized, refreshRecent]);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    setResult(null);
    setBusy(true);
    try {
      setResult(await api.sslAnalysis({ hostname: hostname.trim(), port: port.trim() ? Number(port) : 443, operator: operator.trim(), assert_ownership: true }));
      setRefreshRecent((value) => value + 1);
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof ApiError || reason instanceof Error ? reason.message : 'TLS assessment failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="workspace-stack">
      <section className="panel-card" aria-label="SSL Analyzer">
        <div><h2>SSL Analyzer</h2><p>Performs one verified TLS handshake against an authorized public hostname.</p></div>
        <form className="security-assessment-form" onSubmit={submit}>
          <label>Hostname<input aria-label="Hostname" value={hostname} onChange={(event) => setHostname(event.target.value)} required maxLength={253} placeholder="example.com" /></label>
          <label>Port<input aria-label="Port" type="number" min={1} max={65535} value={port} onChange={(event) => setPort(event.target.value)} /></label>
          <label>Operator name<input aria-label="Operator name" value={operator} onChange={(event) => setOperator(event.target.value)} required maxLength={100} /></label>
          <label className="security-assertion"><input type="checkbox" checked={assertOwnership} onChange={(event) => setAssertOwnership(event.target.checked)} /> I am authorized to assess this target</label>
          {!assertOwnership && <p className="security-help">An ownership assertion is required to submit. Authorization document upload is not available in this page.</p>}
          {error && <div className="alert-error" role="alert"><strong>Assessment request failed</strong><p>{error}</p></div>}
          <button className="primary-button" type="submit" disabled={busy || !assertOwnership}>{busy ? 'Analyzing TLS…' : 'Run SSL Analysis'}</button>
          {busy && <p role="status">The request is running. This analysis completes in the current request.</p>}
        </form>
      </section>
      {result && <SSLAnalysisResultView result={result} />}
      <RecentScans scans={recentScans} />
    </div>
  );
}

function WebsiteAuditResultView({ result }: { result: WebsiteAuditResult }) {
  return <section className="panel-card security-result" aria-label="Website audit result">
    <h2>Assessment result</h2>
    {result.https_banner && <p className="status-banner" role="status">{result.https_banner}</p>}
    <dl><ResultValue label="Normalized target">{result.target}</ResultValue><ResultValue label="Status">{result.status}</ResultValue><ResultValue label="HTTP status">{result.http_status ?? 'Unavailable'}</ResultValue></dl>
    <h3>Selected response headers</h3>
    {Object.keys(result.headers).length ? <dl>{Object.entries(result.headers).map(([name, value]) => <ResultValue key={name} label={name}>{value}</ResultValue>)}</dl> : <p>No selected headers were returned.</p>}
    <h3>Per-check status</h3>
    <dl>{Object.entries(result.checks).map(([name, check]) => <ResultValue key={name} label={name.replaceAll('_', ' ')}><strong>{check.status}</strong>{check.reason ? ` — ${check.reason}` : ''}</ResultValue>)}</dl>
    <h3>HTTP and HSTS</h3>
    <dl>
      <ResultValue key="http-status-code" label="Status code">{formatAuditValue(result.http_redirect.http_status)}</ResultValue>
      <ResultValue key="http-result" label="Result">{formatAuditValue(result.http_redirect.status)}</ResultValue>
      {Object.entries(result.http_redirect)
        .filter(([name]) => name !== 'status' && name !== 'http_status' && name !== 'cookies')
        .map(([name, value]) => (
          <ResultValue key={`http-${name}`} label={HTTP_REDIRECT_LABELS[name] ?? `HTTP ${name.replaceAll('_', ' ')}`}>
            {formatAuditValue(value)}
          </ResultValue>
        ))}
      {Object.entries(result.hsts_policy).map(([name, value]) => (
        <ResultValue key={`hsts-${name}`} label={HSTS_POLICY_LABELS[name] ?? `HSTS ${name.replaceAll('_', ' ')}`}>
          {formatAuditValue(value)}
        </ResultValue>
      ))}
    </dl>
    <h3>Redirect chain</h3>
    {result.redirect_chain.length ? <ol>{result.redirect_chain.map((hop, index) => <li key={`${hop.url}-${index}`}><span className="mono">{hop.url}</span> · HTTP {hop.status}{hop.location && <div>Location: <span className="mono">{hop.location}</span></div>}{Object.entries(hop.headers).filter(([name]) => name.toLowerCase() !== 'location').map(([name, value]) => <div key={name}>{name}: {value}</div>)}</li>)}</ol> : <p>No redirect responses were recorded.</p>}
    <h3>Cookies</h3>
    {result.cookies.length ? <div className="table-scroll"><table><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Prefix</th><th>Domain scope</th><th>Persistence</th><th>Missing flags</th></tr></thead><tbody>{result.cookies.map((cookie, index) => <tr key={`${cookie.name}-${index}`}><td>{cookie.name}</td><td>{String(cookie.secure)}</td><td>{String(cookie.httponly)}</td><td>{cookie.samesite ?? 'missing'}</td><td>{cookie.prefix_correct ? 'valid' : 'invalid'}</td><td>{cookie.domain_scope.type}: {cookie.domain_scope.domain}</td><td>{cookie.persistent ? `persistent${cookie.max_age === null ? '' : ` (Max-Age ${cookie.max_age})`}` : 'session'}</td><td>{cookie.missing_flags.join(', ') || '—'}</td></tr>)}</tbody></table></div> : <p>No cookies were observed.</p>}
    <h3>robots.txt</h3>
    <dl>
      <ResultValue label="Present">{String(result.robots_txt.present ?? false)}</ResultValue>
      <ResultValue label="Sitemaps">{formatAuditValue(result.robots_txt.sitemaps)}</ResultValue>
      <ResultValue label="Sensitive-looking Disallow paths">{formatAuditValue(result.robots_txt.sensitive_disallows)}</ResultValue>
    </dl>
    <h3>security.txt</h3>
    <dl>
      <ResultValue label="Present">{String(result.security_txt.present ?? false)}</ResultValue>
      <ResultValue label="Contact">{formatAuditValue(result.security_txt.contacts)}</ResultValue>
      <ResultValue label="Expires">{formatAuditValue(result.security_txt.expires)}{result.security_txt.expired ? ' (expired)' : ''}</ResultValue>
    </dl>
    <FindingList findings={result.findings} />
    <h3>Deferred checks</h3>
    {result.deferred_checks.length ? <ul>{result.deferred_checks.map((item) => <li key={item}>{item}</li>)}</ul> : <p>None reported.</p>}
  </section>;
}

function SSLAnalysisResultView({ result }: { result: SSLAnalysisResult }) {
  return <section className="panel-card security-result" aria-label="SSL analysis result">
    <h2>Assessment result</h2>
    <dl>
      <ResultValue label="Target">{result.target}:{result.port}</ResultValue>
      <ResultValue label="Status">{result.status}</ResultValue>
      <ResultValue label="Certificate expiry">{result.certificate_expires_at ?? 'Unavailable'}</ResultValue>
      <ResultValue label="Issuer">{result.issuer ?? 'Unavailable'}</ResultValue>
      <ResultValue label="Subject">{result.subject ?? 'Unavailable'}</ResultValue>
      <ResultValue label="Subject alternative names">{result.subject_alt_names.length ? result.subject_alt_names.join(', ') : 'None reported'}</ResultValue>
      <ResultValue label="Protocol">{result.protocol_version ?? 'Unavailable'}</ResultValue>
      <ResultValue label="Cipher">{result.cipher_name ? `${result.cipher_name}${result.cipher_bits ? ` (${result.cipher_bits} bits)` : ''}` : 'Unavailable'}</ResultValue>
      <ResultValue label="Chain valid">{result.chain_valid ? 'Yes' : 'No'}</ResultValue>
      {result.chain_error && <ResultValue label="Chain error">{result.chain_error}</ResultValue>}
    </dl>
    <FindingList findings={result.findings} />
  </section>;
}

function FindingList({ findings }: { findings: Finding[] }) {
  return <>
    <h3>Findings</h3>
    {findings.length ? (
      <ul className="security-findings">{findings.map((finding) => (
        <li key={finding.finding_id}><span className={`severity-pill ${finding.severity}`}>{finding.severity}</span><div><strong>{finding.title}</strong><p>{finding.description ?? finding.title}</p></div></li>
      ))}</ul>
    ) : <p>No findings were returned.</p>}
  </>;
}

function RecentScans({ scans }: { scans: Scan[] }) {
  return <section className="panel-card security-result" aria-label="Recent scans">
    <h2>Recent scans</h2>
    {scans.length ? <ul>{scans.slice(0, 5).map((scan) => <li key={scan.scan_id}>Scan {scan.scan_id.slice(0, 8)} · {scan.status} · {scan.started_at}</li>)}</ul> : <p>No scans recorded yet.</p>}
  </section>;
}

function ResultValue({ label, children }: { label: string; children: React.ReactNode }) {
  return <div><dt>{label}</dt><dd>{children}</dd></div>;
}

const HTTP_REDIRECT_LABELS: Record<string, string> = {
  redirects_to_https: 'HTTP to HTTPS redirect',
  location: 'Redirect location',
  reason: 'Redirect check note',
};

const HSTS_POLICY_LABELS: Record<string, string> = {
  present: 'HSTS present',
  max_age: 'HSTS max age',
  max_age_adequate: 'HSTS max age adequate',
  include_subdomains: 'HSTS include subdomains',
  preload: 'HSTS preload',
  adequate: 'HSTS policy adequate',
};

function formatAuditValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return 'Not provided';
  if (Array.isArray(value)) return value.length ? value.map(String).join(', ') : 'None';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
