import { useState } from 'react';
import { api, ApiError, UnauthorizedError } from '../api';
import type { WebsiteAuditResult } from '../types';

export function WebAssessmentWorkspaces({ onUnauthorized }: { onUnauthorized: () => void }) {
  const [target, setTarget] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<WebsiteAuditResult | null>(null);

  async function runAudit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!authorized || !target.trim()) return;
    setBusy(true);
    setError('');
    setResult(null);
    try {
      setResult(await api.websiteAuditScan({ target: target.trim(), assert_ownership: true }));
    } catch (reason) {
      if (reason instanceof UnauthorizedError) onUnauthorized();
      else setError(reason instanceof ApiError ? reason.message : reason instanceof Error ? reason.message : 'Website audit failed.');
    } finally {
      setBusy(false);
    }
  }

  return <div className="workspace-stack">
    <section className="panel">
      <div className="panel-heading"><div><h2>Authorized website posture check</h2><p>Requests are limited to the authorized hostname and its apex/www counterpart.</p></div></div>
      <form className="job-start-form" onSubmit={runAudit}>
        <label htmlFor="website-audit-target">Root hostname or URL</label>
        <input id="website-audit-target" type="url" placeholder="https://example.com/" value={target} onChange={(event) => setTarget(event.target.value)} required />
        <label className="checkbox-row"><input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} /> I own or am explicitly authorized to assess this website.</label>
        <button className="primary-button" disabled={!authorized || !target.trim() || busy}>{busy ? 'Assessing…' : 'Run website audit'}</button>
      </form>
      {error && <p role="alert" className="error-banner">{error}</p>}
    </section>
    {result && <>
      <section className="panel">
        <div className="panel-heading"><div><h2>Assessment results</h2><p>{result.target} · HTTP {result.http_status ?? 'not assessed'} · {result.status}</p></div></div>
        <h3>Per-check status</h3>
        <div className="table-scroll"><table><thead><tr><th>CHECK</th><th>STATUS</th><th>DETAIL</th></tr></thead><tbody>
          {Object.entries(result.checks).map(([name, check]) => <tr key={name}><td>{name.replaceAll('_', ' ')}</td><td><StatusPill status={check.status}/></td><td>{check.reason}</td></tr>)}
        </tbody></table></div>
      </section>
      <section className="panel">
        <div className="panel-heading"><div><h2>Redirect chain</h2><p>Selected response headers only; cookie values are never displayed or persisted.</p></div></div>
        {result.redirect_chain.length ? <div className="table-scroll"><table><thead><tr><th>URL</th><th>STATUS</th><th>LOCATION</th><th>HEADERS</th></tr></thead><tbody>
          {result.redirect_chain.map((hop, index) => <tr key={`${hop.url}-${index}`}><td className="mono">{hop.url}</td><td>{hop.status}</td><td className="mono">{hop.location ?? '—'}</td><td>{Object.entries(hop.headers).map(([name, value]) => <div key={name}><strong>{name}</strong>: {value}</div>)}</td></tr>)}
        </tbody></table></div> : <p>No HTTPS response chain was recorded.</p>}
      </section>
      <section className="panel">
        <div className="panel-heading"><div><h2>Cookies</h2><p>Names and attributes only. Cookie values are excluded.</p></div></div>
        {result.cookies.length ? <div className="table-scroll"><table><thead><tr><th>NAME</th><th>SECURE</th><th>HTTPONLY</th><th>SAMESITE</th><th>PREFIX</th><th>DOMAIN SCOPE</th><th>PERSISTENCE</th><th>MISSING FLAGS</th></tr></thead><tbody>
          {result.cookies.map((cookie, index) => <tr key={`${cookie.name}-${index}`}><td>{cookie.name}</td><td>{String(cookie.secure)}</td><td>{String(cookie.httponly)}</td><td>{cookie.samesite ?? 'missing'}</td><td>{cookie.prefix_correct ? 'valid' : 'invalid'}</td><td>{cookie.domain_scope.type}: {cookie.domain_scope.domain}</td><td>{cookie.persistent ? `persistent${cookie.max_age === null ? '' : ` (Max-Age ${cookie.max_age})`}` : 'session'}</td><td>{cookie.missing_flags.join(', ') || '—'}</td></tr>)}
        </tbody></table></div> : <p>No cookies were observed.</p>}
      </section>
      <section className="panel">
        <div className="panel-heading"><div><h2>robots.txt</h2><p>Sensitive-looking Disallow paths are informational clues.</p></div></div>
        <p>Present: {String(result.robots_txt.present ?? false)}</p>
        <p>Sitemaps: {Array.isArray(result.robots_txt.sitemaps) && result.robots_txt.sitemaps.length ? result.robots_txt.sitemaps.join(', ') : 'None listed'}</p>
        <p>Sensitive-looking paths: {Array.isArray(result.robots_txt.sensitive_disallows) && result.robots_txt.sensitive_disallows.length ? result.robots_txt.sensitive_disallows.join(', ') : 'None listed'}</p>
      </section>
      <section className="panel">
        <div className="panel-heading"><div><h2>security.txt</h2><p>Contact and Expires are checked when a file is found.</p></div></div>
        <p>Present: {String(result.security_txt.present ?? false)}</p>
        <p>Contact: {Array.isArray(result.security_txt.contacts) && result.security_txt.contacts.length ? result.security_txt.contacts.join(', ') : 'Missing'}</p>
        <p>Expires: {String(result.security_txt.expires ?? 'Not provided')}{result.security_txt.expired ? ' (expired)' : ''}</p>
      </section>
      <section className="panel">
        <div className="panel-heading"><div><h2>Findings</h2><p>Findings are based on the final HTTPS response and observed resource metadata.</p></div></div>
        {result.findings.length ? result.findings.map((finding) => <article key={finding.finding_id} className="evidence-section"><strong>{finding.title}</strong><p>{finding.description}</p><small>{finding.severity} · {finding.rule_id}</small></article> : <p>No findings from implemented checks.</p>}
      </section>
      <section className="panel"><h2>Not yet implemented</h2><ul>{result.deferred_checks.map((check) => <li key={check}>{check}</li>)}</ul></section>
    </>}
  </div>;
}

function StatusPill({ status }: { status: string }) {
  return <span className={`data-chip status-${status.replaceAll(/[^a-z-]/g, '-')}`}>{status}</span>;
}
