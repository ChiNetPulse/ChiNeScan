import { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { api, apiRequest, apiUrl, setCsrfToken, ApiError, UnauthorizedError } from '../api';
import type {
  AssessmentItem,
  CaseSummary,
  DashboardAlert,
  Finding,
  ModuleCapability,
  ModuleScore,
  Overview,
  Page,
  Scan,
  TriageBucket,
} from '../types';
import { TerminalBackdrop } from './TerminalBackdrop';
import { useGlassTracking } from './glass';
import { LiquidGlass } from './LiquidGlass';

const AccountSecurityWorkspace = lazy(() => import('./AccountSecurityWorkspace').then((m) => ({ default: m.AccountSecurityWorkspace })));
const CasesWorkspace = lazy(() => import('./CasesWorkspace').then((m) => ({ default: m.CasesWorkspace })));
const CodeJobsWorkspace = lazy(() => import('./CodeJobsWorkspace').then((m) => ({ default: m.CodeJobsWorkspace })));
const ChainTraceWorkspace = lazy(() => import('./ChainTraceWorkspace').then((m) => ({ default: m.ChainTraceWorkspace })));
const LogJobsWorkspace = lazy(() => import('./LogJobsWorkspace').then((m) => ({ default: m.LogJobsWorkspace })));
const MalwareWorkspace = lazy(() => import('./MalwareWorkspace').then((m) => ({ default: m.MalwareWorkspace })));
const ProjectsWorkspace = lazy(() => import('./ProjectsWorkspace').then((m) => ({ default: m.ProjectsWorkspace })));
const ScanityReportImport = lazy(() => import('./ScanityReportImport').then((m) => ({ default: m.ScanityReportImport })));
const SystemStatus = lazy(() => import('./SystemStatus').then((m) => ({ default: m.SystemStatus })));
const ScannerWorkspace = lazy(() => import('./ScannerWorkspace').then((m) => ({ default: m.ScannerWorkspace })));
const WebsiteAuditorWorkspace = lazy(() => import('./WebAssessmentWorkspaces').then((m) => ({ default: m.WebsiteAuditorWorkspace })));
const SSLAnalyzerWorkspace = lazy(() => import('./WebAssessmentWorkspaces').then((m) => ({ default: m.SSLAnalyzerWorkspace })));
const WalletTracerWorkspace = lazy(() => import('./WalletTracerWorkspace').then((m) => ({ default: m.WalletTracerWorkspace })));
const WorkspaceGraphPanel = lazy(() => import('./WorkspaceGraphPanel').then((m) => ({ default: m.WorkspaceGraphPanel })));

type Section =
  | 'overview'
  | 'scans'
  | 'findings'
  | 'cases'
  | 'jobs'
  | 'projects'
  | 'logs'
  | 'malware'
  | 'chain'
  | 'account'
  | 'status'
  | 'modules'
  | 'website-auditor'
  | 'ssl-analyzer'
  | 'wallet-tracer'
  | 'reports'
  | 'nmap'
  | 'users'
  | 'invite';
type Detail = { kind: 'scan'; id: string } | { kind: 'finding'; id: string } | null;
type AuthPage = 'login' | 'signup' | 'accept' | 'forgot' | 'forgot-confirmed' | 'reset';

const SECTION_PATHS: Record<Section, string> = {
  overview: '/',
  scans: '/scans',
  findings: '/findings',
  cases: '/cases',
  jobs: '/code',
  projects: '/projects',
  logs: '/logs',
  malware: '/malware',
  chain: '/chain',
  account: '/account',
  status: '/status',
  modules: '/modules',
  reports: '/reports',
  'website-auditor': '/website-auditor',
  'ssl-analyzer': '/ssl-analyzer',
  'wallet-tracer': '/wallet-tracer',
  nmap: '/nmap',
  users: '/users',
  invite: '/invite',
};

const NAV_GROUPS: Array<{ label: string; items: Array<{ section: Section; glyph: string; label: string }> }> = [
  { label: 'MAIN', items: [{ section: 'overview', glyph: '◉', label: 'Overview' }] },
  { label: 'WORKSPACE', items: [
    { section: 'jobs', glyph: '⌘', label: 'Code Assessment' },
    { section: 'reports', glyph: '▣', label: 'Vulnerability Reporter' },
    { section: 'logs', glyph: '≋', label: 'Log Analysis' },
    { section: 'malware', glyph: '◇', label: 'Malware Triage' },
    { section: 'nmap', glyph: '⌖', label: 'Network Scanner' },
    { section: 'website-auditor', glyph: '⌁', label: 'Website Auditor' },
    { section: 'ssl-analyzer', glyph: '◍', label: 'SSL Analyzer' },
    { section: 'wallet-tracer', glyph: '◈', label: 'Wallet Tracer' },
    { section: 'chain', glyph: '◎', label: 'On-chain Tracing' },
  ] },
  { label: 'RECORDS', items: [
    { section: 'scans', glyph: '⌕', label: 'Scans' },
    { section: 'findings', glyph: '◈', label: 'Findings' },
    { section: 'cases', glyph: '▤', label: 'Cases' },
    { section: 'projects', glyph: '▧', label: 'Projects' },
  ] },
  { label: 'SYSTEM', items: [
    { section: 'modules', glyph: '▦', label: 'Modules' },
    { section: 'status', glyph: '◉', label: 'System status' },
    { section: 'users', glyph: '♙', label: 'Users' },
    { section: 'invite', glyph: '✉', label: 'Invite a user' },
    { section: 'account', glyph: '◌', label: 'Account security' },
  ] },
];

function sectionFromPath(pathname = window.location.pathname): Section {
  if (pathname === '/overview') return 'overview';
  const entry = (Object.entries(SECTION_PATHS) as Array<[Section, string]>).find(([, path]) => path === pathname);
  return entry ? entry[0] : 'overview';
}

function messageOf(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 403) return 'Your account is not authorized for this workspace action.';
    if (error.status === 404) return 'The requested resource is not available in this workspace.';
    if (error.status === 422) return error.message;
    if (error.status && error.status >= 500) return 'The local service is temporarily unavailable. Retry shortly.';
  }
  return error instanceof Error ? error.message : 'Something went wrong. Please try again.';
}
function dateOf(value: string | null) {
  if (!value) return 'In progress';
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));
}

export function App() {
  const [ready, setReady] = useState(false);
  const [email, setEmail] = useState('');
  const [platformRole, setPlatformRole] = useState<'superuser' | 'partner' | 'user' | null>(null);
  const [platformPlan, setPlatformPlan] = useState<'free' | 'premium' | 'unlimited'>('free');
  const [signupAvailable, setSignupAvailable] = useState(false);
  const [invitationToken, setInvitationToken] = useState(() => window.location.pathname === '/accept-invitation' ? window.location.hash.slice(1) : '');
  const [error, setError] = useState('');
  const [section, setSection] = useState<Section>(() => sectionFromPath());
  const [overview, setOverview] = useState<Overview | null>(null);
  const [graphScans, setGraphScans] = useState<Scan[]>([]);
  const [graphFindings, setGraphFindings] = useState<Finding[]>([]);
  const [graphCases, setGraphCases] = useState<CaseSummary[]>([]);
  const [graphScores, setGraphScores] = useState<ModuleScore[]>([]);
  const [graphAlerts, setGraphAlerts] = useState<DashboardAlert[]>([]);
  const [scanPage, setScanPage] = useState<Page<Scan> | null>(null);
  const [findingPage, setFindingPage] = useState<Page<Finding> | null>(null);
  const [page, setPage] = useState(0);
  const [filter, setFilter] = useState('');
  const [detail, setDetail] = useState<Detail>(null);
  const [detailData, setDetailData] = useState<Scan | Finding | null>(null);
  const [busy, setBusy] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [loginTransition, setLoginTransition] = useState(false);
  const [authPage, setAuthPage] = useState<AuthPage>(routeFromPath());
  const [caseScanId, setCaseScanId] = useState('');
  const [initialCaseId, setInitialCaseId] = useState('');
  const [modules, setModules] = useState<ModuleCapability[]>([]);
  const loadModules = useCallback(async () => setModules(await api.modules()), []);
  const [backgroundMode, setBackgroundMode] = useState<'full' | 'reduced' | 'off'>(() => {
    try {
      const saved = window.localStorage.getItem('chinescan-terminal-motion');
      if (saved === 'off') return 'off';
      if (saved === 'reduced') return 'reduced';
      if (saved === 'full') return 'full';
      const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      return prefersReducedMotion ? 'reduced' : 'full';
    }
    catch { return 'full'; }
  });
  const [performanceMode, setPerformanceMode] = useState<'auto' | 'high' | 'low'>(() => {
    try {
      const saved = window.localStorage.getItem('chinescan-performance-mode');
      return saved === 'high' || saved === 'low' ? saved : 'auto';
    } catch { return 'auto'; }
  });
  const [reducedEffects, setReducedEffects] = useState(() => performanceMode === 'low');
  const [sidebarExpanded, setSidebarExpanded] = useState(() => window.innerWidth > 700);
  const [sidebarQuery, setSidebarQuery] = useState('');
  const [isPhone, setIsPhone] = useState(isPhoneViewport);
  const [mobileGateOpen, setMobileGateOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  useGlassTracking(!isPhone);

  useEffect(() => {
    document.documentElement.dataset.graphEffects = reducedEffects ? 'reduced' : 'normal';
  }, [reducedEffects]);

  useEffect(() => {
    const updateViewport = () => setIsPhone(isPhoneViewport());
    window.addEventListener('resize', updateViewport);
    const pointer = typeof window.matchMedia === 'function' ? window.matchMedia('(pointer: coarse)') : null;
    pointer?.addEventListener('change', updateViewport);
    return () => { window.removeEventListener('resize', updateViewport); pointer?.removeEventListener('change', updateViewport); };
  }, []);

  const signOut = useCallback(() => {
    setCsrfToken(''); setEmail(''); setPlatformRole(null); setPlatformPlan('free'); setOverview(null); setScanPage(null); setFindingPage(null);
    setDetail(null); setDetailData(null); setGraphScans([]); setGraphFindings([]); setGraphCases([]); setGraphScores([]); setGraphAlerts([]);
    setAuthPage('login'); window.history.replaceState({}, '', '/');
  }, []);

  useEffect(() => {
    api.session().then(async (session) => {
      setSignupAvailable(session.signup_available);
      if (session.authenticated) {
        setEmail(session.email_masked ?? 'Operator');
        const csrf = await api.csrf();
        setCsrfToken(csrf.csrf_token);
        const user = await api.currentUser().catch(() => null);
        setPlatformRole(user?.platform_role ?? 'user');
        setPlatformPlan(user?.plan ?? 'free');
      }
    }).catch((reason: unknown) => {
      if (!(reason instanceof UnauthorizedError)) setError(messageOf(reason));
    }).finally(() => setReady(true));
  }, []);

  const loadSection = useCallback(async (selected: Section, offset = 0, filterValue = '') => {
    if (!email) return;
    setBusy(true); setError('');
    try {
      if (selected === 'overview' || selected === 'reports') setOverview(await api.overview());
      if (selected === 'scans') setScanPage(await api.scans(offset, filterValue));
      if (selected === 'findings') setFindingPage(await api.findings(offset, filterValue));
    } catch (reason) {
      if (reason instanceof UnauthorizedError) signOut();
      else setError(messageOf(reason));
    } finally { setBusy(false); }
  }, [email, signOut]);

  useEffect(() => {
    const onPopState = () => {
      setSection(sectionFromPath());
      setAuthPage(routeFromPath());
      setDetail(null);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    const onSlash = (event: KeyboardEvent) => {
      if (event.key !== '/' || event.altKey || event.ctrlKey || event.metaKey) return;
      const target = event.target;
      if (target instanceof HTMLElement && (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))) return;
      const search = document.querySelector<HTMLInputElement>('[aria-label="Search workspace navigation"]');
      if (!search) return;
      event.preventDefault();
      setSidebarExpanded(true);
      search.focus();
    };
    window.addEventListener('keydown', onSlash);
    return () => window.removeEventListener('keydown', onSlash);
  }, []);

  useEffect(() => {
    const onEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && detail) setDetail(null);
    };
    window.addEventListener('keydown', onEscape);
    return () => window.removeEventListener('keydown', onEscape);
  }, [detail]);

  const navigateSection = useCallback((next: Section, options?: { keepDetail?: boolean }) => {
    if (isPhone && next !== 'account' && next !== 'overview') {
      setMobileGateOpen(true);
      setMobileMenuOpen(false);
      return;
    }
    const nextPath = SECTION_PATHS[next];
    if (window.location.pathname !== nextPath) window.history.pushState({}, '', nextPath);
    setSection(next);
    setPage(0);
    setFilter('');
    if (!options?.keepDetail) setDetail(null);
    if (next !== 'cases') setInitialCaseId('');
  }, [isPhone]);

  useEffect(() => {
    if (isPhone && section !== 'overview' && section !== 'account') navigateSection('overview');
  }, [isPhone, section, navigateSection]);

  useEffect(() => { if (email) void loadSection(section, page * 20, filter); }, [email, section, page, filter, loadSection]);

  useEffect(() => {
    if (!email || !isPhone) return;
    void api.modules().then(setModules).catch((reason: unknown) => { if (reason instanceof UnauthorizedError) signOut(); });
  }, [email, isPhone, signOut]);

  useEffect(() => {
    if (!email || !['overview', 'reports'].includes(section) || !overview) return;
    let stale = false;
    const loadGraphRecords = async () => {
      void api.dashboardScores().then((value) => setGraphScores(Array.isArray(value) ? value : [])).catch(() => setGraphScores([]));
      void api.alerts().then((value) => setGraphAlerts(Array.isArray(value) ? value : [])).catch(() => setGraphAlerts([]));
      void api.cases(0, '', '', 100).then((result) => setGraphCases(result.items)).catch((reason: unknown) => {
        if (reason instanceof UnauthorizedError) signOut();
        else setGraphCases([]);
      });
      try {
        const [scanResult, findingResult] = await Promise.allSettled([api.scans(0, '', '', 100), api.findings(0, '', 100)]);
        const scanFirst = scanResult.status === 'fulfilled' ? scanResult.value : { items: overview.recent_scans, total: overview.scan_count };
        const findingFirst = findingResult.status === 'fulfilled' ? findingResult.value : { items: [] as Finding[], total: 0 };
        const scanOffsets = Array.from({ length: Math.ceil((Math.min(scanFirst.total, 500) - scanFirst.items.length) / 100) }, (_, index) => (index + 1) * 100);
        const findingOffsets = Array.from({ length: Math.ceil((Math.min(findingFirst.total, 500) - findingFirst.items.length) / 100) }, (_, index) => (index + 1) * 100);
        const [moreScans, moreFindings] = await Promise.all([
          Promise.allSettled(scanOffsets.map((offset) => api.scans(offset, '', '', 100))),
          Promise.allSettled(findingOffsets.map((offset) => api.findings(offset, '', 100))),
        ]);
        const scans = [...scanFirst.items, ...moreScans.flatMap((pageResult) => pageResult.status === 'fulfilled' ? pageResult.value.items : [])];
        const found = [...findingFirst.items, ...moreFindings.flatMap((pageResult) => pageResult.status === 'fulfilled' ? pageResult.value.items : [])];
        if (!stale) { setGraphScans(scans.slice(0, 500)); setGraphFindings(found.slice(0, 500)); }
      } catch (reason) {
        if (reason instanceof UnauthorizedError) signOut();
      }
    };
    void loadGraphRecords();
    return () => { stale = true; };
  }, [email, section, signOut, overview]);

  useEffect(() => {
    if (!detail) { setDetailData(null); return; }
    const load = detail.kind === 'scan' ? api.scan(detail.id) : api.finding(detail.id);
    load.then(setDetailData).catch((reason: unknown) => {
      if (reason instanceof UnauthorizedError) signOut(); else setError(messageOf(reason));
    });
  }, [detail, signOut]);

  async function submitLogin(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('');
    const form = new FormData(event.currentTarget);
    const totp = String(form.get('totp_code') ?? '').trim();
    try {
      const session = await api.login(String(form.get('email')), String(form.get('password')), totp || undefined);
      setMfaRequired(false);
      setCsrfToken(session.csrf_token); setEmail(session.email);
      const user = await api.currentUser().catch(() => null);
      setPlatformRole(user?.platform_role ?? 'user');
      setPlatformPlan(user?.plan ?? 'free');
      setLoginTransition(true);
    } catch (reason) {
      if (reason instanceof ApiError && reason.code === 'mfa_required') setMfaRequired(true);
      setError(messageOf(reason));
    }
    finally { setBusy(false); }
  }

  useEffect(() => {
    if (!loginTransition) return;
    const timer = window.setTimeout(() => setLoginTransition(false), 700);
    return () => window.clearTimeout(timer);
  }, [loginTransition]);

  async function logout() {
    setBusy(true); setError('');
    try { await api.logout(); signOut(); }
    catch (reason) { if (reason instanceof UnauthorizedError) signOut(); else setError(messageOf(reason)); }
    finally { setBusy(false); }
  }

  useEffect(() => {
    if (platformRole && platformRole !== 'superuser' && section === 'status') navigateSection('overview');
    if (platformRole && platformRole !== 'superuser' && section === 'users') navigateSection('overview');
    if (platformRole && platformRole !== 'partner' && section === 'invite') navigateSection('overview');
  }, [platformRole, section, navigateSection]);

  if (!ready) return <CenteredState title="Connecting to ChiNeScan" detail="Checking your local session…" />;
  if (!email) return authPage === 'accept'
    ? <AcceptInvitation token={invitationToken} busy={busy} error={error} onSubmit={async (token, invitedEmail, password) => {
      setBusy(true); setError('');
      try { const session = await api.acceptInvitation(token, invitedEmail, password); setCsrfToken(session.csrf_token); setEmail(session.email); setPlatformRole(session.role); setPlatformPlan(session.role === 'partner' ? 'unlimited' : 'free'); setInvitationToken(''); window.history.replaceState({}, '', '/'); }
      catch (reason) { setError(messageOf(reason)); }
      finally { setBusy(false); }
    }}/>
    : authPage === 'signup'
    ? !signupAvailable
      ? <SignupDisabled onBack={() => navigateAuth('login', setAuthPage)}/>
      : <Signup busy={busy} error={error} onBack={() => navigateAuth('login', setAuthPage)} onSubmit={async (operatorEmail, password) => {
      setBusy(true); setError('');
      try { const session = await api.signup(operatorEmail, password); setCsrfToken(session.csrf_token); setEmail(session.email); setPlatformRole('user'); setPlatformPlan('free'); window.history.replaceState({}, '', '/'); }
      catch (reason) { setError(messageOf(reason)); }
      finally { setBusy(false); }
    }}/>
    : authPage === 'forgot'
      ? <ForgotPassword busy={busy} error={error} onBack={() => navigateAuth('login', setAuthPage)} onSubmit={async (operatorEmail) => {
        setBusy(true); setError('');
        try { await api.forgotPassword(operatorEmail); setAuthPage('forgot-confirmed'); }
        catch { setAuthPage('forgot-confirmed'); }
        finally { setBusy(false); }
      }}/>
      : authPage === 'reset'
        ? <ResetPassword busy={busy} error={error} onBack={() => navigateAuth('login', setAuthPage)} onSuccess={() => { setError(''); navigateAuth('login', setAuthPage); }}/>
        : authPage === 'forgot-confirmed'
          ? <RecoveryInstructions onBack={() => navigateAuth('login', setAuthPage)} onReset={() => navigateAuth('reset', setAuthPage)}/>
          : <Login error={error} busy={busy} mfaRequired={mfaRequired} signupAvailable={signupAvailable} onSubmit={submitLogin} onRetry={() => window.location.reload()} onSignup={() => { navigateAuth('signup', setAuthPage); setError(''); }} onForgot={() => { navigateAuth('forgot', setAuthPage); setError(''); }} />;
  if (loginTransition) return <LoginTransition motionMode={isPhone ? 'off' : 'full'} />;

  if (isPhone) return section === 'account'
    ? <MobileAccountShell email={email} platformRole={platformRole} busy={busy} menuOpen={mobileMenuOpen} setMenuOpen={setMobileMenuOpen} onBack={() => navigateSection('overview')} onLogout={logout} onNavigate={() => { setMobileMenuOpen(false); setMobileGateOpen(true); }}>
      <Suspense fallback={<div className="skeleton-card"/>}><AccountSecurityWorkspace onUnauthorized={signOut}/></Suspense>
      {mobileGateOpen && <MobileDesktopNotice onClose={() => setMobileGateOpen(false)}/>}
    </MobileAccountShell>
    : <MobileOverviewLite
      email={email}
      overview={overview}
      scans={graphScans.length ? graphScans : overview?.recent_scans ?? []}
      scores={graphScores}
      modules={modules}
      findings={graphFindings}
      menuOpen={mobileMenuOpen}
      gateOpen={mobileGateOpen}
      busy={busy}
      onHome={() => navigateSection('overview')}
      onToggleMenu={() => setMobileMenuOpen((open) => !open)}
      onCloseMenu={() => setMobileMenuOpen(false)}
      onAccount={() => { setMobileMenuOpen(false); navigateSection('account'); }}
      onLogout={logout}
      onBlockedAction={() => setMobileGateOpen(true)}
      onCloseGate={() => setMobileGateOpen(false)}
    />;

  const isGraphExperience = section === 'overview' || section === 'reports';
  const title = section === 'users' ? 'Users' : section === 'invite' ? 'Invite a user' : section === 'nmap' ? 'Network Scanner' : section === 'chain' ? 'On-chain tracing' : section === 'reports' ? 'Vulnerability Reporter' : section === 'overview' ? 'Overview' : section === 'scans' ? 'Scan history' : section === 'findings' ? 'Findings' : section === 'cases' ? 'Cases' : section === 'jobs' ? 'Code assessments' : section === 'projects' ? 'Projects' : section === 'malware' ? 'Malware triage' : section === 'status' ? 'System status' : section === 'modules' ? 'Modules' : section === 'account' ? 'Account security' : section === 'website-auditor' ? 'Website Auditor' : section === 'ssl-analyzer' ? 'SSL Analyzer' : section === 'wallet-tracer' ? 'Wallet Tracer' : 'Log analysis';
  const visibleNavGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => ((item.section !== 'status' && item.section !== 'users') || platformRole === 'superuser') && (item.section !== 'invite' || platformRole === 'partner') && item.label.toLowerCase().includes(sidebarQuery.trim().toLowerCase())),
  })).filter((group) => group.items.length > 0);
  const countForNavItem = (target: Section): number | null => {
    if (target === 'scans' || target === 'overview') return overview?.scan_count ?? null;
    if (target === 'findings') return overview?.finding_count ?? null;
    if (target === 'cases') return graphCases?.length ?? 0;
    return null;
  };

  return <div className={`app-shell video-shell ${isGraphExperience ? 'is-graph-home' : 'has-workspace-panel'} ${sidebarExpanded ? 'is-sidebar-expanded' : 'is-sidebar-collapsed'}`}>
    <svg className="glass-filter-defs" aria-hidden="true" focusable="false"><filter id="glass-refraction"><feTurbulence type="fractalNoise" baseFrequency=".012 .025" numOctaves="2" seed="8"/><feDisplacementMap in="SourceGraphic" scale="3"/></filter></svg>
    <header className="video-topbar">
      <button type="button" className="video-brand" aria-label="ChiNeScan home" onClick={() => navigateSection('overview')}><img src="/chinescan-emblem.svg" alt=""/><strong>ChiNeScan</strong></button>
      <div className="video-topbar-center" aria-label="Scene controls"><span className="video-scene-state"><i/> {isGraphExperience ? 'WORKSPACE GRAPH' : title.toUpperCase()}</span><button type="button" className="video-icon-button" aria-label="Reset workspace view" onClick={() => navigateSection('overview')}>⌂</button></div>
      <div className="video-account-menu"><label className="video-theme-toggle" title="Background motion"><span>◌</span><select aria-label="Background animation" value={backgroundMode} onChange={(event) => { const next = event.target.value as 'full' | 'reduced' | 'off'; setBackgroundMode(next); try { window.localStorage.setItem('chinescan-terminal-motion', next); } catch { /* Storage can be unavailable in hardened browser contexts. */ } }}><option value="full">Ambient</option><option value="reduced">Reduced</option><option value="off">Static</option></select></label><label className="video-performance-toggle" title="Graph rendering quality"><span>◌</span><select aria-label="Performance mode" value={performanceMode} onChange={(event) => { const next = event.target.value as 'auto' | 'high' | 'low'; setPerformanceMode(next); setReducedEffects(next === 'low'); try { window.localStorage.setItem('chinescan-performance-mode', next); } catch { /* Browser storage may be unavailable. */ } }}><option value="auto">Auto</option><option value="high">High</option><option value="low">Low</option></select>{reducedEffects && <small className="video-reduced-effects" role="status">Reduced effects</small>}</label><button type="button" className="video-account-button" onClick={() => navigateSection('account')} title={`Account security · ${email}`}>{email.slice(0, 1).toUpperCase()}</button><button type="button" className="video-icon-button" aria-label="Sign out" onClick={logout} disabled={busy}>↗</button></div>
    </header>
    <LiquidGlass tilt={false}><nav className={`video-dock liquid-sidebar ${sidebarExpanded ? 'is-expanded' : 'is-collapsed'}`} aria-label="Workspace navigation">
      <div className="liquid-sidebar-header">
        <button type="button" className="sidebar-collapse-button" aria-label={sidebarExpanded ? 'Collapse sidebar' : 'Expand sidebar'} aria-expanded={sidebarExpanded} onClick={() => setSidebarExpanded((expanded) => !expanded)}><span aria-hidden="true">{sidebarExpanded ? '‹' : '›'}</span></button>
        {sidebarExpanded && <label className="sidebar-search"><span aria-hidden="true">⌕</span><input aria-label="Search workspace navigation" type="search" value={sidebarQuery} onChange={(event) => setSidebarQuery(event.target.value)} placeholder="Search navigation"/><kbd>/</kbd></label>}
      </div>
      <div className="liquid-sidebar-groups">
        {visibleNavGroups.map((group) => <section className="sidebar-nav-group" key={group.label} aria-label={group.label}>
          {sidebarExpanded && <h2>{group.label}</h2>}
          {group.items.map(({ section: target, glyph, label }) => {
            const count = countForNavItem(target);
            return <button key={target} type="button" className={`video-dock-button sidebar-nav-link ${section === target ? 'is-active' : ''}`} aria-label={label} title={sidebarExpanded ? undefined : label} aria-current={section === target ? 'page' : undefined} onClick={() => navigateSection(target)}>
              <span className="sidebar-nav-icon" aria-hidden="true">{glyph}</span>
              {sidebarExpanded && <><span className="sidebar-nav-label">{label}</span>{count !== null && <span className="sidebar-count">{count}</span>}</>}
            </button>;
          })}
        </section>)}
        {visibleNavGroups.length === 0 && <p className="sidebar-no-results">No workspaces match that search.</p>}
      </div>
      <div className="liquid-sidebar-footer">
        <button type="button" className="sidebar-user-block" aria-label={`Account security for ${email}`} title={sidebarExpanded ? undefined : `Account security · ${email}`} onClick={() => navigateSection('account')}>
          <span className="sidebar-user-avatar" aria-hidden="true">{email.slice(0, 1).toUpperCase()}</span>
          {sidebarExpanded && <span><strong>{email}</strong><small>{platformRole ?? 'Account'}</small></span>}
        </button>
      </div>
    </nav></LiquidGlass>
    {!isGraphExperience && overview && <div className="graph-underlay" aria-hidden="true" inert>
      <WorkspaceGraphPanel
        decorative
        overview={overview}
        scans={graphScans.length ? graphScans : overview.recent_scans}
        findings={graphFindings}
        cases={graphCases}
        scores={graphScores}
        alerts={graphAlerts}
        motionMode={backgroundMode}
        performanceMode={performanceMode}
        onOpenScan={() => {}}
        onOpenFinding={() => {}}
        onOpenCase={() => {}}
        onCreateCase={() => {}}
        onNavigateModule={() => {}}
      />
    </div>}
    <main className="video-main">
      {isGraphExperience && <h1 className="scene-sr-heading">{title}</h1>}
      <section className={`page-content video-workspace-content ${isGraphExperience ? 'is-home' : ''}`}>
        <div className={`page-heading ${isGraphExperience ? 'home-page-heading' : ''}`} aria-hidden={isGraphExperience}><div><div className="eyebrow">LOCAL ANALYST WORKSPACE</div><h1>{title}</h1><p>{section === 'nmap' ? 'Scan an explicitly authorized IP or CIDR after confirming authorization for this scan.' : section === 'reports' ? 'Reports from stored Code Assessment scans and findings, with coverage limits shown explicitly.' : section === 'overview' ? 'A clear view of your locally stored assessment activity.' : section === 'scans' ? 'Review completed and partial local assessments.' : section === 'findings' ? 'Triage heuristic findings with evidence and uncertainty in view.' : section === 'cases' ? 'Investigate persisted scans with notes, links, timelines, and reports.' : section === 'jobs' ? 'Start and review bounded assessments of operator-approved local projects.' : section === 'projects' ? 'Organize approved code folders and review their assessment history.' : section === 'malware' ? 'Static triage of operator-registered samples. No execution.' : section === 'status' ? 'Check local service connectivity, readiness, and recent errors.' : section === 'modules' ? 'Review what each module can assess today and where its coverage stops.' : section === 'account' ? 'Manage your password, TOTP two-factor authentication, and recovery codes.' : section === 'website-auditor' ? 'Review authorized redirects, cookie flags, robots.txt, security.txt, and security headers.' : section === 'ssl-analyzer' ? 'Inspect certificate and TLS posture with one explicitly authorized handshake.' : section === 'wallet-tracer' ? 'Look up live EVM balances and transaction history across supported chains.' : 'Analyze operator-approved local exports with bounded parsing and local detections.'}</p></div>{!['overview', 'reports', 'cases', 'jobs', 'logs', 'projects', 'status', 'modules', 'nmap', 'account', 'website-auditor', 'ssl-analyzer', 'wallet-tracer'].includes(section) && <div className="list-controls"><label className="filter-control"><span aria-hidden="true">⌕</span><select aria-label={section === 'scans' ? 'Filter scan status' : 'Filter finding severity'} value={filter} onChange={(event) => { setPage(0); setFilter(event.target.value); }}><option value="">All {section === 'scans' ? 'statuses' : 'severities'}</option>{section === 'scans' ? <><option value="complete">Complete</option><option value="partial">Partial</option></> : <>{['critical','high','medium','low','info'].map((value) => <option key={value} value={value}>{value[0].toUpperCase() + value.slice(1)}</option>)}</>}</select></label></div>}</div>
        {error && <div className="alert-error" role="alert"><span>!</span><div><strong>We couldn’t load this view</strong><p>{error}</p></div><button onClick={() => void loadSection(section, page * 20, filter)}>Retry</button></div>}
        {busy && <div className="loading-line" aria-label="Loading"><span /></div>}
        <Suspense fallback={<div className="skeleton-card"/>}>
          {isGraphExperience && overview && (
            <WorkspaceGraphPanel
              overview={overview}
              scans={graphScans.length ? graphScans : overview.recent_scans}
              findings={graphFindings}
              cases={graphCases}
              scores={graphScores}
              alerts={graphAlerts}
              motionMode={backgroundMode}
              performanceMode={performanceMode}
              onReducedEffectsChange={setReducedEffects}
              initialModuleName={section === 'reports' ? 'Vulnerability Reporter' : undefined}
              onOpenScan={(id) => setDetail({ kind: 'scan', id })}
              onOpenFinding={(id) => setDetail({ kind: 'finding', id })}
              onOpenCase={(id) => { setCaseScanId(''); setInitialCaseId(id); navigateSection('cases'); }}
              onCreateCase={(id) => { setCaseScanId(id); setInitialCaseId(''); navigateSection('cases'); }}
              onNavigateModule={(target) => navigateSection(target)}
            />
          )}
          {section === 'nmap' && (platformRole === 'user' ? <PlanLocked module="Network Scanner" /> : <ScannerWorkspace onUnauthorized={signOut} isOwner={platformRole === 'superuser'} />)}
          {section === 'account' && (
            <AccountSecurityWorkspace
              onUnauthorized={signOut}
            />
          )}
          {section === 'scans' && <ScanTable data={scanPage} page={page} onPage={setPage} onOpen={(id) => setDetail({ kind: 'scan', id })} />}
          {section === 'findings' && <FindingTable data={findingPage} page={page} onPage={setPage} onOpen={(id) => setDetail({ kind: 'finding', id })} />}
          {section === 'jobs' && <CodeJobsWorkspace onUnauthorized={signOut} isOwner={platformRole === 'superuser'} onOpenScan={(id) => { navigateSection('scans', { keepDetail: true }); setDetail({ kind: 'scan', id }); }} onCreateCase={(id) => { setCaseScanId(id); navigateSection('cases'); }} />}
          {section === 'chain' && (platformRole === 'user' && platformPlan === 'free' ? <PlanLocked module="On-chain tracing" /> : <ChainTraceWorkspace onUnauthorized={signOut} onOpenScan={(id) => { navigateSection('scans', { keepDetail: true }); setDetail({ kind: 'scan', id }); }} />)}
          {section === 'projects' && <ProjectsWorkspace onUnauthorized={signOut} isOwner={platformRole === 'superuser'} onOpenScan={(id) => { navigateSection('scans', { keepDetail: true }); setDetail({ kind: 'scan', id }); }} onCreateCase={(id) => { setCaseScanId(id); navigateSection('cases'); }} />}
          {section === 'logs' && (platformRole === 'user' && platformPlan === 'free' ? <PlanLocked module="Log analysis" /> : <LogJobsWorkspace onUnauthorized={signOut} isOwner={platformRole === 'superuser'} />)}
          {section === 'malware' && (platformRole === 'user' && platformPlan === 'free' ? <PlanLocked module="Malware Triage" /> : <MalwareWorkspace onUnauthorized={signOut} onOpenScan={(id) => { navigateSection('scans', { keepDetail: true }); setDetail({ kind: 'scan', id }); }} />)}
          {section === 'cases' && <CasesWorkspace onUnauthorized={signOut} initialScanId={caseScanId} initialCaseId={initialCaseId}/>}
          {section === 'status' && platformRole === 'superuser' && <SystemStatus onUnauthorized={signOut} />}
          {section === 'modules' && <ModulesWorkspace modules={modules} onLoad={loadModules} onUnauthorized={signOut} />}
          {section === 'users' && platformRole === 'superuser' && <UsersWorkspace role="superuser" />}
          {section === 'invite' && platformRole === 'partner' && <UsersWorkspace role="partner" />}
          {section === 'website-auditor' && (platformRole === 'user' && platformPlan === 'free' ? <PlanLocked module="Website Auditor" /> : <WebsiteAuditorWorkspace onUnauthorized={signOut} />)}
          {section === 'ssl-analyzer' && (platformRole === 'user' && platformPlan === 'free' ? <PlanLocked module="SSL Analyzer" /> : <SSLAnalyzerWorkspace onUnauthorized={signOut} />)}
          {section === 'wallet-tracer' && <WalletTracerWorkspace onUnauthorized={signOut} />}
          {platformRole === 'user' && <UsagePanel />}
        </Suspense>
      </section>
    </main>
    {detail && <DetailPanel detail={detailData} kind={detail.kind} onClose={() => setDetail(null)} onOpenFinding={(id) => setDetail({ kind: 'finding', id })} onRefreshScan={async (id) => { setDetailData(await api.scan(id)); }} onUnauthorized={signOut} onCreateCase={(id) => { setCaseScanId(id); setDetail(null); navigateSection('cases'); }} />}
  </div>;
}

function UsersWorkspace({ role }: { role: 'superuser' | 'partner' }) {
  const [users, setUsers] = useState<Array<{ id: string; email_normalized: string; platform_role: 'superuser' | 'partner' | 'user'; plan: 'free' | 'premium' | 'unlimited'; usage: { month_utc: string; modules: Record<string, { used: number; active: number }> }; status: string; created_at: string; last_login: string | null }>>([]);
  const [invitations, setInvitations] = useState<Array<{ id: string; email_normalized: string; platform_role: 'partner' | 'user'; expires_at: string; used_at: string | null; revoked_at: string | null }>>([]);
  const [email, setEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<'partner' | 'user'>('user');
  const [delivery, setDelivery] = useState<{ invitation_url?: string; invitation_path?: string; invitation_token?: string } | null>(null);
  const [error, setError] = useState('');
  const reload = useCallback(async () => {
    setError('');
    try {
      if (role === 'superuser') {
        const [accounts, invites] = await Promise.all([api.platformUsers(), api.platformInvitations()]);
        setUsers(accounts.items); setInvitations(invites.items);
      } else {
        setInvitations((await api.platformInvitations()).items);
      }
    } catch (reason) { setError(messageOf(reason)); }
  }, [role]);
  useEffect(() => { void reload(); }, [reload]);
  const issue = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault(); setError(''); setDelivery(null);
    try {
      const result = await api.createPlatformInvitation(email, role === 'superuser' ? inviteRole : 'user');
      setDelivery(result); setEmail(''); await reload();
    } catch (reason) { setError(messageOf(reason)); }
  };
  const updateRole = async (id: string, next: 'partner' | 'user') => {
    try { await api.updatePlatformRole(id, next); await reload(); } catch (reason) { setError(messageOf(reason)); }
  };
  const updateStatus = async (id: string, next: 'active' | 'disabled') => {
    try { await api.updateAccountStatus(id, next); await reload(); } catch (reason) { setError(messageOf(reason)); }
  };
  const updatePlan = async (id: string, next: 'free' | 'premium') => {
    try { await api.updateUserPlan(id, next); await reload(); } catch (reason) { setError(messageOf(reason)); }
  };
  const manageInvitation = async (id: string, action: 'revoke' | 'resend') => {
    try {
      if (action === 'revoke') await api.revokePlatformInvitation(id);
      else setDelivery(await api.resendPlatformInvitation(id));
      await reload();
    } catch (reason) { setError(messageOf(reason)); }
  };
  return <div className="workspace-stack" aria-label={role === 'superuser' ? 'User administration' : 'Partner invitations'}>
    <article className="panel">
      <h2>{role === 'superuser' ? 'Invite an account' : 'Invite a user'}</h2>
      <form onSubmit={(event) => void issue(event)}>
        <label htmlFor="platform-invite-email">Email</label>
        <input id="platform-invite-email" type="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
        {role === 'superuser' && <label>Role<select value={inviteRole} onChange={(event) => setInviteRole(event.target.value as 'partner' | 'user')}><option value="user">Public user</option><option value="partner">Partner</option></select></label>}
        <button className="primary-button">Create invitation</button>
      </form>
      {delivery?.invitation_url && <p role="status">Copy this one-time invitation link now: <input readOnly aria-label="One-time invitation link" value={delivery.invitation_url} onFocus={(event) => event.currentTarget.select()} /></p>}
      {delivery?.invitation_token && <div role="status"><p>No public app URL is configured. Copy the path and token separately, then share them with the invitee.</p><label>Invitation path<input readOnly aria-label="Invitation path" value={delivery.invitation_path ?? '/accept-invitation'} /></label><label>One-time invitation token<input readOnly aria-label="One-time invitation token" value={delivery.invitation_token} onFocus={(event) => event.currentTarget.select()} /></label></div>}
      {error && <p role="alert">{error}</p>}
    </article>
    {role === 'superuser' && <article className="panel"><h2>Accounts</h2><table><thead><tr><th>Email</th><th>Role</th><th>Plan</th><th>This month</th><th>Status</th><th>Created</th><th>Last login</th><th>Actions</th></tr></thead><tbody>{users.map((account) => <tr key={account.id}><td>{account.email_normalized}</td><td>{account.platform_role === 'superuser' ? 'Owner' : <select aria-label={`Role for ${account.email_normalized}`} value={account.platform_role} onChange={(event) => void updateRole(account.id, event.target.value as 'partner' | 'user')}><option value="user">Public user</option><option value="partner">Partner</option></select>}</td><td>{account.platform_role === 'user' ? <select aria-label={`Plan for ${account.email_normalized}`} value={account.plan} onChange={(event) => void updatePlan(account.id, event.target.value as 'free' | 'premium')}><option value="free">Free</option><option value="premium">Premium</option></select> : 'Unlimited'}</td><td>{Object.entries(account.usage.modules).map(([module, value]) => `${module}: ${value.used}`).join(' · ') || '0 scans'}</td><td>{account.status}</td><td>{dateOf(account.created_at)}</td><td>{account.last_login ? dateOf(account.last_login) : 'Never'}</td><td>{account.platform_role !== 'superuser' && <button onClick={() => void updateStatus(account.id, account.status === 'active' ? 'disabled' : 'active')}>{account.status === 'active' ? 'Disable' : 'Enable'}</button>}</td></tr>)}</tbody></table></article>}
    <article className="panel"><h2>{role === 'superuser' ? 'Invitations' : 'Invitations you sent'}</h2><ul>{invitations.map((item) => <li key={item.id}>{item.email_normalized} · {item.platform_role} · expires {dateOf(item.expires_at)}{!item.used_at && !item.revoked_at && role === 'superuser' && <> <button onClick={() => void manageInvitation(item.id, 'resend')}>Resend</button> <button onClick={() => void manageInvitation(item.id, 'revoke')}>Revoke</button></>}</li>)}</ul></article>
  </div>;
}

function UsagePanel() {
  const [account, setAccount] = useState<Awaited<ReturnType<typeof api.myUsage>> | null>(null);
  useEffect(() => { void Promise.resolve().then(() => api.myUsage()).then((value) => setAccount(value && value.usage ? value : null)).catch(() => setAccount(null)); }, []);
  if (!account) return null;
  const codeUsed = account.usage.modules.code_assessment?.used ?? 0;
  return <article className="panel" aria-label="Plan and usage"><h2>Your plan: {account.plan}</h2><p>Usage this month ({account.usage.month_utc} UTC)</p><p>Code Assessment: {account.plan === 'free' ? `${codeUsed} of ${account.limits.free_code_scans_per_month} scans used` : `${codeUsed} scans used`}</p>{Object.entries(account.usage.modules).filter(([module]) => module !== 'code_assessment').map(([module, value]) => <p key={module}>{module.replaceAll('_', ' ')}: {value.used} used</p>)}</article>;
}

function PlanLocked({ module }: { module: string }) {
  return <article className="panel" role="status"><h2>{module}</h2><p>{module} is not available on your plan.</p></article>;
}

function ModulesWorkspace({ modules, onLoad, onUnauthorized }: { modules: ModuleCapability[]; onLoad: () => Promise<void>; onUnauthorized: () => void }) {
  useEffect(() => {
    onLoad().catch((reason: unknown) => {
      if (reason instanceof UnauthorizedError) onUnauthorized();
    });
  }, [onLoad, onUnauthorized]);
  const planned = modules.filter((item) => item.status === 'planned');
  return <div className="modules-grid" aria-label="Module capabilities">
    {modules.filter((item) => ['Network Scanner', 'Website Auditor', 'SSL Analyzer', 'File Analyzer', 'Vulnerability Reporter', 'Security Dashboard'].includes(item.name)).map((item) => <article data-glass className="panel module-card" key={item.name}>
      <div className="module-title"><h2>{item.name}</h2><span className={`status-badge module-${item.status}`}>{item.status}</span></div>
      <p>{item.does_today}</p>
      {item.status === 'planned' && <p className="module-planned-note">Planned: this module does not run assessments yet.</p>}
      <h3>Not assessed</h3><ul>{item.not_assessed.map((value) => <li key={value}>{value}</li>)}</ul>
      <h3>Authorization guards</h3><ul>{item.authorization_guards.map((value) => <li key={value}>{value}</li>)}</ul>
    </article>)}
    {planned.length > 0 && <p className="module-scope-note">Planned network modules require explicit authorization, address blocking with redirect re-checks, and passive GET/HEAD or handshake-only checks.</p>}
  </div>;
}

function Login({ error, busy, mfaRequired, signupAvailable, onSubmit, onRetry, onSignup, onForgot }: { error: string; busy: boolean; mfaRequired: boolean; signupAvailable: boolean; onSubmit: (event: React.FormEvent<HTMLFormElement>) => void; onRetry: () => void; onSignup: () => void; onForgot: () => void }) {
  return <AuthShell mode="login"><div className="login-label">LOCAL SECURITY WORKSPACE</div><h1>Welcome back</h1><p>Sign in to access your local assessment data.</p><form onSubmit={onSubmit}><label htmlFor="login-email">Email</label><input id="login-email" name="email" type="email" autoComplete="email" required maxLength={254}/><label htmlFor="login-password">Password</label><input id="login-password" name="password" type="password" autoComplete="current-password" required maxLength={1024}/>{mfaRequired && <><label htmlFor="login-totp">Authenticator / recovery code</label><input id="login-totp" name="totp_code" autoComplete="one-time-code" maxLength={64} autoFocus/></>}{error && <div className="login-error" role="alert" aria-live="assertive">{error}<button type="button" onClick={onRetry}>Retry session check</button></div>}<button className="primary-button" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}<span aria-hidden="true">→</span></button></form><button type="button" className="signup-link" onClick={onForgot}>Forgot password?</button>{signupAvailable ? <button type="button" className="signup-link" onClick={onSignup}>Create account</button> : <p role="status" aria-live="polite">Accounts are invitation-only. Ask the owner or a partner for an invitation link.</p>}<AuthFooter/></AuthShell>;
}

function SignupDisabled({ onBack }: { onBack: () => void }) {
  return <AuthShell><div className="login-label">INVITATION ONLY</div><h1>Accounts require an invitation</h1><p>Ask the platform owner or a partner to send you an invitation link.</p><button className="primary-button" onClick={onBack}>Back to sign in</button><AuthFooter/></AuthShell>;
}

function AcceptInvitation({ token, busy, error, onSubmit }: { token: string; busy: boolean; error: string; onSubmit: (token: string, email: string, password: string) => void }) {
  return <AuthShell><div className="login-label">INVITED ACCOUNT</div><h1>Accept invitation</h1><p>Use the invited email address and choose a strong password. Set up an authenticator after signing in.</p><form onSubmit={(event) => { event.preventDefault(); const form = new FormData(event.currentTarget); onSubmit(token, String(form.get('email')), String(form.get('password'))); }}><label htmlFor="invite-email">Invited email</label><input id="invite-email" name="email" type="email" autoComplete="email" required maxLength={254}/><label htmlFor="invite-password">Password</label><input id="invite-password" name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={128}/>{error && <div className="login-error" role="alert">{error}</div>}<button className="primary-button" disabled={busy || !token}>{busy ? 'Accepting…' : 'Accept invitation'}<span aria-hidden="true">→</span></button>{!token && <p role="alert">This invitation link is missing its one-time token.</p>}</form><AuthFooter/></AuthShell>;
}

function Signup({ busy, error, onBack, onSubmit }: { busy: boolean; error: string; onBack: () => void; onSubmit: (email: string, password: string) => void }) {
  const [mismatch, setMismatch] = useState(false);
  function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); const data = new FormData(event.currentTarget);
    const password = String(data.get('password')); const confirmation = String(data.get('confirm-password'));
    setMismatch(password !== confirmation);
    if (password === confirmation && password.length >= 12) onSubmit(String(data.get('email')), password);
  }
  return <AuthShell mode="register"><div className="login-label">LOCAL SECURITY WORKSPACE</div><h1>Create operator account</h1><p>The first local operator account unlocks this workspace.</p><form onSubmit={submit}><label htmlFor="signup-email">Email</label><input id="signup-email" name="email" type="email" autoComplete="email" required maxLength={254}/><label htmlFor="signup-password">Password</label><input id="signup-password" name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={1024} aria-describedby="password-requirement"/><small id="password-requirement">Use at least 12 characters.</small><label htmlFor="confirm-password">Confirm password</label><input id="confirm-password" name="confirm-password" type="password" autoComplete="new-password" required maxLength={1024} aria-invalid={mismatch} aria-describedby={mismatch ? 'confirm-error' : undefined}/>{mismatch && <small id="confirm-error" role="alert" aria-live="assertive">Passwords do not match.</small>}{error && <div className="login-error" role="alert" aria-live="assertive">{error}</div>}<button className="primary-button" disabled={busy}>{busy ? 'Creating account…' : 'Create account'}<span aria-hidden="true">→</span></button></form><button type="button" className="signup-link" onClick={onBack}>Back to sign in</button><AuthFooter/></AuthShell>;
}

function routeFromPath(): AuthPage {
  return window.location.pathname === '/accept-invitation' ? 'accept' : window.location.pathname === '/signup' ? 'signup' : window.location.pathname === '/forgot-password' ? 'forgot' : window.location.pathname === '/reset-password' ? 'reset' : 'login';
}
function navigateAuth(page: AuthPage, setPage: (page: AuthPage) => void) {
  const path = page === 'login' || page === 'forgot-confirmed' ? '/' : page === 'forgot' ? '/forgot-password' : page === 'reset' ? '/reset-password' : '/signup';
  window.history.pushState({}, '', path); setPage(page);
}
function AuthShell({ children, mode = 'login' }: { children: React.ReactNode; mode?: 'login' | 'register' }) {
  const phone = usePhoneViewport();
  return <div className={`login-page glass-auth-scene is-${mode}`} data-auth-mode={mode}><TerminalBackdrop mode={phone ? 'off' : 'full'}/><div className="auth-neon-slab" aria-hidden="true"><span>{mode === 'login' ? 'WELCOME BACK' : 'WELCOME'}</span></div><div className="login-orb orb-one"/><div className="login-orb orb-two"/><LiquidGlass tilt={false}><section className="login-card glass-auth-card"><div className="login-brand"><img src="/chinescan-emblem.svg" alt="ChiNeScan" className="brand-emblem brand-emblem-lg" /><span>ChiNeScan</span></div>{children}</section></LiquidGlass><footer className="login-footer">ChiNeScan <span>•</span> Local analyst console</footer></div>;
}
function LoginTransition({ motionMode = 'full' }: { motionMode?: 'full' | 'reduced' | 'off' }) {
  return <div className="login-transition" aria-label="Opening ChiNeScan workstation"><TerminalBackdrop mode={motionMode}/><div className="transition-emblem"><img src="/chinescan-emblem.svg" alt=""/><strong>ChiNeScan</strong><span>LOCAL SECURITY WORKSTATION</span></div></div>;
}
function AuthFooter() { return <div className="login-foot"><span>◉</span> Hosted workspace · encrypted session</div>; }
function ForgotPassword({ busy, error, onBack, onSubmit }: { busy: boolean; error: string; onBack: () => void; onSubmit: (email: string) => void }) {
  return <AuthShell><div className="login-label">LOCAL ACCOUNT RECOVERY</div><h1>Forgot password?</h1><p>Enter your operator email to see local recovery instructions.</p><form onSubmit={(event) => { event.preventDefault(); onSubmit(String(new FormData(event.currentTarget).get('email'))); }}><label htmlFor="forgot-email">Email</label><input id="forgot-email" name="email" type="email" autoComplete="email" required maxLength={254}/>{error && <div className="login-error" role="alert">{error}</div>}<button className="primary-button" disabled={busy}>{busy ? 'Checking…' : 'Continue'}<span aria-hidden="true">→</span></button></form><button className="signup-link" onClick={onBack}>Back to sign in</button><AuthFooter/></AuthShell>;
}
function RecoveryInstructions({ onBack, onReset }: { onBack: () => void; onReset: () => void }) {
  return <AuthShell><div className="login-label">LOCAL ACCOUNT RECOVERY</div><h1>Continue recovery locally</h1><p>If the account exists, run <code>uv run chinescan web reset-password --email your@email</code> in the ChiNeScan terminal. Enter the one-time token printed there on the reset page within 15 minutes.</p><button className="primary-button" onClick={onReset}>Enter reset token <span aria-hidden="true">→</span></button><button className="signup-link" onClick={onBack}>Back to sign in</button><AuthFooter/></AuthShell>;
}
function ResetPassword({ busy, error, onBack, onSuccess }: { busy: boolean; error: string; onBack: () => void; onSuccess: () => void }) {
  const [fieldError, setFieldError] = useState(''); const [complete, setComplete] = useState(false);
  return <AuthShell><div className="login-label">LOCAL ACCOUNT RECOVERY</div><h1>Reset password</h1>{complete ? <><p>Password reset. You can now sign in with the new password.</p><button className="primary-button" onClick={onSuccess}>Back to sign in</button></> : <><p>Use the one-time token from the local ChiNeScan terminal.</p><form onSubmit={async (event) => { event.preventDefault(); const form = new FormData(event.currentTarget); const email = String(form.get('email')); const token = String(form.get('token')); const password = String(form.get('password')); if (password !== String(form.get('confirm-password'))) { setFieldError('Passwords do not match.'); return; } if (password.length < 12) { setFieldError('Use at least 12 characters.'); return; } setFieldError(''); try { await api.resetPassword(email, token, password); setComplete(true); } catch { setFieldError('Reset could not be completed. Request a new local token.'); } }}><label htmlFor="reset-email">Email</label><input id="reset-email" name="email" type="email" autoComplete="email" required maxLength={254}/><label htmlFor="reset-token">Reset token</label><input id="reset-token" name="token" autoComplete="off" required minLength={32} maxLength={256}/><label htmlFor="reset-password">New password</label><input id="reset-password" name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={1024} aria-describedby="reset-requirement"/><small id="reset-requirement">Use at least 12 characters.</small><label htmlFor="reset-confirm">Confirm password</label><input id="reset-confirm" name="confirm-password" type="password" autoComplete="new-password" required maxLength={1024} aria-invalid={fieldError === 'Passwords do not match.'} aria-describedby={fieldError === 'Passwords do not match.' ? 'reset-confirm-error' : undefined}/>{fieldError === 'Passwords do not match.' && <small id="reset-confirm-error" role="alert">{fieldError}</small>}{fieldError && fieldError !== 'Passwords do not match.' && <div className="login-error" role="alert">{fieldError}</div>}{error && <div className="login-error" role="alert">{error}</div>}<button className="primary-button" disabled={busy}>{busy ? 'Resetting…' : 'Reset password'}<span aria-hidden="true">→</span></button></form><button className="signup-link" onClick={onBack}>Back to sign in</button><AuthFooter/></>}</AuthShell>;
}

function isPhoneViewport(): boolean {
  const width = window.innerWidth;
  const coarsePointer = typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse)').matches;
  return width < 768 || (coarsePointer && width < 900 && window.innerHeight < 900);
}

function usePhoneViewport(): boolean {
  const [phone, setPhone] = useState(isPhoneViewport);
  useEffect(() => {
    const update = () => setPhone(isPhoneViewport());
    window.addEventListener('resize', update);
    const pointer = typeof window.matchMedia === 'function' ? window.matchMedia('(pointer: coarse)') : null;
    pointer?.addEventListener('change', update);
    return () => { window.removeEventListener('resize', update); pointer?.removeEventListener('change', update); };
  }, []);
  return phone;
}

function MobileOverviewLite({
  email, overview, scans, scores, modules, findings, menuOpen, gateOpen, busy, onHome, onToggleMenu, onCloseMenu, onAccount, onLogout, onBlockedAction, onCloseGate,
}: {
  email: string; overview: Overview | null; scans: Scan[]; scores: ModuleScore[]; modules: ModuleCapability[]; findings: Finding[];
  menuOpen: boolean; gateOpen: boolean; busy: boolean; onToggleMenu: () => void; onCloseMenu: () => void; onAccount: () => void;
  onHome: () => void; onLogout: () => void; onBlockedAction: () => void; onCloseGate: () => void;
}) {
  const allModules = modules.filter((item) => item.name !== 'Security Dashboard');
  const scoreFor = (name: string) => scores.find((score) => score.module === name);
  const recentFindings = findings.slice(0, 4);
  const critical = overview?.findings_by_severity.critical ?? 0;
  return <div className="mobile-overview-lite">
    <header className="mobile-lite-header">
      <button className="mobile-menu-trigger" type="button" aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'} aria-expanded={menuOpen} onClick={onToggleMenu}>☰</button>
      <button className="mobile-lite-brand" type="button" onClick={onHome}><img src="/chinescan-emblem.svg" alt=""/><strong>ChiNeScan</strong></button>
      <button type="button" className="mobile-user-avatar" aria-label="Account security" onClick={onAccount}>{email.slice(0, 1).toUpperCase()}</button>
    </header>
    {menuOpen && <>
      <button className="mobile-nav-scrim" aria-label="Close navigation menu" onClick={onCloseMenu}/>
      <nav className="mobile-nav-drawer liquid-glass" aria-label="Workspace navigation">
        <div className="mobile-nav-heading"><strong>Workspace</strong><button type="button" aria-label="Close navigation menu" onClick={onCloseMenu}>×</button></div>
        {NAV_GROUPS.map((group) => <section key={group.label} aria-label={group.label}><h2>{group.label}</h2>{group.items.map(({ section: target, glyph, label }) => <button key={target} type="button" onClick={target === 'account' ? onAccount : target === 'overview' ? onCloseMenu : () => { onCloseMenu(); onBlockedAction(); }}><span aria-hidden="true">{glyph}</span>{label}</button>)}</section>)}
        <div className="mobile-nav-footer"><button type="button" onClick={onAccount}>Account security</button><button type="button" onClick={onLogout} disabled={busy}>Sign out</button></div>
      </nav>
    </>}
    <main className="mobile-lite-content">
      <div className="mobile-lite-kicker">OPERATOR OVERVIEW</div><h1>Your workspace</h1>
      <p className="mobile-lite-intro">A read-only snapshot of stored assessment activity.</p>
      <button type="button" className="mobile-new-assessment" onClick={onBlockedAction}>＋ New Assessment</button>
      <section className="mobile-stats-grid" aria-label="Workspace statistics">
        {[
          ['Stored scans', overview?.scan_count ?? '—'], ['Findings', overview?.finding_count ?? '—'], ['Critical', critical],
          ['Active modules', allModules.filter((module) => module.status === 'available' || module.status === 'partial').length || '—'],
        ].map(([label, value]) => <div className="mobile-glass-card mobile-stat-card" key={label}><span>{label}</span><strong>{value}</strong></div>)}
      </section>
      <section className="mobile-lite-section"><div className="mobile-lite-section-heading"><div><span>CAPABILITIES</span><h2>Modules</h2></div><small>{allModules.length || '—'} modules</small></div>
        <div className="mobile-module-list">{allModules.map((module) => {
          const score = scoreFor(module.name);
          const hasAssessedScore = score && score.checks_completed > 0 && score.score !== null;
          return <button type="button" className="mobile-glass-card mobile-module-card" key={module.name} onClick={onBlockedAction}>
            <span className="mobile-module-orb" aria-hidden="true"/><span className="mobile-module-copy"><strong>{module.name}</strong><small>{module.status === 'planned' ? 'Planned' : hasAssessedScore ? `${score.score}/100 · ${score.checks_completed}/${score.checks_total} checks assessed` : 'Not assessed'}</small></span><span aria-hidden="true">›</span>
          </button>;
        })}</div>
      </section>
      <section className="mobile-lite-section"><div className="mobile-lite-section-heading"><div><span>ACTIVITY</span><h2>Recent scans</h2></div><small>{overview?.scan_count ?? 0} stored</small></div>
        {scans.slice(0, 5).map((scan) => <button className="mobile-glass-card mobile-record-row" type="button" key={scan.scan_id} onClick={onBlockedAction}><span><strong>{scan.scanner}</strong><small>{scan.status} · {scan.finding_count} findings</small></span><small>{scan.started_at ? new Date(scan.started_at).toLocaleDateString() : 'In progress'}</small></button>)}
        {scans.length === 0 && <p className="mobile-empty-note">No recent scan records.</p>}
      </section>
      <section className="mobile-lite-section"><div className="mobile-lite-section-heading"><div><span>TRIAGE</span><h2>Fix first</h2></div><small>Highest priority</small></div>
        {recentFindings.map((finding) => <button className={`mobile-glass-card mobile-finding-row severity-${finding.severity}`} type="button" key={finding.finding_id} onClick={onBlockedAction}><span className="mobile-severity-dot"/><span><strong>{finding.title}</strong><small>{finding.severity} · {finding.scanner}</small></span><span aria-hidden="true">›</span></button>)}
        {recentFindings.length === 0 && (overview?.top_fix_first ?? []).slice(0, 4).map((finding, index) => <button className={`mobile-glass-card mobile-finding-row severity-${finding.severity}`} type="button" key={`${finding.location}-${index}`} onClick={onBlockedAction}><span className="mobile-severity-dot"/><span><strong>{finding.title}</strong><small>{finding.severity} · {finding.location}</small></span><span aria-hidden="true">›</span></button>)}
        {recentFindings.length === 0 && !overview?.top_fix_first.length && <p className="mobile-empty-note">No fix-first items are available.</p>}
      </section>
      <button className="mobile-account-link" type="button" onClick={onAccount}>Account security</button>
    </main>
    {gateOpen && <MobileDesktopNotice onClose={onCloseGate}/>}
  </div>;
}

function MobileAccountShell({ email, platformRole, busy, menuOpen, setMenuOpen, onBack, onLogout, onNavigate, children }: { email: string; platformRole: 'superuser' | 'partner' | 'user' | null; busy: boolean; menuOpen: boolean; setMenuOpen: (open: boolean) => void; onBack: () => void; onLogout: () => void; onNavigate: () => void; children: React.ReactNode }) {
  return <div className="mobile-overview-lite mobile-account-shell"><header className="mobile-lite-header"><button type="button" className="mobile-menu-trigger" aria-label="Open navigation menu" aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>☰</button><button className="mobile-lite-brand" type="button" onClick={onBack}><img src="/chinescan-emblem.svg" alt=""/><strong>ChiNeScan</strong></button><button type="button" className="mobile-user-avatar" aria-label="Account security for current user">{email.slice(0, 1).toUpperCase()}</button></header>{menuOpen && <nav className="mobile-nav-drawer liquid-glass" aria-label="Workspace navigation">{NAV_GROUPS.flatMap((group) => group.items).filter((item) => ((item.section !== 'status' && item.section !== 'users') || platformRole === 'superuser') && (item.section !== 'invite' || platformRole === 'partner')).map(({ section: target, glyph, label }) => <button type="button" key={target} onClick={target === 'account' ? () => setMenuOpen(false) : target === 'overview' ? onBack : onNavigate}><span aria-hidden="true">{glyph}</span>{label}</button>)}<p>Signed in as {platformRole ?? 'user'}</p><button type="button" onClick={onLogout} disabled={busy}>Sign out</button></nav>}<main className="mobile-lite-content mobile-account-content">{children}<button type="button" className="mobile-account-link" onClick={onBack}>Back to overview</button></main></div>;
}

function MobileDesktopNotice({ onClose }: { onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKeyDown);
    document.querySelector<HTMLButtonElement>('.mobile-notice-close')?.focus();
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);
  async function copyLink() {
    try { await navigator.clipboard.writeText(window.location.href); setCopied(true); }
    catch { const input = document.createElement('textarea'); input.value = window.location.href; input.setAttribute('readonly', ''); input.style.position = 'fixed'; input.style.opacity = '0'; document.body.append(input); input.select(); setCopied(document.execCommand('copy')); input.remove(); }
  }
  return <div className="mobile-notice-backdrop" role="presentation" onClick={onClose}><section className="mobile-notice liquid-glass" role="dialog" aria-modal="true" aria-labelledby="mobile-notice-title" onClick={(event) => event.stopPropagation()}><div className="mobile-notice-glow" aria-hidden="true"/><span className="mobile-notice-mark" aria-hidden="true">⌘</span><h2 id="mobile-notice-title">Desktop workspace</h2><p>ChiNeScan is designed for desktop. Open this workspace on a desktop or laptop for the full experience.</p><button type="button" className="primary-button" onClick={() => void copyLink()}>{copied ? 'Link copied' : 'Copy link'}</button><button type="button" className="mobile-notice-close" onClick={onClose}>Got it</button></section></div>;
}

function CenteredState({ title, detail }: { title: string; detail: string }) { return <div className="center-state"><div className="spinner"/><h1>{title}</h1><p>{detail}</p></div>; }

function ScanTable({ data, page, onPage, onOpen }: { data: Page<Scan> | null; page: number; onPage: (page: number) => void; onOpen: (id: string) => void }) {
  if (!data) return <div className="skeleton-card"/>;
  return <section className="panel table-panel"><div className="panel-heading"><div><h2>Assessment records</h2><p>{data.total} stored scans. Matches are leads rather than proof; no matches do not prove safety.</p></div><span className="data-chip">Local database</span></div>{data.items.length ? <><div className="table-scroll"><table><thead><tr><th>SCAN ID</th><th>ASSESSMENT</th><th>STARTED</th><th>FINISHED</th><th>FINDINGS</th><th>VERDICT</th><th>GAPS</th><th>STATUS</th></tr></thead><tbody>{data.items.map((scan) => <tr data-glass role="button" aria-label={`Open scan ${scan.scan_id}`} key={scan.scan_id} onClick={() => onOpen(scan.scan_id)} tabIndex={0} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onOpen(scan.scan_id); } }}><td className="mono">{scan.scan_id}</td><td>{scan.project_types.join(', ') || scan.scanner}</td><td>{dateOf(scan.started_at)}</td><td>{dateOf(scan.finished_at)}</td><td>{scan.finding_count}</td><td>{scan.verdict ?? '—'}</td><td>{scan.coverage_gap_count ?? 0}</td><td><Status status={scan.status}/></td></tr>)}</tbody></table></div><Pagination total={data.total} page={page} onPage={onPage}/></> : <Empty title="No scan records" text="Run an assessment from the local CLI to see it here."/>}</section>;
}

const TRIAGE_BUCKET_LABELS: Record<TriageBucket, string> = {
  worth_fixing: 'Worth fixing',
  verify_before_changing: 'Verify before changing',
  probably_low_risk: 'Probably low risk',
};

function FindingTable({ data, page, onPage, onOpen }: { data: Page<Finding> | null; page: number; onPage: (page: number) => void; onOpen: (id: string) => void }) {
  const [bucketFilter, setBucketFilter] = useState<'all' | TriageBucket>('all');
  const [showRaw, setShowRaw] = useState(false);
  if (!data) return <div className="skeleton-card"/>;
  const visibleItems = showRaw || bucketFilter === 'all'
    ? data.items
    : data.items.filter((item) => item.triage?.bucket === bucketFilter);

  const grouped: Array<{ key: string; label: string; items: Finding[] }> = [];
  if (!showRaw) {
    const byKey = new Map<string, { key: string; label: string; items: Finding[] }>();
    for (const item of visibleItems) {
      const edgeFn = item.triage?.edge_function;
      const file = item.triage?.file ?? item.entry_point?.file ?? item.location ?? 'unknown';
      const key = edgeFn ? `edge:${edgeFn}` : `file:${file}`;
      const label = edgeFn ? `Supabase function: ${edgeFn} (${file})` : file;
      const existing = byKey.get(key);
      if (existing) {
        existing.items.push(item);
      } else {
        const entry = { key, label, items: [item] };
        byKey.set(key, entry);
        grouped.push(entry);
      }
    }
  } else {
    for (const item of visibleItems) {
      grouped.push({ key: item.finding_id, label: '', items: [item] });
    }
  }

  const emptyTitle = data.total === 0 ? 'No matching finding records' : 'No finding records on this page';
  const emptyText = data.total > 0
    ? 'The current page has no rows; use the page controls to review matching results.'
    : data.total_stored === 0
      ? 'No finding records are persisted.'
      : data.total_stored !== undefined
        ? `${data.total_stored} records are stored, but none match the active filters. Change the filters to review them.`
        : 'No rows match the active filters. The total stored count is unavailable for this response.';
  return <section className="panel table-panel"><div className="panel-heading"><div><h2>Finding records</h2><p>{data.total_stored ?? 'Unknown'} total stored · {data.total} matching active filters · {visibleItems.length} shown</p></div><div className="project-actions"><label>Triage bucket <select aria-label="Triage bucket filter" value={bucketFilter} disabled={showRaw} onChange={(event) => setBucketFilter(event.target.value as 'all' | TriageBucket)}><option value="all">All buckets</option><option value="worth_fixing">Worth fixing</option><option value="verify_before_changing">Verify before changing</option><option value="probably_low_risk">Probably low risk</option></select></label><label className="security-assertion"><input type="checkbox" checked={showRaw} onChange={(event) => setShowRaw(event.target.checked)} /> Show raw findings</label></div></div>{visibleItems.length ? <><div className="table-scroll"><table><thead><tr><th>FINDING</th><th>SEVERITY</th><th>TRIAGE</th><th>CATEGORY</th><th>SCANNER</th><th>RULE</th></tr></thead><tbody>{grouped.flatMap((group) => {
    const rows: React.ReactNode[] = [];
    if (!showRaw && group.items.length > 1) {
      rows.push(<tr key={`group-${group.key}`} className="group-header-row"><td colSpan={6}><strong className="mono">{group.label}</strong> · {group.items.length} findings</td></tr>);
    }
    for (const item of group.items) {
      const bucket = item.triage?.bucket;
      rows.push(<tr data-glass role="button" aria-label={`Open finding ${item.title}`} key={item.finding_id} onClick={() => onOpen(item.finding_id)} tabIndex={0} onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onOpen(item.finding_id); } }}><td><span className="finding-dot"/><strong>{item.title}</strong><small className="sub-id">{item.finding_id.slice(0, 12)}</small></td><td><SeverityPill severity={item.severity}/></td><td>{bucket ? <span className={`severity-pill ${bucket === 'worth_fixing' ? 'high' : bucket === 'verify_before_changing' ? 'medium' : 'info'}`}>{TRIAGE_BUCKET_LABELS[bucket]}</span> : '—'}</td><td>{item.category}</td><td>{item.scanner}</td><td className="mono">{item.rule_id}</td></tr>);
    }
    return rows;
  })}</tbody></table></div><Pagination total={data.total} page={page} onPage={onPage}/></> : <Empty title={emptyTitle} text={emptyText}/>}</section>;
}

function DetailPanel({ detail, kind, onClose, onCreateCase, onOpenFinding, onRefreshScan, onUnauthorized }: { detail: Scan | Finding | null; kind: 'scan' | 'finding'; onClose: () => void; onCreateCase: (id: string) => void; onOpenFinding: (id: string) => void; onRefreshScan: (id: string) => Promise<void>; onUnauthorized: () => void }) {
  return <div className="detail-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}><aside className="detail-panel" aria-label={`${kind} details`}><div className="detail-header"><div><div className="eyebrow">RECORD DETAILS</div><h2>{kind === 'scan' ? 'Scan details' : 'Finding details'}</h2></div><button className="close-button" onClick={onClose} aria-label="Close details">×</button></div>{!detail ? <div className="detail-loading"><div className="spinner"/>Loading record…</div> : kind === 'scan' ? <ScanDetail scan={detail as Scan} onCreateCase={() => onCreateCase((detail as Scan).scan_id)} onOpenFinding={onOpenFinding} onRefreshScan={onRefreshScan} onUnauthorized={onUnauthorized}/> : <FindingDetail finding={detail as Finding}/>}</aside></div>;
}

function ScanDetail({ scan, onCreateCase, onOpenFinding, onRefreshScan, onUnauthorized }: {
  scan: Scan;
  onCreateCase: () => void;
  onOpenFinding: (id: string) => void;
  onRefreshScan: (id: string) => Promise<void>;
  onUnauthorized: () => void;
}) {
  const risk = scan.code_assessment?.vibe_coding_risk;
  const [exportError, setExportError] = useState('');
  const [exporting, setExporting] = useState('');
  const [previewInfo, setPreviewInfo] = useState('');
  const [copiedCmd, setCopiedCmd] = useState('');
  const [showRawFindings, setShowRawFindings] = useState(false);
  async function copyCommand(command: string) {
    try {
      await navigator.clipboard?.writeText(command);
      setCopiedCmd(command);
    } catch {
      setCopiedCmd('');
    }
  }
  async function downloadReport(format: 'json' | 'full-json' | 'markdown') {
    setExportError('');
    setExporting(format);
    try {
      const path = `/api/scans/${encodeURIComponent(scan.scan_id)}/report/${format}`;
      const response = await apiRequest(path);
      if (response.status === 401) { onUnauthorized(); return; }
      if (!response.ok) {
        let detail = `Export failed with HTTP ${response.status}.`;
        try {
          const payload = await response.json() as { detail?: string };
          if (payload.detail) detail = payload.detail;
        } catch { /* Keep the HTTP status if the error was not JSON. */ }
        throw new Error(`${detail} No file was downloaded.`);
      }
      const blob = await response.blob();
      if (format === 'json') {
        try {
          const payload = JSON.parse(await blob.text()) as { findings?: unknown[]; summary?: { total_findings?: number; total_stored_findings?: number; available_finding_records?: number; processing_failure_count?: number; grouped_findings?: number; grouped_issue_total?: number; returned_grouped_findings?: number }; report_omissions?: { omitted_preview_groups?: number; omitted_preview_occurrences?: number; reason?: string }; report_truncated?: boolean };
          const summary = payload.summary;
          const omissions = payload.report_omissions;
          const omittedGroups = omissions?.omitted_preview_groups ?? 'Unknown';
          const omittedOccurrences = omissions?.omitted_preview_occurrences ?? 'Unknown';
          const failures = summary?.processing_failure_count ?? 'Unknown';
          setPreviewInfo(summary
            ? `${summary.total_stored_findings ?? 'Unknown'} scan-linked finding IDs; ${summary.available_finding_records ?? 'Unknown'} available records; ${summary.grouped_issue_total ?? summary.grouped_findings ?? 'Unknown'} grouped issues; ${summary.returned_grouped_findings ?? 'Unknown'} groups returned. ${omittedGroups} ${omittedGroups === 1 ? 'group' : 'groups'} and ${omittedOccurrences} ${omittedOccurrences === 1 ? 'occurrence' : 'occurrences'} omitted (${omissions?.reason ?? 'reason unavailable'}). ${failures} processing ${failures === 1 ? 'failure' : 'failures'} were recorded. Use Download complete JSON when within its limits, or Download all findings (JSONL) for a bounded complete stream.`
            : Array.isArray(payload.findings)
              ? `${payload.findings.length} individual findings were returned. Grouped issue counts are not applicable to this report format; the response does not declare separate failure or omission metadata.`
              : 'This legacy preview has no findings or omission metadata. Treat unavailable totals as unknown; use JSONL for complete retrieval.');
        } catch { setPreviewInfo('Preview downloaded, but its count metadata could not be read. Treat it as incomplete.'); }
      }
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = `scan-${scan.scan_id}.${format === 'full-json' ? 'json' : format}`;
      anchor.click();
      URL.revokeObjectURL(objectUrl);
    } catch (reason) {
      setExportError(messageOf(reason));
    } finally { setExporting(''); }
  }
  function downloadJsonl() {
    const url = apiUrl(`/api/scans/${encodeURIComponent(scan.scan_id)}/findings.jsonl`);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `scan-${scan.scan_id}-findings.jsonl`;
    anchor.click();
  }
  async function downloadAssessmentReport() {
    setExportError('');
    setExporting('assessment');
    try {
      const response = await apiRequest(`/api/scans/${encodeURIComponent(scan.scan_id)}/assessment-report.md`);
      if (response.status === 401) { onUnauthorized(); return; }
      if (!response.ok) throw new Error(`Assessment report download failed with HTTP ${response.status}.`);
      const objectUrl = URL.createObjectURL(await response.blob());
      const anchor = document.createElement('a');
      anchor.href = objectUrl;
      anchor.download = `scan-${scan.scan_id}-assessment.md`;
      anchor.click();
      URL.revokeObjectURL(objectUrl);
    } catch (reason) { setExportError(messageOf(reason)); }
    finally { setExporting(''); }
  }
  return <div className="detail-body">
    <div className="detail-id">SCAN ID<span className="mono">{scan.scan_id}</span></div>
    <dl>
      <DetailValue label="Status"><Status status={scan.status}/></DetailValue>
      <DetailValue label="Scanner">{scan.scanner}</DetailValue>
      <DetailValue label="Started">{dateOf(scan.started_at)}</DetailValue>
      <DetailValue label="Finished">{dateOf(scan.finished_at)}</DetailValue>
      <DetailValue label="Project type">{scan.project_types.join(', ') || 'Not recorded'}</DetailValue>
      <DetailValue label="Findings">{scan.finding_count}</DetailValue>
    </dl>
    {scan.verdict && <section className="evidence-section">
      <h3>Verdict</h3><p>{scan.verdict}</p>
      <p className="evidence-note">Matches are leads rather than proof; no matches do not prove safety.</p>
    </section>}
    {scan.code_assessment && <section className="evidence-section">
      <h3>Code assessment</h3>
      <p>{scan.code_assessment.files_scanned} files scanned · {scan.code_assessment.files_excluded} excluded</p>
      {risk && <>
        <p><strong>{risk.name}: {risk.score === null ? 'insufficient evidence' : `${risk.score}/100`}</strong> ({risk.confidence}) · {risk.interpretation}</p>
        <p>{risk.confidence_rationale || 'Legacy score: no contribution rationale was stored.'}</p>
        {risk.algorithm_version && <p>Algorithm: {risk.algorithm_version}</p>}
        <div className="score-ledger">
          {risk.contributions.length ? risk.contributions.map((item) => <article className="score-contribution" key={item.signal_id}>
            <strong>{item.description}</strong>
            <span>{item.raw_count} observed → {item.effective_count} counted × {item.weight}; contribution {item.contribution}</span>
            <small>{item.adjustment}</small>
            {item.evidence.map((evidence, index) => <small key={`${evidence.file}-${index}`}>
              {evidence.file}:{evidence.line_numbers.join(', ')} · {evidence.code_excerpt}
            </small>)}
          </article>) : <p>Detailed score breakdown unavailable for this legacy scan.</p>}
        </div>
        <p>{risk.disclaimer}</p>
        <ul className="explanation-list">{risk.coverage_limitations.map((item, index) => <li key={index}>{item}</li>)}</ul>
      </>}
    </section>}
    {!!scan.code_assessment?.excluded_paths.length && <section className="evidence-section">
      <h3>Excluded path examples</h3>
      <ul>{scan.code_assessment.excluded_paths.slice(0, 20).map((item, index) => <li key={index}>{item}</li>)}</ul>
    </section>}
    <section className="evidence-section">
      <h3>Coverage</h3>
      <p>{scan.coverage_gap_count ?? 0} coverage gap(s) · execution status does not guarantee complete coverage</p>
      <ul>{scan.coverage?.gaps?.map((gap, index) => <li key={`${gap.code}-${index}`}>
        {gap.code}: {gap.reason} ({gap.count})
      </li>) ?? <li>Coverage details are not recorded.</li>}</ul>
      {scan.coverage?.excluded && Object.entries(scan.coverage.excluded).map(([reason, count]) => <p key={reason}>{reason}: {count} excluded</p>)}
      {scan.coverage?.languages_detected && <><h4>Language coverage</h4><ul>{Object.entries(scan.coverage.languages_detected).map(([language, detected]) => <li key={language}>{language}: {detected} detected; {scan.coverage?.files_scanned_by_language?.[language] ?? 0} scanned; {scan.coverage?.language_analyzer_status?.[language] ?? 'analyzer status unavailable'}</li>)}</ul></>}
      {!!scan.coverage?.not_assessed?.length && <><h4>Not assessed</h4><ul>{scan.coverage.not_assessed.map((item) => <li key={item}>{item}</li>)}</ul></>}
    </section>
    {scan.scope_statement && <section className="evidence-section" aria-label="Scope statement">
      <h3>Scope statement</h3>
      <p className="evidence-note">{scan.scope_statement}</p>
    </section>}
    {scan.triage_summary && <section className="evidence-section" aria-label="Triage summary">
      <h3>Triage summary</h3>
      <dl>
        <DetailValue label="Worth fixing">{scan.triage_summary.worth_fixing}</DetailValue>
        <DetailValue label="Verify before changing">{scan.triage_summary.verify_before_changing}</DetailValue>
        <DetailValue label="Probably low risk">{scan.triage_summary.probably_low_risk}</DetailValue>
        <DetailValue label="Not covered">{scan.triage_summary.not_covered}</DetailValue>
      </dl>
    </section>}
    {!!scan.not_covered?.length && <section className="evidence-section" aria-label="Not covered by this scan">
      <h3>Not covered by this scan</h3>
      {!!scan.framework_hints?.length && <p className="evidence-note">Framework hints: {scan.framework_hints.join(', ')}{scan.framework_hints_inferred ? ' (inferred from scan findings)' : ''}</p>}
      <ul>{scan.not_covered.map((item) => <li key={item.id}>
        <strong>{item.title}</strong> ({item.framework}{item.inferred ? ', inferred' : ''})
        <p>{item.note}</p>
        {item.commands.map((cmd) => <div key={cmd}>
          <pre className="evidence-text">{cmd}</pre>
          <button type="button" className="secondary-button" onClick={() => void copyCommand(cmd)}>{copiedCmd === cmd ? 'Copied' : 'Copy command'}</button>
        </div>)}
      </li>)}</ul>
    </section>}
    {scan.assessment_report && <AssessmentReportView scanId={scan.scan_id} report={scan.assessment_report} onUnauthorized={onUnauthorized}/>}
    {!!scan.finding_count && <section className="evidence-section">
      <h3>Raw findings</h3>
      <button className="text-button" type="button" aria-expanded={showRawFindings} onClick={() => setShowRawFindings((value) => !value)}>{showRawFindings ? 'Hide raw findings' : 'Show raw findings'}</button>
      {showRawFindings && <><p>{scan.finding_count} scan-linked finding IDs. Use the paged findings view for individual records or the JSONL download for complete streamed retrieval.</p>{scan.finding_ids?.slice(0, 20).map((id) => <button className="text-button" key={id} onClick={() => onOpenFinding(id)}>{id.slice(0, 12)} →</button>)}</>}
    </section>}
    <section className="evidence-section">
      <h3>Reports</h3>
      <div className="report-actions">
        <button className="text-button" type="button" disabled={!!exporting} onClick={() => void downloadReport('json')}>{exporting === 'json' ? 'Preparing preview…' : 'Download JSON preview'}</button>
        <button className="text-button" type="button" disabled={!!exporting} onClick={() => void downloadReport('full-json')}>{exporting === 'full-json' ? 'Preparing complete JSON…' : 'Download complete JSON'}</button>
        <button className="text-button" type="button" onClick={downloadJsonl}>Download all findings (JSONL)</button>
        <button className="text-button" type="button" disabled={!!exporting} onClick={() => void downloadAssessmentReport()}>{exporting === 'assessment' ? 'Preparing assessment…' : 'Download Assessment report'}</button>
        <button className="text-button" type="button" disabled={!!exporting} onClick={() => void downloadReport('markdown')}>{exporting === 'markdown' ? 'Preparing Markdown…' : 'Download Markdown'}</button>
      </div>
      {exportError && <p className="login-error" role="alert">{exportError}</p>}
      {previewInfo && <p role="status">{previewInfo}</p>}
    </section>
    {scan.code_assessment && <Suspense fallback={null}><ScanityReportImport scanId={scan.scan_id} onUnauthorized={onUnauthorized} onImported={() => void onRefreshScan(scan.scan_id)}/></Suspense>}
    {scan.failures && Object.keys(scan.failures).length ? <section className="evidence-section">
      <h3>Errors / failures</h3><ul>{Object.entries(scan.failures).map(([name, error]) => <li key={name}>{name}: {error}</li>)}</ul>
    </section> : <section className="evidence-section"><h3>Errors / failures</h3><p>No scanner failures were recorded.</p></section>}
    <button className="primary-button" onClick={onCreateCase}>Create case from this scan</button>
    <div className="evidence-note">Target paths and raw scan payloads are hidden in this dashboard view.</div>
  </div>;
}
function FindingDetail({ finding }: { finding: Finding }) { const explanation = finding.explanation; const assessment = finding.assessment; const triage = assessment ? { bucket: assessment.bucket, reasons: [assessment.why_it_matters, ...assessment.fix_steps.map((step) => `Fix: ${step}`), `Effort: ${assessment.effort}`, ...assessment.reasons], verify_first: assessment.verify_steps[0] ?? assessment.verify_first, patch_safety: assessment.patch_safety } : finding.triage; return <div className="detail-body"><div className="detail-id">FINDING ID<span className="mono">{finding.finding_id}</span></div><h3 className="finding-title">{assessment?.headline ?? finding.title}</h3><SeverityPill severity={finding.severity}/>{triage && <section className="evidence-section" aria-label="Triage guidance"><h3>Triage: {TRIAGE_BUCKET_LABELS[triage.bucket]}</h3><ul>{triage.reasons.map((reason, index) => <li key={`reason-${index}`}>{reason}</li>)}</ul><p><strong>Verify first:</strong> {triage.verify_first}</p>{!triage.patch_safety.safe_to_apply_blindly && <div className="alert-error" role="alert"><strong>Do not apply this patch blindly</strong><p>{triage.patch_safety.reason}</p></div>}</section>}<p className="evidence-note">{finding.verdict ?? 'lead'} verdict · {finding.confidence} confidence is a heuristic category, not a probability or proof of exploitability.</p><dl><DetailValue label="Category">{finding.category}</DetailValue><DetailValue label="Confidence">{finding.confidence}</DetailValue><DetailValue label="Scanner">{finding.scanner}</DetailValue><DetailValue label="Rule">{finding.rule_id}</DetailValue><DetailValue label="Contributing rules">{finding.contributing_rule_ids?.join(', ') || finding.rule_id}</DetailValue>{finding.location && <DetailValue label="Location"><span className="mono evidence-text">{finding.location}</span></DetailValue>}{finding.exposure && <DetailValue label="Exposure">{finding.exposure}</DetailValue>}{explanation?.classification_policy_version && <DetailValue label="Classification policy">{explanation.classification_policy_version}</DetailValue>}{finding.cwe_ids?.length ? <DetailValue label="CWE">{finding.cwe_ids.join(', ')}</DetailValue> : null}</dl>{(finding.entry_point || finding.source_location || finding.sink_location) && <section className="evidence-section"><h3>Reachability evidence</h3>{finding.entry_point && <p>Entry point: <span className="mono">{finding.entry_point.file}:{finding.entry_point.line}</span></p>}{finding.source_location && <div>Source: <span className="mono">{finding.source_location.file}:{finding.source_location.line}</span>{finding.source_location.excerpt && <pre className="evidence-text">{finding.source_location.excerpt}</pre>}</div>}{finding.sink_location && <div>Sink: <span className="mono">{finding.sink_location.file}:{finding.sink_location.line}</span>{finding.sink_location.excerpt && <pre className="evidence-text">{finding.sink_location.excerpt}</pre>}</div>}</section>}{finding.description && <section className="evidence-section"><h3>What the scanner saw</h3><p className="evidence-text">{finding.description}</p></section>}{finding.code_excerpt && <section className="evidence-section"><h3>Relevant code (secrets redacted)</h3><pre className="evidence-text">{finding.code_excerpt}</pre></section>}{explanation ? <><ExplanationList title="Why it matched" text={explanation.match_reason}/><ExplanationList title="Established by the source" items={explanation.established}/><ExplanationList title="Inferred, not verified" items={explanation.inferred}/><ExplanationList title="Why this severity" text={explanation.severity_rationale}/><ExplanationList title="Why this confidence" text={explanation.confidence_rationale}/><ExplanationList title="Exposure basis" text={explanation.exposure_rationale}/><ExplanationList title="What would need to be true for harm" items={explanation.attack_prerequisites}/><ExplanationList title="Possible impact if those conditions hold" text={explanation.conditional_impact}/><ExplanationList title="What to check next" items={explanation.verification_steps}/><ExplanationList title="False-positive considerations" items={explanation.false_positive_considerations}/><ExplanationList title="Analysis limitations" items={explanation.limitations}/></> : <section className="evidence-section"><h3>Explanation unavailable</h3><p>This is a legacy finding. The original analysis did not store a versioned rationale, so no historical evidence or severity explanation is inferred.</p></section>}{!assessment && finding.remediation && <section className="evidence-section"><h3>Remediation guidance</h3><p className="evidence-text">{finding.remediation}</p>{explanation?.remediation_rationale && <small>{explanation.remediation_rationale}</small>}</section>}<ExplanationList title="Exploitability conditions" items={finding.exploitability_conditions}/><ExplanationList title="Controls considered" items={finding.controls_considered}/><ExplanationList title="Project impact" text={finding.project_impact}/><ExplanationList title="Why not higher" text={finding.why_not_higher}/><ExplanationList title="What would raise it" text={finding.what_would_raise_it}/>{!assessment && (finding.remediation_before || finding.remediation_after) && <section className="evidence-section"><h3>Patch for observed code</h3>{finding.remediation_before && <><strong>Before</strong><pre className="evidence-text">{finding.remediation_before}</pre></>}{finding.remediation_after && <><strong>After</strong><pre className="evidence-text">{finding.remediation_after}</pre></>}{finding.verification_step && <p>Verify: {finding.verification_step}</p>}</section>}{finding.tags?.length ? <section className="evidence-section"><h3>Tags</h3><div className="tag-list">{finding.tags.map((tag) => <span key={tag}>{tag}</span>)}</div></section> : null}<div className="evidence-note">Source and evidence are rendered as text. Values are redacted before the browser receives them.</div></div>; }
function AssessmentReportView({ scanId, report, onUnauthorized }: { scanId: string; report: NonNullable<Scan['assessment_report']>; onUnauthorized: () => void }) {
  const [expandLowRisk, setExpandLowRisk] = useState(false);
  const [allFindings, setAllFindings] = useState<Array<{ finding: Finding; bucket: string }>>([]);
  const [showEverything, setShowEverything] = useState(false);
  const [everythingLoading, setEverythingLoading] = useState(false);
  const [everythingError, setEverythingError] = useState('');
  const lowRiskCount = report.low_risk_summary?.items ?? report.no_action_needed.reduce((sum, item) => sum + item.count, 0);
  const lowRiskGroups = new Map<string, typeof report.no_action_needed>();
  for (const item of report.no_action_needed) {
    const codes = item.reason_codes?.length ? item.reason_codes : ['LOW_RISK_CONTEXT'];
    for (const code of codes) lowRiskGroups.set(code, [...(lowRiskGroups.get(code) ?? []), item]);
  }
  const renderItems = (title: string, items: AssessmentItem[], limit?: number) => <section className="evidence-section" aria-label={title}>
    <h3>{title}</h3>
    {items.length ? <ol>{(limit ? items.slice(0, limit) : items).map((item, index) => <li key={`${item.rule_id}-${index}`}>
      <strong>{item.headline}</strong>
      {item.also_matched.length > 0 && <p>Also matched: {item.also_matched.join(', ')}</p>}
      {(item.problems?.length ? item.problems : [item]).map((problem, problemIndex) => <section key={`${problem.rule_id}-${problemIndex}`}>
        {item.problems?.length ? <p><strong>{problem.headline}</strong> · {TRIAGE_BUCKET_LABELS[problem.bucket]}</p> : null}
        <p><strong>Where:</strong> {problem.locations.map((loc) => `${loc.file}:${loc.line_numbers.join(',') || '?'}`).join('; ')}</p>
        <p><strong>Why it matters:</strong> {problem.why_it_matters}</p>
        <p><strong>Confidence:</strong> {problem.confidence} — {problem.confidence_explanation ?? 'Confidence describes static evidence strength, not probability.'}</p>
        <p><strong>Fix:</strong> {problem.fix_steps.join(' ')}</p>
        {!problem.patch_safety.safe_to_apply_blindly && <p className="evidence-note">{problem.patch_safety.reason}</p>}
        <p><strong>Verify:</strong> {problem.verify_steps.join(' ')}</p>
        <p><strong>Effort:</strong> {problem.effort}</p>
      </section>)}
    </li>)}</ol> : <p>No items in this section.</p>}
    {limit && items.length > limit && <p>{items.length - limit} additional fix items are available in the full report.</p>}
  </section>;
  async function loadEverything() {
    setEverythingError('');
    setEverythingLoading(true);
    try {
      const response = await apiRequest(`/api/scans/${encodeURIComponent(scanId)}/findings.jsonl`);
      if (response.status === 401) { onUnauthorized(); return; }
      if (!response.ok) throw new Error(`Could not load original findings (HTTP ${response.status}).`);
      const rows = (await response.text()).split('\n').filter(Boolean).map((line) => JSON.parse(line) as { type?: string; finding?: Finding; assessment?: { bucket?: string } });
      if (rows.some((row) => row.type === 'error')) throw new Error('Some original findings were unavailable or unsafe to display.');
      setAllFindings(rows.filter((row) => row.type === 'finding' && row.finding).map((row) => ({ finding: row.finding as Finding, bucket: row.assessment?.bucket ?? 'unclassified' })));
      setShowEverything(true);
    } catch (reason) { setEverythingError(messageOf(reason)); }
    finally { setEverythingLoading(false); }
  }
  return <section aria-label="Assessment report">
    <section className="evidence-section"><h3>Assessment report</h3><p>{report.scope_statement}</p></section>
    {renderItems('Fix these first', report.fix_list, 10)}
    {renderItems('Verify before changing', report.check_before_changing)}
    <details className="evidence-section" open={expandLowRisk}>
      <summary>Low risk and suppressed ({lowRiskCount} items, by reason)</summary>
      <button className="text-button" type="button" onClick={() => setExpandLowRisk((open) => !open)}>{expandLowRisk ? 'Collapse all reasons' : 'Expand all reasons'}</button>
      {[...lowRiskGroups.entries()].map(([reasonCode, items]) => <details key={reasonCode} open={expandLowRisk}>
        <summary>{reasonCode} ({items.reduce((sum, item) => sum + item.count, 0)})</summary>
        <ul>{items.map((item, index) => <li key={`${item.rule_id ?? 'legacy'}-${index}`}><strong>{item.headline ?? item.reason}</strong> — {item.count} finding(s){item.locations?.length ? ` at ${item.locations.map((loc) => `${loc.file}:${loc.line_numbers.join(',') || '?'}`).join('; ')}` : ''}: {item.reason}</li>)}</ul>
      </details>)}
    </details>
    <section className="evidence-section" aria-label="Original findings">
      <h3>Original findings</h3>
      <p>{report.triage_partition?.unfiltered_findings ?? 'Unknown'} findings before grouping and triage.</p>
      <p>{report.suppression_audit?.demoted_findings ?? 0} findings moved out of “Fix these first”. Audit counts are grouped by reason, rule, and path class.</p>
      {report.suppression_audit?.by_reason_rule_path?.length ? <ul>{report.suppression_audit.by_reason_rule_path.map((entry, index) => <li key={`${entry.reason_code}-${entry.rule_id}-${entry.path_pattern}-${index}`}>{entry.reason_code} · {entry.rule_id} · {entry.path_pattern}: {entry.count}</li>)}</ul> : null}
      {showEverything ? <>
        <button className="text-button" type="button" onClick={() => setShowEverything(false)}>Hide everything</button>
        <ol>{allFindings.map(({ finding, bucket }, index) => <li key={`${finding.finding_id}-${index}`}>
          <strong>{finding.title}</strong> · {finding.rule_id} · {finding.severity} · <span>{TRIAGE_BUCKET_LABELS[bucket as TriageBucket] ?? 'Not classified'}</span>
          {finding.location && <p className="mono">{finding.location}</p>}
        </li>)}</ol>
      </> : <button className="text-button" type="button" disabled={everythingLoading} onClick={() => void loadEverything()}>{everythingLoading ? 'Loading original findings…' : 'Show everything'}</button>}
      {everythingError && <p role="alert">{everythingError}</p>}
    </section>
    <section className="evidence-section" aria-label="Not covered"><h3>Not covered</h3><ul>{report.not_covered.map((item) => <li key={item.id}>{item.title}: {item.note}{item.commands.map((command) => <pre className="evidence-text" key={command}>{command}</pre>)}</li>)}</ul></section>
    {report.controls_inventory.map((item) => <section className="evidence-section" key={item.function}><h3>Controls observed for {item.function}</h3><dl>{Object.entries(item.controls).map(([control, state]) => <DetailValue key={control} label={control}>{state}</DetailValue>)}</dl></section>)}
  </section>;
}

function ExplanationList({ title, text, items }: { title: string; text?: string | null; items?: string[] }) { if (!text && !items?.length) return null; return <section className="evidence-section"><h3>{title}</h3>{text && <p className="evidence-text">{text}</p>}{items?.length ? <ul className="explanation-list">{items.map((item, index) => <li key={`${title}-${index}`}>{item}</li>)}</ul> : null}</section>; }
function DetailValue({ label, children }: { label: string; children: React.ReactNode }) { return <div className="detail-value"><dt>{label}</dt><dd>{children}</dd></div>; }
function Status({ status }: { status: string }) { const tone = status === 'complete' ? 'green' : status === 'partial' ? 'amber' : 'neutral'; return <span className={`status ${tone}`}><i/>{status}</span>; }
function SeverityPill({ severity }: { severity: string }) { return <span className={`severity-pill ${severity}`}><i/>{severity}</span>; }
function Pagination({ total, page, onPage }: { total: number; page: number; onPage: (page: number) => void }) { const max = Math.max(0, Math.ceil(total / 20) - 1); return <div className="pagination"><span>Showing {total ? page * 20 + 1 : 0}–{Math.min((page + 1) * 20, total)} of {total}</span><div><button onClick={() => onPage(Math.max(0, page - 1))} disabled={page === 0} aria-label="Previous page">←</button><span>Page {page + 1} of {max + 1}</span><button onClick={() => onPage(Math.min(max, page + 1))} disabled={page >= max} aria-label="Next page">→</button></div></div>; }
function Empty({ title, text }: { title: string; text: string }) { return <div className="empty-state"><div className="empty-mark">⌕</div><h3>{title}</h3><p>{text}</p></div>; }
