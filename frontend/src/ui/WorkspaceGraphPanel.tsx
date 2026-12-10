import { lazy, Suspense, useEffect, useMemo, useState, type CSSProperties } from 'react';
import { apiRequest } from '../api';
import type { CaseSummary, DashboardAlert, Finding, ModuleScore, Overview, Scan } from '../types';
import { buildWorkspaceGraph, type GraphLayoutMode, type GraphNode } from './graph-data';

const WorkspaceGraphCanvas = lazy(() =>
  import('./WorkspaceGraphCanvas').then((m) => ({ default: m.WorkspaceGraphCanvas })),
);

type Props = {
  overview: Overview;
  scans: Scan[];
  findings: Finding[];
  cases: CaseSummary[];
  scores: ModuleScore[];
  alerts: DashboardAlert[];
  motionMode: 'full' | 'reduced' | 'off';
  onOpenScan: (scanId: string) => void;
  onOpenFinding: (findingId: string) => void;
  onOpenCase: (caseId: string) => void;
  onCreateCase: (scanId: string) => void;
  onNavigateModule: (
    section: 'jobs' | 'logs' | 'malware' | 'nmap' | 'website-auditor' | 'ssl-analyzer' | 'chain' | 'scans' | 'findings' | 'cases' | 'projects' | 'account' | 'status' | 'modules',
  ) => void;
};

type OrbCategory = 'scans' | 'findings' | 'cases' | 'reports';
type SelectedRecord =
  | { kind: 'scan'; item: Scan }
  | { kind: 'finding'; item: Finding }
  | { kind: 'case'; item: CaseSummary }
  | { kind: 'report'; item: Scan };
type ReportFormat = 'markdown' | 'html' | 'json' | 'csv' | 'sarif';

function detectWebGL(): boolean {
  try {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('webgl2') ?? canvas.getContext('webgl');
    ctx?.getExtension('WEBGL_lose_context')?.loseContext();
    return ctx !== null;
  } catch {
    return false;
  }
}

export function WorkspaceGraphPanel({
  overview,
  scans,
  findings,
  cases,
  scores,
  alerts,
  motionMode,
  onOpenScan,
  onOpenFinding,
  onOpenCase,
  onCreateCase,
  onNavigateModule,
}: Props) {
  const [layout, setLayout] = useState<GraphLayoutMode>('force');
  const [zoom, setZoom] = useState(1);
  const [severityFilter, setSeverityFilter] = useState<'all' | 'critical'>('all');
  const [moduleFilter, setModuleFilter] = useState('');
  const [maxDays, setMaxDays] = useState<number | null>(null);
  const [query, setQuery] = useState('');
  const [hoveredNode, setHoveredNode] = useState<GraphNode | null>(null);
  const [selectedModuleName, setSelectedModuleName] = useState<string | null>(null);
  const [showCategories, setShowCategories] = useState(false);
  const [selectedCategory, setSelectedCategory] = useState<OrbCategory | null>(null);
  const [selectedRecord, setSelectedRecord] = useState<SelectedRecord | null>(null);
  const [exportingReport, setExportingReport] = useState<ReportFormat | null>(null);
  const [exportError, setExportError] = useState('');
  const [webglReady] = useState(() => detectWebGL());
  const [listView, setListView] = useState(false);

  const graph = useMemo(
    () =>
      buildWorkspaceGraph(overview, scores, alerts, {
        layout,
        moduleFilter,
        severityFilter,
        maxDays,
      }, { scans, findings, cases }),
    [overview, scans, findings, cases, scores, alerts, layout, moduleFilter, severityFilter, maxDays],
  );

  const selectedModule = useMemo(
    () => graph.modules.find((m) => m.name === selectedModuleName) ?? null,
    [graph.modules, selectedModuleName],
  );
  const selectedScore = useMemo(
    () => scores.find((score) => score.module === selectedModule?.name) ?? null,
    [scores, selectedModule],
  );

  useEffect(() => {
    setShowCategories(false);
    if (!selectedModuleName) return;
    if (motionMode !== 'full') { setShowCategories(true); return; }
    const timer = window.setTimeout(() => setShowCategories(true), 720);
    return () => window.clearTimeout(timer);
  }, [selectedModuleName, motionMode]);

  const searchMatches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return { findings: [] as Finding[], topFixes: [] as NonNullable<Overview['top_fix_first']>, scans: [] as Scan[] };
    return {
      findings: findings
        .filter((item) => item.title.toLowerCase().includes(q) || (item.location ?? '').toLowerCase().includes(q))
        .slice(0, 4),
      topFixes: (overview.top_fix_first ?? [])
        .filter((item) => item.title.toLowerCase().includes(q) || item.location.toLowerCase().includes(q))
        .slice(0, 4),
      scans: scans
        .filter((s) => s.scan_id.toLowerCase().includes(q) || s.scanner.toLowerCase().includes(q) || s.project_types.some((type) => type.toLowerCase().includes(q)))
        .slice(0, 5),
    };
  }, [scans, findings, query]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;
      if (selectedRecord) { setSelectedRecord(null); setExportError(''); }
      else if (selectedCategory) setSelectedCategory(null);
      else if (selectedModuleName) setSelectedModuleName(null);
      else if (query) setQuery('');
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedRecord, selectedCategory, selectedModuleName, query]);

  const handleSelectNode = (node: GraphNode) => {
    if (node.kind === 'hub') {
      setSelectedModuleName(null);
      setSelectedCategory(null);
      setSelectedRecord(null);
      return;
    }
    if (node.kind === 'module' && node.moduleName) {
      setSelectedModuleName(node.moduleName);
      setSelectedCategory(null);
      setSelectedRecord(null);
      return;
    }
    if (node.kind === 'scan' && node.scanId) {
      const scan = scans.find((s) => s.scan_id === node.scanId) ?? null;
      if (node.moduleName) setSelectedModuleName(node.moduleName);
      setSelectedCategory('scans');
      setSelectedRecord(scan ? { kind: 'scan', item: scan } : null);
      return;
    }
    if (node.kind === 'finding') {
      const finding = node.findingId ? findings.find((item) => item.finding_id === node.findingId) : null;
      if (node.moduleName) setSelectedModuleName(node.moduleName);
      setSelectedCategory('findings');
      setSelectedRecord(finding ? { kind: 'finding', item: finding } : null);
      if (!finding) onNavigateModule('findings');
    }
  };

  const resetView = () => {
    setSelectedModuleName(null);
    setSelectedCategory(null);
    setSelectedRecord(null);
    setZoom(1);
    setSeverityFilter('all');
    setModuleFilter('');
    setMaxDays(null);
    setQuery('');
  };

  const activeModulesCount = graph.modules.filter((m) => m.scanCount > 0).length;

  async function downloadScanReport(scan: Scan, format: ReportFormat) {
    setExportingReport(format);
    setExportError('');
    try {
      const response = await apiRequest(`/api/scans/${encodeURIComponent(scan.scan_id)}/report/${format}`);
      if (!response.ok) throw new Error(`Export could not be prepared (HTTP ${response.status}).`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `scan-${scan.scan_id}.${format}`;
      document.body.append(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (reason) {
      setExportError(reason instanceof Error ? reason.message : 'Export could not be prepared.');
    } finally {
      setExportingReport(null);
    }
  }

  const submitCommand = (raw: string) => {
    const command = raw.trim().toLowerCase();
    if (/^go to website auditor$/.test(command)) onNavigateModule('website-auditor');
    else if (/^go to (code assessment|code)$/.test(command)) onNavigateModule('jobs');
    else if (/^go to (network scanner|network)$/.test(command)) onNavigateModule('nmap');
    else if (/^go to (log analysis|logs)$/.test(command)) onNavigateModule('logs');
    else if (/^go to malware triage$/.test(command)) onNavigateModule('malware');
    else if (/^go to ssl analyzer$/.test(command)) onNavigateModule('ssl-analyzer');
    else if (/^go to on-chain tracing$/.test(command)) onNavigateModule('chain');
    else if (/^go to cases$/.test(command)) onNavigateModule('cases');
    else if (/^go to projects$/.test(command)) onNavigateModule('projects');
    else if (/^go to account security$/.test(command)) onNavigateModule('account');
    else if (/^go to system status$/.test(command)) onNavigateModule('status');
    else if (/^go to modules$/.test(command)) onNavigateModule('modules');
    else if (/^go to scans$/.test(command)) onNavigateModule('scans');
    else if (/^go to findings$/.test(command)) onNavigateModule('findings');
    else if (/^open critical findings$/.test(command)) onNavigateModule('findings');
    else if (/^scan\s+\S+/i.test(command)) onNavigateModule('website-auditor');
  };

  return (
    <section className={`graph-stage panel ${selectedModule ? 'has-selected-module' : ''}`} aria-label="Interactive workspace graph">
      <div className="graph-vignette" aria-hidden="true" />

      <header className="graph-toolbar">
        <div className="graph-brand-chip">
          <span className="graph-hub-dot" aria-hidden="true" />
          <strong>Workspace Topology</strong>
          {hoveredNode && <span className="graph-hover-pill">{hoveredNode.label}</span>}
        </div>
        <div className="graph-toolbar-actions">
          <button
            type="button"
            className="graph-chip-btn"
            onClick={() => setLayout((prev) => (prev === 'force' ? 'radial' : 'force'))}
          >
            Layout: {layout === 'force' ? 'Force' : 'Radial'}
          </button>
          <button type="button" className="graph-chip-btn" aria-label="Zoom in" onClick={() => setZoom((z) => Math.min(2, +(z + 0.2).toFixed(1)))}>
            +
          </button>
          <button type="button" className="graph-chip-btn" aria-label="Zoom out" onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.2).toFixed(1)))}>
            −
          </button>
          <button
            type="button"
            className={`graph-chip-btn ${severityFilter === 'critical' ? 'is-active' : ''}`}
            onClick={() => setSeverityFilter((s) => (s === 'all' ? 'critical' : 'all'))}
          >
            {severityFilter === 'critical' ? 'Critical only' : 'All severities'}
          </button>
          <button type="button" className="graph-chip-btn" onClick={resetView}>
            Reset
          </button>
          <button type="button" className="graph-chip-btn" aria-pressed={listView} onClick={() => setListView((current) => !current)}>
            {listView ? 'Graph view' : 'List view'}
          </button>
          <button type="button" className="primary-button graph-run-btn" onClick={() => onNavigateModule('jobs')}>
            New Assessment
          </button>
        </div>
      </header>

      <aside className="graph-scrubber" aria-label="Scan date filter">
        <span>TIMELINE</span>
        <button type="button" className={maxDays === null ? 'is-active' : ''} onClick={() => setMaxDays(null)}>
          All
        </button>
        <button type="button" className={maxDays === 30 ? 'is-active' : ''} onClick={() => setMaxDays(30)}>
          30d
        </button>
        <button type="button" className={maxDays === 7 ? 'is-active' : ''} onClick={() => setMaxDays(7)}>
          7d
        </button>
      </aside>

      {!selectedModule && !listView ? (
        <div className="graph-canvas-wrap">
          {webglReady && motionMode !== 'off' ? (
            <Suspense fallback={<div className="skeleton-card" />}>
              <WorkspaceGraphCanvas
                nodes={graph.nodes}
                edges={graph.edges}
                selectedNodeId={null}
                zoomLevel={zoom}
                onZoomChange={setZoom}
                motionMode={motionMode}
                onSelectNode={handleSelectNode}
                onHoverNode={setHoveredNode}
              />
            </Suspense>
          ) : (
            <div className="graph-fallback-notice">
              <span>2D Accessible Graph View</span>
            </div>
          )}

            <div className="graph-node-list" aria-label="Graph module nodes">
              <button type="button" className="graph-hub-label" onClick={() => { setSelectedModuleName(null); setSelectedCategory(null); setSelectedRecord(null); }}>
                <strong>ChiNeScan</strong><small>{overview.scan_count} scans · {overview.finding_count} findings</small>
              </button>
              {graph.modules.map((mod) => {
                const graphNode = graph.nodes.find((node) => node.kind === 'module' && node.moduleName === mod.name);
                return (
              <button
                key={mod.name}
                type="button"
                data-glass
                  className={`graph-node-pill graph-node-label ${mod.criticalCount > 0 ? 'is-critical' : ''}`}
                  style={graphNode ? { left: `calc(50% + ${graphNode.x * 10}%)`, top: `calc(46% + ${graphNode.z * 9}%)` } : undefined}
                onClick={() => {
                  setSelectedModuleName(mod.name);
                  setSelectedCategory(null);
                  setSelectedRecord(null);
                }}
              >
                <span className="graph-node-dot" aria-hidden="true" />
                <span>{mod.name}</span>
                <small>{mod.scanCount} scans</small>
              </button>
                );
              })}
          </div>
        </div>
      ) : selectedModule ? (
        <div className={`graph-orb-stage ${showCategories ? 'has-categories' : ''} ${selectedCategory ? 'has-tree' : ''} ${selectedRecord ? 'has-detail' : ''}`} role="region" aria-label={`${selectedModule.name} orb view`}>
          {webglReady && motionMode !== 'off' && <div className="graph-transition-underlay" aria-hidden="true">
            <Suspense fallback={null}>
              <WorkspaceGraphCanvas
                nodes={graph.nodes}
                edges={graph.edges}
                selectedNodeId={`module:${selectedModule.section}`}
                zoomLevel={zoom}
                onZoomChange={() => {}}
                motionMode={motionMode}
                onSelectNode={() => {}}
                onHoverNode={() => {}}
              />
            </Suspense>
          </div>}
          <div className={`graph-orb-left ${selectedCategory ? 'is-shrunk' : ''}`}>
            <div className="graph-orb-sphere" aria-hidden="true">
              <div className="graph-orb-halo" />
              <div className="graph-orb-ring" />
              <div className="graph-orb-ring-dotted" />
              <i className="graph-orb-spark" />
            </div>
            <div className="graph-orb-title">
              <button type="button" className="text-button" onClick={() => { setSelectedModuleName(null); setSelectedCategory(null); setSelectedRecord(null); }}>
                ← Back to graph
              </button>
              <span className={`orb-status ${selectedScore?.score == null ? 'not-assessed' : 'assessed'}`}>
                {selectedScore?.score == null ? 'Not assessed' : `${selectedScore.score}/100`}
              </span>
              <h3>{selectedModule.name}</h3>
              <p>{selectedModule.scanCount} stored scans · {selectedModule.findingCount} findings</p>
              <div className="graph-score-meter"><strong style={{ '--score': selectedScore?.score ?? 0 } as CSSProperties}>{selectedScore?.score == null ? '—' : `${selectedScore.score}`}</strong><span>{selectedScore ? `${Math.round(selectedScore.coverage_fraction * 100)}% assessed coverage` : 'Score not available from this workspace API'}</span></div>
              <details className="graph-score-explanation"><summary>Score inputs and formula</summary>{selectedScore ? <><p>{selectedScore.why_this_score}</p><code>{selectedScore.formula}</code><small>{selectedScore.checks_completed} checks completed · {selectedScore.checks_not_assessed} not assessed</small></> : <p>This module has not been assessed. No score is available; this is not a failed score.</p>}</details>
            </div>
          </div>

          {showCategories && <div className="graph-orb-cards" role="group" aria-label="Module category cards">
            {([
              { key: 'scans', glyph: '◉', label: 'Scans', value: selectedModule.scanCount, note: 'Stored runs' },
              { key: 'findings', glyph: '✳', label: 'Findings', value: selectedModule.findingCount, note: 'Recorded issues' },
              { key: 'cases', glyph: '◇', label: 'Cases', value: graph.cases.length, note: 'Workspace cases' },
              { key: 'reports', glyph: '▤', label: 'Reports', value: selectedModule.scanCount, note: 'Available per scan' },
            ] as const).map((card, index) => (
              <button
                key={card.key}
                type="button"
                data-glass
                aria-pressed={selectedCategory === card.key}
                className={`graph-category-card ${selectedCategory === card.key ? 'is-selected' : ''} ${index === 1 ? 'is-teal' : ''}`}
                onClick={() => { setSelectedCategory(card.key); setSelectedRecord(null); setExportError(''); }}
              >
                <svg className="graph-connector" viewBox="0 0 48 32" aria-hidden="true"><path d="M0 16 C 17 16, 27 4, 48 16" /></svg>
                <span className="category-glyph" aria-hidden="true">{card.glyph}</span>
                <strong>{card.value}</strong>
                <span className="category-name">{card.label}</span>
                <small>{card.note}</small>
              </button>
            ))}
          </div>}

          {selectedCategory && (() => {
            const rows = selectedCategory === 'findings'
              ? selectedModule.findings.slice(0, 18).map((item) => ({ key: item.finding_id, kind: 'finding' as const, item, title: item.title, meta: `${item.category} · ${item.location ?? item.scanner}`, status: item.severity }))
              : selectedCategory === 'cases'
                ? graph.cases.slice(0, 18).map((item) => ({ key: item.case_id, kind: 'case' as const, item, title: item.title, meta: `${item.linked_record_count} linked records · ${item.note_count} notes`, status: item.status }))
                : selectedModule.scans.slice(0, 18).map((item) => ({ key: item.scan_id, kind: selectedCategory === 'reports' ? 'report' as const : 'scan' as const, item, title: item.project_types[0] ?? item.scanner, meta: `${new Date(item.started_at).toLocaleString()} · ${item.scan_id.slice(0, 10)}`, status: `${item.finding_count} findings · ${item.status}` }));
            const regionName = selectedCategory === 'reports'
              ? 'Module report tree'
              : selectedCategory === 'findings'
                ? 'Module finding tree'
                : `Module ${selectedCategory} tree`;
            const rowY = (index: number) => Math.round(80 + (index / Math.max(1, rows.length - 1)) * 530);
            return <>
              <svg className="graph-tree-connectors" viewBox="0 0 1000 700" preserveAspectRatio="none" aria-hidden="true">
                {rows.map((row, index) => <g key={row.key}><path d={`M 360 350 C 470 350, 485 ${rowY(index)}, 590 ${rowY(index)}`} /><circle cx="590" cy={rowY(index)} r="2" /></g>)}
              </svg>
              <div className="graph-tree" role="region" aria-label={regionName}>
                <div className="graph-tree-header">
                  <div><small>WORKSPACE BRANCH</small><strong>{selectedCategory === 'reports' ? 'Report exports' : `${selectedModule.name} · ${selectedCategory}`}</strong></div>
                  <button type="button" className="text-button" onClick={() => setSelectedCategory(null)} aria-label="Back to categories">Categories ↑</button>
                </div>
                <p className="graph-tree-source">{selectedCategory === 'cases' ? 'Counts include all workspace cases; the summary API does not identify module links.' : selectedCategory === 'reports' ? 'Each row is a stored scan with an existing report endpoint.' : 'Rows below are records returned by the authenticated workspace API.'}</p>
                {rows.length ? <ul className="graph-tree-rows">
                  {rows.map((row, index) => <li key={row.key} style={{ '--row-index': index + 1 } as CSSProperties}>
                    <button type="button" className={`graph-tree-row ${selectedRecord?.kind === row.kind && selectedRecord.item === row.item ? 'is-selected' : ''}`} onClick={() => { setSelectedRecord({ kind: row.kind, item: row.item } as SelectedRecord); setExportError(''); }}>
                      <span className="tree-row-orbit" aria-hidden="true" />
                      <span className="tree-row-copy"><strong>{row.title}</strong><small>{row.meta}</small></span>
                      <span className={`tree-status ${row.status.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`}>{row.status}</span>
                    </button>
                  </li>)}
                </ul> : <p className="graph-empty-note">No {selectedCategory} records are available from the authenticated API.</p>}
                <button type="button" className="tree-workspace-link" onClick={() => onNavigateModule(selectedModule.section)}>Open {selectedModule.name} workspace <span>↗</span></button>
              </div>
            </>;
          })()}

          {selectedRecord && (
            <aside className="graph-detail-flip liquid-detail" role="dialog" aria-modal="false" aria-label={`${selectedRecord.kind} detail panel`}>
              <div className="graph-detail-head">
                <div><small>{selectedRecord.kind === 'report' ? 'ASSESSMENT REPORT' : selectedRecord.kind.toUpperCase()}</small><h2>{selectedRecord.kind === 'finding' ? selectedRecord.item.title : selectedRecord.kind === 'case' ? selectedRecord.item.title : selectedRecord.kind === 'report' ? `Report · ${selectedRecord.item.project_types[0] ?? selectedRecord.item.scanner}` : selectedRecord.item.project_types[0] ?? selectedRecord.item.scanner}</h2></div>
                <button type="button" className="text-button" onClick={() => { setSelectedRecord(null); setExportError(''); }} aria-label="Close detail panel">×</button>
              </div>
              {selectedRecord.kind === 'scan' || selectedRecord.kind === 'report' ? <>
                <div className="detail-status-banner"><span className="status-light" />{selectedRecord.item.status} <span>·</span> {selectedRecord.item.verdict ?? 'No verdict recorded'}</div>
                <div className="graph-gauge"><span>{selectedRecord.kind === 'report' ? 'REPORT COVERAGE' : 'FINDINGS'}</span><strong>{selectedRecord.kind === 'report' ? (selectedRecord.item.coverage ? 'Available' : 'Not assessed') : selectedRecord.item.finding_count}</strong></div>
                <dl className="graph-detail-stats"><div><dt>Started</dt><dd>{new Date(selectedRecord.item.started_at).toLocaleDateString()}</dd></div><div><dt>Findings</dt><dd>{selectedRecord.item.finding_count}</dd></div><div><dt>Coverage gaps</dt><dd>{selectedRecord.item.coverage_gap_count ?? 'Not reported'}</dd></div><div><dt>Scan ID</dt><dd className="mono">{selectedRecord.item.scan_id.slice(0, 10)}</dd></div></dl>
                <p className="detail-coverage-note">Coverage and exclusions reflect the stored scan record. A missing score or coverage field is shown as not assessed.</p>
                {selectedRecord.kind === 'report' && <div className="report-export-list" aria-label="Available report exports"><strong>Export report</strong>{(['markdown', 'html', 'json', 'csv', 'sarif'] as const).map((format) => <button type="button" key={format} disabled={exportingReport !== null} onClick={() => void downloadScanReport(selectedRecord.item, format)}>{exportingReport === format ? 'Preparing…' : format.toUpperCase()}</button>)}</div>}
                {exportError && <p role="alert" className="detail-export-error">{exportError}</p>}
                <div className="detail-panel-actions"><button type="button" className="primary-button" onClick={() => onOpenScan(selectedRecord.item.scan_id)}>Open full result</button><button type="button" className="glass-secondary-action" onClick={() => onCreateCase(selectedRecord.item.scan_id)}>Create case</button></div>
              </> : selectedRecord.kind === 'finding' ? <>
                <div className="detail-status-banner"><span className={`status-light ${selectedRecord.item.severity}`} />{selectedRecord.item.severity} severity <span>·</span> {selectedRecord.item.confidence} confidence</div>
                <div className="graph-gauge"><span>TRIAGE</span><strong>{selectedRecord.item.triage?.bucket?.replaceAll('_', ' ') ?? 'Not assessed'}</strong></div>
                <dl className="graph-detail-stats"><div><dt>Category</dt><dd>{selectedRecord.item.category}</dd></div><div><dt>Scanner</dt><dd>{selectedRecord.item.scanner}</dd></div><div><dt>Rule</dt><dd>{selectedRecord.item.rule_id}</dd></div><div><dt>Location</dt><dd>{selectedRecord.item.location ?? 'Not recorded'}</dd></div></dl>
                <p className="detail-coverage-note">{selectedRecord.item.description ?? 'No finding description was returned by the API.'}</p>
                <div className="detail-panel-actions"><button type="button" className="primary-button" onClick={() => onOpenFinding(selectedRecord.item.finding_id)}>Open full result</button></div>
              </> : <>
                <div className="detail-status-banner"><span className="status-light" />{selectedRecord.item.status} <span>·</span> {selectedRecord.item.severity} severity</div>
                <dl className="graph-detail-stats"><div><dt>Linked records</dt><dd>{selectedRecord.item.linked_record_count}</dd></div><div><dt>Notes</dt><dd>{selectedRecord.item.note_count}</dd></div><div><dt>Created</dt><dd>{new Date(selectedRecord.item.created_at).toLocaleDateString()}</dd></div><div><dt>Updated</dt><dd>{new Date(selectedRecord.item.updated_at).toLocaleDateString()}</dd></div></dl>
                <p className="detail-coverage-note">{selectedRecord.item.description || 'No case description was recorded.'}</p>
                <div className="detail-panel-actions"><button type="button" className="primary-button" onClick={() => onOpenCase(selectedRecord.item.case_id)}>Open full case</button></div>
              </>}
            </aside>
          )}
        </div>
      ) : (
        <section className="scene-list-view" aria-label="Workspace graph data list">
          <h2>Workspace nodes</h2>
          <p>Showing real nodes returned by the authenticated workspace APIs.</p>
          <div className="table-scroll"><table><caption className="scene-sr-only">Workspace graph nodes and their record counts</caption><thead><tr><th scope="col">Node</th><th scope="col">Type</th><th scope="col">Count</th></tr></thead><tbody>{graph.nodes.map((node) => <tr key={node.id}><td><button type="button" className="scene-list-entry" onClick={() => handleSelectNode(node)}><span className={`scene-list-dot ${node.kind} ${node.severity ?? ''}`} aria-hidden="true"/><span>{node.label}</span></button></td><td>{node.kind}</td><td>{node.count ?? '—'}</td></tr>)}</tbody></table></div>
        </section>
      )}

      <div className="graph-legend" aria-label="Graph legend">
        <span><i className="dot-hub" /> Hub</span>
        <span><i className="dot-module" /> Module</span>
        <span><i className="dot-scan" /> Scan</span>
        <span><i className="dot-finding" /> Finding</span>
        <span><i className="dot-critical" /> Critical</span>
      </div>

      <div className="graph-command-bar" data-glass>
        <div className="graph-command-stats">
          <span><strong>{overview.scan_count}</strong> Scans</span>
          <span><strong>{overview.finding_count}</strong> Findings</span>
          <span><strong>{overview.findings_by_severity.critical}</strong> Critical</span>
          <span><strong>{activeModulesCount}</strong> Active Modules</span>
        </div>

        {query.trim() && (
          <div className="graph-popover" role="region" aria-label="Graph search results">
            <div className="graph-popover-head">
              <strong>Matches for “{query.trim()}”</strong>
              <span className="status-badge">
                  {searchMatches.findings.length + searchMatches.topFixes.length + searchMatches.scans.length}
              </span>
            </div>
            {searchMatches.findings.map((item) => <button key={item.finding_id} type="button" className={`graph-popover-row ${item.severity === 'critical' ? 'is-critical' : ''}`} onClick={() => onOpenFinding(item.finding_id)}><span>{item.title}</span><small>{item.severity}</small></button>)}
            {searchMatches.topFixes.map((item, index) => <button key={`${item.location}-${index}`} type="button" className={`graph-popover-row ${item.severity === 'critical' ? 'is-critical' : ''}`} onClick={() => onNavigateModule('findings')}><span>{item.title}</span><small>{item.severity}</small></button>)}
            {searchMatches.scans.map((scan) => (
              <button
                key={scan.scan_id}
                type="button"
                className="graph-popover-row"
                onClick={() => onOpenScan(scan.scan_id)}
              >
                <span className="mono">{scan.scan_id.slice(0, 12)}</span>
                <small>{scan.scanner}</small>
              </button>
            ))}
            {searchMatches.findings.length === 0 && searchMatches.topFixes.length === 0 && searchMatches.scans.length === 0 && (
              <p className="graph-empty-note">No stored scans or findings match this filter.</p>
            )}
          </div>
        )}

        <div className="graph-command-input-row">
          <input
            type="search"
            aria-label="Filter workspace graph"
            placeholder="Filter modules, scan IDs, or findings…"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => { if (event.key === 'Enter') submitCommand(query); }}
          />
        </div>
        <div className="graph-mode-chips">
          {[
            { label: 'All', value: '' },
            { label: 'Code', value: 'Code' },
            { label: 'Logs', value: 'Log' },
            { label: 'Malware', value: 'Malware' },
            { label: 'Network', value: 'Network' },
            { label: 'Web', value: 'Website' },
          ].map((chip) => (
            <button
              key={chip.label}
              type="button"
              className={`graph-chip-btn ${moduleFilter === chip.value ? 'is-active' : ''}`}
              onClick={() => setModuleFilter(chip.value)}
            >
              {chip.label}
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
