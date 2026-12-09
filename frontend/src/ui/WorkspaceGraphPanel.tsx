import { lazy, Suspense, useEffect, useMemo, useState, type CSSProperties } from 'react';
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
  onNavigateModule: (
    section: 'jobs' | 'logs' | 'malware' | 'nmap' | 'website-auditor' | 'ssl-analyzer' | 'chain' | 'scans' | 'findings' | 'cases' | 'projects' | 'account' | 'status' | 'modules',
  ) => void;
};

type OrbCategory = 'scans' | 'findings' | 'cases' | 'critical' | 'score';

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
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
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
      if (selectedScan) setSelectedScan(null);
      else if (selectedCategory) setSelectedCategory(null);
      else if (selectedModuleName) setSelectedModuleName(null);
      else if (query) setQuery('');
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedScan, selectedCategory, selectedModuleName, query]);

  const handleSelectNode = (node: GraphNode) => {
    if (node.kind === 'hub') {
      setSelectedModuleName(null);
      setSelectedCategory(null);
      setSelectedScan(null);
      return;
    }
    if (node.kind === 'module' && node.moduleName) {
      setSelectedModuleName(node.moduleName);
      setSelectedCategory(null);
      setSelectedScan(null);
      return;
    }
    if (node.kind === 'scan' && node.scanId) {
      const scan = scans.find((s) => s.scan_id === node.scanId) ?? null;
      if (node.moduleName) setSelectedModuleName(node.moduleName);
      setSelectedCategory('scans');
      setSelectedScan(scan);
      return;
    }
    if (node.kind === 'finding') {
      if (node.findingId) onOpenFinding(node.findingId);
      else onNavigateModule('findings');
    }
  };

  const resetView = () => {
    setSelectedModuleName(null);
    setSelectedCategory(null);
    setSelectedScan(null);
    setZoom(1);
    setSeverityFilter('all');
    setModuleFilter('');
    setMaxDays(null);
    setQuery('');
  };

  const activeModulesCount = graph.modules.filter((m) => m.scanCount > 0).length;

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
              <button type="button" className="graph-hub-label" onClick={() => { setSelectedModuleName(null); setSelectedCategory(null); }}>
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
                  setSelectedScan(null);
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
        <div className="graph-orb-stage" role="region" aria-label={`${selectedModule.name} orb view`}>
          <div className={`graph-orb-left ${selectedCategory ? 'is-shrunk' : ''}`}>
            <div className="graph-orb-sphere" aria-hidden="true">
              <div className="graph-orb-ring" />
              <div className="graph-orb-ring-dotted" />
            </div>
            <div className="graph-orb-title">
              <button type="button" className="text-button" onClick={() => setSelectedModuleName(null)}>
                ← Back to graph
              </button>
              <h3>{selectedModule.name}</h3>
            <p>{selectedModule.scanCount} stored scan(s) · {selectedModule.findingCount} finding(s)</p>
            <div className="graph-score-meter"><strong style={{ '--score': selectedScore?.score ?? 0 } as CSSProperties}>{selectedScore?.score === null || selectedScore?.score === undefined ? 'Not assessed' : `${selectedScore.score}/100`}</strong><span>{selectedScore ? `${Math.round(selectedScore.coverage_fraction * 100)}% coverage` : 'No score returned by this workspace API'}</span></div>
            <details className="graph-score-explanation"><summary>Score inputs and formula</summary>{selectedScore ? <><p>{selectedScore.why_this_score}</p><code>{selectedScore.formula}</code><small>{selectedScore.checks_completed} checks completed · {selectedScore.checks_not_assessed} not assessed</small></> : <p>This module has no score available. It has not been assessed; this is not a failed score.</p>}</details>
            </div>
          </div>

          {showCategories && <div className="graph-orb-cards" aria-label="Module category cards">
            {(
              [
                { key: 'scans', label: 'Scans', value: selectedModule.scanCount },
                { key: 'findings', label: 'Findings', value: selectedModule.findingCount },
                { key: 'cases', label: 'Cases', value: graph.cases.length },
                { key: 'critical', label: 'Critical', value: selectedModule.criticalCount },
                { key: 'score', label: 'Score', value: selectedModule.score ?? 'Not assessed' },
              ] as const
            ).map((card) => (
              <button
                key={card.key}
                type="button"
                data-glass
                className={`graph-category-card ${selectedCategory === card.key ? 'is-selected' : ''}`}
                onClick={() => {
                  setSelectedCategory(card.key);
                  setSelectedScan(null);
                }}
              >
                <svg className="graph-connector" viewBox="0 0 40 24" aria-hidden="true">
                  <path d="M0 12 C 16 12, 24 12, 40 12" />
                </svg>
                <strong>{card.value}</strong>
                <span>{card.label}</span>
              </button>
            ))}
          </div>}

          {selectedCategory && (
            <div className="graph-tree" role="region" aria-label={selectedCategory === 'findings' ? 'Module finding tree' : selectedCategory === 'cases' ? 'Module case tree' : 'Module scan tree'}>
              <div className="graph-tree-header">
                <strong>{selectedModule.name} · {selectedCategory}</strong>
                <button type="button" className="text-button" onClick={() => onNavigateModule(selectedModule.section)}>
                  Open workspace →
                </button>
              </div>
              {selectedCategory === 'findings' && selectedModule.findings.length ? (
                <ul className="graph-tree-rows">
                  {selectedModule.findings.slice(0, 15).map((finding, index) => (
                    <li key={finding.finding_id} style={{ '--row-index': index + 1 } as CSSProperties}><button type="button" className="graph-tree-row" onClick={() => onOpenFinding(finding.finding_id)}><span>{finding.title}</span><span className={`severity-pill ${finding.severity}`}>{finding.severity}</span></button></li>
                  ))}
                </ul>
              ) : selectedCategory === 'findings' ? (
                <p className="graph-empty-note">No findings were returned for this module.</p>
              ) : selectedCategory === 'cases' && graph.cases.length ? (
                <ul className="graph-tree-rows">
                  {graph.cases.slice(0, 15).map((caseItem) => (
                    <li key={caseItem.case_id}><button type="button" className="graph-tree-row" onClick={() => onOpenCase(caseItem.case_id)}><span>{caseItem.title}</span><span className={`severity-pill ${caseItem.severity}`}>{caseItem.status}</span></button></li>
                  ))}
                </ul>
              ) : selectedCategory === 'scans' && selectedModule.scans.length ? (
                <ul className="graph-tree-rows">
                  {selectedModule.scans.slice(0, 15).map((scan, index) => (
                    <li key={scan.scan_id} style={{ '--row-index': index + 1 } as CSSProperties}>
                      <button
                        type="button"
                        className={`graph-tree-row ${selectedScan?.scan_id === scan.scan_id ? 'is-selected' : ''}`}
                        onClick={() => setSelectedScan(scan)}
                      >
                        <span className="mono">{scan.scan_id.slice(0, 8)}</span>
                        <span>{scan.project_types[0] ?? scan.scanner}</span>
                        <span className="status-badge">{scan.finding_count} findings</span>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="graph-empty-note">No stored scans in this module for the active filter.</p>
              )}
            </div>
          )}

          {selectedScan && (
            <aside className="graph-detail-flip" aria-label="Selected scan preview">
              <div className="graph-detail-head">
                <strong>{selectedScan.project_types[0] ?? selectedScan.scanner}</strong>
                <button type="button" className="text-button" onClick={() => setSelectedScan(null)}>
                  Close
                </button>
              </div>
              <div className="graph-gauge">
                <span>FINDINGS</span>
                <strong>{selectedScan.finding_count}</strong>
              </div>
              <dl className="graph-detail-stats">
                <div>
                  <dt>Status</dt>
                  <dd>{selectedScan.status}</dd>
                </div>
                <div>
                  <dt>Verdict</dt>
                  <dd>{selectedScan.verdict ?? '—'}</dd>
                </div>
                <div>
                  <dt>Gaps</dt>
                  <dd>{selectedScan.coverage_gap_count ?? 0}</dd>
                </div>
              </dl>
              <button type="button" className="primary-button" onClick={() => onOpenScan(selectedScan.scan_id)}>
                Inspect full scan →
              </button>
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
