import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import type { DashboardAlert, ModuleScore, Overview, Scan } from '../types';
import { buildWorkspaceGraph, type GraphLayoutMode, type GraphNode } from './graph-data';

const WorkspaceGraphCanvas = lazy(() =>
  import('./WorkspaceGraphCanvas').then((m) => ({ default: m.WorkspaceGraphCanvas })),
);

type Props = {
  overview: Overview;
  scores: ModuleScore[];
  alerts: DashboardAlert[];
  motionMode: 'full' | 'reduced' | 'off';
  onOpenScan: (scanId: string) => void;
  onNavigateModule: (
    section: 'jobs' | 'logs' | 'malware' | 'nmap' | 'website-auditor' | 'ssl-analyzer' | 'chain' | 'scans' | 'findings',
  ) => void;
};

type OrbCategory = 'scans' | 'findings' | 'critical' | 'score';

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
  scores,
  alerts,
  motionMode,
  onOpenScan,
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
  const [selectedCategory, setSelectedCategory] = useState<OrbCategory | null>(null);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [webglReady] = useState(() => detectWebGL());

  const graph = useMemo(
    () =>
      buildWorkspaceGraph(overview, scores, alerts, {
        layout,
        moduleFilter,
        severityFilter,
        maxDays,
      }),
    [overview, scores, alerts, layout, moduleFilter, severityFilter, maxDays],
  );

  const selectedModule = useMemo(
    () => graph.modules.find((m) => m.name === selectedModuleName) ?? null,
    [graph.modules, selectedModuleName],
  );

  const searchMatches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return { criticals: [] as typeof overview.top_fix_first, scans: [] as Scan[] };
    return {
      criticals: (overview.top_fix_first ?? [])
        .filter((item) => item.title.toLowerCase().includes(q) || item.location.toLowerCase().includes(q))
        .slice(0, 4),
      scans: overview.recent_scans
        .filter((s) => s.scan_id.toLowerCase().includes(q) || s.scanner.toLowerCase().includes(q))
        .slice(0, 5),
    };
  }, [overview, query]);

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
      const scan = overview.recent_scans.find((s) => s.scan_id === node.scanId) ?? null;
      if (node.moduleName) setSelectedModuleName(node.moduleName);
      setSelectedCategory('scans');
      setSelectedScan(scan);
      return;
    }
    if (node.kind === 'finding') {
      onNavigateModule('findings');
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

  return (
    <section className="graph-stage panel" aria-label="Interactive workspace graph">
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

      {!selectedModule ? (
        <div className="graph-canvas-wrap">
          {webglReady && motionMode !== 'off' ? (
            <Suspense fallback={<div className="skeleton-card" />}>
              <WorkspaceGraphCanvas
                nodes={graph.nodes}
                edges={graph.edges}
                selectedNodeId={null}
                zoomLevel={zoom}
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
            {graph.modules.map((mod) => (
              <button
                key={mod.name}
                type="button"
                data-glass
                className={`graph-node-pill ${mod.criticalCount > 0 ? 'is-critical' : ''}`}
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
            ))}
          </div>
        </div>
      ) : (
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
            </div>
          </div>

          <div className="graph-orb-cards" aria-label="Module category cards">
            {(
              [
                { key: 'scans', label: 'Scans', value: selectedModule.scanCount },
                { key: 'findings', label: 'Findings', value: selectedModule.findingCount },
                { key: 'critical', label: 'Critical', value: selectedModule.criticalCount },
                { key: 'score', label: 'Score', value: selectedModule.score ?? '—' },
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
          </div>

          {selectedCategory && (
            <div className="graph-tree" role="region" aria-label="Module scan tree">
              <div className="graph-tree-header">
                <strong>{selectedModule.name} · {selectedCategory}</strong>
                <button type="button" className="text-button" onClick={() => onNavigateModule(selectedModule.section)}>
                  Open workspace →
                </button>
              </div>
              {selectedModule.scans.length ? (
                <ul className="graph-tree-rows">
                  {selectedModule.scans.slice(0, 15).map((scan) => (
                    <li key={scan.scan_id}>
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
          <span><b>{overview.scan_count}</b> Stored Scans</span>
          <span><b>{overview.finding_count}</b> Stored Findings</span>
          <span><b>{overview.findings_by_severity.critical}</b> Critical</span>
          <span><b>{activeModulesCount}</b> Active Modules</span>
        </div>

        {query.trim() && (
          <div className="graph-popover" role="region" aria-label="Graph search results">
            <div className="graph-popover-head">
              <strong>Matches for “{query.trim()}”</strong>
              <span className="status-badge">
                {searchMatches.criticals.length + searchMatches.scans.length}
              </span>
            </div>
            {searchMatches.criticals.map((item, idx) => (
              <button
                key={`${item.location}-${idx}`}
                type="button"
                className="graph-popover-row is-critical"
                onClick={() => onNavigateModule('findings')}
              >
                <span>{item.title}</span>
                <small>{item.severity}</small>
              </button>
            ))}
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
            {searchMatches.criticals.length === 0 && searchMatches.scans.length === 0 && (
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
