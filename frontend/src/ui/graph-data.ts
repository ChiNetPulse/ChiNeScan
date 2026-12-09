import type { DashboardAlert, ModuleScore, Overview, Scan } from '../types';

export type GraphNodeKind = 'hub' | 'module' | 'scan' | 'finding';
export type GraphLayoutMode = 'force' | 'radial';

export interface GraphNode {
  id: string;
  label: string;
  kind: GraphNodeKind;
  moduleName?: string;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
  count?: number;
  createdAt?: string | null;
  scanId?: string;
  targetSection?: 'jobs' | 'logs' | 'malware' | 'nmap' | 'website-auditor' | 'ssl-analyzer' | 'chain' | 'scans' | 'findings';
  x: number;
  y: number;
  z: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  kind: 'spoke' | 'branch';
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

export interface WorkspaceGraphModel {
  nodes: GraphNode[];
  edges: GraphEdge[];
  modules: Array<{
    name: string;
    section: NonNullable<GraphNode['targetSection']>;
    scanCount: number;
    findingCount: number;
    criticalCount: number;
    score: number | null;
    scans: Scan[];
  }>;
}

const MODULE_DEFINITIONS: Array<{
  name: string;
  section: NonNullable<GraphNode['targetSection']>;
  matchers: string[];
}> = [
  { name: 'Code Assessment', section: 'jobs', matchers: ['code', 'semgrep', 'bandit', 'gitleaks', 'trufflehog', 'python', 'js', 'ts'] },
  { name: 'Log Analysis', section: 'logs', matchers: ['log'] },
  { name: 'Malware Triage', section: 'malware', matchers: ['malware'] },
  { name: 'Network Scanner', section: 'nmap', matchers: ['nmap', 'network'] },
  { name: 'Website Auditor', section: 'website-auditor', matchers: ['website', 'http'] },
  { name: 'SSL Analyzer', section: 'ssl-analyzer', matchers: ['ssl', 'tls'] },
  { name: 'On-chain Tracing', section: 'chain', matchers: ['chain', 'trace'] },
];

export function classifyScannerModule(scanner: string): (typeof MODULE_DEFINITIONS)[number] {
  const lower = scanner.toLowerCase();
  for (const mod of MODULE_DEFINITIONS) {
    if (mod.matchers.some((token) => lower.includes(token))) return mod;
  }
  return MODULE_DEFINITIONS[0];
}

export function buildWorkspaceGraph(
  overview: Overview,
  scores: ModuleScore[],
  alerts: DashboardAlert[],
  options: {
    layout: GraphLayoutMode;
    moduleFilter?: string;
    severityFilter?: string;
    maxDays?: number | null;
    nowMs?: number;
  },
): WorkspaceGraphModel {
  const nowMs = options.nowMs ?? Date.now();
  const cutoffMs = options.maxDays ? nowMs - options.maxDays * 86_400_000 : null;

  const filteredScans = overview.recent_scans.filter((scan) => {
    if (cutoffMs && scan.started_at) {
      const ts = Date.parse(scan.started_at);
      if (!Number.isNaN(ts) && ts < cutoffMs) return false;
    }
    return true;
  });

  const scansByModule = new Map<string, Scan[]>();
  for (const def of MODULE_DEFINITIONS) scansByModule.set(def.name, []);
  for (const scan of filteredScans) {
    const mod = classifyScannerModule(scan.scanner);
    scansByModule.get(mod.name)?.push(scan);
  }

  const scoreByModule = new Map<string, ModuleScore>();
  for (const score of scores) scoreByModule.set(score.module, score);

  const criticalAlertsByModule = new Map<string, number>();
  for (const alert of alerts) {
    if (alert.severity === 'critical' && alert.state !== 'resolved') {
      criticalAlertsByModule.set(alert.module, (criticalAlertsByModule.get(alert.module) ?? 0) + 1);
    }
  }

  const nodes: GraphNode[] = [
    {
      id: 'hub:workspace',
      label: 'ChiNeScan',
      kind: 'hub',
      count: overview.scan_count,
      x: 0,
      y: 0,
      z: 0,
    },
  ];
  const edges: GraphEdge[] = [];
  const modules: WorkspaceGraphModel['modules'] = [];

  const visibleDefs = options.moduleFilter
    ? MODULE_DEFINITIONS.filter((def) => def.name.toLowerCase().includes(options.moduleFilter!.toLowerCase()))
    : MODULE_DEFINITIONS;

  visibleDefs.forEach((def, index) => {
    const angle = (index / Math.max(1, visibleDefs.length)) * Math.PI * 2;
    const radius = options.layout === 'radial' ? 2.6 : 2.25 + (index % 2) * 0.45;
    const elev = options.layout === 'radial' ? 0 : Math.sin(index * 1.7) * 0.55;
    const modX = Math.cos(angle) * radius;
    const modY = elev;
    const modZ = Math.sin(angle) * radius;

    const modScans = scansByModule.get(def.name) ?? [];
    const modScore = scoreByModule.get(def.name);
    const modFindings = modScans.reduce((sum, item) => sum + item.finding_count, 0);
    const modCritical = (modScore?.findings.filter((f) => f.severity === 'critical').length ?? 0)
      + (criticalAlertsByModule.get(def.name) ?? 0);

    modules.push({
      name: def.name,
      section: def.section,
      scanCount: modScans.length,
      findingCount: modFindings,
      criticalCount: modCritical,
      score: modScore?.score ?? null,
      scans: modScans,
    });

    const moduleNodeId = `module:${def.section}`;
    const moduleSeverity: GraphNode['severity'] = modCritical > 0 ? 'critical' : modFindings > 0 ? 'medium' : 'info';
    if (!options.severityFilter || options.severityFilter === 'all' || (options.severityFilter === 'critical' && modCritical > 0)) {
      nodes.push({
        id: moduleNodeId,
        label: def.name,
        kind: 'module',
        moduleName: def.name,
        targetSection: def.section,
        severity: moduleSeverity,
        count: modScans.length,
        x: modX,
        y: modY,
        z: modZ,
      });
      edges.push({
        id: `spoke:${def.section}`,
        source: 'hub:workspace',
        target: moduleNodeId,
        kind: 'spoke',
        severity: moduleSeverity,
      });

      modScans.slice(0, 6).forEach((scan, scanIdx) => {
        const leafAngle = angle + (scanIdx - (Math.min(modScans.length, 6) - 1) / 2) * 0.34;
        const leafRadius = radius + 1.25 + (scanIdx % 2) * 0.3;
        const leafSeverity: GraphNode['severity'] =
          scan.verdict === 'scan_failed' || scan.finding_count > 3 ? 'high' : scan.finding_count > 0 ? 'medium' : 'low';
        if (options.severityFilter === 'critical' && modCritical === 0) return;
        const scanNodeId = `scan:${scan.scan_id}`;
        nodes.push({
          id: scanNodeId,
          label: scan.project_types[0] ?? scan.scanner,
          kind: 'scan',
          moduleName: def.name,
          targetSection: def.section,
          scanId: scan.scan_id,
          severity: leafSeverity,
          count: scan.finding_count,
          createdAt: scan.started_at,
          x: Math.cos(leafAngle) * leafRadius,
          y: modY + Math.cos(scanIdx * 1.3) * 0.45,
          z: Math.sin(leafAngle) * leafRadius,
        });
        edges.push({
          id: `branch:${scan.scan_id}`,
          source: moduleNodeId,
          target: scanNodeId,
          kind: 'branch',
          severity: leafSeverity,
        });
      });
    }
  });

  if (options.severityFilter !== 'critical') {
    (overview.top_fix_first ?? []).slice(0, 6).forEach((item, idx) => {
      const targetMod = classifyScannerModule(item.location);
      const parentId = `module:${targetMod.section}`;
      if (!nodes.some((n) => n.id === parentId)) return;
      const parent = nodes.find((n) => n.id === parentId)!;
      const angle = idx * 1.1;
      const findingNodeId = `finding:${idx}:${item.location}`;
      const sev = (item.severity.toLowerCase() as GraphNode['severity']) || 'medium';
      nodes.push({
        id: findingNodeId,
        label: item.title,
        kind: 'finding',
        moduleName: targetMod.name,
        targetSection: 'findings',
        severity: sev,
        x: parent.x + Math.cos(angle) * 0.9,
        y: parent.y + 0.65 + (idx % 2) * 0.25,
        z: parent.z + Math.sin(angle) * 0.9,
      });
      edges.push({
        id: `branch:${findingNodeId}`,
        source: parentId,
        target: findingNodeId,
        kind: 'branch',
        severity: sev,
      });
    });
  }

  return { nodes, edges, modules };
}
