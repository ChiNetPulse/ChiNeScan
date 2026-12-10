import type { CaseSummary, DashboardAlert, Finding, ModuleScore, Overview, Scan } from '../types';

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
  findingId?: string;
  targetSection?: 'jobs' | 'logs' | 'malware' | 'nmap' | 'website-auditor' | 'ssl-analyzer' | 'chain' | 'scans' | 'findings' | 'reports';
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
    findings: Finding[];
  }>;
  cases: CaseSummary[];
}

const MODULE_DEFINITIONS: Array<{
  name: string;
  section: NonNullable<GraphNode['targetSection']>;
  matchers: string[];
  reportingLayer?: boolean;
}> = [
  { name: 'Code Assessment', section: 'jobs', matchers: ['code', 'semgrep', 'bandit', 'gitleaks', 'trufflehog', 'python', 'js', 'ts'] },
  { name: 'Vulnerability Reporter', section: 'reports', matchers: [], reportingLayer: true },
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
  records: { scans?: Scan[]; findings?: Finding[]; cases?: CaseSummary[] } = {},
): WorkspaceGraphModel {
  const nowMs = options.nowMs ?? Date.now();
  const cutoffMs = options.maxDays ? nowMs - options.maxDays * 86_400_000 : null;

  const filteredScans = (records.scans ?? overview.recent_scans).filter((scan) => {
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
  const findingsByModule = new Map<string, Finding[]>();
  for (const finding of records.findings ?? []) {
    const moduleName = classifyScannerModule(finding.scanner).name;
    const list = findingsByModule.get(moduleName) ?? [];
    list.push(finding);
    findingsByModule.set(moduleName, list);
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
  let remainingScanNodes = 350;
  let remainingFindingNodes = 130;

  visibleDefs.forEach((def, index) => {
    const angle = (index / Math.max(1, visibleDefs.length)) * Math.PI * 2;
    // Module anchors stay on an evenly spaced ring in both layout modes. The
    // force layout only settles scan/finding leaves around these fixed spokes.
    const radius = 3.45;
    const elev = 0;
    const modX = Math.cos(angle) * radius;
    const modY = elev;
    const modZ = Math.sin(angle) * radius;

    const modScans = scansByModule.get(def.reportingLayer ? 'Code Assessment' : def.name) ?? [];
    const moduleFindings = findingsByModule.get(def.reportingLayer ? 'Code Assessment' : def.name) ?? [];
    const modScore = def.reportingLayer ? undefined : scoreByModule.get(def.name);
    const modFindings = records.findings ? moduleFindings.length : modScans.reduce((sum, item) => sum + item.finding_count, 0);
    const modCritical = (modScore?.findings.filter((f) => f.severity === 'critical').length ?? 0)
      + (criticalAlertsByModule.get(def.name) ?? 0)
      + moduleFindings.filter((finding) => finding.severity === 'critical').length;

    modules.push({
      name: def.name,
      section: def.section,
      scanCount: modScans.length,
      findingCount: modFindings,
      criticalCount: modCritical,
      score: modScore?.score ?? null,
      scans: modScans,
      findings: moduleFindings,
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

      const scanNodeLimit = Math.ceil(remainingScanNodes / Math.max(1, visibleDefs.length - index));
      const visibleScans = modScans.slice(0, scanNodeLimit);
      remainingScanNodes -= visibleScans.length;
      visibleScans.forEach((scan, scanIdx) => {
        const leafAngle = angle + scanIdx * 2.39996;
        const leafRadius = radius + 1.1 + Math.sqrt(scanIdx) * 0.12;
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
      const findingNodeLimit = Math.ceil(remainingFindingNodes / Math.max(1, visibleDefs.length - index));
      const visibleFindings = moduleFindings.slice(0, findingNodeLimit);
      remainingFindingNodes -= visibleFindings.length;
      visibleFindings.forEach((finding, findingIdx) => {
        const theta = findingIdx * 2.39996 + angle;
        const distance = radius + 2.2 + Math.sqrt(findingIdx) * 0.07;
        const severity = finding.severity.toLowerCase() as GraphNode['severity'];
        const nodeId = `finding:${finding.finding_id}`;
        nodes.push({
          id: nodeId,
          label: finding.title,
          kind: 'finding',
          findingId: finding.finding_id,
          moduleName: def.name,
          targetSection: 'findings',
          severity,
          x: Math.cos(theta) * distance,
          y: modY + Math.sin(findingIdx * 1.7) * 0.6,
          z: Math.sin(theta) * distance,
        });
        edges.push({ id: `finding-edge:${finding.finding_id}`, source: moduleNodeId, target: nodeId, kind: 'branch', severity });
      });
    }
  });

  if (options.severityFilter !== 'critical' && !records.findings?.length) {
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

  return { nodes, edges, modules, cases: records.cases ?? [] };
}

export function settleForceLayout(nodes: GraphNode[], edges: GraphEdge[]): void {
  const movable = nodes.filter((node) => node.kind !== 'hub');
  const indices = new Map(movable.map((node, index) => [node.id, index]));
  const forces = movable.map(() => [0, 0, 0]);
  const links = edges.flatMap((edge) => {
    const source = indices.get(edge.source);
    const target = indices.get(edge.target);
    return source === undefined || target === undefined ? [] : [{ source, target, rest: edge.kind === 'spoke' ? 2.8 : 1.35 }];
  });
  const iterations = movable.length > 450 ? 16 : 28;
  for (let iteration = 0; iteration < iterations; iteration += 1) {
    forces.forEach((force) => force.fill(0));
    for (let left = 0; left < movable.length; left += 1) {
      const a = movable[left]!;
      for (let right = left + 1; right < movable.length; right += 1) {
        const b = movable[right]!;
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const dz = a.z - b.z;
        const distanceSquared = Math.max(0.04, dx * dx + dy * dy + dz * dz);
        const scale = 0.035 / distanceSquared;
        forces[left]![0] += dx * scale; forces[left]![1] += dy * scale; forces[left]![2] += dz * scale;
        forces[right]![0] -= dx * scale; forces[right]![1] -= dy * scale; forces[right]![2] -= dz * scale;
      }
    }
    for (const link of links) {
      const source = movable[link.source]!;
      const target = movable[link.target]!;
      const dx = target.x - source.x;
      const dy = target.y - source.y;
      const dz = target.z - source.z;
      const distance = Math.max(0.001, Math.hypot(dx, dy, dz));
      const scale = ((distance - link.rest) / distance) * 0.035;
      forces[link.source]![0] += dx * scale; forces[link.source]![1] += dy * scale; forces[link.source]![2] += dz * scale;
      forces[link.target]![0] -= dx * scale; forces[link.target]![1] -= dy * scale; forces[link.target]![2] -= dz * scale;
    }
    const cooling = 0.82 - (iteration / iterations) * 0.52;
    movable.forEach((node, index) => {
      if (node.kind === 'module') return;
      const force = forces[index]!;
      node.x = Math.max(-9, Math.min(9, node.x + Math.max(-0.16, Math.min(0.16, force[0]!)) * cooling - node.x * 0.001));
      node.y = Math.max(-5, Math.min(5, node.y + Math.max(-0.16, Math.min(0.16, force[1]!)) * cooling - node.y * 0.001));
      node.z = Math.max(-9, Math.min(9, node.z + Math.max(-0.16, Math.min(0.16, force[2]!)) * cooling - node.z * 0.001));
    });
  }
}
