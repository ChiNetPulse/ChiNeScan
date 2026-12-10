import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Overview } from '../types';
import { buildWorkspaceGraph } from './graph-data';
import { WorkspaceGraphPanel } from './WorkspaceGraphPanel';

const sampleOverview: Overview = {
  scan_count: 2,
  finding_count: 4,
  findings_by_severity: { critical: 1, high: 1, medium: 1, low: 1, info: 0 },
  findings_by_verdict: { confirmed: 1, likely: 1, lead: 2 },
  top_fix_first: [{ title: 'Hardcoded token in api.ts', severity: 'critical', location: 'src/api.ts:12' }],
  recent_scans: [
    {
      scan_id: 'scan-code-1',
      scanner: 'chinescan-code',
      status: 'complete',
      started_at: new Date().toISOString(),
      finished_at: new Date().toISOString(),
      project_types: ['python'],
      finding_count: 3,
      verdict: 'leads_found',
    },
    {
      scan_id: 'scan-log-old',
      scanner: 'chinescan-log-analysis',
      status: 'partial',
      started_at: '2020-01-01T00:00:00Z',
      finished_at: '2020-01-01T00:05:00Z',
      project_types: ['logs'],
      finding_count: 1,
      verdict: 'no_matches_with_gaps',
    },
  ],
};

const sampleCase = {
  case_id: 'case-code-1',
  title: 'Code assessment follow-up',
  description: 'Review the persisted finding.',
  status: 'open',
  severity: 'high' as const,
  created_at: new Date().toISOString(),
  updated_at: new Date().toISOString(),
  note_count: 1,
  linked_record_count: 2,
};

const sampleCodeFinding = {
  finding_id: 'finding-code-critical',
  title: 'Credential-like value in config.py',
  severity: 'critical' as const,
  category: 'secret',
  confidence: 'high',
  scanner: 'chinescan-code',
  rule_id: 'secret-pattern',
};

describe('workspace 3D graph data and interactive panel', () => {
  it('builds hub, modules, and scan leaves from real overview data and filters by date', () => {
    const full = buildWorkspaceGraph(sampleOverview, [], [], { layout: 'force' });
    expect(full.nodes.some((n) => n.kind === 'hub' && n.label === 'ChiNeScan')).toBe(true);
    expect(full.nodes.some((n) => n.scanId === 'scan-code-1')).toBe(true);
    expect(full.nodes.some((n) => n.scanId === 'scan-log-old')).toBe(true);
    expect(full.nodes.find((n) => n.kind === 'hub')).toMatchObject({ x: 0, y: 0, z: 0 });
    expect(full.nodes.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y) && Number.isFinite(node.z))).toBe(true);
    expect(full.nodes.filter((node) => node.kind === 'finding')).toHaveLength(1);
    const reporter = full.modules.find((module) => module.name === 'Vulnerability Reporter');
    expect(reporter).toMatchObject({ scanCount: 1, findingCount: 3, score: null });
    expect(full.nodes.some((node) => node.id === 'module:reports' && node.label === 'Vulnerability Reporter')).toBe(true);

    const recentOnly = buildWorkspaceGraph(sampleOverview, [], [], { layout: 'radial', maxDays: 7 });
    expect(recentOnly.nodes.some((n) => n.scanId === 'scan-code-1')).toBe(true);
    expect(recentOnly.nodes.some((n) => n.scanId === 'scan-log-old')).toBe(false);
  });

  it('drills through real categories and rows, exports existing scan reports, and reverses with Escape', () => {
    const onOpenScan = vi.fn();
    const onCreateCase = vi.fn();
    const onOpenCase = vi.fn();
    const onNavigateModule = vi.fn();
    const { container } = render(
      <WorkspaceGraphPanel
        overview={sampleOverview}
        scans={sampleOverview.recent_scans}
        findings={[sampleCodeFinding]}
        cases={[sampleCase]}
        scores={[]}
        alerts={[]}
        motionMode="off"
        onOpenScan={onOpenScan}
        onOpenFinding={vi.fn()}
        onOpenCase={onOpenCase}
        onCreateCase={onCreateCase}
        onNavigateModule={onNavigateModule}
      />,
    );

    expect(screen.getByRole('region', { name: 'Interactive workspace graph' })).toBeInTheDocument();
    fireEvent.click(container.querySelector('[data-module-label="Code Assessment"]')!);
    expect(screen.getByRole('region', { name: 'Code Assessment orb view' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Scans/i }));
    expect(screen.getByRole('region', { name: 'Module scans tree' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Python/i }));
    expect(screen.getByRole('dialog', { name: 'scan detail panel' })).toBeInTheDocument();
    expect(screen.getByText('Coverage gaps')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Open full result' }));
    expect(onOpenScan).toHaveBeenCalledWith('scan-code-1');
    fireEvent.click(screen.getByRole('button', { name: 'Create case' }));
    expect(onCreateCase).toHaveBeenCalledWith('scan-code-1');

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog', { name: 'scan detail panel' })).not.toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Module scans tree' })).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('region', { name: 'Module scans tree' })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Reports/i }));
    expect(screen.getByRole('region', { name: 'Module report tree' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Python/i }));
    expect(screen.getByRole('dialog', { name: 'report detail panel' })).toBeInTheDocument();
    for (const format of ['MARKDOWN', 'HTML', 'JSON', 'CSV', 'SARIF']) {
      expect(screen.getByRole('button', { name: format })).toBeInTheDocument();
    }
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.keyDown(window, { key: 'Escape' });

    fireEvent.click(screen.getByRole('button', { name: /Cases/i }));
    expect(screen.getByRole('region', { name: 'Module cases tree' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Code assessment follow-up/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Open full case' }));
    expect(onOpenCase).toHaveBeenCalledWith('case-code-1');
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent.keyDown(window, { key: 'Escape' });

    fireEvent.change(screen.getByLabelText('Filter workspace graph'), { target: { value: 'Hardcoded' } });
    expect(screen.getByRole('region', { name: 'Graph search results' })).toBeInTheDocument();
    expect(screen.getByText('Hardcoded token in api.ts')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter workspace graph'), { target: { value: '' } });
    const reporterNode = Array.from(container.querySelectorAll('.graph-node-label')).find((node) => node.textContent?.includes('Vulnerability Reporter'));
    expect(reporterNode).toBeTruthy();
    fireEvent.click(reporterNode!);
    expect(screen.getByRole('region', { name: 'Vulnerability Reporter orb view' })).toBeInTheDocument();
    for (const label of ['Reports', 'Findings by severity', 'Exports', 'Coverage']) {
      expect(screen.getByRole('button', { name: new RegExp(label) })).toBeInTheDocument();
    }
    expect(screen.getAllByText('Not assessed').length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole('button', { name: /Findings by severity/ }));
    fireEvent.click(screen.getByRole('button', { name: /critical findings/ }));
    expect(screen.getByRole('dialog', { name: 'finding-group detail panel' })).toBeInTheDocument();
    expect(screen.getByText(/not represented as clean results/i)).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });

    fireEvent.click(screen.getByRole('button', { name: /Exports/ }));
    expect(screen.getByRole('region', { name: 'Module report tree' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /python/i }));
    expect(screen.getByRole('dialog', { name: 'report detail panel' })).toBeInTheDocument();
    for (const format of ['MARKDOWN', 'HTML', 'JSON', 'CSV', 'SARIF']) {
      expect(screen.getByRole('button', { name: format })).toBeInTheDocument();
    }
    expect(screen.getByRole('region', { name: 'Report coverage limits' })).toBeInTheDocument();
  });

  it('keeps graph data in a visually hidden semantic list with arrow and Enter navigation', async () => {
    const user = userEvent.setup();
    const onNavigateModule = vi.fn();
    const { container } = render(
      <WorkspaceGraphPanel
        overview={sampleOverview}
        scans={sampleOverview.recent_scans}
        findings={[sampleCodeFinding]}
        cases={[sampleCase]}
        scores={[]}
        alerts={[]}
        motionMode="off"
        onOpenScan={vi.fn()}
        onOpenFinding={vi.fn()}
        onOpenCase={vi.fn()}
        onCreateCase={vi.fn()}
        onNavigateModule={onNavigateModule}
      />,
    );
    const list = container.querySelector('.graph-semantic-nodes');
    expect(list).toBeInTheDocument();
    expect(container.querySelector('.scene-list-view')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'List view' })).not.toBeInTheDocument();
    const nodes = [...list!.querySelectorAll<HTMLButtonElement>('button')];
    expect(nodes.some((button) => button.textContent?.includes('Code Assessment'))).toBe(true);
    nodes[0]!.focus();
    await user.keyboard('{ArrowDown}');
    expect(document.activeElement).toBe(nodes[1]);
    await user.keyboard('{Enter}');
    expect(screen.getByRole('region', { name: /orb view/i })).toBeInTheDocument();
    expect(onNavigateModule).not.toHaveBeenCalled();
  });
});
