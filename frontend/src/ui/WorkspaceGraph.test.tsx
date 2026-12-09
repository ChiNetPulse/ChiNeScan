import { fireEvent, render, screen } from '@testing-library/react';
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

describe('workspace 3D graph data and interactive panel', () => {
  it('builds hub, modules, and scan leaves from real overview data and filters by date', () => {
    const full = buildWorkspaceGraph(sampleOverview, [], [], { layout: 'force' });
    expect(full.nodes.some((n) => n.kind === 'hub' && n.label === 'ChiNeScan')).toBe(true);
    expect(full.nodes.some((n) => n.scanId === 'scan-code-1')).toBe(true);
    expect(full.nodes.some((n) => n.scanId === 'scan-log-old')).toBe(true);
    expect(full.nodes.find((n) => n.kind === 'hub')).toMatchObject({ x: 0, y: 0, z: 0 });
    expect(full.nodes.every((node) => Number.isFinite(node.x) && Number.isFinite(node.y) && Number.isFinite(node.z))).toBe(true);
    expect(full.nodes.filter((node) => node.kind === 'finding')).toHaveLength(1);

    const recentOnly = buildWorkspaceGraph(sampleOverview, [], [], { layout: 'radial', maxDays: 7 });
    expect(recentOnly.nodes.some((n) => n.scanId === 'scan-code-1')).toBe(true);
    expect(recentOnly.nodes.some((n) => n.scanId === 'scan-log-old')).toBe(false);
  });

  it('drills down from module pill to orb view, category card, scan tree, and detail flip panel', () => {
    const onOpenScan = vi.fn();
    const onNavigateModule = vi.fn();
    render(
      <WorkspaceGraphPanel
        overview={sampleOverview}
        scans={sampleOverview.recent_scans}
        findings={[]}
        cases={[]}
        scores={[]}
        alerts={[]}
        motionMode="off"
        onOpenScan={onOpenScan}
        onOpenFinding={vi.fn()}
        onOpenCase={vi.fn()}
        onNavigateModule={onNavigateModule}
      />,
    );

    expect(screen.getByRole('region', { name: 'Interactive workspace graph' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Code Assessment/i }));
    expect(screen.getByRole('region', { name: 'Code Assessment orb view' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Scans/i }));
    expect(screen.getByRole('region', { name: 'Module scan tree' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /scan-cod/i }));
    expect(screen.getByLabelText('Selected scan preview')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Inspect full scan/i }));
    expect(onOpenScan).toHaveBeenCalledWith('scan-code-1');

    fireEvent.change(screen.getByLabelText('Filter workspace graph'), { target: { value: 'Hardcoded' } });
    expect(screen.getByRole('region', { name: 'Graph search results' })).toBeInTheDocument();
    expect(screen.getByText('Hardcoded token in api.ts')).toBeInTheDocument();
  });
});
