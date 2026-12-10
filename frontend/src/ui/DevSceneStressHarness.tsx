import { useMemo, useState } from 'react';
import { WorkspaceGraphCanvas } from './WorkspaceGraphCanvas';
import type { GraphEdge, GraphNode } from './graph-data';

/** Development-only synthetic scene; reachable only at /__dev/scene-stress. */
export function DevSceneStressHarness() {
  const [fallback, setFallback] = useState(false);
  const [zoom, setZoom] = useState(1);
  const scene = useMemo(() => {
    const nodes: GraphNode[] = [{ id: 'stress-hub', label: 'Stress workspace', kind: 'hub', x: 0, y: 0, z: 0 }];
    const edges: GraphEdge[] = [];
    for (let moduleIndex = 0; moduleIndex < 10; moduleIndex += 1) {
      const angle = moduleIndex / 10 * Math.PI * 2;
      const moduleId = `stress-module-${moduleIndex}`;
      nodes.push({ id: moduleId, label: `Synthetic module ${moduleIndex + 1}`, kind: 'module', moduleName: `Synthetic module ${moduleIndex + 1}`, x: Math.cos(angle) * 3.5, y: 0, z: Math.sin(angle) * 3.5 });
      edges.push({ id: `stress-spoke-${moduleIndex}`, source: 'stress-hub', target: moduleId, kind: 'spoke' });
    }
    for (let index = 0; index < 1989; index += 1) {
      const moduleIndex = index % 10;
      const angle = index * 2.39996;
      const distance = 4 + Math.sqrt(index % 200) * .13;
      const id = `synthetic-node-${index}`;
      nodes.push({ id, label: `Synthetic record ${index + 1}`, kind: index % 2 ? 'scan' : 'finding', moduleName: `Synthetic module ${moduleIndex + 1}`, x: Math.cos(angle) * distance, y: Math.sin(index * .17) * 2, z: Math.sin(angle) * distance, severity: index % 23 === 0 ? 'critical' : 'low' });
      edges.push({ id: `stress-edge-${index}`, source: `stress-module-${moduleIndex}`, target: id, kind: 'branch', severity: index % 23 === 0 ? 'critical' : 'low' });
    }
    return { nodes, edges };
  }, []);
  return <main className="dev-stress-shell"><header><strong>Development scene stress test</strong><span>2,000 synthetic nodes · never used by production workspaces</span></header>
    {fallback ? <section className="dev-stress-fallback" aria-label="Weak device fallback"><h1>Accessible scene fallback</h1><p>Auto selected the list view after sustained low frame rate.</p><p>2,000 synthetic records · graph renderer capped to 500 nodes before fallback.</p></section> : <div className="dev-stress-canvas"><WorkspaceGraphCanvas nodes={scene.nodes} edges={scene.edges} selectedNodeId={null} zoomLevel={zoom} onZoomChange={setZoom} motionMode="full" performanceMode="auto" onSelectNode={() => undefined} onHoverNode={() => undefined} onWeakDeviceFallback={() => setFallback(true)}/></div>}
    <output aria-label="Synthetic node count">Synthetic graph: {scene.nodes.length} nodes / {scene.edges.length} edges</output>
  </main>;
}
