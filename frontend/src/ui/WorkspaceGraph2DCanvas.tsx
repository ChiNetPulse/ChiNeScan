import { useEffect, useRef } from 'react';
import type { GraphEdge, GraphNode } from './graph-data';

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  zoomLevel: number;
  onZoomChange: (zoom: number) => void;
  motionMode: 'full' | 'reduced' | 'off';
  performanceMode: 'auto' | 'high' | 'low';
  onReducedEffectsChange?: (reduced: boolean) => void;
  onSelectNode: (node: GraphNode) => void;
  onHoverNode: (node: GraphNode | null) => void;
};

function nodeColor(node: GraphNode): string {
  if (node.kind === 'hub') return '#fff8e7';
  if (node.severity === 'critical') return '#ff4d6d';
  if (node.kind === 'module') return '#f472b6';
  if (node.kind === 'scan') return '#a78bfa';
  return '#2dd4bf';
}

export function WorkspaceGraph2DCanvas({ nodes, edges, zoomLevel, onZoomChange, motionMode, performanceMode, onSelectNode, onHoverNode, onReducedEffectsChange }: Props) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const zoomRef = useRef(zoomLevel);
  zoomRef.current = zoomLevel;
  const callbacksRef = useRef({ onSelectNode, onHoverNode, onZoomChange, onReducedEffectsChange });
  callbacksRef.current = { onSelectNode, onHoverNode, onZoomChange, onReducedEffectsChange };

  useEffect(() => {
    const canvas = canvasRef.current;
    const context = canvas?.getContext('2d');
    if (!canvas || !context) return;
    callbacksRef.current.onReducedEffectsChange?.(true);
    const host = canvas.parentElement;
    if (!host) return;
    const dpr = Math.min(window.devicePixelRatio || 1, performanceMode === 'high' ? 1.5 : 1.25);
    let width = 0;
    let height = 0;
    let panX = 0;
    let panY = 0;
    let dragging = false;
    let dragged = false;
    let last = { x: 0, y: 0 };
    let hovered: GraphNode | null = null;
    let frame = 0;
    let disposed = false;
    const center = () => ({ x: width / 2 + panX, y: height * 0.46 + panY });
    const point = (node: GraphNode) => {
      const origin = center();
      return { x: origin.x + node.x * width * 0.1 * zoomRef.current, y: origin.y + node.z * height * 0.09 * zoomRef.current };
    };
    const resize = () => {
      width = host.clientWidth;
      height = host.clientHeight;
      canvas.width = Math.max(1, Math.round(width * dpr));
      canvas.height = Math.max(1, Math.round(height * dpr));
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      context.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw();
    };
    const draw = () => {
      if (disposed || !width || !height) return;
      context.clearRect(0, 0, width, height);
      const byId = new Map(nodes.map((node) => [node.id, node]));
      for (const edge of edges) {
        const source = byId.get(edge.source);
        const target = byId.get(edge.target);
        if (!source || !target) continue;
        const a = point(source);
        const b = point(target);
        const highlighted = hovered && (hovered.id === source.id || hovered.id === target.id);
        context.beginPath();
        context.moveTo(a.x, a.y);
        context.lineTo(b.x, b.y);
        context.strokeStyle = edge.severity === 'critical' ? 'rgba(255,77,109,.75)' : edge.kind === 'spoke' ? 'rgba(247,215,148,.64)' : 'rgba(103,232,249,.42)';
        context.lineWidth = highlighted ? 1.5 : 0.7;
        context.shadowColor = context.strokeStyle;
        context.shadowBlur = performanceMode === 'low' ? 2 : highlighted ? 9 : 4;
        context.stroke();
      }
      context.shadowBlur = 0;
      const stride = performanceMode === 'low' ? 2 : 1;
      for (let i = 0; i < nodes.length; i += stride) {
        const node = nodes[i]!;
        const p = point(node);
        const radius = node.kind === 'hub' ? 8 : node.kind === 'module' ? 5.5 : 3.5;
        context.beginPath();
        context.arc(p.x, p.y, radius, 0, Math.PI * 2);
        context.fillStyle = nodeColor(node);
        context.shadowColor = nodeColor(node);
        context.shadowBlur = performanceMode === 'low' ? 5 : node.kind === 'hub' ? 24 : 12;
        context.fill();
      }
      context.shadowBlur = 0;
      canvas.dataset.nodeCount = String(nodes.length);
      canvas.dataset.fallback = '2d';
    };
    const animate = () => {
      if (disposed || document.hidden || motionMode !== 'full') return;
      draw();
      frame = requestAnimationFrame(animate);
    };
    const nearestNode = (x: number, y: number) => {
      let closest: GraphNode | null = null;
      let best = 16 * 16;
      for (const node of nodes) {
        const p = point(node);
        const distance = (p.x - x) ** 2 + (p.y - y) ** 2;
        if (distance < best) { best = distance; closest = node; }
      }
      return closest;
    };
    const pointerDown = (event: PointerEvent) => { dragging = true; dragged = false; last = { x: event.clientX, y: event.clientY }; canvas.setPointerCapture(event.pointerId); };
    const pointerMove = (event: PointerEvent) => {
      if (dragging) {
        const dx = event.clientX - last.x;
        const dy = event.clientY - last.y;
        if (Math.abs(dx) + Math.abs(dy) > 2) dragged = true;
        if (dragged) { panX += dx; panY += dy; draw(); }
        last = { x: event.clientX, y: event.clientY };
      }
      const rect = canvas.getBoundingClientRect();
      const next = nearestNode(event.clientX - rect.left, event.clientY - rect.top);
      if (next?.id !== hovered?.id) { hovered = next; callbacksRef.current.onHoverNode(next); draw(); }
      canvas.style.cursor = dragging ? 'grabbing' : next ? 'pointer' : 'grab';
    };
    const pointerUp = () => { dragging = false; };
    const click = (event: PointerEvent) => {
      if (dragged) { dragged = false; return; }
      const rect = canvas.getBoundingClientRect();
      const node = nearestNode(event.clientX - rect.left, event.clientY - rect.top);
      if (node) callbacksRef.current.onSelectNode(node);
    };
    const wheel = (event: WheelEvent) => {
      event.preventDefault();
      const next = Math.min(2.2, Math.max(0.55, zoomRef.current * (event.deltaY < 0 ? 1.08 : 0.92)));
      zoomRef.current = next;
      callbacksRef.current.onZoomChange(next);
      draw();
    };
    const visibility = () => {
      cancelAnimationFrame(frame);
      if (!document.hidden && motionMode === 'full') frame = requestAnimationFrame(animate);
      else draw();
    };
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(resize);
    observer?.observe(host);
    window.addEventListener('resize', resize);
    document.addEventListener('visibilitychange', visibility);
    canvas.addEventListener('pointerdown', pointerDown);
    canvas.addEventListener('pointermove', pointerMove);
    canvas.addEventListener('pointerup', pointerUp);
    canvas.addEventListener('pointercancel', pointerUp);
    canvas.addEventListener('click', click);
    canvas.addEventListener('wheel', wheel, { passive: false });
    canvas.style.touchAction = 'none';
    resize();
    if (motionMode === 'full' && !document.hidden) frame = requestAnimationFrame(animate);
    return () => {
      disposed = true;
      cancelAnimationFrame(frame);
      observer?.disconnect();
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', visibility);
      canvas.removeEventListener('pointerdown', pointerDown);
      canvas.removeEventListener('pointermove', pointerMove);
      canvas.removeEventListener('pointerup', pointerUp);
      canvas.removeEventListener('pointercancel', pointerUp);
      canvas.removeEventListener('click', click);
      canvas.removeEventListener('wheel', wheel);
    };
  }, [nodes, edges, motionMode, performanceMode]);

  useEffect(() => { zoomRef.current = zoomLevel; }, [zoomLevel]);
  return <canvas ref={canvasRef} className="graph-2d-canvas" aria-hidden="true" />;
}
