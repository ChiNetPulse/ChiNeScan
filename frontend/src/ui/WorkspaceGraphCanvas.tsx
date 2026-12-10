import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import type { GraphEdge, GraphNode } from './graph-data';
import { isSceneFrameDue } from './scene-performance';

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  zoomLevel: number;
  onZoomChange: (zoom: number) => void;
  motionMode: 'full' | 'reduced' | 'off';
  performanceMode?: 'auto' | 'high' | 'low';
  onSelectNode: (node: GraphNode) => void;
  onHoverNode: (node: GraphNode | null) => void;
  onReducedEffectsChange?: (reduced: boolean) => void;
};

export function limitGraphScene(nodes: GraphNode[], edges: GraphEdge[], limit = 500): { nodes: GraphNode[]; edges: GraphEdge[] } {
  if (nodes.length <= limit) return { nodes, edges };
  const anchors = nodes.filter((node) => node.kind === 'hub' || node.kind === 'module');
  const leaves = nodes.filter((node) => node.kind !== 'hub' && node.kind !== 'module');
  const visible = [...anchors, ...leaves.slice(0, Math.max(0, limit - anchors.length))];
  const ids = new Set(visible.map((node) => node.id));
  return { nodes: visible, edges: edges.filter((edge) => ids.has(edge.source) && ids.has(edge.target)) };
}

function createGlowTexture(inner: string, mid: string): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 128;
  canvas.height = 128;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(64, 64, 4, 64, 64, 64);
    grad.addColorStop(0, inner);
    grad.addColorStop(0.35, mid);
    grad.addColorStop(1, 'rgba(5, 13, 18, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 128, 128);
  }
  return new THREE.CanvasTexture(canvas);
}

function colorForNode(node: GraphNode): number {
  if (node.kind === 'hub') return 0xfff8e7;
  if (node.severity === 'critical') return 0xff4d6d;
  if (node.kind === 'module') return 0xf472b6;
  if (node.kind === 'scan') return 0xa78bfa;
  return 0x2dd4bf;
}

export function WorkspaceGraphCanvas({
  nodes,
  edges,
  selectedNodeId,
  zoomLevel,
  onZoomChange,
  motionMode,
  performanceMode = 'auto',
  onSelectNode,
  onHoverNode,
  onReducedEffectsChange,
}: Props) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const zoomRef = useRef(zoomLevel);
  zoomRef.current = zoomLevel;
  const selectRef = useRef(onSelectNode);
  selectRef.current = onSelectNode;
  const hoverRef = useRef(onHoverNode);
  hoverRef.current = onHoverNode;
  const zoomChangeRef = useRef(onZoomChange);
  zoomChangeRef.current = onZoomChange;
  const qualityChangeRef = useRef(onReducedEffectsChange);
  qualityChangeRef.current = onReducedEffectsChange;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: false, alpha: true, powerPreference: 'high-performance' });
    } catch {
      host.classList.add('webgl-unavailable');
      return;
    }

    const width = Math.max(320, host.clientWidth || 640);
    const height = Math.max(280, host.clientHeight || 420);
    const qualityDpr = performanceMode === 'high' ? Math.min(window.devicePixelRatio || 1, 1.5) : Math.min(window.devicePixelRatio || 1, 1.25);
    renderer.setPixelRatio(qualityDpr);
    renderer.setSize(width, height);
    renderer.setClearColor(0x050d12, 0);
    host.append(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(44, width / height, 0.1, 100);
    camera.position.set(0, 1.4, 7.6 / Math.max(0.5, zoomRef.current));
    camera.lookAt(0, 0, 0);

    const graphGroup = new THREE.Group();
    scene.add(graphGroup);
    const sceneData = limitGraphScene(nodes, edges);
    const renderNodes = sceneData.nodes;
    const renderEdges = sceneData.edges;
    host.dataset.nodeCount = String(renderNodes.length);
    host.dataset.aggregated = String(nodes.length > renderNodes.length);

    // Subtle ambient particle dust in the teal void
    const dustPoints: THREE.Vector3[] = [];
    for (let i = 0; i < 160; i++) {
      const theta = (i * 2.39996) % (Math.PI * 2);
      const r = 1.8 + ((i * 37) % 100) / 18;
      const y = (((i * 53) % 100) - 50) / 18;
      dustPoints.push(new THREE.Vector3(Math.cos(theta) * r, y, Math.sin(theta) * r));
    }
    const dust = new THREE.Points(
      new THREE.BufferGeometry().setFromPoints(dustPoints),
      new THREE.PointsMaterial({ color: 0x2dd4bf, size: 0.03, transparent: true, opacity: 0.35 }),
    );
    graphGroup.add(dust);

    const nodeMap = new Map<string, GraphNode>();
    for (const n of renderNodes) nodeMap.set(n.id, n);

    // Edges: luminous gold/cream spokes from hub, cool violet/teal branches
    const spokePositions: number[] = [];
    const spokeColors: number[] = [];
    const branchPositions: number[] = [];
    const branchColors: number[] = [];
    const spokeEdgeRefs: Array<{ edge: (typeof edges)[number]; vertex: number; base: THREE.Color; geometry: THREE.BufferGeometry | null }> = [];
    const branchEdgeRefs: Array<{ edge: (typeof edges)[number]; vertex: number; base: THREE.Color; geometry: THREE.BufferGeometry | null }> = [];
    for (const edge of renderEdges) {
      const src = nodeMap.get(edge.source);
      const dst = nodeMap.get(edge.target);
      if (!src || !dst) continue;
      const targetArr = edge.kind === 'spoke' ? spokePositions : branchPositions;
      targetArr.push(src.x, src.y, src.z, dst.x, dst.y, dst.z);
      const targetColors = edge.kind === 'spoke' ? spokeColors : branchColors;
      const color = new THREE.Color(edge.severity === 'critical' ? 0xff4d6d : edge.kind === 'spoke' ? 0xf7d794 : 0x67e8f9);
      targetColors.push(color.r, color.g, color.b, color.r, color.g, color.b);
      const refs = edge.kind === 'spoke' ? spokeEdgeRefs : branchEdgeRefs;
      refs.push({ edge, vertex: refs.length * 2, base: color.clone(), geometry: null });
    }
    let spokeGeometry: THREE.BufferGeometry | null = null;
    let branchGeometry: THREE.BufferGeometry | null = null;
    if (spokePositions.length) {
      spokeGeometry = new THREE.BufferGeometry();
      spokeGeometry.setAttribute('position', new THREE.Float32BufferAttribute(spokePositions, 3));
      spokeGeometry.setAttribute('color', new THREE.Float32BufferAttribute(spokeColors, 3));
      graphGroup.add(new THREE.LineSegments(spokeGeometry, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.62 })));
    }
    if (branchPositions.length) {
      branchGeometry = new THREE.BufferGeometry();
      branchGeometry.setAttribute('position', new THREE.Float32BufferAttribute(branchPositions, 3));
      branchGeometry.setAttribute('color', new THREE.Float32BufferAttribute(branchColors, 3));
      graphGroup.add(new THREE.LineSegments(branchGeometry, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.42 })));
    }
    spokeEdgeRefs.forEach((ref) => { ref.geometry = spokeGeometry; });
    branchEdgeRefs.forEach((ref) => { ref.geometry = branchGeometry; });
    const edgesByNode = new Map<string, typeof spokeEdgeRefs>();
    for (const ref of [...spokeEdgeRefs, ...branchEdgeRefs]) {
      for (const id of [ref.edge.source, ref.edge.target]) edgesByNode.set(id, [...(edgesByNode.get(id) ?? []), ref]);
    }
    let activeEdgeRefs: typeof spokeEdgeRefs = [];
    const updateEdgeHighlight = (hoveredId: string | null) => {
      const touched = new Set<THREE.BufferGeometry>();
      for (const ref of activeEdgeRefs) {
        const attribute = ref.geometry?.getAttribute('color') as THREE.BufferAttribute | undefined;
        if (!attribute || !ref.geometry) continue;
        attribute.setXYZ(ref.vertex, ref.base.r, ref.base.g, ref.base.b);
        attribute.setXYZ(ref.vertex + 1, ref.base.r, ref.base.g, ref.base.b);
        touched.add(ref.geometry);
      }
      activeEdgeRefs = hoveredId ? edgesByNode.get(hoveredId) ?? [] : [];
      const highlight = new THREE.Color(0xffefbd);
      for (const ref of activeEdgeRefs) {
        const attribute = ref.geometry?.getAttribute('color') as THREE.BufferAttribute | undefined;
        if (!attribute || !ref.geometry) continue;
        attribute.setXYZ(ref.vertex, highlight.r, highlight.g, highlight.b);
        attribute.setXYZ(ref.vertex + 1, highlight.r, highlight.g, highlight.b);
        touched.add(ref.geometry);
      }
      for (const geometry of touched) {
        const attribute = geometry.getAttribute('color') as THREE.BufferAttribute;
        attribute.needsUpdate = true;
      }
    };

    // Hub nebula halo
    const haloTexture = createGlowTexture('rgba(255, 248, 231, 0.95)', 'rgba(245, 158, 11, 0.45)');
    const haloSprite = new THREE.Sprite(
      new THREE.SpriteMaterial({ map: haloTexture, transparent: true, blending: THREE.AdditiveBlending }),
    );
    haloSprite.scale.set(2.1, 2.1, 1);
    graphGroup.add(haloSprite);

    // Interactive node meshes
    const sphereGeom = new THREE.SphereGeometry(1, 12, 8);
    const nodeCloud = new THREE.InstancedMesh(
      sphereGeom,
      // instanceColor supplies the per-node colors. vertexColors would also
      // require a geometry color attribute and multiplies these colors by black.
      new THREE.MeshBasicMaterial({ color: 0xffffff }),
      renderNodes.length,
    );
    const meshToNode = new Map<number, GraphNode>();
    const dummy = new THREE.Object3D();
    const glowPositions: number[] = [];
    const glowColors: number[] = [];
    renderNodes.forEach((node, index) => {
      const isSelected = node.id === selectedNodeId;
      const radius = node.kind === 'hub' ? 0.28 : node.kind === 'module' ? 0.16 : 0.095;
      dummy.position.set(node.x, node.y, node.z);
      dummy.scale.setScalar(isSelected ? radius * 1.3 : radius);
      dummy.updateMatrix();
      nodeCloud.setMatrixAt(index, dummy.matrix);
      nodeCloud.setColorAt(index, new THREE.Color(colorForNode(node)));
      meshToNode.set(index, node);
      glowPositions.push(node.x, node.y, node.z);
      const glowColor = new THREE.Color(colorForNode(node));
      glowColors.push(glowColor.r, glowColor.g, glowColor.b);
    });
    nodeCloud.instanceMatrix.needsUpdate = true;
    if (nodeCloud.instanceColor) nodeCloud.instanceColor.needsUpdate = true;
    graphGroup.add(nodeCloud);
    if (performanceMode === 'low') nodeCloud.count = Math.max(1, Math.ceil(renderNodes.length * 0.35));
    const nodeGlowGeometry = new THREE.BufferGeometry();
    nodeGlowGeometry.setAttribute('position', new THREE.Float32BufferAttribute(glowPositions, 3));
    nodeGlowGeometry.setAttribute('color', new THREE.Float32BufferAttribute(glowColors, 3));
    if (performanceMode === 'low') nodeGlowGeometry.setDrawRange(0, Math.max(1, Math.ceil(renderNodes.length * 0.35)));
    const nodeGlow = new THREE.Points(nodeGlowGeometry, new THREE.PointsMaterial({
      map: createGlowTexture('rgba(255,255,255,.9)', 'rgba(125,211,252,.3)'),
      size: 0.72,
      transparent: true,
      opacity: 0.72,
      vertexColors: true,
      blending: THREE.AdditiveBlending,
      depthWrite: false,
    }));
    graphGroup.add(nodeGlow);

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    const updatePointer = (event: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / Math.max(1, rect.height)) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hit = raycaster.intersectObject(nodeCloud, false)[0];
      return hit?.instanceId === undefined ? null : meshToNode.get(hit.instanceId) ?? null;
    };

    let dragging = false;
    let dragged = false;
    let lastPointer = { x: 0, y: 0 };
    const activePointers = new Map<number, { x: number; y: number }>();
    let pinchDistance = 0;
    let highlightedNodeId: string | null = null;
    let hoveredNodeId: string | null = null;
    let cameraTarget = new THREE.Vector3(0, 0, 0);
    const onPointerDown = (event: PointerEvent) => {
      activePointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
      if (activePointers.size === 2) {
        const points = [...activePointers.values()];
        pinchDistance = Math.hypot(points[0]!.x - points[1]!.x, points[0]!.y - points[1]!.y);
        dragging = false;
        return;
      }
      dragging = true;
      dragged = false;
      lastPointer = { x: event.clientX, y: event.clientY };
      renderer.domElement.setPointerCapture(event.pointerId);
    };

    const onPointerMove = (event: PointerEvent) => {
      if (activePointers.has(event.pointerId)) activePointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
      if (activePointers.size >= 2) {
        const points = [...activePointers.values()];
        const nextDistance = Math.hypot(points[0]!.x - points[1]!.x, points[0]!.y - points[1]!.y);
        if (pinchDistance > 0) {
          const nextZoom = Math.min(2.2, Math.max(0.55, zoomRef.current * nextDistance / pinchDistance));
          zoomRef.current = nextZoom;
          zoomChangeRef.current(nextZoom);
        }
        pinchDistance = nextDistance;
        return;
      }
      if (dragging) {
        const dx = event.clientX - lastPointer.x;
        const dy = event.clientY - lastPointer.y;
        if (Math.abs(dx) + Math.abs(dy) > 2) dragged = true;
        if (dragged) {
          cameraTarget.x -= dx * 0.008;
          cameraTarget.y += dy * 0.008;
        }
        lastPointer = { x: event.clientX, y: event.clientY };
      }
      const hitNode = updatePointer(event);
      if ((hitNode?.id ?? null) !== highlightedNodeId) {
        highlightedNodeId = hitNode?.id ?? null;
        updateEdgeHighlight(highlightedNodeId);
      }
      renderer.domElement.style.cursor = dragging ? 'grabbing' : hitNode ? 'pointer' : 'grab';
      if ((hitNode?.id ?? null) !== hoveredNodeId) {
        hoveredNodeId = hitNode?.id ?? null;
        hoverRef.current(hitNode);
      }
    };
    const onPointerUp = (event: PointerEvent) => {
      activePointers.delete(event.pointerId);
      dragging = false;
      if (activePointers.size < 2) pinchDistance = 0;
    };
    const onPointerLeave = () => {
      highlightedNodeId = null;
      hoveredNodeId = null;
      updateEdgeHighlight(null);
      hoverRef.current(null);
    };
    const onClick = (event: PointerEvent) => {
      if (dragged) { dragged = false; return; }
      const hitNode = updatePointer(event);
      if (hitNode) selectRef.current(hitNode);
    };
    const onWheel = (event: WheelEvent) => {
      event.preventDefault();
      const nextZoom = Math.min(2.2, Math.max(0.55, zoomRef.current * (event.deltaY < 0 ? 1.08 : 0.92)));
      zoomRef.current = nextZoom;
      zoomChangeRef.current(nextZoom);
    };
    renderer.domElement.style.touchAction = 'none';
    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('pointerup', onPointerUp);
    renderer.domElement.addEventListener('pointercancel', onPointerUp);
    renderer.domElement.addEventListener('pointerleave', onPointerLeave);
    renderer.domElement.addEventListener('click', onClick);
    renderer.domElement.addEventListener('wheel', onWheel, { passive: false });

    const onResize = () => {
      if (!host) return;
      const w = Math.max(320, host.clientWidth || 640);
      const h = Math.max(280, host.clientHeight || 420);
      renderer.setSize(w, h);
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
    };
    window.addEventListener('resize', onResize);

    let frame = 0;
    let last = 0;
    let introStart = performance.now();
    let playIntro = true;
    try {
      playIntro = window.sessionStorage.getItem('chinescan-graph-intro-seen') !== '1';
      window.sessionStorage.setItem('chinescan-graph-intro-seen', '1');
    } catch { /* Intro preference is decorative; storage may be unavailable. */ }
    let sampleStart = introStart;
    let sampleFrames = 0;
    let lowFpsSince = 0;
    let highFpsSince = 0;
    let qualityLevel = performanceMode === 'low' ? 2 : 0;
    const applyQualityLevel = (level: number) => {
      qualityLevel = Math.max(0, Math.min(2, level));
      const nodeFraction = qualityLevel === 0 ? 1 : qualityLevel === 1 ? 0.65 : 0.3;
      renderer.setPixelRatio(qualityLevel === 0 ? qualityDpr : qualityLevel === 1 ? Math.min(qualityDpr, 1) : Math.min(qualityDpr, 0.75));
      renderer.setSize(host.clientWidth, host.clientHeight);
      nodeCloud.count = Math.max(1, Math.ceil(renderNodes.length * nodeFraction));
      nodeGlowGeometry.setDrawRange(0, Math.max(1, Math.ceil(renderNodes.length * nodeFraction)));
      branchGeometry?.setDrawRange(0, Math.floor((branchPositions.length / 3) * (qualityLevel === 0 ? 1 : qualityLevel === 1 ? 0.7 : 0.35)));
      dust.visible = qualityLevel < 2;
      if (dust.material instanceof THREE.PointsMaterial) dust.material.opacity = qualityLevel === 0 ? 0.35 : qualityLevel === 1 ? 0.12 : 0;
      host.dataset.quality = qualityLevel > 0 ? 'reduced' : performanceMode === 'high' ? 'high' : 'auto';
      host.dataset.qualityLevel = String(qualityLevel);
      qualityChangeRef.current?.(qualityLevel > 0);
    };
    applyQualityLevel(qualityLevel);
    let disposed = false;
    const render = (now: number) => {
      if (disposed) return;
      if (document.hidden || motionMode !== 'full') return;
      frame = requestAnimationFrame(render);
      if (!isSceneFrameDue(now, last)) return;
      last = now;
      sampleFrames += 1;
      if (now - sampleStart >= 1000) {
        const fps = (sampleFrames * 1000) / (now - sampleStart);
        host.dataset.fps = String(Math.round(fps));
        if (performanceMode === 'auto' && fps < 52) lowFpsSince ||= now;
        else lowFpsSince = 0;
        if (performanceMode === 'auto' && fps > 58) highFpsSince ||= now;
        else highFpsSince = 0;
        const lowerQuality = performanceMode === 'auto' && qualityLevel < 2 && lowFpsSince && now - lowFpsSince > 450;
        const restoreQuality = performanceMode === 'auto' && qualityLevel > 0 && highFpsSince && now - highFpsSince > 8000;
        if (lowerQuality || restoreQuality) {
          applyQualityLevel(qualityLevel + (lowerQuality ? 1 : -1));
          lowFpsSince = 0;
          highFpsSince = 0;
        }
        sampleStart = now;
        sampleFrames = 0;
      }
      const t = now * 0.00008;
      graphGroup.rotation.y = t;
      const introProgress = playIntro ? Math.min(1, Math.max(0, (now - introStart) / 1900)) : 1;
      const easeOut = 1 - (1 - introProgress) ** 3;
      graphGroup.scale.setScalar(Math.max(0.001, easeOut));
      if (introProgress >= 1) host.dataset.introComplete = 'true';
      const targetZ = 7.6 / Math.max(0.5, zoomRef.current);
      camera.position.z += (targetZ - camera.position.z) * 0.12;
      cameraTarget.z = 0;
      camera.lookAt(cameraTarget);
      renderer.render(scene, camera);
    };

    const onVisibility = () => {
      if (!document.hidden && motionMode === 'full' && !disposed) {
        cancelAnimationFrame(frame);
        frame = requestAnimationFrame(render);
      } else {
        cancelAnimationFrame(frame);
      }
    };
    document.addEventListener('visibilitychange', onVisibility);

    if (motionMode === 'full' && !document.hidden) {
      frame = requestAnimationFrame(render);
    } else {
      renderer.render(scene, camera);
    }

    return () => {
      disposed = true;
      cancelAnimationFrame(frame);
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('resize', onResize);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('pointercancel', onPointerUp);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      renderer.domElement.removeEventListener('click', onClick);
      renderer.domElement.removeEventListener('wheel', onWheel);
      scene.traverse((obj) => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.Line || obj instanceof THREE.Points) {
          obj.geometry.dispose();
          const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
          mats.forEach((m) => m.dispose());
        } else if (obj instanceof THREE.Sprite) {
          obj.material.map?.dispose();
          obj.material.dispose();
        }
      });
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [nodes, edges, selectedNodeId, motionMode, performanceMode, onZoomChange]);

  return <div ref={hostRef} className="graph-webgl-host" aria-hidden="true" />;
}
