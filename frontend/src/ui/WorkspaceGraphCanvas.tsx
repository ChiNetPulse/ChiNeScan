import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import type { GraphEdge, GraphNode } from './graph-data';
import { isSceneFrameDue } from './scene-performance';

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  zoomLevel: number;
  motionMode: 'full' | 'reduced' | 'off';
  onSelectNode: (node: GraphNode) => void;
  onHoverNode: (node: GraphNode | null) => void;
};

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
  motionMode,
  onSelectNode,
  onHoverNode,
}: Props) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const zoomRef = useRef(zoomLevel);
  zoomRef.current = zoomLevel;
  const selectRef = useRef(onSelectNode);
  selectRef.current = onSelectNode;
  const hoverRef = useRef(onHoverNode);
  hoverRef.current = onHoverNode;

  useEffect(() => {
    const host = hostRef.current;
    if (!host || motionMode === 'off') return;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    } catch {
      host.classList.add('webgl-unavailable');
      return;
    }

    const width = Math.max(320, host.clientWidth || 640);
    const height = Math.max(280, host.clientHeight || 420);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.25));
    renderer.setSize(width, height);
    renderer.setClearColor(0x050d12, 0);
    host.append(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(44, width / height, 0.1, 100);
    camera.position.set(0, 1.4, 7.6 / Math.max(0.5, zoomRef.current));
    camera.lookAt(0, 0, 0);

    const graphGroup = new THREE.Group();
    scene.add(graphGroup);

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
    for (const n of nodes) nodeMap.set(n.id, n);

    // Edges: luminous gold/cream spokes from hub, cool violet/teal branches
    const spokePositions: number[] = [];
    const branchPositions: number[] = [];
    for (const edge of edges) {
      const src = nodeMap.get(edge.source);
      const dst = nodeMap.get(edge.target);
      if (!src || !dst) continue;
      const targetArr = edge.kind === 'spoke' ? spokePositions : branchPositions;
      targetArr.push(src.x, src.y, src.z, dst.x, dst.y, dst.z);
    }
    if (spokePositions.length) {
      const spokeGeom = new THREE.BufferGeometry();
      spokeGeom.setAttribute('position', new THREE.Float32BufferAttribute(spokePositions, 3));
      graphGroup.add(
        new THREE.LineSegments(
          spokeGeom,
          new THREE.LineBasicMaterial({ color: 0xf7d794, transparent: true, opacity: 0.52 }),
        ),
      );
    }
    if (branchPositions.length) {
      const branchGeom = new THREE.BufferGeometry();
      branchGeom.setAttribute('position', new THREE.Float32BufferAttribute(branchPositions, 3));
      graphGroup.add(
        new THREE.LineSegments(
          branchGeom,
          new THREE.LineBasicMaterial({ color: 0x67e8f9, transparent: true, opacity: 0.35 }),
        ),
      );
    }

    // Hub nebula halo
    const haloTexture = createGlowTexture('rgba(255, 248, 231, 0.95)', 'rgba(245, 158, 11, 0.45)');
    const haloSprite = new THREE.Sprite(
      new THREE.SpriteMaterial({ map: haloTexture, transparent: true, blending: THREE.AdditiveBlending }),
    );
    haloSprite.scale.set(2.1, 2.1, 1);
    graphGroup.add(haloSprite);

    // Interactive node meshes
    const interactiveMeshes: THREE.Mesh[] = [];
    const meshToNode = new Map<THREE.Object3D, GraphNode>();
    const sphereGeom = new THREE.SphereGeometry(1, 24, 18);

    for (const node of nodes) {
      const isSelected = node.id === selectedNodeId;
      const radius = node.kind === 'hub' ? 0.28 : node.kind === 'module' ? 0.16 : 0.095;
      const mat = new THREE.MeshBasicMaterial({
        color: colorForNode(node),
        transparent: true,
        opacity: isSelected ? 1 : 0.9,
      });
      const mesh = new THREE.Mesh(sphereGeom, mat);
      mesh.position.set(node.x, node.y, node.z);
      mesh.scale.setScalar(isSelected ? radius * 1.3 : radius);
      graphGroup.add(mesh);
      interactiveMeshes.push(mesh);
      meshToNode.set(mesh, node);
    }

    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    const updatePointer = (event: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rect.left) / Math.max(1, rect.width)) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / Math.max(1, rect.height)) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hit = raycaster.intersectObjects(interactiveMeshes, false)[0];
      return hit ? meshToNode.get(hit.object) ?? null : null;
    };

    const onPointerMove = (event: PointerEvent) => {
      const hitNode = updatePointer(event);
      renderer.domElement.style.cursor = hitNode ? 'pointer' : 'default';
      hoverRef.current(hitNode);
    };
    const onClick = (event: PointerEvent) => {
      const hitNode = updatePointer(event);
      if (hitNode) selectRef.current(hitNode);
    };
    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('click', onClick);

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
    let disposed = false;
    const render = (now: number) => {
      if (disposed) return;
      if (document.hidden || motionMode !== 'full') return;
      frame = requestAnimationFrame(render);
      if (!isSceneFrameDue(now, last)) return;
      last = now;
      const t = now * 0.00018;
      graphGroup.rotation.y = t;
      const targetZ = 7.6 / Math.max(0.5, zoomRef.current);
      camera.position.z += (targetZ - camera.position.z) * 0.12;
      camera.lookAt(0, 0, 0);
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
      renderer.domElement.removeEventListener('click', onClick);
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
  }, [nodes, edges, selectedNodeId, motionMode]);

  return <div ref={hostRef} className="graph-webgl-host" aria-hidden="true" />;
}
