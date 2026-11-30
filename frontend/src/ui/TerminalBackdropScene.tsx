import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { isSceneFrameDue, shouldReduceSceneQuality } from './scene-performance';

type Props = { mode: 'full' | 'reduced' };

/** Decorative dotted globe shared by authentication and workstation pages. */
export function TerminalBackdropScene({ mode }: Props) {
  const host = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = host.current;
    if (!root) return;
    let renderer: THREE.WebGLRenderer;
    try { renderer = new THREE.WebGLRenderer({ alpha: true, antialias: false, powerPreference: 'low-power' }); }
    catch { root.classList.add('webgl-unavailable'); return; }
    const camera = new THREE.PerspectiveCamera(42, window.innerWidth / window.innerHeight, .1, 100);
    const resize = () => { renderer.setSize(window.innerWidth, window.innerHeight); camera.aspect = window.innerWidth / window.innerHeight; camera.updateProjectionMatrix(); };
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.2)); renderer.setClearColor(0x050b14, 0); root.append(renderer.domElement); camera.position.set(0, .2, 7.5); resize();
    const scene = new THREE.Scene(); const globe = new THREE.Group(); globe.position.set(1.1, .1, -.2); scene.add(globe); const radius = 1.55;
    const dots: THREE.Vector3[] = []; const count = mode === 'full' ? 850 : 260;
    for (let i = 0; i < count; i++) { const y = 1 - (i / (count - 1)) * 2; const r = Math.sqrt(Math.max(0, 1 - y * y)); const a = Math.PI * (3 - Math.sqrt(5)) * i; dots.push(new THREE.Vector3(Math.cos(a) * r * radius, y * radius, Math.sin(a) * r * radius)); }
    globe.add(new THREE.Points(new THREE.BufferGeometry().setFromPoints(dots), new THREE.PointsMaterial({ color: 0x58dfd1, size: mode === 'full' ? .026 : .036, transparent: true, opacity: .68 })));
    const gridMaterial = new THREE.LineBasicMaterial({ color: 0x2b98a3, transparent: true, opacity: .22 });
    for (let lat = -2; lat <= 2; lat++) { const curve = new THREE.EllipseCurve(0, 0, radius, Math.max(.18, radius * Math.cos(lat * .32)), 0, Math.PI * 2); globe.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(96).map((p) => new THREE.Vector3(p.x, lat * .52, p.y))), gridMaterial)); }
    for (let lon = 0; lon < 6; lon++) { const points: THREE.Vector3[] = []; const angle = lon * Math.PI / 6; for (let i = 0; i <= 64; i++) { const lat = -Math.PI / 2 + i * Math.PI / 64; points.push(new THREE.Vector3(radius * Math.cos(lat) * Math.cos(angle), radius * Math.sin(lat), radius * Math.cos(lat) * Math.sin(angle))); } globe.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(points), gridMaterial)); }
    const orbit = new THREE.Group(); scene.add(orbit); const orbitMaterial = new THREE.LineBasicMaterial({ color: 0x68dcca, transparent: true, opacity: .3 });
    for (const tilt of [-.42, .3, .7]) { const curve = new THREE.EllipseCurve(0, 0, 2.35, .72, 0, Math.PI * 2); const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(96).map((p) => new THREE.Vector3(p.x, p.y, 0))), orbitMaterial); line.rotation.x = tilt; line.rotation.z = tilt * .45; orbit.add(line); }
    const glyphs = ['⌂', '▧', '⌘', '≋', '◇', '◎', '◈', '⚡']; const icons: THREE.Sprite[] = [];
    glyphs.forEach((glyph, index) => { const canvas = document.createElement('canvas'); canvas.width = 96; canvas.height = 96; const ctx = canvas.getContext('2d'); if (!ctx) return; ctx.fillStyle = index === glyphs.length - 1 ? '#e4c066' : '#8cf3e0'; ctx.font = 'bold 48px Segoe UI, sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle'; ctx.fillText(glyph, 48, 48); const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(canvas), transparent: true, opacity: .84 })); sprite.scale.set(.34, .34, 1); icons.push(sprite); orbit.add(sprite); });
    let frame = 0, last = 0, disposed = false, sampleStart = 0, renderedFrames = 0, lowFpsSince = 0;
    root.dataset.quality = mode;
    const render = (now: number) => { if (disposed) return; frame = requestAnimationFrame(render); if (mode === 'reduced' || !isSceneFrameDue(now, last)) return; last = now; const t = now * .00012; globe.rotation.y = t; orbit.rotation.y = t * .65; icons.forEach((sprite, i) => { const a = t * 2.1 + i * Math.PI * 2 / icons.length; sprite.position.set(Math.cos(a) * 2.35, Math.sin(a) * .72, Math.sin(a) * .4); }); renderer.render(scene, camera); renderedFrames += 1; if (!sampleStart) sampleStart = now; if (now - sampleStart >= 1_000) { const fps = Math.round(renderedFrames * 1_000 / (now - sampleStart)); root.dataset.fps = String(fps); if (fps < 40) { if (!lowFpsSince) lowFpsSince = now; if (shouldReduceSceneQuality(fps, lowFpsSince, now)) root.dataset.quality = 'reduced'; } else { lowFpsSince = 0; root.dataset.quality = 'full'; } sampleStart = now; renderedFrames = 0; } };
    window.addEventListener('resize', resize); if (mode === 'full') frame = requestAnimationFrame(render); else renderer.render(scene, camera);
    return () => { disposed = true; cancelAnimationFrame(frame); window.removeEventListener('resize', resize); scene.traverse((object) => { if (object instanceof THREE.Mesh || object instanceof THREE.Line || object instanceof THREE.Points) { object.geometry.dispose(); const materials = Array.isArray(object.material) ? object.material : [object.material]; materials.forEach((material) => material.dispose()); } }); renderer.dispose(); renderer.domElement.remove(); };
  }, [mode]);
  return <div ref={host} className="terminal-scene" aria-hidden="true" />;
}
