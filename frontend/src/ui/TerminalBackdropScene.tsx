import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { isSceneFrameDue, shouldReduceSceneQuality } from './scene-performance';

type Props = { mode: 'full' | 'reduced' };

// Coarse natural earth outlines, in longitude/latitude degrees. The shapes are
// projected onto the globe so the continents keep their curvature and depth.
const LANDMASSES: ReadonlyArray<ReadonlyArray<readonly [number, number]>> = [
  [[-168, 66], [-145, 72], [-125, 57], [-118, 49], [-124, 40], [-110, 31], [-105, 22], [-97, 19], [-90, 16], [-83, 9], [-77, 8], [-80, 20], [-74, 24], [-80, 32], [-75, 40], [-66, 45], [-58, 51], [-65, 59], [-82, 61], [-94, 69], [-112, 73], [-130, 70], [-145, 72]],
  [[-81, 12], [-72, 10], [-64, 4], [-50, 1], [-35, -8], [-40, -22], [-49, -31], [-54, -42], [-68, -56], [-75, -45], [-72, -27], [-77, -12]],
  [[-17, 36], [0, 38], [10, 34], [25, 32], [34, 22], [43, 12], [51, 11], [44, 1], [40, -12], [32, -27], [18, -35], [9, -34], [2, -27], [-7, -18], [-14, -5], [-17, 12], [-7, 20], [-17, 27]],
  [[-11, 36], [-9, 44], [-1, 50], [5, 55], [-5, 59], [-10, 65], [-24, 66], [-31, 72], [-20, 78], [2, 71], [23, 71], [37, 68], [48, 59], [60, 58], [68, 64], [83, 72], [104, 76], [125, 72], [145, 63], [164, 60], [179, 52], [164, 44], [145, 42], [135, 35], [121, 32], [119, 24], [108, 21], [105, 9], [97, 8], [92, 21], [80, 8], [77, 26], [68, 25], [58, 23], [51, 12], [44, 28], [37, 37], [29, 41], [18, 39], [12, 44], [5, 43], [0, 40], [-5, 43], [-11, 36]],
  [[113, -11], [130, -12], [143, -17], [154, -28], [150, -39], [137, -43], [123, -35], [114, -25]],
];

function spherePoint(longitude: number, latitude: number, radius: number): THREE.Vector3 {
  const lon = longitude * Math.PI / 180;
  const lat = latitude * Math.PI / 180;
  return new THREE.Vector3(
    radius * Math.cos(lat) * Math.sin(lon),
    radius * Math.sin(lat),
    radius * Math.cos(lat) * Math.cos(lon),
  );
}

function addLandmasses(globe: THREE.Group, radius: number) {
  const fill = new THREE.MeshBasicMaterial({ color: 0x2a9a93, transparent: true, opacity: .72, side: THREE.DoubleSide, depthWrite: false });
  const outline = new THREE.LineBasicMaterial({ color: 0x80e5d0, transparent: true, opacity: .82 });
  for (const points of LANDMASSES) {
    const shape = new THREE.Shape();
    points.forEach(([longitude, latitude], index) => {
      const x = longitude * Math.PI / 180;
      const y = latitude * Math.PI / 180;
      if (index === 0) shape.moveTo(x, y); else shape.lineTo(x, y);
    });
    shape.closePath();
    const geometry = new THREE.ShapeGeometry(shape);
    const position = geometry.getAttribute('position');
    for (let index = 0; index < position.count; index++) {
      const point = spherePoint(position.getX(index) * 180 / Math.PI, position.getY(index) * 180 / Math.PI, radius * 1.006);
      position.setXYZ(index, point.x, point.y, point.z);
    }
    geometry.computeVertexNormals();
    globe.add(new THREE.Mesh(geometry, fill));
    const outlinePoints = points.map(([longitude, latitude]) => spherePoint(longitude, latitude, radius * 1.012));
    outlinePoints.push(outlinePoints[0]);
    globe.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(outlinePoints), outline));
  }
}

/** Decorative, shared 3D globe for authentication and workstation pages. */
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
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.2));
    renderer.setClearColor(0x050b14, 0);
    root.append(renderer.domElement);
    camera.position.set(0, .2, 7.5);
    resize();

    const scene = new THREE.Scene();
    const globe = new THREE.Group();
    globe.position.set(0, .12, -.2);
    scene.add(globe);
    const radius = window.innerWidth < 700 ? 1.25 : 1.55;
    globe.add(new THREE.Mesh(
      new THREE.SphereGeometry(radius, 40, 32),
      new THREE.MeshBasicMaterial({ color: 0x071925, transparent: true, opacity: .74 }),
    ));
    const dots: THREE.Vector3[] = [];
    const count = mode === 'full' ? (window.innerWidth < 700 ? 280 : 620) : 180;
    for (let index = 0; index < count; index++) {
      const y = 1 - (index / (count - 1)) * 2;
      const r = Math.sqrt(Math.max(0, 1 - y * y));
      const angle = Math.PI * (3 - Math.sqrt(5)) * index;
      dots.push(new THREE.Vector3(Math.cos(angle) * r * radius, y * radius, Math.sin(angle) * r * radius));
    }
    const dotCloud = new THREE.Points(
      new THREE.BufferGeometry().setFromPoints(dots),
      new THREE.PointsMaterial({ color: 0x58dfd1, size: mode === 'full' ? .021 : .03, transparent: true, opacity: .34 }),
    );
    globe.add(dotCloud);
    addLandmasses(globe, radius);

    const gridMaterial = new THREE.LineBasicMaterial({ color: 0x2b98a3, transparent: true, opacity: .22 });
    for (let latitude = -2; latitude <= 2; latitude++) {
      const curve = new THREE.EllipseCurve(0, 0, radius, Math.max(.18, radius * Math.cos(latitude * .32)), 0, Math.PI * 2);
      globe.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(96).map((point) => new THREE.Vector3(point.x, latitude * .52, point.y))), gridMaterial));
    }
    for (let longitude = 0; longitude < 6; longitude++) {
      const points: THREE.Vector3[] = [];
      const angle = longitude * Math.PI / 6;
      for (let index = 0; index <= 64; index++) {
        const latitude = -Math.PI / 2 + index * Math.PI / 64;
        points.push(new THREE.Vector3(radius * Math.cos(latitude) * Math.cos(angle), radius * Math.sin(latitude), radius * Math.cos(latitude) * Math.sin(angle)));
      }
      globe.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints(points), gridMaterial));
    }

    const orbit = new THREE.Group();
    scene.add(orbit);
    const orbitMaterial = new THREE.LineBasicMaterial({ color: 0x68dcca, transparent: true, opacity: .3 });
    for (const tilt of [-.42, .3, .7]) {
      const curve = new THREE.EllipseCurve(0, 0, 2.35, .72, 0, Math.PI * 2);
      const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(curve.getPoints(96).map((point) => new THREE.Vector3(point.x, point.y, 0))), orbitMaterial);
      line.rotation.x = tilt;
      line.rotation.z = tilt * .45;
      orbit.add(line);
    }
    // Keep the orbital marks in sync with symbols used in the active workspace navigation.
    const glyphs = ['⌂', '▤', '◈', '⚡', '◉', '▧', '⌘', '≋', '◇', '◎', '⌕', '◈', '▤', '◉', '▦', '◉'];
    const icons: THREE.Sprite[] = [];
    glyphs.forEach((glyph) => {
      const canvas = document.createElement('canvas');
      canvas.width = 96;
      canvas.height = 96;
      const context = canvas.getContext('2d');
      if (!context) return;
      context.fillStyle = '#8cf3e0';
      context.font = 'bold 48px Segoe UI, sans-serif';
      context.textAlign = 'center';
      context.textBaseline = 'middle';
      context.fillText(glyph, 48, 48);
      const texture = new THREE.CanvasTexture(canvas);
      const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: texture, transparent: true, opacity: .84 }));
      sprite.scale.set(.3, .3, 1);
      icons.push(sprite);
      orbit.add(sprite);
    });

    let frame = 0, last = 0, disposed = false, sampleStart = 0, renderedFrames = 0, lowFpsSince = 0;
    root.dataset.quality = mode;
    const render = (now: number) => {
      if (disposed) return;
      frame = requestAnimationFrame(render);
      if (mode === 'reduced' || !isSceneFrameDue(now, last)) return;
      last = now;
      const time = now * .00012;
      globe.rotation.y = time;
      orbit.rotation.y = time * .65;
      icons.forEach((sprite, index) => {
        const angle = time * 1.35 + index * Math.PI * 2 / icons.length;
        sprite.position.set(Math.cos(angle) * 2.35, Math.sin(angle) * .72, Math.sin(angle) * .4);
      });
      renderer.render(scene, camera);
      renderedFrames += 1;
      if (!sampleStart) sampleStart = now;
      if (now - sampleStart >= 1_000) {
        const fps = Math.round(renderedFrames * 1_000 / (now - sampleStart));
        root.dataset.fps = String(fps);
        if (fps < 40) {
          if (!lowFpsSince) lowFpsSince = now;
          if (shouldReduceSceneQuality(fps, lowFpsSince, now)) {
            root.dataset.quality = 'reduced';
            renderer.setPixelRatio(1);
            dotCloud.visible = false;
          }
        } else {
          lowFpsSince = 0;
          root.dataset.quality = 'full';
          dotCloud.visible = true;
        }
        sampleStart = now;
        renderedFrames = 0;
      }
    };
    window.addEventListener('resize', resize);
    if (mode === 'full') frame = requestAnimationFrame(render); else renderer.render(scene, camera);
    return () => {
      disposed = true;
      cancelAnimationFrame(frame);
      window.removeEventListener('resize', resize);
      scene.traverse((object) => {
        if (object instanceof THREE.Mesh || object instanceof THREE.Line || object instanceof THREE.Points) {
          object.geometry.dispose();
          const materials = Array.isArray(object.material) ? object.material : [object.material];
          materials.forEach((material) => {
            if (material instanceof THREE.SpriteMaterial && material.map) material.map.dispose();
            material.dispose();
          });
        }
      });
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [mode]);
  return <div ref={host} className="terminal-scene" aria-hidden="true" />;
}
