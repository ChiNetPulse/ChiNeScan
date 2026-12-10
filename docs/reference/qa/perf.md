# Redesign performance notes

Measurements captured on the local Windows Playwright Chromium runner at 1920×1080. The runner's WebGL implementation is software-backed and is not representative of a mid-range laptop GPU; values below are reported as observed.

## Before changes

The pre-change dashboard graph was profiled for five seconds while Playwright moved the pointer across the graph:

- Browser animation frames: 27 in 5 seconds (about 5 FPS)
- Average frame interval: 189.21 ms; p95: 216.7 ms; maximum: 233.3 ms
- Frames over 50 ms: 26
- Long tasks over 50 ms: 18; longest: 475 ms

## After changes

The updated graph now caps rendering at 500 nodes, updates hover state only when the selected node changes, updates only adjacent edge colors, avoids per-frame instance-buffer writes, runs force settling in a Web Worker, and drops antialiasing/resolution/particle work in Auto mode. On this runner, the WebGL implementation is software-backed. Auto detects that renderer and opens the accessible List view; selecting High still allows the 3D scene for visual QA.

With High selected, the latest browser sample of the graph interaction path recorded:

- Browser animation frames: 10 in 2 seconds (about 5 FPS)
- Average frame interval: 198.09 ms; p95: 249.9 ms; maximum: 249.9 ms
- Frames over 50 ms: 10
- Long tasks during the measured interval: 4; longest: 54 ms

After switching back to Auto, the accessible list view recorded 54 FPS, p95 16.8 ms, with two frames over 50 ms and no long tasks. The graph renderer itself did not meet the 60 FPS target on this runner. The 2,000-node graph stress test recorded 7 FPS at p95 166.7 ms while rendering its capped 500 nodes, with 14 frames over 50 ms and a 598 ms longest graph-phase task; Auto then selected List view, which measured 61 FPS with zero frames over 50 ms. These results are specific to the local software-rendered browser. Graph performance on a hardware-accelerated mid-range laptop remains unverified.

The initial pre-change pointer movement used Playwright's external mouse commands; the after measurement dispatches pointer events inside the page to avoid protocol round-trip stalls. Treat the before and after numbers as environment diagnostics, not a controlled benchmark comparison.

## Bundle sizes

Latest Vite production build (gzip sizes):

- Initial shell JS: 89.74 KB; CSS: 25.21 KB; HTML: 0.57 KB; total: about 115.52 KB gzip.
- Lazy graph panel: 10.30 KB.
- Lazy graph canvas: 3.79 KB.
- Shared Three.js scene chunk: 140.88 KB.
- Worker force-layout chunk: 1.25 KB.
- Graph plus its rendering dependency: about 154.97 KB gzip, below the 450 KB budget (excluding the small worker chunk).

The dev-only stress harness is dynamically loaded only from the Vite development server at `/__dev/scene-stress`; the production build omits that module.

## How to reproduce

```powershell
cd frontend
npm run build
npm run test:e2e -- --project=chromium-production e2e/redesign-performance.spec.ts
npm run test:e2e -- --project=chromium-dev-stress e2e/dev-scene-stress.spec.ts
```
