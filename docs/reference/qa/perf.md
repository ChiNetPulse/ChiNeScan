# Redesign performance notes

Measurements run on the local Windows Playwright Chromium runner at 1920×1080. Its WebGL implementation is software-backed, so it is not representative of a laptop GPU. The browser test records frame intervals and long tasks; these values describe this runner only.

## Before this change

The previous graph profile recorded 5 FPS during interaction (p95 216.7 ms), 26 frames over 50 ms, and 18 long tasks (475 ms maximum). Auto then switched the dashboard to a list, masking graph performance.

## Current behavior and measured result

Auto keeps the graph on screen at every quality level. It steps effects down after sustained slow frames and restores one step only after a longer stable interval. Manual Low is still a graph. The 2D canvas fallback also keeps the same nodes and module click-through when WebGL is unavailable. A visually hidden semantic list supplies screen-reader access without presenting a second visible dashboard.

Quality steps reduce rendered nodes and edges, particles, DPR, bloom and blur. Low caps DPR at 1.25; Auto can reduce it further. Large glass surfaces use a tinted fallback instead of SVG refraction, and visible graph labels are limited to module labels plus the hovered or selected node and its neighbors. The performance menu reports “Reduced effects” when Auto has stepped down.

Latest full Playwright run at 1920×1080 recorded, with High selected during interaction:

- 4 FPS; average frame interval 243.1 ms; p95 and maximum 266.7 ms.
- 8 frames over 50 ms; PerformanceObserver reported no long tasks in that sample.
- Auto then reduced quality and retained the graph: 5 FPS; average frame interval 213.94 ms; p95 and maximum 250 ms; 24 frames over 50 ms; no long tasks reported by PerformanceObserver.

The development 2,000-node stress scene recorded 9 FPS, p95 149.9 ms, 18 frames over 50 ms, and one 451 ms longest graph-phase task while rendering the 500-node cap. Auto reduced effects and kept the graph visible. These software-rendered measurements do not meet 60 FPS. Hardware-accelerated performance on a mid-range laptop has not been measured here, so the 60 FPS target remains unverified on real hardware.

The initial pre-change pointer movement used Playwright's external mouse commands; current measurements dispatch events inside the page to avoid protocol round-trip stalls. Treat before and after numbers as environment diagnostics rather than a controlled benchmark comparison.

The 2,000-node stress harness is development-only; production data is never fabricated. It verifies that Auto reduces graph quality without replacing the graph with another screen.

## Bundle sizes

Latest Vite production build (gzip):

- Initial shell JS: 89.85 KB; CSS: 24.96 KB; HTML: 0.56 KB.
- Lazy graph panel: 9.83 KB; lazy graph canvas: 3.83 KB; 2D fallback: 1.75 KB.
- Shared Three.js scene chunk: 140.88 KB; force-layout worker: 1.25 KB.
- Graph panel, canvas, scene and worker together: about 155.79 KB gzip.

## How to reproduce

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
