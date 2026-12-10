import { expect, test } from '@playwright/test';

const urls = JSON.parse(process.env.CHINESCAN_BROWSER_TEST_URLS ?? '{}') as {
  standard?: { url: string; email: string; password: string };
};

type ScenePerformance = {
  fps: number;
  frames: number;
  averageFrameMs: number;
  p95FrameMs: number;
  maxFrameMs: number;
  framesOver50ms: number;
  longTasksOver50ms: number;
  longestTaskMs: number;
  rendererFps: number;
  quality: string;
  renderedNodes: number;
  visibleList: boolean;
};

async function measureScene(page: import('@playwright/test').Page, durationMs: number): Promise<ScenePerformance> {
  return page.evaluate(async (duration) => {
    const frameTimes: number[] = [];
    const longTasks: number[] = [];
    const started = performance.now();
    const observer = typeof PerformanceObserver === 'undefined' ? null : new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) if (entry.startTime >= started && entry.duration >= 50) longTasks.push(entry.duration);
    });
    observer?.observe({ type: 'longtask', buffered: true });
    const canvas = document.querySelector<HTMLCanvasElement>('.graph-webgl-host canvas');
    const bounds = canvas?.getBoundingClientRect();
    let previous = started;
    let pointerIndex = 0;
    await new Promise<void>((resolve) => {
      const frame = (now: number) => {
        frameTimes.push(now - previous);
        previous = now;
        if (canvas && bounds && frameTimes.length % 3 === 0) {
          const x = bounds.left + 30 + ((pointerIndex * 37) % Math.max(1, bounds.width - 60));
          const y = bounds.top + 30 + ((pointerIndex * 53) % Math.max(1, bounds.height - 60));
          canvas.dispatchEvent(new PointerEvent('pointermove', { clientX: x, clientY: y, pointerId: 1, bubbles: true }));
          pointerIndex += 1;
        }
        if (now - started >= duration) resolve();
        else requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
    });
    observer?.disconnect();
    const ordered = [...frameTimes].sort((a, b) => a - b);
    const elapsed = frameTimes.reduce((sum, value) => sum + value, 0);
    return {
      fps: Math.round(frameTimes.length / (elapsed / 1000)),
      frames: frameTimes.length,
      averageFrameMs: +(elapsed / Math.max(1, frameTimes.length)).toFixed(2),
      p95FrameMs: +(ordered[Math.floor(ordered.length * 0.95)] ?? 0).toFixed(2),
      maxFrameMs: +(ordered.at(-1) ?? 0).toFixed(2),
      framesOver50ms: frameTimes.filter((value) => value > 50).length,
      longTasksOver50ms: longTasks.length,
      longestTaskMs: +Math.max(0, ...longTasks).toFixed(2),
      rendererFps: Number(document.querySelector<HTMLElement>('.graph-webgl-host')?.dataset.fps ?? 0),
      quality: document.querySelector<HTMLElement>('.graph-webgl-host')?.dataset.quality ?? 'unknown',
      renderedNodes: Number(document.querySelector<HTMLElement>('.graph-webgl-host')?.dataset.nodeCount ?? 0),
      visibleList: [...document.querySelectorAll<HTMLElement>('.scene-list-view, .graph-stage table')].some((element) => element.getClientRects().length > 0),
    };
  }, durationMs);
}

test('profiles graph interactions at 1080p with browser performance entries', async ({ page }) => {
  const fixture = urls.standard;
  expect(fixture).toBeDefined();
  if (!fixture) throw new Error('Standard local browser fixture is unavailable.');
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto(fixture.url);
  await page.getByLabel('Email').fill(fixture.email);
  await page.getByLabel('Password').fill(fixture.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('combobox', { name: 'Performance mode' }).selectOption('high');
  await expect(page.locator('.graph-webgl-host canvas')).toBeVisible();
  await expect(page.locator('.graph-webgl-host')).toHaveAttribute('data-intro-complete', 'true');
  const graphInteraction = await measureScene(page, 1800);
  console.log(`SCENE_PERFORMANCE_GRAPH_INTERACTION ${JSON.stringify(graphInteraction)}`);
  await page.getByRole('combobox', { name: 'Performance mode' }).selectOption('auto');
  await page.waitForFunction(() => {
    const host = document.querySelector<HTMLElement>('.graph-webgl-host');
    return host?.dataset.quality === 'reduced' || Number(host?.dataset.fps ?? 0) >= 50;
  }, null, { timeout: 15_000 });

  const result = await measureScene(page, 5000);
  console.log(`SCENE_PERFORMANCE_AFTER ${JSON.stringify(result)}`);
  expect(result.frames).toBeGreaterThan(1);
  expect(result.fps > 45 || result.quality === 'reduced', 'Auto must sustain interactive frame cadence or reduce graphics quality').toBe(true);
  expect(result.visibleList).toBe(false);
  await expect(page.getByRole('button', { name: 'List view' })).toHaveCount(0);
  if (result.quality === 'reduced') await expect(page.getByRole('status').filter({ hasText: 'Reduced effects' })).toBeVisible();
  expect(result.renderedNodes).toBeLessThanOrEqual(500);
});
