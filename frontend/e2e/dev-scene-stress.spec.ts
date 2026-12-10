import { expect, test } from '@playwright/test';

test('development-only 2,000 node stress scene stays capped and auto-falls back when needed', async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto('http://127.0.0.1:3000/__dev/scene-stress');
  await expect(page.getByLabel('Synthetic node count')).toContainText('2000 nodes');
  await expect(page.locator('.graph-webgl-host')).toHaveAttribute('data-node-count', '500');
  await expect(page.locator('.graph-webgl-host')).toHaveAttribute('data-aggregated', 'true');
  const stressMeasurement = await page.evaluate(async () => {
    const host = document.querySelector<HTMLElement>('.graph-webgl-host');
    const values: number[] = [];
    const tasks: number[] = [];
    const observer = new PerformanceObserver((list) => list.getEntries().forEach((entry) => tasks.push(entry.duration)));
    observer.observe({ type: 'longtask', buffered: true });
    let previous = performance.now();
    const started = previous;
    await new Promise<void>((resolve) => {
      const frame = (now: number) => {
        values.push(now - previous);
        previous = now;
        if (now - started >= 2000) resolve(); else requestAnimationFrame(frame);
      };
      requestAnimationFrame(frame);
    });
    observer.disconnect();
    const sorted = [...values].sort((a, b) => a - b);
    return { fps: Math.round(values.length / (values.reduce((sum, value) => sum + value, 0) / 1000)), p95FrameMs: +(sorted[Math.floor(sorted.length * .95)] ?? 0).toFixed(2), framesOver50ms: values.filter((value) => value > 50).length, longestTaskMs: +Math.max(0, ...tasks).toFixed(2), renderedNodes: Number(host?.dataset.nodeCount ?? 0) };
  });
  console.log(`SCENE_STRESS_2000 ${JSON.stringify(stressMeasurement)}`);
  await page.waitForFunction(() => !!document.querySelector('[aria-label="Weak device fallback"]') || Number(document.querySelector<HTMLElement>('.graph-webgl-host')?.dataset.fps ?? 0) >= 50, null, { timeout: 20_000 });
  const fallback = !!await page.locator('[aria-label="Weak device fallback"]').count();
  if (fallback) {
    await expect(page.getByText(/Auto selected the list view/)).toBeVisible();
    const fallbackFrames = await page.evaluate(async () => {
      const values: number[] = [];
      let previous = performance.now();
      const started = previous;
      await new Promise<void>((resolve) => {
        const frame = (now: number) => { values.push(now - previous); previous = now; if (now - started >= 2000) resolve(); else requestAnimationFrame(frame); };
        requestAnimationFrame(frame);
      });
      const elapsed = values.reduce((sum, value) => sum + value, 0);
      return { fps: Math.round(values.length / (elapsed / 1000)), framesOver50ms: values.filter((value) => value > 50).length };
    });
    console.log(`SCENE_STRESS_FALLBACK_AFTER ${JSON.stringify(fallbackFrames)}`);
    expect(fallbackFrames.fps).toBeGreaterThan(45);
    expect(fallbackFrames.framesOver50ms).toBeLessThan(3);
  }
  expect(stressMeasurement.renderedNodes).toBe(500);
});
