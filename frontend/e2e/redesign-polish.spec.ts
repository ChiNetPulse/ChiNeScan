import { expect, test, type Page } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

const fixtures = JSON.parse(process.env.CHINESCAN_BROWSER_TEST_URLS ?? '{}') as { standard?: { url: string; email: string; password: string } };

async function signIn(page: Page, width: number, height: number) {
  if (!fixtures.standard) throw new Error('The local authenticated browser fixture is unavailable.');
  await page.setViewportSize({ width, height });
  await page.goto(fixtures.standard.url);
  await page.getByLabel('Email').fill(fixtures.standard.email);
  await page.getByLabel('Password').fill(fixtures.standard.password);
  await page.getByRole('button', { name: /^Sign in/ }).click();
}

async function save(page: Page, name: string) {
  const path = resolve(process.cwd(), '..', 'docs', 'reference', 'qa', name);
  await mkdir(dirname(path), { recursive: true });
  await page.screenshot({ path, fullPage: false });
}

function overlap(a: { x: number; y: number; width: number; height: number }, b: { x: number; y: number; width: number; height: number }) {
  return a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y;
}

test('module labels and hub stay collision-free at desktop breakpoints', async ({ page }) => {
  await signIn(page, 1280, 720);
  await expect(page.getByRole('region', { name: 'Interactive workspace graph' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Performance mode' }).selectOption('high');
  await expect(page.locator('[data-module-label]').first()).toBeVisible();
  for (const viewport of [{ width: 1280, height: 720 }, { width: 1440, height: 900 }, { width: 1920, height: 1080 }, { width: 768, height: 1024 }]) {
    await page.setViewportSize(viewport);
    await page.waitForTimeout(120);
    const labels = await page.locator('[data-module-label]').evaluateAll((elements) => elements.map((element) => {
      const rect = element.getBoundingClientRect();
      return { name: element.getAttribute('data-module-label'), x: rect.x, y: rect.y, width: rect.width, height: rect.height };
    }));
    const hub = await page.locator('.graph-hub-label').boundingBox();
    expect(labels.length, `module labels at ${viewport.width}x${viewport.height}`).toBeGreaterThanOrEqual(8);
    expect(hub).not.toBeNull();
    for (let index = 0; index < labels.length; index += 1) {
      expect(overlap(labels[index]!, hub!), `${labels[index]!.name} overlaps hub at ${viewport.width}x${viewport.height}`).toBe(false);
      for (let other = index + 1; other < labels.length; other += 1) {
        expect(overlap(labels[index]!, labels[other]!), `${labels[index]!.name} overlaps ${labels[other]!.name} at ${viewport.width}x${viewport.height}`).toBe(false);
      }
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    if (viewport.width === 1280) await save(page, 'stage7-desktop-home-1280x720.png');
  }
});

test('slow desktop frames never replace the graph with a visible list or table', async ({ page }) => {
  await signIn(page, 1280, 720);
  await page.getByRole('combobox', { name: 'Performance mode' }).selectOption('auto');
  for (const viewport of [{ width: 1280, height: 720 }, { width: 1440, height: 900 }, { width: 1920, height: 1080 }]) {
    await page.setViewportSize(viewport);
    await page.waitForTimeout(120);
    const slowFrames = await page.evaluate(async () => {
      let delayedFrames = 0;
      for (let index = 0; index < 8; index += 1) {
        await new Promise<void>((resolve) => requestAnimationFrame(() => {
          const started = performance.now();
          while (performance.now() - started < 70) { /* Simulate a slow frame in this browser test only. */ }
          if (performance.now() - started >= 50) delayedFrames += 1;
          resolve();
        }));
      }
      return delayedFrames;
    });
    expect(slowFrames).toBeGreaterThan(0);
    await expect(page.locator('.graph-webgl-host canvas, .graph-2d-canvas').first()).toBeVisible();
    await expect(page.locator('.scene-list-view, .graph-stage table')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'List view' })).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Graph view' })).toHaveCount(0);
    expect(await page.locator('.graph-stage').evaluate((element) => !!element.querySelector('.graph-node-list'))).toBe(true);
  }
});

test('WebGL unavailable uses an interactive 2D graph canvas', async ({ page }) => {
  await page.addInitScript(() => {
    const original = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (type: string, ...args: unknown[]) {
      if (type === 'webgl' || type === 'webgl2') return null;
      return (original as (...values: unknown[]) => unknown).apply(this, [type, ...args]);
    } as typeof HTMLCanvasElement.prototype.getContext;
  });
  await signIn(page, 1280, 720);
  await expect(page.locator('.graph-2d-canvas')).toBeVisible();
  await expect(page.locator('.graph-webgl-host')).toHaveCount(0);
  await page.getByRole('region', { name: 'Interactive workspace graph' }).locator('[data-module-label="Code Assessment"]').click();
  await expect(page.getByRole('region', { name: 'Code Assessment orb view' })).toBeVisible();
});

test('phone receives the static overview and desktop gate; tablet keeps desktop scene', async ({ page }) => {
  await signIn(page, 390, 844);
  await expect(page.locator('.mobile-overview-lite')).toBeVisible();
  await expect(page.locator('.graph-webgl-host')).toHaveCount(0);
  await expect(page.locator('.graph-toolbar')).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Modules' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Recent scans' })).toBeVisible();
  await save(page, 'stage7-phone-overview-lite-390x844.png');
  for (const viewport of [{ width: 360, height: 740 }, { width: 390, height: 844 }, { width: 430, height: 932 }]) {
    await page.setViewportSize(viewport);
    await expect(page.locator('.mobile-overview-lite')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: /New Assessment/ }).click();
  const dialog = page.getByRole('dialog', { name: 'Desktop workspace' });
  await expect(dialog).toContainText('ChiNeScan is designed for desktop. Open this workspace on a desktop or laptop for the full experience.');
  await save(page, 'stage7-phone-desktop-notice-390x844.png');
  await expect(dialog.getByRole('button', { name: 'Copy link' })).toBeVisible();
  await dialog.getByRole('button', { name: 'Got it' }).click();
  await page.setViewportSize({ width: 768, height: 1024 });
  await expect(page.locator('.mobile-overview-lite')).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Interactive workspace graph' })).toBeVisible();
  await expect(page.locator('.graph-toolbar')).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});
