import { expect, test } from '@playwright/test';

const urls = JSON.parse(process.env.CHINESCAN_BROWSER_TEST_URLS ?? '{}') as {
  standard?: { url: string; email: string; password: string };
};

test('full-screen graph shell stays keyboard operable and exposes its data as a list', async ({ page }) => {
  const fixture = urls.standard;
  expect(fixture).toBeDefined();
  if (!fixture) throw new Error('Standard local browser fixture is unavailable.');
  await page.goto(fixture.url);
  await page.getByLabel('Email').fill(fixture.email);
  await page.getByLabel('Password').fill(fixture.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('combobox', { name: 'Background animation' }).selectOption('full');
  await page.getByRole('combobox', { name: 'Performance mode' }).selectOption('high');
  await expect(page.locator('[data-module-label]').first()).toBeVisible();
  await expect(page.locator('.video-shell')).toHaveClass(/is-graph-home/);
  await expect(page.getByRole('region', { name: 'Interactive workspace graph' })).toBeVisible();
  await expect(page.locator('nav.video-dock')).toHaveCount(1);
  await expect(page.locator('nav.video-dock')).toBeVisible();
  await expect(page.locator('.sidebar')).toHaveCount(0);
  await expect(page.locator('.overview-grid')).toHaveCount(0);

  await expect(page.locator('.graph-webgl-host')).toHaveAttribute('data-intro-complete', 'true');
  await page.screenshot({ path: 'test-results/workspace-graph-home.png', fullPage: true });
  await page.getByRole('searchbox', { name: 'Filter workspace graph' }).fill('Synthetic');
  await expect(page.getByRole('region', { name: 'Graph search results' })).toBeVisible();
  await expect(page.locator('.graph-popover-row').first()).toBeVisible();
  await page.screenshot({ path: 'test-results/workspace-command-popover.png', fullPage: true });
  await page.getByRole('searchbox', { name: 'Filter workspace graph' }).fill('');

  const graphRegion = page.getByRole('region', { name: 'Interactive workspace graph' });
  await graphRegion.getByRole('button', { name: /Code Assessment/ }).click();
  await expect(page.getByRole('region', { name: 'Code Assessment orb view' })).toBeVisible();
  await page.waitForTimeout(500);
  await page.screenshot({ path: 'test-results/workspace-orb.png', fullPage: true });
  await page.locator('.graph-orb-cards').getByRole('button', { name: /Findings/ }).click();
  await expect(page.getByRole('region', { name: 'Module finding tree' })).toBeVisible();
  await page.waitForTimeout(550);
  await page.screenshot({ path: 'test-results/workspace-tree.png', fullPage: true });
  await page.locator('.graph-tree-rows button').first().click();
  const findingDetail = page.getByRole('dialog', { name: 'finding detail panel' });
  await expect(findingDetail).toBeVisible();
  await expect(findingDetail.locator('.graph-detail-head h2')).not.toBeEmpty();
  await page.screenshot({ path: 'test-results/workspace-detail.png', fullPage: true });
  await page.getByRole('button', { name: 'Close detail panel' }).click();
  await page.getByRole('button', { name: '← Back to graph' }).click();
  await page.waitForTimeout(2100);
  await page.screenshot({ path: 'test-results/workspace-graph-home.png', fullPage: true });

  const listToggle = page.getByRole('button', { name: 'List view' });
  await listToggle.focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('region', { name: 'Workspace graph data list' })).toBeVisible();
  await expect(page.getByRole('table', { name: 'Workspace graph nodes and their record counts' })).toBeVisible();
  await expect(page.locator('.scene-list-entry').filter({ hasText: 'Code Assessment' })).toBeVisible();
  await page.screenshot({ path: 'test-results/workspace-graph-list.png', fullPage: true });
  await page.screenshot({ path: '../docs/reference/qa/stage6-list-view.png', fullPage: false });

  await page.getByRole('button', { name: 'Graph view' }).click();
  const commandInput = page.getByRole('searchbox', { name: 'Filter workspace graph' });
  await commandInput.fill('go to modules');
  await commandInput.press('Enter');
  await expect(page.getByRole('heading', { name: 'Modules' })).toBeVisible();
  await expect(page.locator('.module-card').first()).toBeVisible();
  await expect(page.locator('.graph-underlay')).toBeVisible();

  await page.getByRole('button', { name: 'ChiNeScan home' }).click();
  await expect(page.locator('.video-shell')).toHaveCSS('overflow', 'hidden');
  if (await page.getByRole('button', { name: 'Collapse sidebar' }).isVisible()) {
    await page.getByRole('button', { name: 'Collapse sidebar' }).click();
  }
  await page.screenshot({ path: 'test-results/workspace-graph-home.png', fullPage: true });

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator('.mobile-overview-lite')).toBeVisible();
  await expect(page.locator('.graph-toolbar')).toHaveCount(0);
  await expect(page.locator('.graph-webgl-host')).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: '../docs/reference/qa/stage7-phone-overview-lite-390x844.png', fullPage: false });
  await page.getByRole('button', { name: 'Open navigation menu' }).click();
  const drawer = page.getByRole('navigation', { name: 'Workspace navigation' });
  await expect(drawer).toBeVisible();
  const drawerBox = await drawer.boundingBox();
  const headerBox = await page.locator('.mobile-lite-header').boundingBox();
  expect(drawerBox && headerBox && drawerBox.y >= headerBox.y + headerBox.height).toBe(true);
  await drawer.getByRole('button', { name: 'Network Scanner' }).click();
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole('dialog', { name: 'Desktop workspace' })).toBeVisible();
  await page.screenshot({ path: '../docs/reference/qa/stage7-phone-desktop-notice-390x844.png', fullPage: false });
  await page.getByRole('button', { name: 'Got it' }).click();
  await page.getByRole('button', { name: 'Open navigation menu' }).click();
  await page.getByRole('button', { name: 'Account security', exact: true }).first().click();
  await expect(page.getByRole('heading', { name: /account profile & status/i })).toBeVisible();
});
