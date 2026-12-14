import { expect, test, type Page } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';

type StandardFixture = { url: string; email: string; password: string };

async function signIn(page: Page): Promise<void> {
  const fixtures = JSON.parse(process.env.CHINESCAN_BROWSER_TEST_URLS ?? '{}') as { standard?: StandardFixture };
  if (!fixtures.standard) throw new Error('The local authenticated browser fixture is unavailable.');
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.goto(fixtures.standard.url);
  await page.getByLabel('Email').fill(fixtures.standard.email);
  await page.getByLabel('Password').fill(fixtures.standard.password);
  await page.getByRole('button', { name: /^Sign in/ }).click();
  await expect(page.getByRole('region', { name: 'Interactive workspace graph' })).toBeVisible();
  await page.getByRole('combobox', { name: 'Performance mode' }).selectOption('high');
  await expect(page.locator('[data-module-label]').first()).toBeVisible();
}

async function capture(page: Page, name: string): Promise<void> {
  const path = resolve(process.cwd(), '..', 'docs', 'reference', 'qa', name);
  await mkdir(dirname(path), { recursive: true });
  await page.screenshot({ path, fullPage: false });
}

test('captures drill-down scenes for reference comparison', async ({ page }) => {
  await signIn(page);
  await capture(page, 'stage4-sidebar-expanded.png');
  await capture(page, 'stage6-sidebar-expanded.png');
  await page.getByRole('button', { name: 'Collapse sidebar' }).click();
  await expect(page.getByRole('button', { name: 'Expand sidebar' })).toBeVisible();
  await capture(page, 'stage4-sidebar-collapsed.png');
  await capture(page, 'stage6-sidebar-collapsed.png');
  await page.getByRole('button', { name: 'Expand sidebar' }).click();
  await page.getByRole('searchbox', { name: 'Search workspace navigation' }).fill('');
  await capture(page, 'stage1-graph-home.png');
  await capture(page, 'stage6-graph-home.png');
  await capture(page, 'stage8-home-graph.png');
  await capture(page, 'stage3-graph-home.png');
  const commandInput = page.getByRole('searchbox', { name: 'Filter workspace graph' });
  await commandInput.fill('critical');
  await expect(page.getByRole('region', { name: 'Graph search results' })).toBeVisible();
  await capture(page, 'stage3-command-bar-open.png');
  await capture(page, 'stage6-command-bar-open.png');
  await commandInput.fill('');

  await page.locator('.graph-node-label').filter({ hasText: 'Code Assessment' }).click();
  await expect(page.getByRole('region', { name: 'Code Assessment orb view' })).toBeVisible();
  await page.waitForTimeout(900);
  await page.addStyleTag({ content: '.graph-orb-cards { visibility: hidden !important; }' });
  await capture(page, 'stage1-orb.png');
  await capture(page, 'stage6-orb.png');
  await capture(page, 'stage3-glass-orb.png');
  await page.addStyleTag({ content: '.graph-orb-cards { visibility: visible !important; }' });
  await expect(page.getByRole('group', { name: 'Module category cards' })).toBeVisible();
  await capture(page, 'stage1-category-cards.png');
  await capture(page, 'stage6-category-cards.png');
  await capture(page, 'stage3-glass-cards.png');

  await page.locator('.graph-category-card').filter({ hasText: 'Scans' }).click();
  await expect(page.getByRole('region', { name: 'Module scans tree' })).toBeVisible();
  await capture(page, 'stage1-tree.png');
  await capture(page, 'stage6-tree.png');
  await capture(page, 'stage3-glass-tree.png');
  await page.locator('.graph-tree-row').first().click();
  const detailPanel = page.getByRole('dialog', { name: 'scan detail panel' });
  await expect(detailPanel).toBeVisible();
  await expect(detailPanel).toBeInViewport();
  const detailTitle = detailPanel.locator('.graph-detail-head h2');
  await expect(detailTitle).toBeVisible();
  await expect(detailTitle).not.toBeEmpty();
  await page.waitForTimeout(700);
  await capture(page, 'stage1-detail-panel.png');
  await capture(page, 'stage6-detail-panel.png');
  await capture(page, 'stage3-glass-detail.png');

  await page.getByRole('button', { name: 'Vulnerability Reporter' }).click();
  await expect(page.getByRole('region', { name: 'Vulnerability Reporter orb view' })).toBeVisible();
  await expect(page.getByRole('group', { name: 'Module category cards' })).toBeVisible();
  await page.waitForTimeout(900);
  await page.addStyleTag({ content: '.graph-orb-cards { visibility: hidden !important; }' });
  await capture(page, 'stage2-reporter-orb.png');
  await page.addStyleTag({ content: '.graph-orb-cards { visibility: visible !important; }' });
  await capture(page, 'stage2-reporter-cards.png');
  await page.getByRole('button', { name: /Findings by severity/ }).click();
  await expect(page.getByRole('region', { name: 'Module finding tree' })).toBeVisible();
  await capture(page, 'stage2-reporter-tree.png');
  await page.locator('.graph-tree-row').first().click();
  const reporterDetail = page.getByRole('dialog', { name: 'finding-group detail panel' });
  await expect(reporterDetail).toBeVisible();
  await expect(reporterDetail).toBeInViewport();
  await page.waitForTimeout(500);
  await capture(page, 'stage2-reporter-detail.png');
});

test('captures glass login and invitation-only account screens', async ({ browser }) => {
  const fixtures = JSON.parse(process.env.CHINESCAN_BROWSER_TEST_URLS ?? '{}') as { standard?: StandardFixture };
  if (!fixtures.standard) throw new Error('The local authenticated browser fixture is unavailable.');
  const loginPage = await browser.newPage({ viewport: { width: 1280, height: 800 } });
  await loginPage.goto(fixtures.standard.url);
  await expect(loginPage.getByRole('heading', { name: /welcome back/i })).toBeVisible();
  await loginPage.waitForTimeout(1400);
  await loginPage.screenshot({ path: resolve(process.cwd(), '..', 'docs', 'reference', 'qa', 'stage5-login.png'), fullPage: false });
  await loginPage.screenshot({ path: resolve(process.cwd(), '..', 'docs', 'reference', 'qa', 'stage6-login.png'), fullPage: false });
  await loginPage.goto(new URL('/signup', fixtures.standard.url).toString());
  await expect(loginPage.getByRole('heading', { name: /accounts require an invitation/i })).toBeVisible();
  await loginPage.waitForTimeout(1400);
  await loginPage.screenshot({ path: resolve(process.cwd(), '..', 'docs', 'reference', 'qa', 'stage5-invitation-only.png'), fullPage: false });
  await loginPage.screenshot({ path: resolve(process.cwd(), '..', 'docs', 'reference', 'qa', 'stage6-invitation-only.png'), fullPage: false });
  await loginPage.setViewportSize({ width: 390, height: 844 });
  await expect(loginPage.getByRole('heading', { name: /accounts require an invitation/i })).toBeVisible();
  const inviteBounds = await loginPage.locator('.glass-auth-card').boundingBox();
  expect(inviteBounds && inviteBounds.x >= 0 && inviteBounds.x + inviteBounds.width <= 390).toBe(true);
  await loginPage.screenshot({ path: resolve(process.cwd(), '..', 'docs', 'reference', 'qa', 'stage7-phone-invitation-390x844.png'), fullPage: false });
  await loginPage.getByRole('button', { name: 'Back to sign in' }).click();
  await expect(loginPage.getByRole('heading', { name: /welcome back/i })).toBeVisible();
  const loginBounds = await loginPage.locator('.glass-auth-card').boundingBox();
  expect(loginBounds && loginBounds.x >= 0 && loginBounds.x + loginBounds.width <= 390).toBe(true);
  await loginPage.screenshot({ path: resolve(process.cwd(), '..', 'docs', 'reference', 'qa', 'stage7-phone-login-390x844.png'), fullPage: false });
  await loginPage.close();
});
