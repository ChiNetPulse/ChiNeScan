import { expect, test } from '@playwright/test';
const urls = JSON.parse(process.env.CHINESCAN_BROWSER_TEST_URLS ?? '{}') as {
  standard?: { url: string; email: string; password: string };
};

test('signup route explains that accounts require an invitation', async ({ page }) => {
  await page.goto(new URL('/signup', urls.standard?.url ?? 'http://127.0.0.1:5173').toString());
  await expect(page.getByRole('heading', { name: 'Accounts require an invitation' })).toBeVisible();
  await expect(page.getByText(/ask the platform owner or a partner/i)).toBeVisible();
});

test('owner invites a partner who gets Code Assessment without Users administration', async ({ page, browser }) => {
  const fixture = urls.standard;
  if (!fixture) throw new Error('The local owner browser fixture is unavailable.');
  await page.goto(fixture.url);
  await page.getByLabel('Email').fill(fixture.email);
  await page.getByLabel('Password').fill(fixture.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await page.getByRole('button', { name: 'Users' }).click();
  const partnerEmail = `partner-${Date.now()}@example.test`;
  await page.getByLabel('Email').fill(partnerEmail);
  await page.getByLabel('Role').selectOption('partner');
  await page.getByRole('button', { name: 'Create invitation' }).click();
  const invitationLink = page.getByLabel('One-time invitation link');
  let link: string;
  if (await invitationLink.count()) {
    await expect(invitationLink).toBeVisible();
    link = await invitationLink.inputValue();
  } else {
    const invitationPath = page.getByLabel('Invitation path');
    const invitationToken = page.getByLabel('One-time invitation token');
    await expect(invitationPath).toHaveValue('/accept-invitation');
    await expect(invitationToken).toBeVisible();
    const acceptUrl = new URL(await invitationPath.inputValue(), fixture.url);
    acceptUrl.hash = await invitationToken.inputValue();
    link = acceptUrl.toString();
  }

  const partnerContext = await browser.newContext();
  const partnerPage = await partnerContext.newPage();
  const acceptResponse = await partnerPage.goto(link);
  expect(acceptResponse?.status()).toBe(200);
  await expect(partnerPage.getByRole('heading', { name: 'Accept invitation' })).toBeVisible();
  await partnerPage.getByLabel('Invited email').fill(partnerEmail);
  await partnerPage.getByLabel('Password').fill('Synthetic partner password 83!');
  await partnerPage.getByRole('button', { name: 'Accept invitation' }).click();
  await expect(partnerPage.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await expect(partnerPage.getByRole('button', { name: 'Users' })).toHaveCount(0);
  await partnerPage.getByRole('navigation', { name: 'Workspace navigation' }).getByRole('button', { name: 'Code Assessment', exact: true }).click();
  await expect(partnerPage.getByRole('heading', { name: 'Code assessments', exact: true })).toBeVisible();
  await partnerContext.close();
});
