import { test, expect } from '@playwright/test';
import { importKeyedContacts } from './helpers/real-card';

test('Galaxy zoom, fullscreen, and refresh controls', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto('/');

  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Zoomer E2E');
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 60_000 });
  await page.getByRole('button', { name: /i have it/i }).click();

  const welcome = page.getByRole('heading', { name: /welcome back/i });
  try {
    await welcome.waitFor({ state: 'visible', timeout: 3_000 });
    await page.getByPlaceholder('Enter passphrase').fill('e2e-passphrase-1234');
    await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  } catch {
    /* already unlocked */
  }

  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();

  await expect(page.getByTestId('trust-map')).toBeVisible();
  // Exactly ONE empty-state panel: the B merge once kept both parents' panels (two "Grow your galaxy" cards, two Grow buttons).
  await expect(page.getByTestId('trust-map-empty')).toHaveCount(1);
  await expect(page.getByTestId('trust-map-grow')).toHaveCount(1);
  await expect(page.getByTestId('trust-map-empty')).toContainText(/Grow your galaxy/i);
  await expect(page.getByTestId('trust-map-load-sample'), 'no sample circle is offered').toHaveCount(0);
  await expect(page.getByTestId('trust-map-grow')).toBeVisible();
  await page.getByTestId('trust-map-grow').click();
  await expect(page.getByTestId('grow-surface')).toBeVisible();
  await page.getByRole('button', { name: /back to galaxy/i }).click();
  await expect(page.getByTestId('grow-surface')).toHaveCount(0);
  await importKeyedContacts(page, ['Ada Lovelace', 'Alan Turing', 'Grace Hopper']);
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
  await page.getByTestId('trust-map-refresh').click(); // the Galaxy re-reads the book here
  await expect(page.getByTestId('trust-node').first()).toBeVisible({ timeout: 20_000 });
  // A TRUST-layer chord joins two people who MUTUALLY trust me. Nothing in-app can produce a mutual bond (PSI #588 re-grounds it), so none may render.
  await expect(page.locator('[data-testid="trust-peer-chord"][data-layer="trust"]')).toHaveCount(0);
  const search = page.getByTestId('trust-map-search');
  await expect(search).toBeVisible();
  await search.fill('ada');
  await expect(page.locator('[data-testid="trust-node"][data-name="Ada Lovelace"]')).toHaveAttribute(
    'data-search-hit',
    '1',
  );
  await expect(page.locator('[data-testid="trust-node"][data-name="Alan Turing"]')).toHaveAttribute(
    'data-search-hit',
    '0',
  );
  await page.screenshot({ path: '/opt/cursor/artifacts/galaxy_search_ada_glow.png', fullPage: true });
  await search.fill('');
  await page.screenshot({ path: '/opt/cursor/artifacts/galaxy_lattice_sample.png', fullPage: true });

  const svg = page.getByTestId('trust-map-svg');
  const before = await svg.getAttribute('viewBox');
  await page.getByTestId('trust-map-zoom-in').click();
  await page.getByTestId('trust-map-zoom-in').click();
  const zoomed = await svg.getAttribute('viewBox');
  expect(zoomed).not.toEqual(before);
  const beforeW = Number((before || '0 0 1 1').split(' ')[2]);
  const zoomedW = Number((zoomed || '0 0 1 1').split(' ')[2]);
  expect(zoomedW).toBeLessThan(beforeW);

  await page.getByTestId('trust-map-zoom-out').click();
  await page.getByRole('button', { name: 'Fit network' }).click();

  await page.getByTestId('trust-map-fullscreen').click();
  await expect(page.getByTestId('trust-map-shell')).toHaveAttribute('data-fullscreen', '1');
  await page.screenshot({ path: '/opt/cursor/artifacts/galaxy_fullscreen.png', fullPage: true });
  await page.keyboard.press('Escape');
  await expect(page.getByTestId('trust-map-shell')).toHaveAttribute('data-fullscreen', '0');

  await page.getByTestId('trust-map-refresh').click();
  await expect(page.getByTestId('trust-map-pull')).toBeVisible();
});
