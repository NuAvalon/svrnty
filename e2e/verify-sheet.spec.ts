import { test, expect, type Page } from '@playwright/test';
import { realCard, importCard } from './helpers/real-card';

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const email = page.getByPlaceholder('your@email.com');
  if (await email.count()) await email.fill('verify-sheet@example.test');
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();

  const welcome = page.getByRole('heading', { name: /welcome back/i });
  try {
    await welcome.waitFor({ state: 'visible', timeout: 3_000 });
    await page.getByPlaceholder('Enter passphrase').fill('e2e-passphrase-1234');
    await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  } catch {
    /* already unlocked */
  }

  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({
    timeout: 20_000,
  });
}

test('Galaxy Verify — the sheet shows the key, the box starts unchecked and Confirm waits for it, the stamp is private', async ({
  page,
}) => {
  test.setTimeout(90_000);
  await genesis(page, 'Verify Sheet E2E');

  const person = await realCard('Verify Subject');
  await importCard(page, person.card);
  await page.getByRole('tab', { name: 'Galaxy', exact: true }).click();
  await expect(page.getByTestId('trust-map')).toBeVisible();
  await page.getByRole('button', { name: 'Check for updates' }).click(); // the Galaxy re-reads the book here
  await expect(page.getByTestId('trust-node').first()).toBeVisible({ timeout: 20_000 });

  const known = page.locator(
    `[data-testid="trust-node"][data-fingerprint="${person.fingerprint}"][data-trust-state="known"][data-verified="false"][data-ignite="false"]`,
  );
  await expect(known).toBeVisible({ timeout: 15_000 });
  const storedFp = (await known.getAttribute('data-fingerprint')) || '';
  expect(storedFp.length).toBeGreaterThan(8);
  await known.click();

  await expect(page.getByTestId('trust-node-detail')).toBeVisible();
  await page.getByTestId('card-actions-toggle').click();
  // Verify is its own entry; the Trust item is offered only to a mutual contact, which this contact is not.
  await expect(page.getByTestId('galaxy-trust')).toHaveCount(0);
  await page.getByTestId('galaxy-verify').click();

  const sheet = page.getByTestId('verify-sheet');
  await expect(sheet).toBeVisible();
  await expect(sheet.getByTestId('verify-before-trust')).toHaveCount(0);

  // Dismissed without confirming (Escape): nothing is verified and nothing is trusted. Then open it again.
  await page.keyboard.press('Escape');
  await expect(sheet).toHaveCount(0);
  await expect(known).toHaveAttribute('data-verified', 'false');
  await expect(known).not.toHaveAttribute('data-bond-state', 'trust-sent');
  if (!(await page.getByTestId('trust-node-detail').isVisible())) await known.click();
  await expect(page.getByTestId('trust-node-detail')).toBeVisible();
  if (!(await page.getByTestId('galaxy-verify').isVisible())) await page.getByTestId('card-actions-toggle').click();
  await page.getByTestId('galaxy-verify').click();
  await expect(sheet).toBeVisible();

  const grouped = (await sheet.getByTestId('verify-fingerprint').innerText()).trim();
  const hex = (s: string) => s.replace(/[^a-fA-F0-9]/g, '').toLowerCase();
  expect(hex(grouped)).toBe(hex(storedFp));
  await expect(sheet.getByText(/anyone can use my name/i)).toBeVisible();
  await expect(sheet.getByText(/only you see whom you've verified/i)).toBeVisible();

  await sheet.getByTestId('verify-path-other-channel').click();
  // One box in the owner's own words, unchecked at the start (nothing ticks it for them); no paste box; the key stays on the sheet; Confirm waits for the box.
  await expect(sheet.getByTestId('verify-paste')).toHaveCount(0);
  await expect(sheet.getByTestId('verify-fingerprint')).toBeVisible();
  await expect(sheet.getByText("I've checked this code with them, and it's them.")).toBeVisible();
  const box = sheet.getByTestId('verify-code-matches');
  await expect(box).not.toBeChecked();
  await expect(sheet.getByTestId('verify-confirm')).toBeDisabled();
  await box.check();
  await expect(sheet.getByTestId('verify-confirm')).toBeEnabled();
  await sheet.getByTestId('verify-confirm').click();

  await expect(sheet.getByTestId('verify-saved')).toContainText(/you verified this key on this device/i);
  await sheet.getByTestId('verify-close').click();
  await expect(sheet).toHaveCount(0);

  await expect(
    page.locator(`[data-testid="trust-node"][data-fingerprint="${storedFp}"]`),
  ).toHaveAttribute('data-verified', 'true');
});
