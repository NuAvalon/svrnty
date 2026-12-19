import { test, expect, type Page } from '@playwright/test';

/**
 * An unlock screen says "wrong passphrase" only when the passphrase actually failed. Real browser, the real app, a real identity created through the UI.
 * Per screen, in order: (1) a REAL wrong passphrase keeps the screen's own sentence; (2) the RIGHT passphrase while the key derivation fails once (a WebCrypto fault,
 * injected: the one honest limit of this spec) shows the fault sentence and never the wrong-passphrase one; (3) CONTROL: the same passphrase without the fault unlocks.
 */
const PASS = 'e2e-passphrase-1234';
const FAULT = "svrnty couldn't unlock. That doesn't mean your passphrase is wrong. Try again.";

async function createIdentity(page: Page): Promise<void> {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Unlock Cause E2E');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

/** The next call to crypto.subtle.importKey (the first step of deriving the session key) fails once, then the real one is back. */
async function breakKeyDerivationOnce(page: Page): Promise<void> {
  await page.evaluate(() => {
    const subtle = crypto.subtle as unknown as Record<string, unknown>;
    const real = subtle.importKey;
    subtle.importKey = async () => {
      subtle.importKey = real;
      throw new Error('injected WebCrypto fault');
    };
  });
}

test('main lock screen: a real wrong passphrase keeps its sentence; the right passphrase with a fault does not blame the passphrase', async ({ page }) => {
  test.setTimeout(150_000);
  await createIdentity(page);
  await page.getByTestId('lock-now-btn').click();
  await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible();
  const input = page.getByPlaceholder('Enter passphrase');
  const unlock = page.getByRole('button', { name: /^UNLOCK$/i });

  await input.fill('not-the-passphrase');
  await unlock.click();
  await expect(page.getByText('Incorrect passphrase', { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(FAULT)).toHaveCount(0);

  await breakKeyDerivationOnce(page);
  await input.fill(PASS);
  await unlock.click();
  await expect(page.getByText(FAULT)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('Incorrect passphrase', { exact: true })).toHaveCount(0);

  await input.fill(PASS);
  await unlock.click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
});

test('messaging lock screen: the same pair, with its own wrong-passphrase sentence', async ({ page }) => {
  test.setTimeout(150_000);
  await createIdentity(page);
  await page.goto('/msg');
  const input = page.getByPlaceholder('Unlock passphrase');
  // The page's own error paragraph, not Next's empty route announcer (it also has role=alert).
  const alert = page.locator('p[role="alert"]');
  await expect(input).toBeVisible({ timeout: 30_000 });

  await input.fill('not-the-passphrase');
  await input.press('Enter');
  await expect(alert).toHaveText('Unlock failed — check passphrase.', { timeout: 30_000 });

  await breakKeyDerivationOnce(page);
  await input.fill(PASS);
  await input.press('Enter');
  await expect(alert).toHaveText(FAULT, { timeout: 30_000 });

  await input.fill(PASS);
  await input.press('Enter');
  await expect(input).toHaveCount(0, { timeout: 30_000 });
});
