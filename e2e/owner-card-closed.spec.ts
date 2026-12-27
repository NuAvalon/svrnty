import { confirmRecovery } from './fixtures/confirm-recovery';
import { readFileSync } from 'node:fs';
import { test, expect, type Page } from '@playwright/test';

/**
 * A stored card, and a change history, that can't be opened on this device. Real: the identity, the lens, the store, the unlock, every click. The two rows are
 * damaged in the browser's own database, then the app is reloaded and unlocked. What it holds: no screen shows an empty card in the place of the real one, the
 * owner can still save, and neither damaged row is written over. Not here: the sheet for a new person (it needs a second person's link).
 */
const PW = 'e2e-passphrase-1234';
const BAD = { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', enc_version: 2 };

/** Reads (and with plant: replaces by one that can't be opened) the settings rows whose key starts with one of the prefixes. */
async function rows(page: Page, prefixes: string[], plant: unknown): Promise<Record<string, string>> {
  return page.evaluate(([pre, bad]) => new Promise<Record<string, string>>((resolve, reject) => {
    const r = indexedDB.open('svrnty');
    r.onerror = () => reject(r.error);
    r.onsuccess = () => {
      const db = r.result; const out: Record<string, string> = {};
      const tx = db.transaction('settings', bad ? 'readwrite' : 'readonly'); const s = tx.objectStore('settings');
      const q = s.getAll();
      q.onsuccess = () => { for (const rec of q.result as { key: string; value: unknown }[]) if ((pre as string[]).some((p) => rec.key.startsWith(p))) { if (bad) s.put({ ...rec, value: bad }); out[rec.key] = JSON.stringify(bad ?? rec.value); } };
      tx.oncomplete = () => { db.close(); resolve(out); };
      tx.onerror = () => reject(tx.error);
    };
  }), [prefixes, plant] as const);
}

async function openGrow(page: Page) {
  const pill = page.getByTestId('nav-grow');
  if (await pill.isVisible().catch(() => false)) { await pill.click(); return; }
  await page.getByTestId('top-nav-menu-btn').click();
  await page.getByTestId('nav-grow-menu').click();
}

async function saveEmail(page: Page, value: string) {
  await page.getByRole('button', { name: 'Revise Email' }).click();
  const d = page.getByRole('dialog');
  await d.getByPlaceholder('you@example.com').fill(value);
  await d.getByRole('button', { name: /^save/i }).click();
  await expect(d.getByText('Saved on this device.')).toBeVisible({ timeout: 15_000 });
  return d;
}

test.use({ actionTimeout: 20_000 });

for (const [name, size] of [['phone', { width: 390, height: 844 }], ['desktop', { width: 1280, height: 900 }]] as const) {
  test(`a card and a history that can't be opened: ${name}`, async ({ page }) => {
    test.setTimeout(150_000);
    await page.setViewportSize(size);
    await page.goto('/');
    await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
    await page.getByPlaceholder('Your name').fill('Closed Card');
    const email = page.getByPlaceholder('your@email.com');
    if (await email.count()) await email.fill('closed@example.test');
    await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
    await page.getByPlaceholder('Confirm passphrase').fill(PW);
    await page.getByRole('button', { name: /^start$/i }).click();
    await confirmRecovery(page);
    await page.getByRole('tab', { name: 'Identity' }).click();
    await page.getByTestId('identity-lens-picker-edit').click();
    await page.getByPlaceholder('New lens name — Business, Festival…').fill('Festival');
    await page.getByTestId('owner-card-add-lens').click();
    await expect(page.getByTestId('studio-lens-picker-chip').filter({ hasText: 'Festival' })).toBeVisible();
    await page.getByTestId('identity-vault-toggle').click();
    // CONTROL: with a card that opens, the picker is there and no line; the save is in the history and says nothing about it.
    await expect(page.getByTestId('identity-lens-picker')).toBeVisible();
    await expect(page.getByTestId('identity-card-closed')).toHaveCount(0);
    await page.getByTestId('identity-lens-picker-chip').filter({ hasText: 'Everyone' }).click();
    let d = await saveEmail(page, 'one@example.test');
    await expect(d.getByTestId('change-not-recorded')).toHaveCount(0);
    await d.getByRole('button', { name: 'Close' }).first().click();

    // A Signal draft, saved the way the owner does it.
    await page.getByRole('button', { name: 'Revise Signal' }).click();
    d = page.getByRole('dialog');
    await d.getByPlaceholder('+1… or Signal username').fill('+15550199');
    await d.getByRole('button', { name: /^save/i }).click();
    await expect(d.getByText(/^Saved on this device and locked/)).toBeVisible({ timeout: 15_000 });
    await d.getByRole('button', { name: 'Close' }).first().click();

    const planted = await rows(page, ['owner_card:', 'method_history:'], BAD);
    expect(Object.keys(planted).map((k) => k.split(':')[0]).sort(), 'both rows were there to damage').toEqual(['method_history', 'owner_card']);
    await page.reload();
    await page.getByPlaceholder('Enter passphrase').fill(PW);
    await page.getByRole('button', { name: /unlock/i }).first().click();
    await page.getByRole('tab', { name: 'Identity' }).click();

    await expect(page.getByTestId('identity-card-closed')).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('identity-lens-picker')).toHaveCount(0);
    await expect(page.getByTestId('identity-card-name')).toHaveText('Closed Card');

    // The saved contact card: no lens to choose, so no question, and only the name and the email. The draft stays out of the file.
    await expect(page.getByTestId('identity-card-methods').getByText('not set'), 'the draft is on the card: only the site is not set').toHaveCount(1);
    await page.getByTestId('card-actions-toggle').click();
    const [file] = await Promise.all([page.waitForEvent('download'), page.getByTestId('export-own-vcf').click()]);
    const vcf = readFileSync(await file.path(), 'utf8');
    expect(vcf).toContain('one@example.test');
    expect(vcf).toContain('Closed Card');
    expect(vcf).not.toContain('5550199');

    d = await saveEmail(page, 'two@example.test');
    await expect(d.getByTestId('change-not-recorded')).toBeVisible();
    await d.getByRole('button', { name: 'Close' }).first().click();

    await page.getByTestId('share-identity-from-card').click();
    await expect(page.getByTestId('share-card-closed')).toBeVisible();
    await expect(page.getByTestId('share-lens-picker')).toHaveCount(0);
    await page.keyboard.press('Escape');

    await openGrow(page);
    await expect(page.getByTestId('grow-card-closed')).toBeVisible();

    expect(await rows(page, ['owner_card:', 'method_history:'], null), 'the damaged rows are untouched').toEqual(planted);
  });
}
