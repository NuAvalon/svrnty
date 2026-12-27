import { confirmRecovery } from './fixtures/confirm-recovery';
import { test, expect, type Page } from '@playwright/test';

/**
 * Starting over with records that can't be opened: the Signal draft, the change history and the card. Real: the identity, the store, the unlock, every click. The two rows are
 * replaced in the browser's own database by ones that don't open, then the app is reloaded and unlocked. What it holds: the owner can save again, also after another
 * reload; the old bytes are kept unchanged until the owner deletes them. Not here: the history panel on the map (it needs a contact) and "Forget who I told".
 */
const PW = 'start over with me';
const BAD = { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', enc_version: 1 };
const UNKNOWN = { ...BAD, enc_version: 2 }; // a format this app doesn't know

/** The settings rows whose key starts with one of the prefixes, by the part of the key before the owner's id; with plant, replaced first. */
async function rows(page: Page, prefixes: string[], plant: unknown = null): Promise<Record<string, string>> {
  return page.evaluate(([pre, bad]) => new Promise<Record<string, string>>((resolve, reject) => {
    const r = indexedDB.open('svrnty');
    r.onerror = () => reject(r.error);
    r.onsuccess = () => {
      const db = r.result; const out: Record<string, string> = {};
      const tx = db.transaction('settings', bad ? 'readwrite' : 'readonly'); const s = tx.objectStore('settings');
      const q = s.getAll();
      q.onsuccess = () => { for (const rec of q.result as { key: string; value: unknown }[]) if ((pre as string[]).some((p) => rec.key.startsWith(p))) { if (bad) s.put({ ...rec, value: bad }); out[rec.key.slice(0, rec.key.lastIndexOf(':'))] = JSON.stringify(bad ?? rec.value); } };
      tx.oncomplete = () => { db.close(); resolve(out); };
      tx.onerror = () => reject(tx.error);
    };
  }), [prefixes, plant] as const);
}

async function reopen(page: Page) {
  await page.reload();
  await page.getByPlaceholder('Enter passphrase').fill(PW);
  await page.getByRole('button', { name: /unlock/i }).first().click();
  await page.getByRole('tab', { name: 'Identity' }).click();
}

async function signalDialog(page: Page) {
  await page.getByRole('button', { name: 'Revise Signal' }).click();
  return page.getByRole('dialog').first();
}

test.use({ actionTimeout: 20_000 });

for (const [name, size] of [['phone', { width: 390, height: 844 }], ['desktop', { width: 1280, height: 900 }]] as const) {
  test(`start over with drafts and a history that can't be opened: ${name}`, async ({ page }, info) => {
    test.setTimeout(150_000);
    await page.setViewportSize(size);
    await page.goto('/');
    await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
    await page.getByPlaceholder('Your name').fill('Start Over');
    await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
    await page.getByPlaceholder('Confirm passphrase').fill(PW);
    await page.getByRole('button', { name: /^start$/i }).click();
    await confirmRecovery(page);
    await page.getByRole('tab', { name: 'Identity' }).click();

    let d = await signalDialog(page);
    await d.getByPlaceholder('+1… or Signal username').fill('+15550100');
    await d.getByRole('button', { name: /^save/i }).click();
    await expect(d.getByText(/^Saved on this device and locked/)).toBeVisible({ timeout: 15_000 });
    // CONTROL: with records that open there is no way out on the screen.
    await expect(d.getByTestId('start-over-local-methods')).toHaveCount(0);
    await expect(d.getByTestId('start-over-method-history')).toHaveCount(0);
    await d.getByRole('button', { name: 'Close' }).first().click();

    // A format this app doesn't know: the line says only that, and there is no button.
    await rows(page, ['local_methods:', 'method_history:'], UNKNOWN);
    await reopen(page);
    d = await signalDialog(page);
    await expect(d.getByText("This version of the app can't read your Signal and site drafts.")).toBeVisible({ timeout: 30_000 });
    await expect(d.getByTestId('start-over-local-methods-go')).toHaveCount(0);
    await expect(d.getByTestId('start-over-method-history-go')).toHaveCount(0);
    await d.getByRole('button', { name: 'Close' }).first().click();

    const planted = await rows(page, ['local_methods:', 'method_history:'], BAD);
    expect(Object.keys(planted).sort(), 'both rows were there').toEqual(['local_methods', 'method_history']);
    await reopen(page);

    d = await signalDialog(page);
    await expect(d.getByTestId('start-over-local-methods-go')).toBeVisible({ timeout: 30_000 });
    await expect(d.getByTestId('start-over-method-history-go')).toBeVisible();
    await d.getByTestId('start-over-local-methods').scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`1-offer-${name}.png`) });
    expect(await rows(page, ['local_methods:', 'method_history:', 'set_aside:']), 'looking writes nothing').toEqual(planted);

    await d.getByTestId('start-over-local-methods-go').click();
    await expect(d.getByTestId('start-over-local-methods-line')).toHaveText('Started. You can save your details again.');
    await d.getByTestId('start-over-method-history-go').click();
    await expect(d.getByTestId('start-over-method-history-line')).toHaveText('Started. New changes are kept from now on.');
    await d.getByTestId('start-over-method-history').scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`2-started-${name}.png`) });

    await d.getByPlaceholder('+1… or Signal username').fill('+15550177');
    await d.getByRole('button', { name: /^save/i }).click();
    await expect(d.getByText(/^Saved on this device and locked/)).toBeVisible({ timeout: 15_000 });
    await expect(d.getByTestId('change-not-recorded'), 'the new history takes the change').toHaveCount(0);
    const kept = await rows(page, ['set_aside:']);
    expect(kept, 'the old bytes, unchanged').toEqual({ 'set_aside:local-methods': JSON.stringify(BAD), 'set_aside:method-history': JSON.stringify(BAD) });

    await reopen(page);
    d = await signalDialog(page);
    await expect(d.getByPlaceholder('+1… or Signal username')).toHaveValue('+15550177');
    await expect(d.getByTestId('start-over-local-methods-go')).toHaveCount(0);
    await expect(d.getByTestId('start-over-local-methods-kept')).toBeVisible();
    await d.getByTestId('start-over-local-methods-remove').click();
    await d.getByTestId('start-over-local-methods-remove-confirm').scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`3-delete-${name}.png`) });
    expect(Object.keys(await rows(page, ['set_aside:'])).length, 'the question alone deletes nothing').toBe(2);
    await d.getByTestId('start-over-local-methods-remove-confirm').click();
    await expect(d.getByTestId('start-over-local-methods-line')).toHaveText('The older drafts are deleted.');
    expect(await rows(page, ['set_aside:'])).toEqual({ 'set_aside:method-history': JSON.stringify(BAD) });
  });
}

const lensNames = (page: Page) => page.getByTestId('studio-lens-picker-chip').allInnerTexts();

for (const [name, size] of [['phone', { width: 390, height: 844 }], ['desktop', { width: 1280, height: 900 }]] as const) {
  test(`start over with a card that can't be opened: ${name}`, async ({ page }, info) => {
    test.setTimeout(150_000);
    await page.setViewportSize(size);
    await page.goto('/');
    await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
    await page.getByPlaceholder('Your name').fill('New Card');
    await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
    await page.getByPlaceholder('Confirm passphrase').fill(PW);
    await page.getByRole('button', { name: /^start$/i }).click();
    await confirmRecovery(page);
    await page.getByRole('tab', { name: 'Identity' }).click();
    await page.getByTestId('identity-vault-toggle').click();
    await page.getByPlaceholder('New lens name — Business, Festival…').fill('Festival');
    await page.getByTestId('owner-card-add-lens').click();
    await expect(page.getByTestId('studio-lens-picker-chip').filter({ hasText: 'Festival' })).toBeVisible();
    // CONTROL: with a card that opens there is no way out on the screen.
    await expect(page.getByTestId('start-over-owner-card')).toHaveCount(0);

    await rows(page, ['owner_card:'], UNKNOWN);
    await reopen(page);
    await page.getByTestId('identity-vault-toggle').click();
    await expect(page.getByText("This version of the app can't read your card.")).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('identity-card-closed'), 'no button, so the home card points nowhere').toHaveText("Your card can't be opened on this device, so you can't choose a lens here.");
    await expect(page.getByTestId('start-over-owner-card-go')).toHaveCount(0);

    const planted = await rows(page, ['owner_card:'], BAD);
    expect(Object.keys(planted), 'the row was there').toEqual(['owner_card']);
    await reopen(page);
    await expect(page.getByTestId('identity-card-closed')).toHaveText(/You can start a new card under Lenses & vault\.$/, { timeout: 30_000 });
    await page.getByTestId('identity-card-closed').scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`3b-card-home-${name}.png`) });
    await page.getByTestId('identity-vault-toggle').click();
    await expect(page.getByTestId('start-over-owner-card-go')).toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('owner-card-add-field'), 'no editor on a card that is closed').toHaveCount(0);
    await page.getByTestId('start-over-owner-card').scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`4-card-offer-${name}.png`) });
    expect(await rows(page, ['owner_card:', 'set_aside:']), 'looking writes nothing').toEqual(planted);

    await page.getByTestId('start-over-owner-card-go').click();
    await expect(page.getByTestId('owner-card-add-field')).toBeVisible();
    await expect(page.getByTestId('start-over-owner-card-line'), 'the line outlives the change to the editor').toHaveText('Started. Check your methods and lenses, then give your people a lens again.');
    await expect(page.getByTestId('identity-card-closed'), 'the home card is open again').toHaveCount(0);
    expect((await lensNames(page)).length, 'one lens, not the old two').toBe(1);
    await page.getByTestId('start-over-owner-card').scrollIntoViewIfNeeded();
    await page.screenshot({ path: info.outputPath(`5-card-started-${name}.png`) });
    expect(await rows(page, ['set_aside:'])).toEqual({ 'set_aside:owner-card': JSON.stringify(BAD) });

    await page.getByPlaceholder('New lens name — Business, Festival…').fill('Business');
    await page.getByTestId('owner-card-add-lens').click();
    await expect(page.getByTestId('studio-lens-picker-chip')).toHaveCount(2);
    await expect(page.getByTestId('owner-card-note')).toHaveCount(0);
    await reopen(page);
    await page.getByTestId('identity-vault-toggle').click();
    await expect(page.getByTestId('studio-lens-picker-chip').filter({ hasText: 'Business' }), 'the new card was stored').toBeVisible({ timeout: 30_000 });
    await expect(page.getByTestId('start-over-owner-card-go')).toHaveCount(0);
    await expect(page.getByTestId('start-over-owner-card-kept')).toBeVisible();
    await page.getByTestId('start-over-owner-card-remove').click();
    await page.getByTestId('start-over-owner-card-remove-confirm').click();
    await expect(page.getByTestId('start-over-owner-card-line')).toHaveText('The older card is deleted.');
    expect(await rows(page, ['set_aside:'])).toEqual({});
    await expect(page.getByTestId('studio-lens-picker-chip')).toHaveCount(2);
  });
}
