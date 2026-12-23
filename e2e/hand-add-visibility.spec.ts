import { test, expect, type Page } from '@playwright/test';

/**
 * The Add Contact dialog, in the real app. A person added by hand starts private and unanswered, whatever the owner's default says, so the dialog has NO switch: one line says so,
 * and Add never waits on the default. A new identity made here has the default "on". Cases change that row in the page's own database the way another tab or a lost row would:
 * removed (not set) or replaced with one that won't open (unreadable). The person added has no key (today's dialog can't send a full key set).
 *   HV1 default on: the line, no switch, no "Private:" and no old "keep them private" line; the add goes through
 *   HV2 not set: the same dialog, and the add goes through
 *   HV3 can't be read: the same dialog (no line about a setting), and the add goes through
 *   HV4 the default goes away after the dialog opened: nothing to compare, so the first tap adds; no "Meanwhile" line
 */
async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const email = page.getByPlaceholder('your@email.com');
  if (await email.count()) await email.fill('hand-add@example.test');
  await page.getByPlaceholder('Encrypts your keys at rest').fill('e2e-passphrase-1234');
  await page.getByPlaceholder('Confirm passphrase').fill('e2e-passphrase-1234');
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 15_000 });
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
}

/** The default's row in this page's database: removed, or replaced with a sealed value that won't open. */
const defaultRow = (page: Page, how: 'remove' | 'damage') =>
  page.evaluate(async (h) => {
    const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
    try {
      const keys = await new Promise<IDBValidKey[]>((ok, no) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAllKeys(); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
      const key = keys.map(String).find((k) => k.startsWith('visibility_default:'));
      if (!key) throw new Error('no default row');
      await new Promise<void>((ok, no) => {
        const tx = db.transaction('settings', 'readwrite');
        if (h === 'remove') tx.objectStore('settings').delete(key); else tx.objectStore('settings').put({ key, value: { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } });
        tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error);
      });
    } finally { db.close(); }
  }, how);

const dialog = (page: Page) => page.getByRole('dialog').filter({ hasText: 'Add Contact' });
const addBtn = (page: Page) => dialog(page).getByRole('button', { name: /Add as Known/ });
const openDialog = async (page: Page) => {
  await page.getByRole('button', { name: /^Add Contact$/ }).first().click();
  await expect(dialog(page)).toBeVisible();
};
const fill = async (page: Page, name: string) => {
  await dialog(page).getByLabel('Name').fill(name);
  await dialog(page).getByLabel('Fingerprint').fill('not-a-key-' + name.toLowerCase());
};
const row = (page: Page, name: string) => page.locator('[data-testid="contact-row"]').filter({ hasText: name });
const STARTS_PRIVATE = (name: string) => `"${name}" starts private: not shown to anyone, and not introduced through you.`;

/** The dialog every case expects: the line, no switch, nothing about a default or a choice to make here, and Add enabled. */
async function plainDialog(page: Page, name: string) {
  await expect(dialog(page).getByText(STARTS_PRIVATE(name))).toBeVisible();
  await expect(dialog(page).getByRole('switch')).toHaveCount(0);
  await expect(dialog(page).getByText(/Private:/)).toHaveCount(0); // case-sensitive: the line itself says "starts private:"
  await expect(dialog(page).getByText('Before you add them', { exact: false })).toHaveCount(0);
  await expect(dialog(page).getByText("haven't chosen yet", { exact: false })).toHaveCount(0);
  await expect(addBtn(page)).toBeEnabled();
}

test.describe('Add Contact: a hand-added person starts private, with no switch', () => {
  test.setTimeout(120_000);

  test('HV1 default on: the line, no switch, and the add goes through', async ({ page }) => {
    await genesis(page, 'Hand One');
    await openDialog(page);
    await fill(page, 'Dana');
    await plainDialog(page, 'Dana');
    await addBtn(page).click();
    await expect(row(page, 'Dana')).toBeVisible({ timeout: 15_000 });
  });

  test('HV2 not set: the same dialog, and the add goes through', async ({ page }) => {
    await genesis(page, 'Hand Two');
    await defaultRow(page, 'remove');
    await openDialog(page);
    await fill(page, 'Eli');
    await plainDialog(page, 'Eli');
    await addBtn(page).click();
    await expect(row(page, 'Eli')).toBeVisible({ timeout: 15_000 });
  });

  test('HV3 the default can\'t be read: the same dialog, no line about a setting, and the add goes through', async ({ page }) => {
    await genesis(page, 'Hand Three');
    await defaultRow(page, 'damage');
    await openDialog(page);
    await fill(page, 'Fay');
    await plainDialog(page, 'Fay');
    await expect(dialog(page).getByText("can't be read", { exact: false })).toHaveCount(0);
    await addBtn(page).click();
    await expect(row(page, 'Fay')).toBeVisible({ timeout: 15_000 });
  });

  test('HV4 the default goes away after the dialog opened: the first tap adds, and no "Meanwhile" line', async ({ page }) => {
    await genesis(page, 'Hand Four');
    await openDialog(page);
    await fill(page, 'Gus');
    await plainDialog(page, 'Gus');
    await defaultRow(page, 'remove');
    await addBtn(page).click();
    await expect(row(page, 'Gus')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText('Meanwhile', { exact: false })).toHaveCount(0);
  });
});
