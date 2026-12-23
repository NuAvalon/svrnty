import { test, expect, type Page } from '@playwright/test';

/**
 * The Add Contact dialog's visibility switch, in the real app. The dialog reads the owner's default once when it opens, the switch starts at it, and the add compares it in its commit.
 * A new identity made here has the default "on". Each case changes that row in the page's own database the way another tab or a lost row would: removed (not set) or replaced
 * with one that won't open (unreadable). The person added has no key, so the add takes the start rule and the compare, and nothing else.
 *   HV1 default on: the line above the switch, the switch on, no "Private:", and the add goes through
 *   HV2 not set: the switch off with the pending line, never "Private:"
 *   HV3 can't be read: the switch off with the pending line (never on, never "Private:"), Add enabled, and the person added starts pending
 *   HV4 untouched, and the default goes away after the dialog opened: nobody added, the changed line, the switch moves to the new state; the next tap adds
 *   HV5 touched to private, and the default goes away meanwhile: the owner's choice is added, never compared
 *   HV6 untouched, and the default stops being readable after the dialog opened: nobody added, the changed line, the switch moves to the pending start; the next tap adds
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
const theSwitch = (page: Page) => dialog(page).getByRole('switch');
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
const PENDING = (name: string) => `You haven't chosen yet, so "${name}" can't show or introduce you until you do.`;

test.describe('Add Contact: the visibility switch', () => {
  test.setTimeout(120_000);

  test('HV1 default on: the line, the switch on, no "Private:", and the add goes through', async ({ page }) => {
    await genesis(page, 'Hand One');
    await openDialog(page);
    await fill(page, 'Dana');
    await expect(dialog(page).getByText('Before you add them: you can keep "Dana" private.')).toBeVisible();
    await expect(theSwitch(page)).toBeChecked();
    await expect(theSwitch(page)).toBeEnabled();
    await expect(dialog(page).getByText('Private:', { exact: false })).toHaveCount(0);
    await addBtn(page).click();
    await expect(row(page, 'Dana')).toBeVisible({ timeout: 15_000 });
  });

  test('HV2 not set: the switch off, the pending line, never "Private:"', async ({ page }) => {
    await genesis(page, 'Hand Two');
    await defaultRow(page, 'remove');
    await openDialog(page);
    await fill(page, 'Eli');
    await expect(theSwitch(page)).not.toBeChecked();
    await expect(dialog(page).getByText(PENDING('Eli'))).toBeVisible();
    await expect(dialog(page).getByText('Private:', { exact: false })).toHaveCount(0);
    await expect(addBtn(page)).toBeEnabled();
  });

  test('HV3 the default can\'t be read: the switch off with the pending line, never on, and Add works', async ({ page }) => {
    await genesis(page, 'Hand Three');
    await defaultRow(page, 'damage');
    await openDialog(page);
    await fill(page, 'Fay');
    await expect(dialog(page).getByText(PENDING('Fay'))).toBeVisible();
    await expect(dialog(page).getByText("can't be read", { exact: false })).toHaveCount(0);
    await expect(dialog(page).getByText('Private:', { exact: false })).toHaveCount(0);
    await expect(theSwitch(page)).toBeEnabled();
    await expect(theSwitch(page)).not.toBeChecked();
    await expect(addBtn(page)).toBeEnabled();
    await addBtn(page).click();
    await expect(row(page, 'Fay')).toBeVisible({ timeout: 15_000 });
  });

  test('HV4 untouched, the default goes away after the dialog opened: nobody added, the changed line with the switch at the new state; the next tap adds', async ({ page }) => {
    await genesis(page, 'Hand Four');
    await openDialog(page);
    await fill(page, 'Gus');
    await expect(theSwitch(page)).toBeChecked();
    await defaultRow(page, 'remove');
    await addBtn(page).click();
    await expect(dialog(page).getByText("Meanwhile, the starting choice for new contacts changed, so they weren't added yet. Check the switch above, then tap Add as Known.")).toBeVisible();
    await expect(theSwitch(page)).not.toBeChecked();
    await expect(dialog(page).getByText(PENDING('Gus'))).toBeVisible();
    await expect(row(page, 'Gus')).toHaveCount(0);
    await addBtn(page).click();
    await expect(row(page, 'Gus')).toBeVisible({ timeout: 15_000 });
  });

  test('HV5 touched to private, and the default goes away meanwhile: the owner\'s choice is added, never compared', async ({ page }) => {
    await genesis(page, 'Hand Five');
    await openDialog(page);
    await fill(page, 'Hal');
    await theSwitch(page).click();
    await expect(theSwitch(page)).not.toBeChecked();
    await expect(dialog(page).getByText(`Private: "Hal" can't show or introduce you.`)).toBeVisible();
    await defaultRow(page, 'remove');
    await addBtn(page).click();
    await expect(row(page, 'Hal')).toBeVisible({ timeout: 15_000 });
  });

  test('HV6 untouched, the default stops being readable after the dialog opened: nobody added, the changed line with the pending start; the next tap adds', async ({ page }) => {
    await genesis(page, 'Hand Six');
    await openDialog(page);
    await fill(page, 'Ivy');
    await expect(theSwitch(page)).toBeChecked();
    await defaultRow(page, 'damage');
    await addBtn(page).click();
    await expect(dialog(page).getByText("Meanwhile, the starting choice for new contacts changed, so they weren't added yet. Check the switch above, then tap Add as Known.")).toBeVisible();
    await expect(theSwitch(page)).not.toBeChecked();
    await expect(dialog(page).getByText(PENDING('Ivy'))).toBeVisible();
    await expect(row(page, 'Ivy')).toHaveCount(0);
    await addBtn(page).click();
    await expect(row(page, 'Ivy')).toBeVisible({ timeout: 15_000 });
  });
});
