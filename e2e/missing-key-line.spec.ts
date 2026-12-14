import { test, expect, type Page } from '@playwright/test';

/**
 * A lock screen never tells a person their passphrase is wrong when this device holds no key for the identity. Real browser, the real app, a real identity created through the UI.
 * THE HONEST LIMIT of this spec: the key row is removed while the app is open. On a RELOAD a device with no sealed key row does not reach the lock screen at all (the start-up check opens it
 * like an unlocked one), so the lock screen for such an identity is reached here the way a person reaches it: the app locks (Lock Now) and asks for a passphrase.
 * In order: (1) the key row is gone: three DIFFERENT passphrases all show the missing-key sentence, never a wrong-passphrase one, and the screen stays locked;
 * (2) CONTROL: the row is put back: a real wrong passphrase shows "Incorrect passphrase" and not the missing-key sentence; (3) CONTROL: the right passphrase unlocks.
 */
const PASS = 'e2e-passphrase-1234';
const MISSING = "This device doesn't have this identity's key, so svrnty can't unlock it here.";

async function createIdentity(page: Page): Promise<void> {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Missing Key E2E');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 30_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 20_000 });
}

/** Every row of the key store, read straight from the browser's database. */
async function readKeyRows(page: Page): Promise<Record<string, unknown>[]> {
  return page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    const rows = await new Promise<Record<string, unknown>[]>((res, rej) => {
      const q = db.transaction('keys').objectStore('keys').getAll();
      q.onsuccess = () => res(q.result as Record<string, unknown>[]);
      q.onerror = () => rej(q.error);
    });
    db.close();
    return rows;
  });
}

async function editKeyRow(page: Page, op: { put?: Record<string, unknown>; del?: string }): Promise<void> {
  await page.evaluate(async (o) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    await new Promise<void>((res, rej) => {
      const tx = db.transaction('keys', 'readwrite');
      if (o.put) tx.objectStore('keys').put(o.put);
      if (o.del) tx.objectStore('keys').delete(o.del);
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
    db.close();
  }, op);
}

test('main lock screen: an identity whose key is not on this device says so whatever is typed; a real wrong passphrase still says Incorrect passphrase', async ({ page }) => {
  test.setTimeout(150_000);
  await createIdentity(page);

  const before = await readKeyRows(page);
  expect(before, 'premise: the app made exactly one key row').toHaveLength(1);
  const row = before[0];
  expect(row.enc_version, 'premise: it is a sealed key row').toBeDefined();

  await page.getByTestId('lock-now-btn').click();
  await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible();
  const input = page.getByPlaceholder('Enter passphrase');
  const unlock = page.getByRole('button', { name: /^UNLOCK$/i });

  await editKeyRow(page, { del: row.fingerprint as string });
  expect(await readKeyRows(page), 'premise: the key row is gone').toHaveLength(0);

  for (const typed of ['not-the-passphrase', 'another-attempt-1', PASS]) {
    await input.fill(typed);
    await unlock.click();
    await expect(page.getByText(MISSING, { exact: true }), typed).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText('Incorrect passphrase', { exact: true }), typed).toHaveCount(0);
    await expect(page.getByText(/Could not decrypt keys/), typed).toHaveCount(0);
    await expect(page.getByRole('heading', { name: /welcome back/i }), typed).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Contacts', exact: true }), typed).toHaveCount(0);
  }

  await editKeyRow(page, { put: row });
  expect(await readKeyRows(page), 'premise: the key row is back').toHaveLength(1);

  await input.fill('not-the-passphrase');
  await unlock.click();
  await expect(page.getByText('Incorrect passphrase', { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(MISSING, { exact: true })).toHaveCount(0);

  await input.fill(PASS);
  await unlock.click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
});
