import { readFile } from 'node:fs/promises';
import { test, expect, type Page } from '@playwright/test';
import { confirmRecovery } from './fixtures/confirm-recovery';
import { VAULT_EXPORT_NOT_STARTED } from '../src/components/export/vault-export-copy';
import { RESTORE_MESSAGES } from '../src/lib/identity/restore-errors';
import { SEALED_BOOK_MESSAGES } from '../src/lib/contacts/sealed-book-import';
import { sealWithPassword } from '../src/lib/crypto/password-envelope';

/**
 * The password of a backup is turned into a key by a worker. If that worker never says anything, the app used to wait for ever on "Encrypting…". Here the page's
 * Worker is one that neither starts nor fails, in the app's own screens: a backup, a sealed contacts import and a restore each end in their sentence, and the
 * last two have written nothing.
 * The app waits two times twenty ticks of a second; the page's one-second timers run ten times as fast here, so that is four seconds and not forty.
 */
const UNLOCK_PW = 'unlock-e2e-pass-phrase';
const EXPORT_PW = 'export-e2e-pass-5678';
test.setTimeout(240_000);

/** From here on a new Worker says nothing, and keeps a note of what it was sent. */
const silence = (page: Page) => page.evaluate(() => {
  const w = window as unknown as { made: number; sent: number; Worker: unknown };
  w.made = 0; w.sent = 0;
  w.Worker = class { onmessage = null; onerror = null; onmessageerror = null; constructor() { w.made++; } postMessage() { w.sent++; } terminate() {} addEventListener() {} };
  const real = window.setInterval.bind(window);
  window.setInterval = ((f: TimerHandler, ms?: number, ...a: unknown[]) => real(f, ms === 1000 ? 100 : ms, ...a)) as typeof window.setInterval;
});
const asked = (page: Page) => page.evaluate(() => { const w = window as unknown as { made: number; sent: number }; return { made: w.made, sent: w.sent }; });

/** Every row of every store, as text. */
const everything = (page: Page) => page.evaluate(async () => {
  const text = (v: unknown) => JSON.stringify(v, (_k, x) => (x instanceof ArrayBuffer ? [...new Uint8Array(x)] : ArrayBuffer.isView(x) ? [...new Uint8Array(x.buffer, x.byteOffset, x.byteLength)] : x));
  const wait = <T,>(r: IDBRequest<T>) => new Promise<T>((ok, no) => { r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  const out: Record<string, string> = {};
  for (const { name } of await indexedDB.databases()) {
    const db = await wait(indexedDB.open(name!));
    for (const s of [...db.objectStoreNames]) {
      const os = db.transaction(s).objectStore(s);
      const [keys, rows] = await Promise.all([wait(os.getAllKeys()), wait(os.getAll())]);
      out[`${name}/${s}`] = text([keys, rows]);
    }
    db.close();
  }
  return out;
});

async function openBackup(page: Page) {
  if (!(await page.getByTestId('full-backup-open').isVisible())) await page.getByTestId('card-actions-toggle').click(); // the menu closes with each backup
  await page.getByTestId('full-backup-open').click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await page.getByTestId('vault-export-passphrase').fill(EXPORT_PW);
  await page.getByTestId('vault-export-confirm').fill(EXPORT_PW);
}

test('a worker that never starts: the backup, the import and the restore each end in their sentence, no file is made and nothing is written', async ({ page, browser }) => {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Silent Helper');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(UNLOCK_PW);
  await page.getByPlaceholder('Confirm passphrase').fill(UNLOCK_PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
  await page.getByRole('tab', { name: 'Identity' }).click();

  // a good backup first: the control, and the file for the restore below
  await openBackup(page);
  const [good] = await Promise.all([page.waitForEvent('download', { timeout: 120_000 }), page.getByTestId('vault-export-download').click()]);
  const file = await readFile(await good.path());
  await page.getByTestId('vault-export-dialog').getByRole('button', { name: 'Close', exact: true }).first().click();

  await openBackup(page);
  await silence(page);
  let files = 0; page.on('download', () => { files++; });
  await page.getByTestId('vault-export-download').click();
  await expect(page.getByTestId('vault-export-dialog')).toContainText(VAULT_EXPORT_NOT_STARTED, { timeout: 30_000 });
  await expect(page.getByTestId('vault-export-download')).toBeEnabled();
  expect(await asked(page), 'two tries, and neither was given the password').toEqual({ made: 2, sent: 0 });
  expect(files).toBe(0);
  await page.getByTestId('vault-export-dialog').getByRole('button', { name: 'Cancel', exact: true }).click();

  // a sealed contacts file, in the contact book
  const book = JSON.stringify({ contacts: [{ name: 'Ann', fingerprint: 'b'.repeat(64), public_key: 'k' }], exported_at: '2026-11-15T00:00:00.000Z' });
  const sealed = JSON.stringify({ encrypted: true, ...(await sealWithPassword(new TextEncoder().encode(book), EXPORT_PW)) });
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.getByRole('button', { name: /^more$/i }).click();
  await page.getByRole('menuitem', { name: /import contacts from json/i }).click();
  const dialog = page.getByRole('dialog', { name: /import contacts/i });
  await dialog.getByPlaceholder('Paste contacts JSON here...').fill(sealed);
  await dialog.getByTestId('contacts-import-password').fill(EXPORT_PW);
  await silence(page);
  const book0 = await everything(page);
  await dialog.getByRole('button', { name: /^import$/i }).click();
  await expect(dialog).toContainText(SEALED_BOOK_MESSAGES.notStarted, { timeout: 30_000 });
  await expect(dialog).not.toContainText(SEALED_BOOK_MESSAGES.malformed);
  expect(await asked(page)).toEqual({ made: 2, sent: 0 });
  expect(await everything(page), 'not one stored row has changed').toEqual(book0);

  const ctx = await browser.newContext();
  const phone = await ctx.newPage();
  await phone.goto('/');
  await phone.getByRole('button', { name: /restore your identity from a vault file/i }).click();
  await phone.setInputFiles('[data-testid="restore-file-input"]', { name: 'backup.svrnty', mimeType: 'application/octet-stream', buffer: file });
  await phone.getByPlaceholder('Encryption password from export').fill(EXPORT_PW);
  await silence(phone);
  const before = await everything(phone);
  await phone.getByRole('button', { name: /^restore identity$/i }).click();
  await expect(phone.getByText(RESTORE_MESSAGES.notStarted)).toBeVisible({ timeout: 30_000 });
  await expect(phone.getByText(RESTORE_MESSAGES.wrongPasswordVaultV4)).toHaveCount(0);
  expect(await asked(phone)).toEqual({ made: 2, sent: 0 });
  expect(await everything(phone), 'not one stored row has changed').toEqual(before);

  // and the same phone, opened again, restores it
  await phone.reload();
  await phone.getByRole('button', { name: /restore your identity from a vault file/i }).click();
  await phone.setInputFiles('[data-testid="restore-file-input"]', { name: 'backup.svrnty', mimeType: 'application/octet-stream', buffer: file });
  await phone.getByPlaceholder('Encryption password from export').fill(EXPORT_PW);
  await phone.getByRole('button', { name: /^restore identity$/i }).click();
  await expect(phone.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 120_000 });
  await ctx.close();
});
