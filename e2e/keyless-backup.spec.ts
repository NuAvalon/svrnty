import { readFile } from 'node:fs/promises';
import { test, expect, type Page } from '@playwright/test';
import { confirmRecovery } from './fixtures/confirm-recovery';
import { bundleForPage } from './helpers/bundle-for-page';
import { FILE_KEY_REPAIR, KEYLESS_EXPORT, VAULT_EXPORT_NO_FILE_KEY } from '../src/components/export/vault-export-copy';
import { RESTORE_MESSAGES } from '../src/lib/identity/restore-errors';

/**
 * The backup file of an identity whose keys come from the recovery words and a second secret, made with the app's own screens: it is a v5 file, its opened body
 * holds no key, and the menu offers no key file. The switch is off in the app, so the sign-up is done by a harness; the other kind is the control.
 */
const PW = 'unlock-e2e-pass-phrase';
const EXPORT_PW = 'export-e2e-pass-5678';
test.use({ bypassCSP: true }); // for the harness only: the app's policy rightly refuses an inline script
const contactsTab = (page: Page) => page.getByRole('tab', { name: 'Contacts', exact: true });

async function openMenu(page: Page) {
  await page.getByRole('tab', { name: 'Identity' }).click();
  await page.getByTestId('card-actions-toggle').click();
  await expect(page.getByTestId('full-backup-open')).toBeVisible();
}

const OLD = { before: 'This protects keys, contacts, and trust', sealed: 'the daily body of the file cannot open', after: 'password-free recovery on v4', done: 'Your encrypted vault downloaded' };

async function makeBackup(page: Page, keyless: boolean): Promise<Buffer> {
  await page.getByTestId('full-backup-open').click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(PW);
  await page.getByRole('button', { name: /^continue$/i }).click();
  await page.getByTestId('vault-export-passphrase').fill(EXPORT_PW);
  const [mine, others] = keyless ? [KEYLESS_EXPORT, OLD] : [OLD, KEYLESS_EXPORT];
  const dialog = page.getByTestId('vault-export-dialog');
  for (const line of ['before', 'sealed'] as const) { await expect(dialog).toContainText(mine[line]); await expect(dialog).not.toContainText(others[line]); }
  await page.screenshot({ path: test.info().outputPath(`export-${keyless ? 'two-halves' : 'words'}.png`) });
  await page.getByTestId('vault-export-confirm').fill(EXPORT_PW);
  const [download] = await Promise.all([page.waitForEvent('download', { timeout: 120_000 }), page.getByTestId('vault-export-download').click()]);
  expect(download.suggestedFilename()).toMatch(/\.svrnty$/);
  for (const line of ['after', 'done'] as const) { await expect(dialog).toContainText(mine[line]); await expect(dialog).not.toContainText(others[line]); }
  return readFile(await download.path());
}

const identities = (page: Page) => page.evaluate(() => new Promise<number>((resolve, reject) => {
  const r = indexedDB.open('svrnty');
  r.onerror = () => reject(r.error);
  r.onsuccess = () => {
    const db = r.result;
    if (!db.objectStoreNames.contains('identities')) { db.close(); resolve(0); return; }
    const q = db.transaction('identities').objectStore('identities').count();
    q.onsuccess = () => { db.close(); resolve(q.result); };
    q.onerror = () => reject(q.error);
  };
}));

test('words and a second secret: no key file in the menu, and the backup is a v5 file without a key; on another phone the words and the file bring everything back', async ({ page, browser }, testInfo) => {
  test.setTimeout(240_000);
  const harness = bundleForPage('e2e/helpers/keyless-backup-harness.ts');
  await page.goto('/');
  await page.addScriptTag({ content: harness });
  const { fp, words } = await page.evaluate((pw) => window.__keyless.signUpWithFriend('Keyless', 'Frieda Friend', pw), PW);
  const held = await page.evaluate(([id, pw]) => window.__keyless.held(id, pw), [fp, PW] as const);
  await page.reload();
  await page.getByPlaceholder('Enter passphrase').fill(PW);
  await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  await expect(contactsTab(page)).toBeVisible({ timeout: 30_000 });

  await openMenu(page);
  await page.screenshot({ path: testInfo.outputPath('menu-two-halves.png') });
  await expect(page.getByText('Export Contacts', { exact: true })).toBeVisible();
  await expect(page.getByText('Download Keys', { exact: true })).toHaveCount(0);

  const file = await makeBackup(page, true);
  await page.screenshot({ path: testInfo.outputPath('backup-done-two-halves.png') });
  expect([...file.subarray(0, 8)]).toEqual([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0, 5]);
  await page.addScriptTag({ content: harness });
  const body = await page.evaluate(([f, id, pw]) => window.__keyless.open(f as number[], id as string, pw as string), [[...file], fp, PW] as const);
  expect((body.identity as { identity: { fingerprint: string } }).identity.fingerprint).toBe(fp);
  expect(Object.keys(body)).not.toContain('keys');
  const secrets = await page.evaluate(([f, id, pw]) => window.__keyless.secretsIn(f as number[], id as string, pw as string), [[...file], fp, PW] as const);
  expect(secrets).toEqual({ found: [], control: ['armour', 'passphrase', 'signing', 'kem', 'root', 'fileKey', 'boxX', 'boxM'] });

  // Another phone. The file is chosen; the screen asks for the words and offers no password.
  const other = await (await browser.newContext({ bypassCSP: true })).newPage();
  await other.goto(new URL('/', page.url()).href);
  await other.getByRole('button', { name: /restore your identity from a vault file/i }).click();
  await other.setInputFiles('[data-testid="restore-file-input"]', { name: 'keyless.svrnty', mimeType: 'application/octet-stream', buffer: file });
  await expect(other.getByText(RESTORE_MESSAGES.opensWithWords)).toBeVisible();
  await expect(other.getByText('Recover with your recovery words', { exact: true })).toBeVisible();
  await expect(other.getByPlaceholder('Encryption password from export')).toHaveCount(0);
  for (const gone of [/I have my passphrase/i, /recovery code/i, /Contacts sealed under the passphrase are not restored/i]) await expect(other.getByText(gone).filter({ visible: true })).toHaveCount(0);
  await other.screenshot({ path: testInfo.outputPath('restore-v5-asks-for-words.png'), fullPage: true });

  const wordsField = other.getByPlaceholder('24 words, separated by spaces');
  const newPw = 'the-other-phone-pass';
  await other.getByPlaceholder('At least 12 characters').fill(newPw);
  await wordsField.fill('abandon '.repeat(23) + 'art');
  await other.getByPlaceholder('At least 12 characters').press('Enter');
  await expect(other.getByText(RESTORE_MESSAGES.wrongRecoveryWords)).toBeVisible({ timeout: 60_000 });
  expect(await identities(other), 'wrong words bring nothing').toBe(0);

  await wordsField.fill(words);
  await other.getByPlaceholder('At least 12 characters').press('Enter');
  await expect(contactsTab(other)).toBeVisible({ timeout: 60_000 });
  await contactsTab(other).click();
  await expect(other.getByText('Frieda Friend').first()).toBeVisible({ timeout: 30_000 });
  await other.screenshot({ path: testInfo.outputPath('restored-v5.png') });
  await other.addScriptTag({ content: harness });
  expect(await other.evaluate(([id, pw]) => window.__keyless.held(id, pw), [fp, newPw] as const), 'the same keys, file key, mailbox').toBe(held);
  await other.context().close();
});

test('the key that locks the backups is lost: the dialog says so, wrong words change nothing, the right ones repair it, and the backup is made', async ({ page }, testInfo) => {
  test.setTimeout(240_000);
  await page.goto('/');
  await page.addScriptTag({ content: bundleForPage('e2e/helpers/keyless-backup-harness.ts') });
  const { fp, words } = await page.evaluate((pw) => window.__keyless.signUpWithFriend('Mended', 'Frieda Friend', pw), PW);
  await page.evaluate((key) => new Promise<void>((ok, no) => {
    const r = indexedDB.open('svrnty');
    r.onerror = () => no(r.error);
    r.onsuccess = () => { const t = r.result.transaction('settings', 'readwrite'); t.objectStore('settings').delete(key); t.oncomplete = () => { r.result.close(); ok(); }; t.onerror = () => no(t.error); };
  }), `file_key:${fp}`);
  await page.reload();
  await page.getByPlaceholder('Enter passphrase').fill(PW);
  await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  await expect(contactsTab(page)).toBeVisible({ timeout: 30_000 });
  await openMenu(page);
  await page.getByTestId('full-backup-open').click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(PW);
  await page.getByRole('button', { name: /^continue$/i }).click();
  const dialog = page.getByTestId('vault-export-dialog');
  await expect(dialog.getByTestId('file-key-repair')).toHaveCount(0);
  await page.getByTestId('vault-export-passphrase').fill(EXPORT_PW);
  await page.getByTestId('vault-export-confirm').fill(EXPORT_PW);
  await page.getByTestId('vault-export-download').click();
  await expect(dialog).toContainText(VAULT_EXPORT_NO_FILE_KEY, { timeout: 60_000 });
  const field = page.getByTestId('file-key-repair-words');
  await field.fill('abandon '.repeat(23) + 'art');
  await page.getByTestId('file-key-repair-button').click();
  await expect(page.getByTestId('file-key-repair-refused')).toHaveText(FILE_KEY_REPAIR.refused);
  await page.screenshot({ path: testInfo.outputPath('file-key-repair.png') });
  await field.fill(words);
  await page.getByTestId('file-key-repair-button').click();
  await expect(page.getByTestId('file-key-repaired')).toHaveText(FILE_KEY_REPAIR.done);
  await expect(dialog).not.toContainText(VAULT_EXPORT_NO_FILE_KEY);
  await expect(field).toHaveCount(0);
  const [download] = await Promise.all([
    page.waitForEvent('download', { timeout: 120_000 }).catch(async () => {
      await page.screenshot({ path: testInfo.outputPath('no-file-after-repair.png') });
      throw new Error(`no file after the repair; the dialog says: ${await dialog.innerText({ timeout: 2_000 }).catch(() => 'there is no dialog')}`);
    }),
    page.getByTestId('vault-export-download').click(),
  ]);
  expect([...(await readFile(await download.path())).subarray(0, 8)]).toEqual([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0, 5]);
});

test('closed while the dialog still looks up the kind: the next opening asks for the unlock passphrase again', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.addScriptTag({ content: bundleForPage('e2e/helpers/keyless-backup-harness.ts') });
  await page.evaluate((pw) => window.__keyless.signUp('Closed Early', pw), PW);
  await page.reload();
  await page.getByPlaceholder('Enter passphrase').fill(PW);
  await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  await expect(contactsTab(page)).toBeVisible({ timeout: 30_000 });
  await openMenu(page);
  await page.getByTestId('full-backup-open').click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(PW);
  // From here every read of an identity row waits until it is let go.
  await page.evaluate(() => {
    const w = window as unknown as { __held: number; __go: () => void };
    const get = IDBObjectStore.prototype.get;
    const waiting: (() => void)[] = [];
    w.__held = 0;
    w.__go = () => { IDBObjectStore.prototype.get = get; waiting.splice(0).forEach((f) => f()); };
    IDBObjectStore.prototype.get = function (this: IDBObjectStore, key: IDBValidKey) {
      const r = get.call(this, key);
      if (this.name !== 'identities') return r;
      w.__held++;
      let answer: ((e: Event) => void) | null = null;
      Object.defineProperty(r, 'onsuccess', { set: (f) => { answer = f; }, get: () => answer });
      r.addEventListener('success', (e) => { waiting.push(() => answer?.call(r, e)); });
      return r;
    } as typeof get;
  });
  await page.getByRole('button', { name: /^continue$/i }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { __held: number }).__held), { timeout: 60_000 }).toBeGreaterThan(0);
  await page.keyboard.press('Escape');
  await expect(page.getByPlaceholder('Your everyday unlock passphrase')).toHaveCount(0);
  await page.evaluate(() => (window as unknown as { __go: () => void }).__go());
  await page.waitForTimeout(1_000);
  await openMenu(page);
  await page.getByTestId('full-backup-open').click();
  await expect(page.getByPlaceholder('Your everyday unlock passphrase')).toBeVisible();
  await expect(page.getByTestId('vault-export-passphrase')).toHaveCount(0);
});

for (const how of ['fails', 'finds nothing'] as const) {
  test(`the look at the kind ${how}: no password step and no line about the file; the next opening is right again`, async ({ page }, testInfo) => {
    test.setTimeout(180_000);
    await page.goto('/');
    await page.addScriptTag({ content: bundleForPage('e2e/helpers/keyless-backup-harness.ts') });
    await page.evaluate((pw) => window.__keyless.signUp('Unread', pw), PW);
    await page.reload();
    await page.getByPlaceholder('Enter passphrase').fill(PW);
    await page.getByRole('button', { name: /^UNLOCK$/i }).click();
    await expect(contactsTab(page)).toBeVisible({ timeout: 30_000 });
    await openMenu(page);
    await page.getByTestId('full-backup-open').click();
    await page.getByPlaceholder('Your everyday unlock passphrase').fill(PW);
    // The identity row can't be read from here until it is mended. The unlock check before it reads other stores.
    await page.evaluate((fails) => {
      const w = window as unknown as { __reads: number; __mend: () => void };
      const get = IDBObjectStore.prototype.get;
      w.__reads = 0;
      w.__mend = () => { IDBObjectStore.prototype.get = get; };
      IDBObjectStore.prototype.get = function (this: IDBObjectStore, key: IDBValidKey) {
        if (this.name !== 'identities') return get.call(this, key);
        w.__reads++;
        if (fails) throw new DOMException('planted', 'UnknownError');
        return get.call(this, 'no such identity');
      } as typeof get;
    }, how === 'fails');
    await page.getByRole('button', { name: /^continue$/i }).click();
    const dialog = page.getByTestId('vault-export-dialog');
    await expect(dialog).toContainText("The vault export didn't finish. Try again.", { timeout: 60_000 });
    expect(await page.evaluate(() => (window as unknown as { __reads: number }).__reads)).toBeGreaterThan(0);
    await page.screenshot({ path: testInfo.outputPath(`kind-unread-${how.replace(' ', '-')}.png`) });
    for (const line of [OLD.before, OLD.sealed, KEYLESS_EXPORT.before, KEYLESS_EXPORT.sealed]) await expect(dialog).not.toContainText(line);
    await expect(page.getByTestId('vault-export-passphrase')).toHaveCount(0);
    await expect(page.getByTestId('vault-export-download')).toHaveCount(0);
    await page.evaluate(() => (window as unknown as { __mend: () => void }).__mend());
    await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
    await openMenu(page);
    await makeBackup(page, true);
  });
}

test('the recovery words alone: the key file is in the menu and the backup is the v4 file, as before', async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill('Words Alone');
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
  await page.getByPlaceholder('Confirm passphrase').fill(PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await confirmRecovery(page);
  await expect(contactsTab(page)).toBeVisible({ timeout: 15_000 });
  await openMenu(page);
  await expect(page.getByText('Download Keys', { exact: true })).toBeVisible();
  expect([...(await makeBackup(page, false)).subarray(0, 8)]).toEqual([0x53, 0x56, 0x52, 0x4e, 0x54, 0x59, 0, 4]);
});
