import { test, expect, type Page } from '@playwright/test';
import { webcrypto } from 'node:crypto';

/**
 * A recovery piece kept on the link-landing screen, on a device where nothing of the owner's can be checked against a passphrase (no key, post-quantum key, vault, shards or mailbox row,
 * and no sealed contact). Real Chromium, the real app, a real relay blob. Such a device refuses the piece under EVERY passphrase and writes nothing, so the screen must say that, and only that:
 * "svrnty can't check your passphrase on this device, so this piece isn't kept." It must not say the passphrase didn't unlock (no passphrase can) or that the piece "isn't kept yet" (no retry helps).
 * T1: that device + the REAL passphrase: exactly that sentence, nothing written (every row byte-equal), nothing sent.
 * T2: the same + a WRONG passphrase: the same text, byte for byte (the screen does not reveal which was typed).
 * C1 CONTROL: only the key row is missing (the post-quantum row still opens only under the right passphrase) + a WRONG passphrase: today's two lines, unchanged.
 * C2 CONTROL: the same device + the REAL passphrase: the piece is kept.
 * HONEST LIMIT: the owner's rows are deleted by the script from IndexedDB; a read fault during the check, and a second identity's passphrase, are covered by unit tests, not here.
 */
const PW = 'e2e-passphrase-1234';
const WRONG = 'e2e-wrong-passphrase-9999';
const CANNOT_CHECK = "svrnty can't check your passphrase on this device, so this piece isn't kept.";
const BLAME = /That passphrase didn’t unlock your identity\. Please try again\./;
const NOT_KEPT_YET = /This piece isn't kept yet\. Unlock to keep it\./;

async function genesis(page: Page, name: string) {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  const e = page.getByPlaceholder('your@email.com');
  if (await e.count()) await e.fill(`${name.toLowerCase().replace(/\W+/g, '')}@example.test`);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PW);
  await page.getByPlaceholder('Confirm passphrase').fill(PW);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 90_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
}

/** A relay link to a recovery piece (the payload the app's own give dialog posts); the key rides in the fragment. */
async function pieceLink(page: Page): Promise<string> {
  const payload = JSON.stringify({
    type: 'svrnty-shard-custody', version: '1.0', created_at: new Date().toISOString(),
    from: { fingerprint: 'ab'.repeat(32), name: 'Shardgiver' }, threshold: 2, total: 3,
    shard: { index: 1, data: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', identity_fingerprint: 'ab'.repeat(32) },
  });
  const subtle = webcrypto.subtle;
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(payload)));
  const packed = new Uint8Array(12 + ct.length); packed.set(iv, 0); packed.set(ct, 12);
  const res = await page.request.post('/api/relay', { data: { encrypted: Buffer.from(packed).toString('base64url') } });
  expect(res.ok(), 'the relay accepted the blob').toBeTruthy();
  const { code } = await res.json() as { code: string };
  return `${new URL(page.url()).origin}/c/${code}#${Buffer.from(await subtle.exportKey('raw', key)).toString('base64url')}`;
}

/** Delete the owner's row from the named owner key stores. */
async function deleteOwnerRows(page: Page, stores: string[]): Promise<void> {
  await page.evaluate(async (names) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    for (const name of names) {
      if (!Array.from(db.objectStoreNames).includes(name)) continue;
      const keys = await new Promise<unknown[]>((res, rej) => { const q = db.transaction(name, 'readonly').objectStore(name).getAllKeys(); q.onsuccess = () => res(q.result as unknown[]); q.onerror = () => rej(q.error); });
      await new Promise<void>((res, rej) => { const tx = db.transaction(name, 'readwrite'); for (const k of keys) tx.objectStore(name).delete(k as IDBValidKey); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); });
    }
    db.close();
  }, stores);
}

/** Every row of every store, hashed: the same string before and after means nothing was written. */
async function snapshot(page: Page): Promise<string> {
  return page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    const parts: string[] = [];
    for (const name of Array.from(db.objectStoreNames).sort()) {
      const st = db.transaction(name, 'readonly').objectStore(name);
      const vals = await new Promise<unknown[]>((res, rej) => { const q = st.getAll(); q.onsuccess = () => res(q.result as unknown[]); q.onerror = () => rej(q.error); });
      parts.push(`${name}:${JSON.stringify(vals, (_k, v) => (ArrayBuffer.isView(v) ? Array.from(new Uint8Array((v as ArrayBufferView).buffer)) : v))}`);
    }
    db.close();
    const bytes = new TextEncoder().encode(parts.join('|'));
    return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))).map((b) => b.toString(16).padStart(2, '0')).join('');
  });
}

const bodyText = async (page: Page) => (await page.locator('body').innerText()).replace(/\s+/g, ' ');

/** Open the piece link on a locked page, accept, type the passphrase, return what the screen says and what left the page. */
async function acceptPiece(page: Page, link: string, pass: string) {
  const before = await snapshot(page);
  await page.goto(link);
  await page.getByRole('button', { name: /Accept the piece/ }).click({ timeout: 60_000 });
  const sent: string[] = [];
  page.on('request', (r) => { if (r.method() !== 'GET' && r.method() !== 'HEAD') sent.push(`${r.method()} ${new URL(r.url()).pathname}`); });
  await page.getByPlaceholder('Your passphrase').fill(pass);
  await page.getByRole('button', { name: /Unlock/ }).click();
  await expect(page.getByPlaceholder('Your passphrase').or(page.getByText(/You've kept the recovery piece from this link/))).toBeVisible({ timeout: 30_000 });
  await page.waitForTimeout(4000);   // the screen settles after the store answers
  return { text: await bodyText(page), sent, rowsBefore: before, rowsAfter: await snapshot(page) };
}

async function device(browser: import('@playwright/test').Browser, stores: string[]) {
  const ctx = await browser.newContext(); const page = await ctx.newPage();
  await genesis(page, 'Piece Keeper');
  const link = await pieceLink(page);
  await deleteOwnerRows(page, stores);
  return { ctx, page, link };
}

test('T1/T2 a device with nothing to check a passphrase against: the REAL and a WRONG passphrase both get exactly the cannot-check sentence, the same text byte for byte, nothing written, nothing sent', async ({ browser }) => {
  test.setTimeout(300_000);
  const real = await device(browser, ['keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox']);
  const a = await acceptPiece(real.page, real.link, PW);
  expect(a.text, 'T1: the cannot-check sentence').toContain(CANNOT_CHECK);
  expect(a.text, 'T1: it does not say the passphrase failed').not.toMatch(BLAME);
  expect(a.text, 'T1: it does not promise a retry').not.toMatch(NOT_KEPT_YET);
  expect(a.rowsAfter, 'T1: nothing was written').toBe(a.rowsBefore);
  expect(a.sent, 'T1: nothing was sent').toEqual([]);
  await real.ctx.close();
  const wrong = await device(browser, ['keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox']);
  const b = await acceptPiece(wrong.page, wrong.link, WRONG);
  expect(b.text, 'T2: the same screen for a wrong passphrase, byte for byte').toBe(a.text);
  expect(b.rowsAfter, 'T2: nothing was written').toBe(b.rowsBefore);
  await wrong.ctx.close();
});

test('C1 CONTROL only the key row is missing (the post-quantum row remains) + a WRONG passphrase: today\'s two lines, unchanged, and not the cannot-check sentence', async ({ browser }) => {
  test.setTimeout(300_000);
  const d = await device(browser, ['keys']);
  const r = await acceptPiece(d.page, d.link, WRONG);
  expect(r.text).toMatch(BLAME);
  expect(r.text).toMatch(NOT_KEPT_YET);
  expect(r.text).not.toContain(CANNOT_CHECK);
  expect(r.rowsAfter, 'nothing was written').toBe(r.rowsBefore);
  await d.ctx.close();
});

test('C2 CONTROL the same device + the REAL passphrase: the piece is kept', async ({ browser }) => {
  test.setTimeout(300_000);
  const d = await device(browser, ['keys']);
  const r = await acceptPiece(d.page, d.link, PW);
  expect(r.text).toMatch(/You've kept the recovery piece from this link\. The link says it's from "[^"]*Shardgiver[^"]*", and that any 2 of their keepers together hold enough/);
  expect(r.text).not.toContain(CANNOT_CHECK);
  await d.ctx.close();
});
