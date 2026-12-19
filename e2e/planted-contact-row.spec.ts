import { test, expect, type Page } from '@playwright/test';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { UNPROTECTED_CONTACT_ROWS_LINE } from '../src/lib/contacts/unprotected-rows-copy';

/**
 * Contact rows that the passphrase does not protect. Real Chromium, the real app, a real identity and real contacts made through the UI; the foreign rows are written straight into the browser's database.
 * C1: a contact's row replaced by an unencrypted one with somebody else's keys, while locked. After the unlock the row is in no list and in no export, it keeps its bytes, and the screen says so.
 *     CONTROL: before that, no line. The real person can be added again.
 * C2: an address book from before contacts were encrypted: everybody is there, encrypted after the unlock, and no line.
 */
const PASS = 'e2e-passphrase-right';
type Row = Record<string, unknown>;
interface Person { name: string; email: string; fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string; trust_level: string }

async function person(name: string): Promise<Person> {
  const passphrase = `pw-${name}`;
  const email = `${name.toLowerCase().replace(/[^a-z]/g, '')}@t.test`; // a user id takes no space in the address
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email }], passphrase, format: 'armored' });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { name, email, fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), trust_level: 'unverified' };
}

async function genesis(page: Page, name: string): Promise<void> {
  await page.goto('/');
  await page.getByRole('button', { name: /generate a new cryptographic identity/i }).click();
  await page.getByPlaceholder('Your name').fill(name);
  await page.getByPlaceholder('Encrypts your keys at rest').fill(PASS);
  await page.getByPlaceholder('Confirm passphrase').fill(PASS);
  await page.getByRole('button', { name: /^start$/i }).click();
  await page.getByRole('checkbox', { name: /written this down offline/i }).check({ timeout: 90_000 });
  await page.getByRole('button', { name: /i have it/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
}

async function importPeople(page: Page, people: Person[]): Promise<void> {
  await page.getByRole('button', { name: /^more$/i }).click();
  await page.getByRole('menuitem', { name: /import contacts from json/i }).click();
  const dialog = page.getByRole('dialog', { name: /import contacts/i });
  await dialog.getByPlaceholder('Paste contacts JSON here...').fill(JSON.stringify({ contacts: people, exported_at: '2026-11-13T00:00:00.000Z' }));
  await dialog.getByRole('button', { name: /^import$/i }).click();
  await expect(dialog).toBeHidden({ timeout: 30_000 });
}

async function rows(page: Page, store: string): Promise<Row[]> {
  return page.evaluate(async (s) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    const out = await new Promise<Record<string, unknown>[]>((res, rej) => { const q = db.transaction(s).objectStore(s).getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    db.close();
    return out;
  }, store);
}
async function edit(page: Page, ops: Array<{ store: string; put?: Row; del?: string }>): Promise<void> {
  await page.evaluate(async (list) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    for (const o of list) await new Promise<void>((res, rej) => {
      const tx = db.transaction(o.store, 'readwrite');
      if (o.del) tx.objectStore(o.store).delete(o.del);
      if (o.put) tx.objectStore(o.store).put(o.put);
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
    db.close();
  }, ops);
}
async function lock(page: Page): Promise<void> {
  await page.getByTestId('lock-now-btn').click();
  await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible();
}
async function unlockToContacts(page: Page): Promise<void> {
  await page.getByPlaceholder('Enter passphrase').fill(PASS);
  await page.getByRole('button', { name: /^UNLOCK$/i }).click();
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
}
const plaintext = (id: string, owner: unknown, p: Person): Row => ({ ...p, id, owner_fingerprint: owner, metadata: {}, added_at: '2026-01-01T00:00:00.000Z' });

test('C1 a contact swapped for an unencrypted row: in no list and no export, not encrypted, and the screen says so; the real person can be added again', async ({ page }, info) => {
  test.setTimeout(240_000);
  const [alice, bob, other] = await Promise.all(['Alice Real', 'Bob Real', 'Other'].map(person));
  await genesis(page, 'Planted Contact');
  await importPeople(page, [alice]);
  const [aliceRow] = await rows(page, 'contacts');
  expect(aliceRow.enc_version, 'premise: the app encrypted its own row').toBeDefined();
  await importPeople(page, [bob]);
  const line = page.getByText(UNPROTECTED_CONTACT_ROWS_LINE, { exact: true });
  await expect(page.getByText('Bob Real', { exact: true }).first()).toBeVisible();
  await expect(line, 'control: no line before').toHaveCount(0);
  await lock(page);
  const planted = plaintext(String(aliceRow.id), aliceRow.owner_fingerprint, { ...other, name: 'Alice Real' });
  await edit(page, [{ store: 'contacts', put: planted }]);
  await unlockToContacts(page);
  await expect(line).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('Bob Real', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('Alice Real', { exact: true })).toHaveCount(0);
  expect((await rows(page, 'contacts')).find((r) => r.id === aliceRow.id), 'the row keeps its bytes').toEqual(planted);
  await page.screenshot({ path: info.outputPath('c1-line.png') });
  await page.getByRole('button', { name: /^more$/i }).click();
  await page.getByRole('menuitem', { name: /export contacts as json/i }).click();
  await page.getByPlaceholder('Your everyday unlock passphrase').fill(PASS);
  const [download] = await Promise.all([page.waitForEvent('download', { timeout: 30_000 }), page.getByRole('button', { name: /^continue$/i }).click()]);
  const file = (await import('node:fs')).readFileSync(await download.path(), 'utf8');
  expect(file).toContain(bob.fingerprint);
  expect(file).not.toContain(other.fingerprint);
  await importPeople(page, [alice]);
  await expect(page.getByText('Alice Real', { exact: true }).first()).toBeVisible();
});

test('C2 an address book from before contacts were encrypted: everybody is there, encrypted, and no line', async ({ page }) => {
  test.setTimeout(240_000);
  const people = await Promise.all(['Old One', 'Old Two'].map(person));
  await genesis(page, 'Old Book');
  const [identity] = await rows(page, 'identities');
  await lock(page);
  expect(await rows(page, 'contacts'), 'premise: nothing was ever encrypted in this book').toEqual([]);
  expect((await rows(page, 'settings')).some((r) => String(r.key).startsWith('contact_manifest:')), 'premise: no manifest').toBe(false);
  await edit(page, people.map((p, i) => ({ store: 'contacts', put: plaintext(`old-${i}`, identity.fingerprint, p) })));
  await unlockToContacts(page);
  for (const p of people) await expect(page.getByText(p.name, { exact: true }).first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByTestId('unprotected-contact-rows')).toHaveCount(0);
  expect((await rows(page, 'contacts')).every((r) => r.enc_version !== undefined)).toBe(true);
});
