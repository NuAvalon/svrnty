import { test, expect, type Page } from '@playwright/test';
import { webcrypto } from 'node:crypto';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { signIdentityCard } from '../src/lib/identity/identity-card-sign';
import type { IdentityCard } from '../src/lib/format/envelope';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';

/**
 * The joiner's last step for a giver who is ALREADY in the book. Real Chromium, the real Grow ceremony, a real relay blob, two contacts imported through the app.
 * T9: ONE sealed contact row (someone else's) is made unreadable AFTER the joiner's sheet is drawn; the person taps "Keep as it is" for a contact who needs no write (nothing to back-fill,
 * no key replace). The screen must finish, say it could not check the blocked state (not the sheet's "was already in your contacts", not the failure line), and keep what it knows.
 * T10: between the tap and the done screen NOTHING leaves the page except reads (no POST, no deposit): the sentence says "nothing was sent to them".
 * CONTROL: with the book readable the same join ends on the sheet's done line.
 * HONEST LIMIT: the unreadable row is planted in IndexedDB while the app is open; a read that fails AFTER a write that succeeded needs a transient fault and is covered by the unit harness, not here.
 */
const PW = 'e2e-passphrase-1234';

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

async function nodeIdentity(name: string) {
  const pass = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email: `${name.toLowerCase()}@e2e.test` }], passphrase: pass, format: 'armored' });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase: pass });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  const card = {
    version: '1.1', type: 'identity-exchange', created_at: '2026-11-09T00:00:00.000Z',
    identity: {
      fingerprint, display_name: name, public_key: publicKey, email: `${name.toLowerCase()}@e2e.test`,
      pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), next_authority_commitment: '',
    },
  };
  const signed = async () => JSON.stringify(await signIdentityCard(card as unknown as IdentityCard, privateKey, pass));
  return { signed };
}

async function pasteCard(page: Page, pkg: string) {
  await page.getByRole('tab', { name: 'Contacts', exact: true }).click();
  await page.locator('button:has-text("Import Contact"):not([data-testid="import-contacts-trigger"])').first().click();
  await page.getByPlaceholder('Paste the signed identity package here...').fill(pkg);
  await page.getByRole('button', { name: /Verify & Import/ }).click();
  await expect(page.locator('[role="dialog"]').getByText(/added successfully|added/i).first()).toBeVisible({ timeout: 30_000 });
  await page.keyboard.press('Escape');
}

async function craftLink(page: Page, signedCard: string): Promise<string> {
  const subtle = webcrypto.subtle;
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(signedCard)));
  const packed = new Uint8Array(12 + ct.length); packed.set(iv, 0); packed.set(ct, 12);
  const res = await page.request.post('/api/relay', { data: { encrypted: Buffer.from(packed).toString('base64url') } });
  expect(res.ok(), 'the relay accepted the blob').toBeTruthy();
  const { code } = await res.json() as { code: string };
  const fragment = Buffer.from(await subtle.exportKey('raw', key)).toString('base64url');
  return `${new URL(page.url()).origin}/c/${code}#${fragment}`;
}

async function openGrow(page: Page) {
  const pill = page.getByTestId('nav-grow');
  if (await pill.isVisible().catch(() => false)) { await pill.click(); return; }
  await page.getByTestId('top-nav-menu-btn').click();
  await page.getByTestId('nav-grow-menu').click();
}

/** Open the joiner's sheet for this link (somebody already in the book) and stop BEFORE the tap. */
async function openJoiner(page: Page, link: string) {
  await openGrow(page);
  const dialog = page.getByTestId('grow-surface');
  await dialog.getByRole('tab', { name: 'Scan / paste' }).click();
  await dialog.getByLabel(/paste your invite link/i).fill(link);
  await dialog.getByRole('button', { name: /^join$/i }).click();
  await expect(page.getByTestId('join-sheet-keep')).toBeVisible({ timeout: 60_000 });
}

async function contactRowIds(page: Page): Promise<string[]> {
  return page.evaluate(() => new Promise<string[]>((resolve, reject) => {
    const open = indexedDB.open('svrnty');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const req = db.transaction('contacts', 'readonly').objectStore('contacts').getAllKeys();
      req.onerror = () => { db.close(); reject(req.error); };
      req.onsuccess = () => { db.close(); resolve((req.result as unknown[]).map(String)); };
    };
  }));
}

/** Make ONE sealed contact row unreadable: change the first character of its ciphertext so the authenticated decryption fails. */
async function breakRow(page: Page, id: string): Promise<void> {
  await page.evaluate(async (rowId) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    await new Promise<void>((res, rej) => {
      const tx = db.transaction('contacts', 'readwrite');
      const st = tx.objectStore('contacts');
      const g = st.get(rowId);
      g.onsuccess = () => {
        const row = g.result as Record<string, unknown>;
        const ct = String(row.ciphertext);
        row.ciphertext = (ct[0] === 'A' ? 'B' : 'A') + ct.slice(1);
        st.put(row);
      };
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
    db.close();
  }, id);
}

// Next's dev overlay POSTs the stack of any error the page logs to the local dev server (never in a production build): not an app write.
// Existing guards log on these fault paths (a key row that doesn't bind, an unreadable contact row) when background readers reach them.
const DEV_OVERLAY = '/__nextjs_original-stack-frames';
const DONE_UNKNOWN = /Zedcontact is already in your contacts/;
const SUB_UNKNOWN = /couldn’t check whether you’ve blocked them, so nothing was sent to them\./;

test('T9/T10: one unreadable contact row elsewhere in the book: the join for a contact who needs no write finishes with the "could not check" screen, nothing leaves the page, and the readable book still ends on the sheet\'s done line', async ({ browser }) => {
  test.setTimeout(300_000);
  const ctx = await browser.newContext(); const A = await ctx.newPage();
  await genesis(A, 'Joiner Unknown');
  const zed = await nodeIdentity('Zedcontact');
  const other = await nodeIdentity('Otherperson');
  await pasteCard(A, await zed.signed());
  const beforeOther = await contactRowIds(A);
  await pasteCard(A, await other.signed());
  const afterOther = await contactRowIds(A);
  const otherId = afterOther.filter((id) => !beforeOther.includes(id));
  expect(otherId, 'premise: importing the second contact added exactly one contact row').toHaveLength(1);

  // CONTROL: the book is readable: the same join ends on the sheet's done line and the unknown screen is NOT shown.
  await openJoiner(A, await craftLink(A, await zed.signed()));
  await A.getByTestId('join-sheet-keep').click();
  await expect(A.getByTestId('join-done-line').first()).toBeVisible({ timeout: 60_000 });
  await expect(A.getByText(DONE_UNKNOWN)).toHaveCount(0);
  await A.goto('/');
  await A.getByPlaceholder('Enter passphrase').fill(PW);
  await A.getByPlaceholder('Enter passphrase').press('Enter');
  await expect(A.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 60_000 });

  // T9: the sheet is drawn for the same contact; THEN one other row is made unreadable; the tap runs with a book that cannot be read.
  await openJoiner(A, await craftLink(A, await zed.signed()));
  await breakRow(A, otherId[0]);
  const sent: string[] = [];
  A.on('request', (r) => {
    const u = new URL(r.url());
    const devOverlay = u.pathname === DEV_OVERLAY && u.origin === new URL(A.url()).origin;   // only to the page's own dev server
    if (r.method() !== 'GET' && r.method() !== 'HEAD' && !devOverlay) sent.push(`${r.method()} ${u.pathname}`);
  });
  await A.getByTestId('join-sheet-keep').click();
  await expect(A.getByText(DONE_UNKNOWN)).toBeVisible({ timeout: 60_000 });
  await expect(A.getByText(SUB_UNKNOWN)).toBeVisible();
  await expect(A.getByTestId('join-done-line')).toHaveCount(0);
  await expect(A.getByText(/didn't finish/i)).toHaveCount(0);
  // T10: nothing but reads left the page between the tap and the screen.
  expect(sent, 'no POST or other write left the page after the tap').toEqual([]);
  await ctx.close();
});
