import { test, expect, type Page } from '@playwright/test';
import { webcrypto } from 'node:crypto';
import { mintFixtureOwner } from '../src/lib/identity/owner-keys-test-fixture';
import { buildOwnerKitAAD, OWNER_KIT_ENC_VERSION } from '../src/lib/identity/contact-crypto';
import { KEY_REFUSAL_LINES } from '../src/lib/identity/key-epoch-copy';

/**
 * Key rows that don't belong to the identity they sit under. Real Chromium, the real app, a real identity made through the UI; the foreign rows are written straight into the browser's database.
 * P1: another identity's signing key, unencrypted, under this identity. Under the right passphrase the unlock refuses with its own line, never "Incorrect passphrase". A wrong passphrase is still
 *     called wrong, which is true: the identity's other sealed row doesn't open either. Both times the row is neither used nor sealed. CONTROL: the real row is put back: the right passphrase opens.
 * P2: this identity's post-quantum publics over another identity's secrets: the identity opens, and opening a message is refused with its own line at the first use of that secret.
 *     CONTROL: before the plant the same click gets the ordinary line for text that is no message.
 * P2b: another identity's signing key written while the app is open: the line above the inbox names the cause instead of "missing the keys".
 * P3: a device whose ONLY sealed record is a recovery kit in the owner-bound form (read, not written, by this version): the right passphrase is recognised through it, a wrong one is called wrong,
 *     and neither is answered with "can't check your passphrase on this device".
 * HONEST LIMIT: the rows are planted by the script; that a sync, a restore or an extension could plant one is not shown here.
 */
const PASS = 'e2e-passphrase-right';
const WRONG = 'e2e-wrong-passphrase-9999';
const CANNOT_CHECK = "svrnty can't check your passphrase on this device, so this piece isn't kept.";
type Row = Record<string, unknown>;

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
}

async function rows(page: Page, store: string): Promise<Row[]> {
  return page.evaluate(async (s) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    const out = await new Promise<Record<string, unknown>[]>((res, rej) => { const q = db.transaction(s).objectStore(s).getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    db.close();
    return out;
  }, store);
}

async function edit(page: Page, ops: Array<{ store: string; put?: Row; clear?: boolean }>): Promise<void> {
  await page.evaluate(async (list) => {
    const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    for (const o of list) {
      await new Promise<void>((res, rej) => {
        const tx = db.transaction(o.store, 'readwrite');
        if (o.clear) tx.objectStore(o.store).clear();
        if (o.put) tx.objectStore(o.store).put(o.put);
        tx.oncomplete = () => res();
        tx.onerror = () => rej(tx.error);
      });
    }
    db.close();
  }, ops);
}

async function lock(page: Page): Promise<void> {
  await page.getByTestId('lock-now-btn').click();
  await expect(page.getByRole('heading', { name: /welcome back/i })).toBeVisible();
}
async function typePassphrase(page: Page, pass: string): Promise<void> {
  await page.getByPlaceholder('Enter passphrase').fill(pass);
  await page.getByRole('button', { name: /^UNLOCK$/i }).click();
}

test('P1 another identity\'s key under this one: refused with its own line, never used, never sealed; a wrong passphrase is still called wrong; the real row back: it opens', async ({ page }, info) => {
  test.setTimeout(240_000);
  await genesis(page, 'Planted Key');
  const [real] = await rows(page, 'keys');
  expect(real.enc_version, 'premise: the app sealed its own key row').toBeDefined();
  const other = await mintFixtureOwner();
  const planted = { fingerprint: real.fingerprint, privateKey: other.classical.privateKey, passphrase: other.classical.passphrase };
  await lock(page);
  await edit(page, [{ store: 'keys', put: planted }]);
  const refused = page.getByText(KEY_REFUSAL_LINES.unlock.proven, { exact: true });
  const incorrect = page.getByText('Incorrect passphrase', { exact: true });
  for (const [typed, shown, notShown] of [[PASS, refused, incorrect], [WRONG, incorrect, refused], [PASS, refused, incorrect]] as const) {
    await typePassphrase(page, typed);
    await expect(shown, typed).toBeVisible({ timeout: 30_000 });
    await expect(notShown, typed).toHaveCount(0);
    await expect(page.getByRole('tab', { name: 'Contacts', exact: true }), typed).toHaveCount(0);
    expect(await rows(page, 'keys'), `${typed}: the planted row keeps its bytes: not healed, not sealed as the owner's`).toEqual([planted]);
  }
  await page.screenshot({ path: info.outputPath('p1-unlock-refused.png') });
  await edit(page, [{ store: 'keys', put: real }]);
  await typePassphrase(page, PASS);
  await expect(page.getByRole('tab', { name: 'Contacts', exact: true })).toBeVisible({ timeout: 30_000 });
});

test('P2 this identity\'s post-quantum publics over another\'s secrets: the identity opens, and opening a message is refused with its own line', async ({ page }, info) => {
  test.setTimeout(240_000);
  await genesis(page, 'Planted Secret');
  const refused = page.getByText(KEY_REFUSAL_LINES.open.proven, { exact: true });
  const tryToOpen = async () => {
    await page.getByTestId('tab-encrypt-decrypt').click();
    await page.getByTestId('encdec-mode-decrypt').click();
    await page.getByTestId('encdec-ciphertext-in').fill('this is no message');
    await page.getByTestId('encdec-decrypt-btn').click();
  };
  await tryToOpen();
  await expect(page.getByTestId('encdec-decrypt-btn')).toBeEnabled({ timeout: 30_000 });
  await expect(page.getByTestId('encdec-error'), 'control: the ordinary line').toBeVisible({ timeout: 30_000 });
  await expect(refused, 'control: no refusal').toHaveCount(0);

  const [identity] = await rows(page, 'identities') as Array<{ fingerprint: string; data: { post_quantum: { kem_public_key: string; sig_public_key: string } } }>;
  const pub = identity.data.post_quantum;
  expect(pub.kem_public_key && pub.sig_public_key, 'premise: the identity row holds both publics').toBeTruthy();
  const other = await mintFixtureOwner();
  await lock(page);
  await edit(page, [{ store: 'pq_keys', put: { fingerprint: identity.fingerprint, bundle: { signing: { ...other.pq.signing, publicKey: pub.sig_public_key }, kem: { ...other.pq.kem, publicKey: pub.kem_public_key } } } }]);
  await typePassphrase(page, PASS);
  await expect(page.getByTestId('tab-encrypt-decrypt')).toBeVisible({ timeout: 30_000 });
  await tryToOpen();
  await expect(refused).toBeVisible({ timeout: 30_000 });
  await page.screenshot({ path: info.outputPath('p2-open-refused.png') });
});

test('P2b another identity\'s key written while the app is open: the line above the inbox names the cause, not "missing the keys"', async ({ page }, info) => {
  test.setTimeout(240_000);
  await genesis(page, 'Planted Open');
  const [real] = await rows(page, 'keys');
  const other = await mintFixtureOwner();
  const planted = { fingerprint: real.fingerprint, privateKey: other.classical.privateKey, passphrase: other.classical.passphrase };
  await edit(page, [{ store: 'keys', put: planted }]);
  await page.getByTestId('tab-notes').click();
  await expect(page.getByText(KEY_REFUSAL_LINES.inbox.proven, { exact: true })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('This identity is missing the keys a message needs.', { exact: true })).toHaveCount(0);
  expect(await rows(page, 'keys'), 'the planted row keeps its bytes').toEqual([planted]);
  await page.screenshot({ path: info.outputPath('p2b-inbox-refused.png') });
});

/** A relay link to a recovery piece (the payload the app's own give dialog posts); the key rides in the fragment. */
async function pieceLink(page: Page): Promise<string> {
  const giver = 'ab'.repeat(32);
  const payload = JSON.stringify({
    type: 'svrnty-shard-custody', version: '1.0', created_at: new Date().toISOString(), from: { fingerprint: giver, name: 'Shardgiver' }, threshold: 2, total: 3,
    shard: { index: 1, data: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', identity_fingerprint: giver },
  });
  const key = await webcrypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(payload)));
  const res = await page.request.post('/api/relay', { data: { encrypted: Buffer.concat([iv, ct]).toString('base64url') } });
  expect(res.ok(), 'the relay accepted the blob').toBeTruthy();
  const { code } = await res.json() as { code: string };
  return `${new URL(page.url()).origin}/c/${code}#${Buffer.from(await webcrypto.subtle.exportKey('raw', key)).toString('base64url')}`;
}

/** The vault this device made, sealed again in the owner-bound form under the device's own salt, the way a later version writes it. */
async function ownerBoundVault(page: Page): Promise<Row> {
  const [vault] = await rows(page, 'vaults') as Array<{ fingerprint: string; salt: string; iv: string; ciphertext: string }>;
  const b64 = (s: string) => new Uint8Array(Buffer.from(s, 'base64'));
  const base = await webcrypto.subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveKey']);
  const key = await webcrypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(vault.salt), iterations: 600_000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const plain = await webcrypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(vault.iv) }, key, b64(vault.ciphertext));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await webcrypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new Uint8Array(buildOwnerKitAAD('vaults', vault.fingerprint)) }, key, plain));
  return { fingerprint: vault.fingerprint, enc_version: OWNER_KIT_ENC_VERSION, salt: vault.salt, iv: Buffer.from(iv).toString('base64'), ciphertext: Buffer.from(ct).toString('base64') };
}

test('P3 a device whose only sealed record is an owner-bound recovery kit: a wrong passphrase is called wrong, the right one keeps the piece', async ({ page }, info) => {
  test.setTimeout(240_000);
  await genesis(page, 'Kit Only');
  const link = await pieceLink(page);
  const kit = await ownerBoundVault(page);
  await edit(page, [...['keys', 'pq_keys', 'shards', 'device_mailbox', 'vaults'].map((store) => ({ store, clear: true })), { store: 'vaults', put: kit }]);
  await page.goto(link);
  await page.getByRole('button', { name: /Accept the piece/ }).click({ timeout: 60_000 });
  await page.getByPlaceholder('Your passphrase').fill(WRONG);
  await page.getByRole('button', { name: /Unlock/ }).click();
  await expect(page.getByText(/That passphrase didn’t unlock your identity/)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(CANNOT_CHECK)).toHaveCount(0);
  await page.screenshot({ path: info.outputPath('p3-kit-only-wrong.png') });
  await page.getByPlaceholder('Your passphrase').fill(PASS);
  await page.getByRole('button', { name: /Unlock/ }).click();
  await expect(page.getByText(/You've kept the recovery piece from this link/)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(CANNOT_CHECK)).toHaveCount(0);
  expect((await rows(page, 'vaults'))[0], 'the kit row is read, never rewritten').toEqual(kit);
});
