import { test, expect, type Page } from '@playwright/test';
import { randomBytes, webcrypto } from 'node:crypto';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { signIdentityCard } from '../src/lib/identity/identity-card-sign';
import type { IdentityCard } from '../src/lib/format/envelope';
import { generatePQKeypairBundle, uint8ToBase64 } from '../src/lib/crypto/pq';
import { mintCanonicalFingerprint } from '../src/lib/identity/fingerprint';
import { mintFixtureOwner } from '../src/lib/identity/owner-keys-test-fixture';
import { joinStopLine, JOIN_RETRY_LABEL } from '../src/components/joiner-key-gate';import { tapAccept } from './helpers/joiner-sheet';


/**
 * Joining needs this device's private key for the open identity. Real Chromium, the real app, a real identity made through the UI, the real join screen for a link from a person who is not
 * yet in the book. The key row is changed straight in the browser's database, or (T4, T5) the browser's read of it is changed for ONE read.
 * T1 no key row: the screen shows the "no key" line alone, no button; nothing is written and nothing but reads leaves the page.
 * T2 a key row of ANOTHER identity under this one: the Accept is refused with its own line, and nothing is written except, at most, the store's integrity flag for this identity (the app writes
 *    it only when the refusal proves the row belongs to another identity, and other code reading the row can write it first, so a run may show it or not; the test accepts both).
 * T3 CONTROL with the key, and with the read wrapper installed but never triggered: the join goes through (the contact is written, the reply to the giver is deposited). This is what
 *    makes the "nothing written, nothing sent" lines of the other tests mean something, and what shows the wrapper does not change what it watches.
 * T4 the key row is gone AT THE WRITE (the early read passes, the write-time read finds nothing): the "no key" line, nothing written, nothing sent.
 * T5 the write-time read fails (the row cannot be read): the "read failed" line with its one button; the button draws the sheet again, which runs the early
 *    check again; with the row bad again the next Accept's write-time check stops the same way, writing nothing; with the row back the same Accept joins.
 * T6 on a locked device (the link opened as a page) the key row goes while the passphrase prompt waits: the "no key" line replaces the prompt before the typed text is used.
 * HONEST LIMIT: the rows are planted, and in T4 and T5 the failure is injected into the browser's read of the keys store for one read. That a real failure can happen between the two
 * reads is not shown here, only that the screen behaves right if one does. The injection goes into the first read made by the write-time gate itself (found from the call stack), not into
 * "the nth read of the row", so reads made by other code at the same moment cannot take it; T4 and T5 also check that it happened. The reads of the keys store made for this owner after
 * the Accept tap, labelled by the code that made them, as logged by a run of T3:
 *   LOGGED-READS: write-gate, join-other (T3 pins exactly these two, in this order: the write-time check, then the key read for the reply; the early check ran when the sheet was drawn, before the tap). The log can also hold reads labelled 'other', made
 *   by background work: in the measured run the first read after arm() was the note poll's (live-book-poll). Counting reads by number put that read in front of the checks, which is why the
 *   injection no longer counts.
 */
const PW = 'e2e-passphrase-1234';

async function genesis(page: Page, name: string): Promise<void> {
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

async function giverCard(name: string): Promise<string> {
  const pass = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email: `${name.toLowerCase().replace(/\W+/g, '')}@e2e.test` }], passphrase: pass, format: 'armored' });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase: pass });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  const card = {
    version: '1.1', type: 'identity-exchange', created_at: '2026-11-09T00:00:00.000Z',
    identity: {
      fingerprint, display_name: name, public_key: publicKey, email: `${name.toLowerCase().replace(/\W+/g, '')}@e2e.test`,
      pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), next_authority_commitment: '',
    },
  };
  return JSON.stringify(await signIdentityCard(card as unknown as IdentityCard, privateKey, pass));
}

async function craftLink(page: Page, signedCard: string, clientIp: string): Promise<string> {
  const subtle = webcrypto.subtle;
  const key = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(signedCard)));
  const packed = new Uint8Array(12 + ct.length); packed.set(iv, 0); packed.set(ct, 12);
  const res = await page.request.post('/api/relay', { headers: { 'x-svrnty-client-ip': clientIp }, data: { encrypted: Buffer.from(packed).toString('base64url') } });
  expect(res.ok(), `the relay accepted the blob (from ${clientIp}, status ${res.status()}: ${(await res.text()).slice(0, 120)})`).toBeTruthy();
  const { code } = await res.json() as { code: string };
  const fragment = Buffer.from(await subtle.exportKey('raw', key)).toString('base64url');
  return `${new URL(page.url()).origin}/c/${code}#${fragment}`;
}

async function openGrow(page: Page): Promise<void> {
  const pill = page.getByTestId('nav-grow');
  if (await pill.isVisible().catch(() => false)) { await pill.click(); return; }
  await page.getByTestId('top-nav-menu-btn').click();
  await page.getByTestId('nav-grow-menu').click();
}

/** Paste the link and open the joiner's sheet; it shows either the sheet's first button or, when this device holds no key, the stop line. */
async function openJoiner(page: Page, link: string): Promise<void> {
  await openGrow(page);
  const dialog = page.getByTestId('grow-surface');
  await dialog.getByRole('tab', { name: 'Scan / paste' }).click();
  await dialog.getByLabel(/paste your invite link/i).fill(link);
  await dialog.getByRole('button', { name: /^join$/i }).click();
  await expect(page.getByTestId('join-sheet-defaults').or(page.getByTestId('join-key-stop'))).toBeVisible({ timeout: 60_000 });
}

type Row = Record<string, unknown>;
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

/** Everything the join could write that a test can read as plain rows: the settings rows (the flag, the Gate map) and the contacts. The integrity flag is left out when the test says so. */
async function snapshot(page: Page, withoutFlag = false): Promise<string> {
  const settings = (await rows(page, 'settings')).filter((r) => !(withoutFlag && String(r.key ?? '').startsWith('key_integrity:')));
  return JSON.stringify({ settings, contacts: await rows(page, 'contacts') });
}

/** Everything that leaves the page except reads. */
// Next's dev overlay POSTs the stack of any error the page logs to the local dev server (never in a production build): not an app write.
// Existing guards log on these fault paths (a key row that doesn't bind, an unreadable contact row) when background readers reach them.
const DEV_OVERLAY = '/__nextjs_original-stack-frames';
function watchWrites(page: Page): string[] {
  const out: string[] = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    const devOverlay = u.pathname === DEV_OVERLAY && u.origin === new URL(page.url()).origin;   // only to the page's own dev server
    if (!['GET', 'HEAD', 'OPTIONS'].includes(r.method()) && !devOverlay) out.push(`${r.method()} ${u.pathname}`);
  });
  return out;
}

type Mode = 'none' | 'missing' | 'garbled';
/**
 * The read wrapper (installed before the app loads). After arm() it labels every read of the keys store for the named owner by the code that made it, taken from the call stack:
 * 'write-gate' (keyGateAtWrite), 'early-gate' (keyGateBeforePrompt, retryKeyRead), 'join-other' (the rest of the join code, such as the key read for the reply) and 'other' (anything
 * else, such as background work). Only the FIRST 'write-gate' read after arm() is changed, and once: it returns the row as missing or with its sealed text garbled. Reads by other code
 * are logged but never counted toward it, so work running in the background cannot take the injection. Other stores, other owners and all other reads pass untouched.
 */
async function installReadWrapper(page: Page): Promise<void> {
  await page.addInitScript(() => {
    type Plan = { owner: string; mode: string; log: string[]; detail: string[]; injected: number };
    const w = window as unknown as { __kr: Plan | null };
    w.__kr = null;
    const resultGet = Object.getOwnPropertyDescriptor(IDBRequest.prototype, 'result')!.get!;
    const original = IDBObjectStore.prototype.get;
    const kindOf = (stack: string): string => {
      if (/keyGateAtWrite/.test(stack)) return 'write-gate';
      if (/keyGateBeforePrompt|retryKeyRead/.test(stack)) return 'early-gate';
      if (/joiner-key-gate|JoinerCeremony/.test(stack)) return 'join-other';
      return 'other';
    };
    IDBObjectStore.prototype.get = function (this: IDBObjectStore, query: IDBValidKey | IDBKeyRange) {
      const req = original.call(this, query);
      const plan = w.__kr;
      if (!plan || this.name !== 'keys' || query !== plan.owner) return req;
      const limit = Error.stackTraceLimit;
      Error.stackTraceLimit = 80;
      const stack = new Error().stack ?? '';
      Error.stackTraceLimit = limit;
      const kind = kindOf(stack);
      plan.log.push(kind);
      if (kind === 'other' || kind === 'join-other') plan.detail.push(kind + ': ' + stack.split('\n').slice(1, 7).map((l) => l.trim().slice(0, 150)).join(' | '));
      if (kind !== 'write-gate' || plan.mode === 'none' || plan.injected > 0) return req;
      plan.injected += 1;
      Object.defineProperty(req, 'result', {
        configurable: true,
        get() {
          const real = resultGet.call(req) as Record<string, unknown> | undefined;
          if (req.readyState !== 'done' || !real) return real;
          if (plan.mode === 'missing') return undefined;
          const ct = String(real.ciphertext ?? '');
          return ct ? { ...real, ciphertext: (ct[0] === 'A' ? 'B' : 'A') + ct.slice(1) } : real;
        },
      });
      return req;
    };
  });
}
async function arm(page: Page, owner: string, mode: Mode): Promise<void> {
  await page.evaluate(([o, m]) => { (window as unknown as { __kr: unknown }).__kr = { owner: o, mode: m, log: [], detail: [], injected: 0 }; }, [owner, mode] as const);
}
type ReadState = { log: string[]; detail: string[]; injected: number };
async function readState(page: Page): Promise<ReadState> {
  return page.evaluate(() => ((window as unknown as { __kr: ReadState | null }).__kr ?? { log: [], detail: [], injected: 0 }));
}

// The relay allows 10 uploads a minute per client address, and without a proxy in front every request of the test server shares one address
// (the app makes several uploads of its own per test). Each test gets an address of its own. It is drawn at random: a counter would start again in every new worker, and Playwright
// starts a new worker after a failure and for every repeat, so addresses would be used twice within a minute and the limit would refuse the later tests.
const newClientIp = (): string => { const b = randomBytes(3); return `10.${b[0]}.${b[1]}.${b[2]}`; };

async function setup(page: Page): Promise<{ owner: string; link: string }> {
  const clientIp = newClientIp();
  await page.context().setExtraHTTPHeaders({ 'x-svrnty-client-ip': clientIp });
  await installReadWrapper(page);
  await genesis(page, 'Joiner Key');
  const [keyRow] = await rows(page, 'keys');
  const owner = String(keyRow.fingerprint);
  expect(owner, 'premise: the app wrote this identity\'s key row').toBeTruthy();
  const link = await craftLink(page, await giverCard('Giver Key'), clientIp);
  return { owner, link };
}

test('T1 no key row for this identity: the "no key" line alone, no button, nothing written, nothing sent', async ({ page }) => {
  test.setTimeout(240_000);
  const { link } = await setup(page);
  await edit(page, [{ store: 'keys', clear: true }]);
  const before = await snapshot(page);
  const writes = watchWrites(page);
  await openJoiner(page, link);
  await expect(page.getByTestId('join-key-stop')).toHaveText(joinStopLine('no-key'));
  await expect(page.getByTestId('join-sheet-defaults'), 'no sheet button on this stop').toHaveCount(0);
  await expect(page.getByTestId('join-key-retry'), 'no retry on this stop').toHaveCount(0);
  expect(await snapshot(page), 'nothing written').toBe(before);
  expect(writes, 'nothing but reads left the page').toEqual([]);
});

test('T2 another identity\'s key row under this one: refused with its own line; nothing written but at most the integrity flag; nothing sent', async ({ page }) => {
  test.setTimeout(240_000);
  const { owner, link } = await setup(page);
  await openJoiner(page, link);
  await expect(page.getByTestId('join-sheet-defaults')).toBeVisible();
  // Planted AFTER the screen is up: a plaintext row at mount would put the screen in its set-a-passphrase state, which is not what this test is about.
  const other = await mintFixtureOwner();
  await edit(page, [{ store: 'keys', put: { fingerprint: owner, privateKey: other.classical.privateKey, passphrase: other.classical.passphrase } }]);
  const before = await snapshot(page, true);
  const flagsBefore = (await rows(page, 'settings')).filter((r) => String(r.key ?? '').startsWith('key_integrity:'));
  const writes = watchWrites(page);
  await tapAccept(page);
  await expect(page.getByTestId('join-key-stop')).toHaveText(joinStopLine('refused-proven'), { timeout: 30_000 });
  await expect(page.getByTestId('join-key-retry'), 'a refusal has no retry').toHaveCount(0);
  expect(await snapshot(page, true), 'nothing written but a flag').toBe(before);
  const added = (await rows(page, 'settings')).filter((r) => String(r.key ?? '').startsWith('key_integrity:') && !flagsBefore.some((f) => f.key === r.key));
  expect(added.every((r) => r.key === `key_integrity:${owner}`), 'a flag, if one was written, is this identity\'s').toBeTruthy();
  expect(added.length, 'at most one integrity flag was added').toBeLessThanOrEqual(1);
  expect(writes, 'nothing but reads left the page').toEqual([]);
});

test('T3 CONTROL, the wrapper installed and never triggered: with the key the join goes through; the read list is the one the other tests rely on', async ({ page }) => {
  test.setTimeout(240_000);
  const { owner, link } = await setup(page);
  await openJoiner(page, link);
  await expect(page.getByTestId('join-sheet-defaults')).toBeVisible();
  const before = await snapshot(page);
  const writes = watchWrites(page);
  await arm(page, owner, 'none');
  await tapAccept(page);
  await expect(page.getByTestId('join-done-line').first()).toBeVisible({ timeout: 60_000 });
  await expect(page.getByTestId('join-key-stop')).toHaveCount(0);
  expect(await snapshot(page), 'the contact was written').not.toBe(before);
  await expect.poll(() => writes.some((w) => w.startsWith('POST ')), { timeout: 30_000, message: 'the reply to the giver was deposited' }).toBeTruthy();
  const state = await readState(page);
  test.info().annotations.push({ type: 'keys-reads-for-this-owner-after-the-tap', description: JSON.stringify(state.log) });
  // The early gate runs when the sheet is drawn (before the tap) and before a typed passphrase; the tap itself asks the write-time gate, then the key for the reply.
  expect(state.log.filter((k) => k !== 'other'), 'the join\'s own reads of this owner\'s key row after the tap: the write-time gate, then the key for the reply (reads by other code, such as the background poll, are not counted)').toEqual(['write-gate', 'join-other']);
});

test('T4 the key row is gone AT THE WRITE: the "no key" line, nothing written, nothing sent', async ({ page }) => {
  test.setTimeout(240_000);
  const { owner, link } = await setup(page);
  await openJoiner(page, link);
  await expect(page.getByTestId('join-sheet-defaults')).toBeVisible();
  const before = await snapshot(page);
  const writes = watchWrites(page);
  await arm(page, owner, 'missing');
  await tapAccept(page);
  await expect(page.getByTestId('join-key-stop')).toHaveText(joinStopLine('no-key'), { timeout: 30_000 });
  expect((await readState(page)).injected, 'the failure was injected into the write-time gate\'s own read').toBe(1);
  await expect(page.getByTestId('join-reply-note')).toHaveCount(0);
  expect(await snapshot(page), 'nothing written').toBe(before);
  expect(writes, 'nothing but reads left the page').toEqual([]);
});

test('T5 the write-time read fails: "read failed" with its one button; the retry runs the early check again; bad again, the next Accept stops the same way; the row back, the same Accept joins', async ({ page }) => {
  test.setTimeout(300_000);
  const { owner, link } = await setup(page);
  await openJoiner(page, link);
  await expect(page.getByTestId('join-sheet-defaults')).toBeVisible();
  const before = await snapshot(page);
  const writes = watchWrites(page);
  await arm(page, owner, 'garbled');
  await tapAccept(page);
  await expect(page.getByTestId('join-key-stop')).toHaveText(joinStopLine('read-failed'), { timeout: 30_000 });
  expect((await readState(page)).injected, 'the failure was injected into the write-time gate\'s own read').toBe(1);
  await expect(page.getByTestId('join-key-retry')).toHaveText(JOIN_RETRY_LABEL);
  expect(await snapshot(page), 'nothing written').toBe(before);
  expect(writes, 'nothing sent').toEqual([]);

  await arm(page, owner, 'none');
  await page.getByTestId('join-key-retry').click();
  await expect(page.getByTestId('join-key-stop'), 'the read before the prompt passes: back to the flow').toHaveCount(0, { timeout: 30_000 });
  await expect(page.getByTestId('join-sheet-defaults')).toBeVisible();
  // The early check runs when the sheet is drawn, so the retry (which draws it again) is where it reads the key row again; the next Accept runs the write-time check.
  expect((await readState(page)).log, 'the retry ran the early check again before the sheet came back').toContain('early-gate');
  expect(await snapshot(page), 'the retry wrote nothing').toBe(before);
  expect(writes, 'the retry sent nothing').toEqual([]);

  await arm(page, owner, 'garbled');
  await tapAccept(page);
  const stopShown = await page.getByTestId('join-key-stop').waitFor({ timeout: 30_000 }).then(() => true, () => false);
  if (!stopShown) {
    const joined = await page.getByTestId('join-done-line').count();
    throw new Error(`no stop line after the retry (the join went through: ${joined > 0}); state after the second arm: ${JSON.stringify(await readState(page))}`);
  }
  await expect(page.getByTestId('join-key-stop'), 'the write-time check ran again and stopped the same way').toHaveText(joinStopLine('read-failed'), { timeout: 30_000 });
  const again = await readState(page);
  expect(again.injected, 'the failure was injected into the write-time gate\'s own read, the second time').toBe(1);
  expect(again.log, 'the write-time check read the key row again at the next Accept').toContain('write-gate');
  expect(await snapshot(page), 'still nothing written').toBe(before);
  expect(writes, 'still nothing sent').toEqual([]);

  await arm(page, owner, 'none');
  await page.getByTestId('join-key-retry').click();
  await expect(page.getByTestId('join-sheet-defaults')).toBeVisible({ timeout: 30_000 });
  await tapAccept(page);
  await expect(page.getByTestId('join-done-line').first()).toBeVisible({ timeout: 60_000 });
  expect(await snapshot(page), 'with the row readable the same Accept joins: the contact is written').not.toBe(before);
  await expect.poll(() => writes.some((w) => w.startsWith('POST ')), { timeout: 30_000 }).toBeTruthy();
});

// T6 pins the early gate BEFORE A TYPED PASSPHRASE IS USED, which the in-app paste road of T1-T5 cannot: there the session is already open. Loading the link as a page locks the session (the
// session key lives in memory only), so the sheet asks for the passphrase first. Without the gate in the submit, a device whose key row went while the prompt waited would take any typed text.
test('T6 the early gate at the passphrase, on a locked device: the key row is gone after the prompt is up; the "no key" line replaces the prompt, nothing written, nothing sent', async ({ page }) => {
  test.setTimeout(240_000);
  const { link } = await setup(page);
  await page.goto(link);
  await expect(page.getByPlaceholder('Your passphrase'), 'the prompt is up for a link opened as a page (the key row is still there)').toBeVisible({ timeout: 60_000 });
  await edit(page, [{ store: 'keys', clear: true }]);
  const before = await snapshot(page);
  const writes = watchWrites(page);
  await page.getByPlaceholder('Your passphrase').fill('any text at all');
  await page.getByPlaceholder('Your passphrase').press('Enter');
  await expect(page.getByTestId('join-key-stop')).toHaveText(joinStopLine('no-key'), { timeout: 30_000 });
  await expect(page.getByPlaceholder('Your passphrase'), 'the prompt is gone on a device with no key').toHaveCount(0);
  await expect(page.getByTestId('join-sheet-defaults'), 'no sheet was drawn').toHaveCount(0);
  await expect(page.getByTestId('join-key-retry'), 'no retry on this stop').toHaveCount(0);
  expect(await snapshot(page), 'nothing written').toBe(before);
  expect(writes, 'nothing but reads left the page').toEqual([]);
});
