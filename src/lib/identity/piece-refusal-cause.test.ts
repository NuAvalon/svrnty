// src/lib/identity/piece-refusal-cause.test.ts: WHY a recovery piece was refused, asked after the store has refused it (HeldShardHolderNotOpen), so the screen can say a true thing.
// The store refuses a piece unless the unlock verified the holder: a sealed record of the owner's opened under the typed passphrase. The refusal alone cannot tell three cases apart:
//   - nothing the check could try exists on this device for the owner (a passphrase cannot be checked here, whatever is typed),
//   - a sealed record DOES open now (the unlock's own check had failed once and a new try would verify),
//   - sealed records exist and none opens (a typed mistake, or another identity's passphrase).
// pieceRefusalCause asks again over the SAME list of sources the unlock check uses, lets read errors through, adds nobody to the verified set and writes nothing.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/piece-refusal-cause.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';

const ROOT = join(__dirname, '..', '..', '..');
const code = (rel: string) => readFileSync(join(ROOT, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const STORE = 'src/lib/identity/client-store.ts';
const PASS_A = 'piece-refusal-pass-A';
const PASS_WRONG = 'piece-refusal-not-anyones-pass';
const ns = store as unknown as Record<string, unknown>;
const cause = (owner: string): Promise<unknown> => (ns.pieceRefusalCause as (o: string) => Promise<unknown>)(owner);

let n = 0;
const fp = (): string => `${(++n % 256).toString(16).padStart(2, '0')}d9`.repeat(16);
async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function dumpEverything(): Promise<string> {
  const d = await db();
  const names = [...d.objectStoreNames];
  const out: Record<string, unknown[]> = {};
  for (const s of names) out[s] = await new Promise<unknown[]>((res, rej) => { const q = d.transaction(s, 'readonly').objectStore(s).getAll(); q.onsuccess = () => res(q.result as unknown[]); q.onerror = () => rej(q.error); });
  d.close();
  return JSON.stringify(out);
}
let schemaReady: Promise<void> | null = null;
function ensureSchema(): Promise<void> {
  return (schemaReady ??= (async () => { store.lockSession(); await store.initSessionKey(PASS_A); store.lockSession(); })());
}
async function unlock(pass: string): Promise<void> {
  await ensureSchema();
  store.lockSession();
  await store.initSessionKey(pass);
}
/** An owner with ONLY an identity row stored: no key, pq, vault, shards, mailbox or contact row (nothing sealed the unlock check could try). */
async function emptyOwner(): Promise<string> {
  const f = fp();
  await unlock(PASS_A);
  await store.storeIdentity(f, { name: 'keeper' });
  return f;
}
async function sealedKeyOwner(): Promise<string> {
  const f = await emptyOwner();
  await store.storeKey(f, 'private-key-material', 'p');
  return f;
}

test('PC1 nothing the unlock check could try exists for the owner: "nothing-to-check", whatever passphrase is open', async () => {
  const f = await emptyOwner();
  assert.equal(typeof ns.pieceRefusalCause, 'function', 'the store exports pieceRefusalCause');
  assert.equal(await cause(f), 'nothing-to-check', 'the right passphrase');
  await unlock(PASS_WRONG);
  assert.equal(await cause(f), 'nothing-to-check', 'a wrong passphrase gives the SAME answer: nothing can be checked');
});

test('PC2 a sealed record that OPENS under the open session: "a-record-opens" (the unlock check had failed; a new try would verify)', async () => {
  const f = await sealedKeyOwner();
  await unlock(PASS_A);
  assert.equal(await cause(f), 'a-record-opens');
});

test('PC3 sealed records exist and none opens (a wrong passphrase): "none-opens"', async () => {
  const f = await sealedKeyOwner();
  await unlock(PASS_WRONG);
  assert.equal(await cause(f), 'none-opens');
});

test('PC4 a sealed CONTACT row counts as something to check (the third kind of source): present and opens -> "a-record-opens"; present and not opening -> "none-opens"; never "nothing-to-check"', async () => {
  const f = await emptyOwner();
  await store.addContact(f, { name: 'Keyless', email: '', trust_level: 'known', metadata: {} } as never);
  await unlock(PASS_A);
  assert.equal(await cause(f), 'a-record-opens');
  await unlock(PASS_WRONG);
  assert.equal(await cause(f), 'none-opens');
});

test('PC5 a READ ERROR is let through (never turned into an answer): the store cannot be opened -> the call rejects', async () => {
  const f = await sealedKeyOwner();
  await unlock(PASS_A);
  const real = indexedDB.open.bind(indexedDB);
  (indexedDB as unknown as { open: unknown }).open = () => { throw new Error('store fault'); };
  try {
    await assert.rejects(cause(f), /store fault|fault/i);
  } finally {
    (indexedDB as unknown as { open: unknown }).open = real;
  }
});

test('PC6 it only picks a line: it adds nobody to the verified set and writes nothing (a piece is still refused afterwards; every row byte-equal)', async () => {
  const f = await sealedKeyOwner();
  await unlock(PASS_WRONG);   // the unlock's check verifies nobody for this owner
  const before = await dumpEverything();
  assert.equal(await cause(f), 'none-opens');
  assert.equal(await dumpEverything(), before, 'nothing was written');
  await assert.rejects(store.storeHeldShard(f, { owner_fingerprint: 'a'.repeat(64), owner_name: 'x', shard: { index: 1 }, threshold: 2, total: 3 } as never), (e: unknown) => e instanceof store.HeldShardHolderNotOpen);
  assert.equal(await dumpEverything(), before, 'and still nothing written after the refused piece');
});

test('PC7 ONE list of sources: the unlock check and the refusal cause are both built on the same function, and neither names the key-store list itself (a second copy would drift)', () => {
  const src = code(STORE);
  const body = (name: string) => { const i = src.indexOf(`function ${name}(`); assert.ok(i >= 0, `${name} found`); const j = src.indexOf('\n}\n', i); return src.slice(i, j); };
  assert.match(body('sessionVerifiesOwner'), /\bownerVerifyChecks\(/, 'the unlock check reads its sources through the shared function');
  assert.match(body('pieceRefusalCause'), /\bownerVerifyChecks\(/, 'the refusal cause reads the SAME sources through the SAME function');
  assert.doesNotMatch(body('sessionVerifiesOwner'), /OWNER_KEY_STORES/, 'no private copy of the store list in the unlock check');
  assert.doesNotMatch(body('pieceRefusalCause'), /OWNER_KEY_STORES/, 'and none in the refusal cause');
  assert.match(body('ownerVerifyChecks'), /OWNER_KEY_STORES/, 'the list lives in ONE place');
});

test('PC8 a record that OPENS after the unlock\'s own check failed (a fault only during the unlock): the cause is "a-record-opens", and it STILL adds nobody to the verified set: the piece is refused afterwards, nothing written', async () => {
  const f = await sealedKeyOwner();
  await unlock(PASS_A);   // the right passphrase; now redo the unlock with the owner check failing (a decrypt fault during the unlock only)
  store.lockSession();
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const realDecrypt = subtle.decrypt;
  subtle.decrypt = async () => { throw new Error('fault during the unlock check'); };
  try { await store.initSessionKey(PASS_A); } finally { subtle.decrypt = realDecrypt; }
  const before = await dumpEverything();
  assert.equal(await cause(f), 'a-record-opens', 'the right passphrase, the store works now: a record opens');
  await assert.rejects(store.storeHeldShard(f, { owner_fingerprint: 'b'.repeat(64), owner_name: 'x', shard: { index: 1 }, threshold: 2, total: 3 } as never), (e: unknown) => e instanceof store.HeldShardHolderNotOpen, 'asking why did not verify the holder: the piece is still refused');
  assert.equal(await dumpEverything(), before, 'nothing was written');
});

/** The IV of the owner's own sealed key row: the one decrypt call that belongs to THIS owner's walk (other owners' rows, left by earlier tests, have other IVs). */
async function keyRowIvOf(owner: string): Promise<Uint8Array> {
  const d = await db();
  const rows = await new Promise<Array<Record<string, unknown>>>((res, rej) => { const q = d.transaction('keys', 'readonly').objectStore('keys').getAll(); q.onsuccess = () => res(q.result as Array<Record<string, unknown>>); q.onerror = () => rej(q.error); });
  d.close();
  const r = rows.find((x) => x.fingerprint === owner);
  assert.ok(r && typeof r.iv === 'string', 'the owner has a sealed key row');
  return Uint8Array.from(atob(r.iv as string), (c) => c.charCodeAt(0));
}
const sameBytes = (a: unknown, b: Uint8Array): boolean => a instanceof Uint8Array && a.length === b.length && a.every((v, i) => v === b[i]);

test('PC9 the unlock check says yes only while ITS key is still the open one: a second unlock that publishes its own key in the middle of THIS owner\'s walk leaves the first walk\'s yes out of the verified set (a piece is refused under the second key)', async () => {
  const f = await sealedKeyOwner();   // sealed under PASS_A; other owners from earlier tests are in the same database
  const iv = await keyRowIvOf(f);
  store.lockSession();
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const realDecrypt = subtle.decrypt as (...a: unknown[]) => Promise<unknown>;
  let armed = true;
  let secondUnlocks = 0;
  subtle.decrypt = async function (...args: unknown[]) {
    // Only the decrypt of THIS owner's key row, and only once the first unlock has PUBLISHED its key (so it is inside that owner's walk).
    if (armed && store.isSessionUnlocked() && sameBytes((args[0] as { iv?: unknown } | undefined)?.iv, iv)) {
      armed = false;
      secondUnlocks += 1;
      await store.initSessionKey(PASS_WRONG);   // another unlock publishes ITS key while the first walk reads this owner's row
    }
    return Reflect.apply(realDecrypt, subtle, args);   // the row still opens under the key the first walk holds
  };
  try { await store.initSessionKey(PASS_A); } finally { subtle.decrypt = realDecrypt; }
  assert.equal(secondUnlocks, 1, 'the second unlock ran inside this owner\'s walk');
  assert.equal(store.isSessionUnlocked(), true, 'the open key is the second unlock\'s');
  await assert.rejects(
    store.storeHeldShard(f, { owner_fingerprint: 'c'.repeat(64), owner_name: 'x', shard: { index: 1 }, threshold: 2, total: 3 } as never),
    (e: unknown) => e instanceof store.HeldShardHolderNotOpen,
    'the first walk\'s yes (for a key that is no longer the open one) must not make the owner verified under the second key',
  );
});
