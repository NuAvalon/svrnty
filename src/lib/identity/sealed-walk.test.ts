// src/lib/identity/sealed-walk.test.ts
// The walk over what a device holds for an owner goes through the table (sealed-stores.ts). Here it is asked by what it does: one sealed row per entry, and which seals it opens, in which order.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/sealed-walk.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as store from './client-store';
import { encryptContactRecord } from './contact-crypto';
import { STORED_THINGS, type StoredThing } from './sealed-stores';
import { heldInOrder, snapshotPlaces, StoredThingsMismatch } from './sealed-walk';

const PASS = 'the-walk-right-password', WRONG = 'the-walk-wrong-password';
const OWNER = 'ab'.repeat(32), H64 = 'cd'.repeat(32);
type Row = Record<string, unknown>;

/** Written out by hand on purpose: a password check answers with the reason of the FIRST row that fails, so this order can be seen on a screen. */
const ORDER = [
  'keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox', 'mailbox_auth', 'contacts',
  'install', 'suppression', 'held-affirms', 'delivery-default', 'lens-book', 'beacon-seeds', 'beacon-key', 'beacon-confirmed', 'removed-contacts', 'suppression-pending',
  'restored-from-old-backup', 'gate-passes', 'gate-outbound-passes', 'proven-identities', 'pair-keys', 'second-sets', 'unanswered-sets', 'ended-invites', 'held-answers',
  'consumed-answers', 'restore-mark', 'trust-grants', 'method-history', 'owner-card', 'local-methods', 'pending-visibility', 'visibility-default', 'identity-hold-index', 'open-invites',
  'file-key', 'meet-answer-rows', 'beacon-pair-rows', 'beacon-latch-rows', 'identity-hold-rows',
];
/** A family's row: what comes after the owner in its key, and what its seal names. */
const FAMILY: Record<string, { rest: string; aad: string; json: boolean }> = {
  'meet-answer-rows': { rest: `mbx2_${H64}`, aad: `meet:answer:mbx2_${H64}`, json: false },
  'beacon-pair-rows': { rest: 'pair1', aad: `beacon-pair:${OWNER}:pair1`, json: true },
  'beacon-latch-rows': { rest: 'local:pair1', aad: `beacon-latch:${OWNER}:local:pair1`, json: true },
  'identity-hold-rows': { rest: H64, aad: `identity-hold:${OWNER}:${H64}`, json: true },
  'gate-document-rows': { rest: H64, aad: `gate_document:${OWNER}:${H64}`, json: true },
};

async function withDb<T>(run: (d: IDBDatabase) => Promise<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await run(d); } finally { d.close(); }
}
const write = (name: string, work: (s: IDBObjectStore) => void) => withDb((d) => new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); work(t.objectStore(name)); t.oncomplete = () => res(); t.onerror = () => rej(t.error); }));
/** Every row but the device's salt: the same session goes on, on an empty device. */
const wipeRows = async () => { for (const n of await withDb(async (d) => Array.from(d.objectStoreNames))) await write(n, (s) => { const q = s.openCursor(); q.onsuccess = () => { const c = q.result; if (!c) return; if (c.key !== 'key_encryption_salt') c.delete(); c.continue(); }; }); };
const wipe = async () => { for (const n of await withDb(async (d) => Array.from(d.objectStoreNames))) await write(n, (s) => s.clear()); };
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');

/** Opens a session under PASS on an empty device; gives its key and the device's salt, so that a test can seal rows by hand. */
async function session(): Promise<{ key: CryptoKey; salt: string }> {
  await store.listIdentities();
  await wipe();
  store.lockSession();
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const real = crypto.subtle.deriveKey.bind(crypto.subtle) as (...a: unknown[]) => Promise<CryptoKey>;
  let key: CryptoKey | null = null;
  subtle.deriveKey = async (...a: unknown[]) => { const k = await real(...a); if ((a[0] as { name?: string }).name === 'PBKDF2') key = k; return k; };
  try { await store.initSessionKey(PASS); } finally { delete subtle.deriveKey; }
  const salt = await withDb((d) => new Promise<string>((res, rej) => { const q = d.transaction('settings').objectStore('settings').get('key_encryption_salt'); q.onsuccess = () => res(q.result?.value); q.onerror = () => rej(q.error); }));
  assert.ok(key && salt, 'control: the session key and the salt were seen');
  return { key, salt };
}

/** Derives each password once per salt while `run` runs, and hands the same key out again: a derivation is slow on purpose, and a test that asks forty phones would ask for it a hundred times. */
async function derivingOnce<T>(run: () => Promise<T>): Promise<T> {
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const realImport = crypto.subtle.importKey.bind(crypto.subtle) as (...a: unknown[]) => Promise<CryptoKey>;
  const realDerive = crypto.subtle.deriveKey.bind(crypto.subtle) as (...a: unknown[]) => Promise<CryptoKey>;
  const typed = new WeakMap<object, string>(); const done = new Map<string, Promise<CryptoKey>>();
  subtle.importKey = async (...a: unknown[]) => { const k = await realImport(...a); if (a[2] === 'PBKDF2') typed.set(k, b64(a[1] as Uint8Array)); return k; };
  subtle.deriveKey = (...a: unknown[]) => {
    const how = a[0] as { name?: string; salt?: Uint8Array; iterations?: number }; const word = typed.get(a[1] as object);
    if (how.name !== 'PBKDF2' || word === undefined) return realDerive(...a);
    const id = JSON.stringify([word, b64(how.salt!), how.iterations, a.slice(2)]);
    if (!done.has(id)) done.set(id, realDerive(...a));
    return done.get(id)!;
  };
  try { return await run(); } finally { delete subtle.importKey; delete subtle.deriveKey; assert.ok(done.size > 0 && done.size <= 4, `control: ${done.size} derivations`); }
}

interface Sealed { name: string; store: string; row: Row; iv: string }
/** One row of this entry, sealed under `key` the way the app seals it. `bad`: its iv isn't base64, so it looks sealed and can't be tried. */
async function sealedRow(name: string, key: CryptoKey, salt: string, bad = false): Promise<Sealed> {
  const t = STORED_THINGS.find((x) => x.name === name) as StoredThing;
  if (t.at.in === 'store' && t.at.store !== 'contacts') {
    const raw = crypto.getRandomValues(new Uint8Array(12)); const iv = bad ? '*' : b64(raw);
    const ciphertext = b64(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: raw }, key, new TextEncoder().encode('{}'))));
    return { name, store: t.at.store, iv, row: { fingerprint: OWNER, enc_version: 1, salt, iv, ciphertext } };
  }
  const f = FAMILY[name];
  const id = name === 'contacts' ? 'row-1' : f ? f.aad : store.OWNER_SEALED_SETTINGS.find((s) => s.name === name)!.recordId;
  const p = await encryptContactRecord(key, id, OWNER, {});
  const value = bad ? { ...p, iv: '*' } : p;
  if (name === 'contacts') return { name, store: 'contacts', iv: value.iv, row: { id, owner_fingerprint: OWNER, fingerprint: 'blind', ...value } };
  const at = t.at as { prefix: string };
  return { name, store: 'settings', iv: value.iv, row: { key: f ? `${at.prefix}${OWNER}:${f.rest}` : `${at.prefix}${OWNER}`, value: f?.json ? JSON.stringify(value) : value } };
}
const put = (r: Sealed) => write(r.store, (s) => s.put(r.row));
/** The identity's key in its old plaintext form: what makes a phone with other sealed rows "mixed". */
const plainKey = () => write('keys', (s) => s.put({ fingerprint: OWNER, privateKey: 'old', passphrase: 'old' }));

/** The iv of every seal that is opened while `run` runs, in order. */
async function opened<T>(run: () => Promise<T>): Promise<{ result: T; ivs: string[] }> {
  const subtle = crypto.subtle as unknown as Record<string, unknown>;
  const real = crypto.subtle.decrypt.bind(crypto.subtle) as (...a: unknown[]) => Promise<ArrayBuffer>;
  const ivs: string[] = [];
  subtle.decrypt = async (...a: unknown[]) => { ivs.push(b64(new Uint8Array((a[0] as { iv: Uint8Array }).iv))); return real(...a); };
  try { return { result: await run(), ivs }; } finally { delete subtle.decrypt; }
}

test('N1 a phone with one sealed row of every held entry: each is opened, by its own rule, in the order that is written here; the row-local ones are counted and not asked', { timeout: 120_000 }, async () => {
  const { key, salt } = await session();
  const local = STORED_THINGS.filter((t) => t.held === 'row-local').map((t) => t.name);
  assert.deepEqual([...ORDER, ...local].sort(), STORED_THINGS.filter((t) => t.held).map((t) => t.name).sort(), 'the order written here names every held entry once');
  const rows: Sealed[] = [];
  for (const n of [...ORDER, ...local].reverse()) { const r = await sealedRow(n, key, salt); rows.push(r); await put(r); } // put in the other way round: the order is the walk's own
  const nameOf = new Map(rows.map((r) => [r.iv, r.name]));
  const { result, ivs } = await opened(() => store.sessionOpensOwner(OWNER));
  assert.equal(result, true, 'every one of them opens');
  assert.deepEqual(ivs.map((iv) => nameOf.get(iv)), ORDER);
  // The password check goes the same way, without the identity's own key, which is in the old form there.
  await plainKey();
  const check = await opened(() => store.checkPassphraseFor(OWNER, PASS));
  assert.equal(check.result, 'ok');
  assert.deepEqual(check.ivs.map((iv) => nameOf.get(iv)), ORDER.slice(1));
});

test('N2 two rows that both look sealed, one refuses the key and one can\'t be tried: the answer is the earlier one\'s, both ways round', { timeout: 120_000 }, async () => {
  const { key, salt } = await session();
  await derivingOnce(async () => {
    for (const [first, second] of [['pq_keys', 'beacon-key'], ['contacts', 'suppression'], ['file-key', 'beacon-latch-rows'], ['beacon-pair-rows', 'beacon-latch-rows'], ['meet-answer-rows', 'identity-hold-rows']]) {
      assert.ok(ORDER.indexOf(first) < ORDER.indexOf(second), `control: ${first} comes before ${second}`);
      for (const badFirst of [false, true]) {
        await wipeRows();
        await plainKey();
        await put(await sealedRow(first, key, salt, badFirst));
        await put(await sealedRow(second, key, salt, !badFirst));
        assert.equal(await store.checkPassphraseFor(OWNER, WRONG), badFirst ? 'fault' : 'wrong', `${first} then ${second}, the ${badFirst ? 'first' : 'second'} can't be tried`);
      }
    }
  });
});

test('N2b a wrong password never passes: on a phone whose own key isn\'t sealed yet, each held entry alone answers "wrong" to it, and "ok" to the right one', { timeout: 120_000 }, async () => {
  const { key, salt } = await session();
  let asked = 0;
  await derivingOnce(async () => {
    for (const name of ORDER.slice(1)) {
      await wipeRows();
      await plainKey();
      assert.equal(await store.checkPassphraseFor(OWNER, PASS), 'needs-passphrase', `${name}: control, nothing of the one before is left`);
      await put(await sealedRow(name, key, salt));
      assert.deepEqual([await store.checkPassphraseFor(OWNER, WRONG), await store.checkPassphraseFor(OWNER, PASS)], ['wrong', 'ok'], name);
      asked++;
    }
  });
  assert.equal(asked, ORDER.length - 1);
});

test('N2c an opener that only answers "no" has not opened anything', () => {
  const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
  const a = src.indexOf('async function tryRecord(');
  assert.ok(a >= 0);
  assert.match(src.slice(a, src.indexOf('\n}\n', a)), /return \(await attempt\(\)\) === false \? 'fault' : 'ok';/);
});

test('N3 an owner id the beacon ports write nothing for has no beacon rows in the walk or the picture', async () => {
  await session();
  const odd = 'odd id';
  for (const key of [`beacon_latch:${odd}:local:pair1`, `beacon_pair:${odd}:pair1`]) await write('settings', (s) => s.put({ key, value: 'junk' }));
  assert.equal(await store.deviceHoldsOwner(odd), false);
  const snap = await store.snapshotOwnerRows(odd);
  assert.deepEqual([snap['beacon-pair-rows'].n, snap['beacon-latch-rows'].n], [0, 0], 'the places are there, and empty');
  await write('settings', (s) => s.put({ key: `beacon_latch:${OWNER}:local:pair1`, value: 'junk' }));
  assert.equal(await store.deviceHoldsOwner(OWNER), true, 'control: the same row of a usual owner counts');
});

test('N4 a picture of an owner\'s rows that can\'t be taken whole throws; no place is left out of it', async (t) => {
  await session();
  const real = IDBObjectStore.prototype.get;
  const broken = t.mock.method(IDBObjectStore.prototype, 'get', function (this: IDBObjectStore, k: IDBValidKey) { if (String(k).startsWith('trust_grants:')) throw new Error('can\'t be read'); return real.call(this, k); });
  try {
    await assert.rejects(store.snapshotOwnerRows(OWNER), /can't be read/);
    await assert.rejects(store.deviceHoldsOwner(OWNER), /can't be read/);
  } finally { broken.mock.restore(); }
  assert.equal(Object.keys(await store.snapshotOwnerRows(OWNER)).length, STORED_THINGS.filter((x) => x.snapshot).length, 'control');
});

/** An entry made for a test. */
const made = (name: string, held?: 'member'): StoredThing => ({ name, at: { in: 'setting', prefix: `${name}:` }, bound: 'id+owner', lost: 'empty', why: 'made for this test', ...(held ? { held } : {}) });

/** The places of the picture taken before and after a restore, written out by hand: one that leaves the table's marks would leave both pictures, and a change there would read as "nothing was saved". */
const PLACES = [
  'identities', 'keys', 'pq_keys', 'vaults', 'shards', 'device_mailbox', 'mailbox_auth', 'contacts', 'contact-manifest',
  ...ORDER.slice(ORDER.indexOf('install'), ORDER.indexOf('file-key') + 1).map((n) => `sealed:${n}`), 'sealed:atrest-codes', 'sealed:atrest-gate',
  'meet-answer-waiting-rows', 'beacon-pair-rows', 'beacon-latch-rows', 'identity-hold-rows', 'gate-document-rows',
];
test('N7 the picture has exactly the places that are written here', async () => {
  await session();
  assert.deepEqual(Object.keys(await store.snapshotOwnerRows(OWNER)).sort(), [...PLACES].sort());
});

test('N6 two entries never share a place in the picture: one would hide what changed in the other', () => {
  const pictured = (name: string, held?: 'member'): StoredThing => ({ ...made(name, held), snapshot: true });
  assert.deepEqual(snapshotPlaces([pictured('a', 'member'), pictured('b'), made('c', 'member')]).map((p) => p.place), ['sealed:a', 'b'], 'control: a place each, and only the marked entries');
  for (const [x, y, place] of [[pictured('a', 'member'), pictured('sealed:a'), 'sealed:a'], [pictured('meet-answer-rows'), pictured('meet-answer-waiting-rows'), 'meet-answer-waiting-rows']] as const) {
    assert.throws(() => snapshotPlaces([x, y]), (e: unknown) => e instanceof StoredThingsMismatch && e.message.includes(`'${place}'`), place);
  }
});

test('N5 the table and the lines have to name the same entries, each once: a gap either way throws, and the lines give the order', () => {
  const thing = made;
  const things = [thing('a', 'member'), thing('b', 'member'), thing('not-held')];
  assert.deepEqual(heldInOrder(things, [{ name: 'b' }, { name: 'a' }]).map((x) => x.thing.name), ['b', 'a'], 'control: the order of the lines');
  const no = (why: RegExp) => (e: unknown) => e instanceof StoredThingsMismatch && why.test(e.message);
  assert.throws(() => heldInOrder(things, [{ name: 'a' }]), no(/how to open 'b'/), 'an entry without a line');
  assert.throws(() => heldInOrder(things, [{ name: 'a' }, { name: 'b' }, { name: 'c' }]), no(/'c'/), 'a line without an entry');
  assert.throws(() => heldInOrder(things, [{ name: 'a' }, { name: 'b' }, { name: 'not-held' }]), no(/'not-held'/), 'a line for an entry that isn\'t held');
  assert.throws(() => heldInOrder(things, [{ name: 'a' }, { name: 'b' }, { name: 'a' }]), no(/'a' is opened twice/), 'a line twice');
  assert.throws(() => heldInOrder([...things, thing('a', 'member')], [{ name: 'a' }, { name: 'b' }]), no(/'a' stands twice/), 'an entry twice');
});
