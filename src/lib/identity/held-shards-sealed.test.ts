// src/lib/identity/held-shards-sealed.test.ts: the recovery pieces other people entrust to this device (held_shards) are sealed at rest.
// A held piece is a RAW Shamir share of the giver's master secret plus who gave it. Before this change the row was written in plaintext, so the disks of enough keepers of one
// person rebuilt that person's identity with no passphrase anywhere, and one disk alone showed who trusts whom with their recovery.
// The row is now {id, holder_fingerprint, enc_version, iv, ciphertext}: everything else is inside the ciphertext, under the session key, bound to the row's id and holder.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/held-shards-sealed.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';
import * as cc from '@/lib/identity/contact-crypto';

const ROOT = join(__dirname, '..', '..', '..');
/** Source with comments removed, so a pin reads code and not the prose around it. */
const code = (rel: string) => readFileSync(join(ROOT, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const STORE = 'src/lib/identity/client-store.ts';

const PASS_A = 'held-shards-pass-A';
const PASS_B = 'held-shards-pass-B';
const PASS_WRONG = 'held-shards-not-anyones-pass';

let n = 0;
const fp = (): string => `${(++n % 256).toString(16).padStart(2, '0')}c7`.repeat(16);
const ns = store as unknown as Record<string, unknown>;
const ccNs = cc as unknown as Record<string, unknown>;
const typed = (name: string) => (e: unknown): boolean => typeof ns[name] === 'function' && e instanceof (ns[name] as new (...a: never[]) => Error);

async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function all<T>(storeName: string): Promise<T[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(storeName, 'readonly').objectStore(storeName).getAll(); q.onsuccess = () => res(q.result as T[]); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function putRaw(storeName: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
/** Every row of every store, as one string: what a disk reader of this profile gets. */
async function dumpEverything(): Promise<string> {
  const d = await db();
  const names = [...d.objectStoreNames];
  d.close();
  const out: Record<string, unknown[]> = {};
  for (const s of names) out[s] = await all(s);
  return JSON.stringify(out);
}
const heldRows = () => all<Record<string, unknown>>('held_shards');
const heldRowsOf = async (holder: string) => (await heldRows()).filter((r) => r.holder_fingerprint === holder);

/** The app creates its stores on its first open; unlock once so the schema exists. */
let schemaReady: Promise<void> | null = null;
function ensureSchema(): Promise<void> {
  return (schemaReady ??= (async () => { store.lockSession(); await store.initSessionKey(PASS_A); store.lockSession(); })());
}
async function unlock(pass: string): Promise<void> {
  await ensureSchema();
  store.lockSession();
  await store.initSessionKey(pass);
}
/** An identity whose key is sealed under `pass`, so a later unlock with `pass` verifies it (and an unlock with anything else does not). */
async function identityUnder(pass: string): Promise<string> {
  const f = fp();
  await unlock(pass);
  await store.storeIdentity(f, { name: 'keeper' });
  await store.storeKey(f, 'private-key-material', 'p');
  return f;
}

const MARK = { name: 'MARKNAME7d1f', ofp: 'MARKOFP9c2e', data: 'MARKDATA4b8a', sfp: 'MARKSFP1e5d' } as const;
const piece = () => ({
  owner_fingerprint: MARK.ofp,
  owner_name: MARK.name,
  shard: { index: 743, data: MARK.data, identity_fingerprint: MARK.sfp, threshold: 751 },
  threshold: 731,
  total: 739,
});
/** A plaintext field of a piece, as JSON would carry it inside a row. */
const NUMBER_MARKS = /"threshold":731|"total":739|"index":743|"threshold":751/;
const leaks = (dump: string, receivedAt: string): string[] =>
  [...Object.values(MARK).filter((m) => dump.includes(m)), ...(NUMBER_MARKS.test(dump) ? ['a number field'] : []), ...(dump.includes(receivedAt) ? ['received_at'] : [])];

const readHeld = async (holder: string): Promise<{ held: unknown[]; unreadable: number }> => {
  const f = ns.readHeldShards as ((h: string) => Promise<{ held: unknown[]; unreadable: number }>) | undefined;
  assert.equal(typeof f, 'function', 'readHeldShards exists');
  return f!(holder);
};

test('T1 at rest: no field of a kept piece (giver name and fingerprint, the share, index, threshold, total, time) is anywhere in the database', async () => {
  const a = await identityUnder(PASS_A);
  await unlock(PASS_A);
  const kept = await store.storeHeldShard(a, piece());
  const dump = await dumpEverything();
  assert.deepEqual(leaks(dump, kept.received_at), [], 'a disk reader finds none of the marks');
  const rows = await heldRowsOf(a);
  assert.equal(rows.length, 1);
  assert.deepEqual(Object.keys(rows[0]).sort(), ['ciphertext', 'enc_version', 'holder_fingerprint', 'id', 'iv'], 'the row is the sealed envelope and nothing else');
  assert.equal(rows[0].id, kept.id);
});

test('T2 round trip: the same session reads back exactly what was kept; a session that does not open the holder skips the row, counts it, and deletes nothing', async () => {
  const a = await identityUnder(PASS_A);
  await unlock(PASS_A);
  const kept = await store.storeHeldShard(a, piece());
  assert.deepEqual(await readHeld(a), { held: [kept], unreadable: 0 });
  assert.deepEqual(await store.getHeldShards(a), [kept], 'the old reader returns the same record shape');
  await unlock(PASS_WRONG);
  assert.deepEqual(await readHeld(a), { held: [], unreadable: 1 });
  store.lockSession();
  assert.deepEqual(await readHeld(a), { held: [], unreadable: 1 }, 'locked: nothing opens, and nothing is mistaken for absent');
  assert.equal((await heldRowsOf(a)).length, 1, 'the unopenable row is still there');
});

test('T3 binding: a sealed piece moved to another id, or to another holder (both open under the same key), does not open', async () => {
  const a = await identityUnder(PASS_A);
  const b = await identityUnder(PASS_A);
  await unlock(PASS_A);
  const kept = await store.storeHeldShard(a, piece());
  const [row] = await heldRowsOf(a);
  await putRaw('held_shards', { ...row, id: 'moved-' + kept.id });
  assert.deepEqual(await readHeld(a), { held: [kept], unreadable: 1 }, 'another id: the copy does not open, the original still does');
  await putRaw('held_shards', { ...row, holder_fingerprint: b });
  assert.deepEqual(await readHeld(b), { held: [], unreadable: 1 }, 'the SAME row id under another holder: does not open');
  assert.deepEqual(await readHeld(a), { held: [], unreadable: 1 }, 'and the holder it was moved from no longer has it (the moved copy is still counted there)');
});

test('T3c domain: the held domain and the contacts domain never open each other, same key, same id, same owner, both directions', async () => {
  const enc = ccNs.encryptHeldShardRecord as ((k: CryptoKey, id: string, h: string, x: unknown) => Promise<cc.EncryptedContactPayload>) | undefined;
  const dec = ccNs.decryptHeldShardRecord as ((k: CryptoKey, id: string, h: string, p: cc.EncryptedContactPayload) => Promise<unknown>) | undefined;
  assert.equal(typeof enc, 'function');
  assert.equal(typeof dec, 'function');
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const id = 'same-id';
  const owner = 'ab'.repeat(32);
  const held = await enc!(key, id, owner, { x: 1 });
  await assert.rejects(cc.decryptContactRecord(key, id, owner, held), 'a held piece placed in contacts does not open');
  const contact = await cc.encryptContactRecord(key, id, owner, { x: 1 });
  await assert.rejects(dec!(key, id, owner, contact), 'a contact placed in held_shards does not open');
  assert.deepEqual(await dec!(key, id, owner, held), { x: 1 }, 'control: each opens in its own domain');
  assert.deepEqual(await cc.decryptContactRecord(key, id, owner, contact), { x: 1 });
  await assert.rejects(dec!(key, id, owner, { ...held, enc_version: 2 }), 'an unknown held version does not open');
});

test('T3e AAD surface: contact-crypto exports exactly the three domain-fixed builders (the third is for recovery kits); the encoder that takes a domain is NOT exported (a caller can never choose a domain)', () => {
  assert.deepEqual(Object.keys(cc).filter((k) => /aad/i.test(k)).sort(), ['buildContactAAD', 'buildHeldShardAAD', 'buildOwnerKitAAD']);
  assert.ok(!('encodeAAD' in cc), 'the domain-taking encoder stays module-private');
});

test('T3d contacts unchanged: the contacts AAD is byte-identical to before, and a contact sealed by the old code still opens', async () => {
  const owner = 'ab'.repeat(32);
  assert.equal(Buffer.from(cc.buildContactAAD(1, 'contact-vector-id', owner)).toString('hex'),
    '0000000131000000127376726e74792f636f6e74616374732f763100000011636f6e746163742d766563746f722d69640000004061626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162');
  const key = await crypto.subtle.importKey('raw', Uint8Array.from({ length: 32 }, (_, i) => i), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const old = { enc_version: 1, iv: 'n5B2dvmul/Quc1L0', ciphertext: 'vVsDcoKjP1rDg5X2IA2Owrt7Rq9B2n02MllzXq5eVjNwmLgvksK4' };
  assert.deepEqual(await cc.decryptContactRecord(key, 'contact-vector-id', owner, old), { name: 'vector', n: 1 });
});

test('T4 locked: keeping a piece with no session is a typed refusal and writes nothing', async () => {
  const a = await identityUnder(PASS_A);
  store.lockSession();
  const before = (await heldRows()).length;
  await assert.rejects(store.storeHeldShard(a, piece()), typed('HeldShardLocked'));
  assert.equal((await heldRows()).length, before, 'nothing written');
});

test('T4b holder not open: a session that opens A refuses a piece for B and says another identity opened; a session that opens nobody says so too; nothing written', async () => {
  const a = await identityUnder(PASS_A);
  const b = await identityUnder(PASS_B);
  void a;
  await unlock(PASS_A);
  const before = (await heldRows()).length;
  await assert.rejects(store.storeHeldShard(b, piece()), (e: unknown) => typed('HeldShardHolderNotOpen')(e) && (e as { anyOpen?: boolean }).anyOpen === true);
  await unlock(PASS_WRONG);
  await assert.rejects(store.storeHeldShard(b, piece()), (e: unknown) => typed('HeldShardHolderNotOpen')(e) && (e as { anyOpen?: boolean }).anyOpen === false);
  assert.equal((await heldRows()).length, before, 'nothing written');
  await unlock(PASS_B);
  await store.storeHeldShard(b, piece());
  assert.equal((await heldRowsOf(b)).length, 1, 'control: the holder\'s own passphrase keeps it');
});

test('T5 heal: at unlock a legacy plaintext piece of a verified holder is replaced in place by the sealed row; unknown shapes and other holders are left as they were', async () => {
  const a = await identityUnder(PASS_A);
  const b = await identityUnder(PASS_B);
  store.lockSession();
  const legacy = { id: 'legacy-' + a, holder_fingerprint: a, ...piece(), received_at: '2026-01-02T03:04:05.000Z' };
  const future = { id: 'future-' + a, holder_fingerprint: a, enc_version: 9, iv: 'x', ciphertext: 'y' };
  const odd = { id: 'odd-' + a, holder_fingerprint: a, owner_name: MARK.name, shard: 'not-an-object', threshold: 731, total: 739, owner_fingerprint: MARK.ofp, received_at: 'r' };
  const otherHolder = { ...legacy, id: 'legacy-' + b, holder_fingerprint: b };
  const halfEnvelope = { ...legacy, id: 'half-' + a, iv: 'x', ciphertext: 'y' }; // every plaintext field, but envelope fields too and no version: not the legacy shape
  for (const r of [legacy, future, odd, otherHolder, halfEnvelope]) await putRaw('held_shards', r);
  await unlock(PASS_A);
  const rows = new Map((await heldRows()).map((r) => [r.id as string, r]));
  const healed = rows.get(legacy.id)!;
  assert.deepEqual(Object.keys(healed).sort(), ['ciphertext', 'enc_version', 'holder_fingerprint', 'id', 'iv'], 'replaced by the sealed row, same id');
  assert.deepEqual(rows.get(future.id), future, 'an unknown version is untouched');
  assert.deepEqual(rows.get(odd.id), odd, 'a shape the strict check refuses is untouched');
  assert.deepEqual(rows.get(otherHolder.id), otherHolder, 'a holder this session did not verify stays as it was until that holder unlocks');
  assert.deepEqual(rows.get(halfEnvelope.id), halfEnvelope, 'a row carrying envelope fields without a version is not taken for plaintext');
  const read = await readHeld(a);
  assert.deepEqual(read.held, [legacy], 'the healed piece reads back as the same record');
  assert.equal(read.unreadable, 3, 'the three rows left as they were are counted');
});

test('T5b pin: the heal commits only if every legacy row it read is unchanged, and the key epoch too (one compare-and-swap; a lost compare writes nothing)', () => {
  const s = code(STORE);
  const at = s.indexOf('async function healHeldShardsForHolder(');
  const body = s.slice(at, s.indexOf('\nasync function ', at + 1));
  assert.ok(/const expects: Expect\[\] = legacy\.map\(\(r\) => \(\{ store: 'held_shards', key: r\.id, expected: r as unknown as StoredRow \}\)\);/.test(body), 'one expectation per legacy row, as read');
  assert.ok(body.includes('await sealedCommit(await openDB(), [...expects, epochExpectOf(snap)], puts)'), 'the rows AND the epoch, in the commit that writes');
  assert.ok(body.indexOf('const snap = sealSnapshot()') < body.indexOf('await sealHeldShard(r, snap)'), 'one snapshot seals every row and fixes the epoch');
});

test('T6 key epoch: a piece sealed under a context whose epoch has moved is refused, nothing written', async () => {
  const a = await identityUnder(PASS_A);
  await unlock(PASS_A);
  const before = (await heldRows()).length;
  await putRaw('settings', { key: 'key_epoch', value: 1 });
  try {
    await assert.rejects(store.storeHeldShard(a, piece()), typed('KeyEpochMoved'));
    assert.equal((await heldRows()).length, before);
  } finally {
    const d = await db();
    await new Promise<void>((res) => { const t = d.transaction('settings', 'readwrite'); t.objectStore('settings').delete('key_epoch'); t.oncomplete = () => res(); });
    d.close();
  }
});

test('T7 pins: held_shards is named only by the schema, the keep, the reader and the heal; it has no plain write; it is never exported', () => {
  const s = code(STORE);
  const heads = [...s.matchAll(/^(?:export )?(?:async )?function (\w+)/gm)].map((m) => ({ name: m[1], at: m.index as number }));
  const fnAt = (pos: number) => heads.filter((h) => h.at <= pos).at(-1)?.name ?? '?';
  const where = [...new Set([...s.matchAll(/'held_shards'/g)].map((m) => fnAt(m.index as number)))].sort();
  // heldPieceForms: the legacy-device classifier's READ of a holder's pieces (their form only, never a field of a piece).
  assert.deepEqual(where, ['healHeldShardsForHolder', 'heldPieceForms', 'openDB', 'readHeldShards', 'storeHeldShard']);
  const forms = s.slice(s.indexOf('async function heldPieceForms('), s.indexOf('\n}\n', s.indexOf('async function heldPieceForms(')));
  assert.doesNotMatch(forms, /txPut|txDelete|sealedCommit|commitIfUnchanged|decrypt/, 'heldPieceForms reads forms only: it writes nothing and opens nothing');
  assert.doesNotMatch(s, /txPut\('held_shards',[^;]*plain: true/, 'no plaintext write of a held piece');
  const keep = s.slice(s.indexOf('export async function storeHeldShard'));
  assert.ok(/throw new HeldShardLocked\(\)/.test(keep.slice(0, 600)), 'locked = typed refusal, first');
  assert.ok(/_unlockVerifiedOwners\.has\(holderFingerprint\)/.test(keep.slice(0, 900)), 'holder verified before any seal');
  for (const f of ['exportAll', 'importAll']) {
    const at = s.indexOf(`export async function ${f}(`);
    assert.ok(at >= 0, `${f} found`);
    const body = s.slice(at, s.indexOf('\nexport ', at + 1));
    assert.doesNotMatch(body, /held_shards|HeldShard/, `${f} never carries a held piece`);
  }
});
