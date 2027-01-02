// src/lib/identity/legacy-key-device.test.ts: a device whose key record is still the old plaintext form asks for a passphrase once, then behaves like any sealed device.
// The old plaintext key row ({fingerprint, privateKey, passphrase}, no enc_version) predates the at-rest sealing. Nothing on this device can verify a passphrase for it, so:
//  - deviceKeyState(fp) says what the device holds for the owner: 'sealed' | 'legacy-only' (the key is plaintext and NOTHING of the owner depends on any passphrase) |
//    'mixed' (the key is plaintext but something of the owner is already sealed, or can't be classified) | 'none'. Any doubt is 'mixed': a passphrase may already exist.
//  - sealLegacyDevice(fp, newPassphrase) is the one-time way out. It refuses unless 'legacy-only', so nothing sealed under another passphrase can ever be orphaned.
// The set of places an owner's sealed data lives is the code's own one definition (readHeldSet) plus the few places it doesn't cover (held pieces,
// the per-identity notes database, a biometric blob). The contact manifest is NOT one of them: it is a MAC that the set step rebuilds over the book as found.
// Runs the real client-store against fake-indexeddb (a test double). Run: npx tsx --test src/lib/identity/legacy-key-device.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import * as store from '@/lib/identity/client-store';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';

const PASS_A = 'legacy-device-pass-A';
const PASS_NEW = 'legacy-device-new-pass';
const PASS_OTHER = 'legacy-device-not-anyones';

// an owner's key rows must bind to its canonical id, so every owner here is a REAL one (minted as genesis mints), drawn from a pool made before the tests.
const POOL: FixtureOwner[] = [];
const OWN = new Map<string, FixtureOwner>();
before(async () => { for (let i = 0; i < 96; i++) POOL.push(await mintFixtureOwner(`legacy${i}`)); });
let n = 0;
const fp = (): string => {
  const o = POOL[n++];
  if (!o) throw new Error('fixture pool exhausted: raise its size');
  OWN.set(o.fingerprint, o);
  return o.fingerprint;
};
const own = (f: string): FixtureOwner => { const o = OWN.get(f); if (!o) throw new Error('not a fixture owner'); return o; };
const keyOf = (f: string) => own(f).classical.privateKey;
const passOf = (f: string) => own(f).classical.passphrase;
/** One base64 line of the armored private key: survives JSON escaping, so it finds the key inside a sealed payload's plaintext. */
const keyMarker = (f: string) => keyOf(f).split('\n').filter((l) => /^[A-Za-z0-9+/]{40,}$/.test(l))[0];
const pqMarker = (f: string) => own(f).pq.signing.secretKey.slice(0, 48);
const idData = (f: string, name: string) => ({ ...own(f).identity, identity: { ...own(f).identity.identity, name } });
const ns = store as unknown as Record<string, unknown>;

type KeyState = 'sealed' | 'legacy-only' | 'mixed' | 'none';
async function stateOf(f: string): Promise<KeyState> {
  assert.equal(typeof ns.deviceKeyState, 'function', 'deviceKeyState exists');
  return (ns.deviceKeyState as (f: string) => Promise<KeyState>)(f);
}
async function seal(f: string, pass: string): Promise<void> {
  assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
  await (ns.sealLegacyDevice as (f: string, p: string) => Promise<void>)(f, pass);
}
/** The set step REFUSES. The function must exist first: otherwise its absence would count as a refusal and the test would pass on code that has no set step at all. */
async function refuses(f: string, pass: string, msg?: string): Promise<void> {
  assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
  await assert.rejects((ns.sealLegacyDevice as (f: string, p: string) => Promise<void>)(f, pass), msg);
}

function openNamed(name: string, upgrade?: (db: IDBDatabase) => void): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open(name);
    if (upgrade) r.onupgradeneeded = () => upgrade(r.result);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
const db = () => openNamed('svrnty');
async function all<T>(storeName: string): Promise<T[]> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(storeName, 'readonly').objectStore(storeName).getAll(); q.onsuccess = () => res(q.result as T[]); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function getRaw<T>(storeName: string, key: string): Promise<T | undefined> {
  const d = await db();
  try { return await new Promise((res, rej) => { const q = d.transaction(storeName, 'readonly').objectStore(storeName).get(key); q.onsuccess = () => res(q.result as T); q.onerror = () => rej(q.error); }); } finally { d.close(); }
}
async function putRaw(storeName: string, value: unknown): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).put(value); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
/** Every row of every store of the app's database, as one string. */
async function dumpEverything(): Promise<string> {
  const d = await db();
  const names = [...d.objectStoreNames];
  d.close();
  const out: Record<string, unknown[]> = {};
  for (const s of names) out[s] = await all(s);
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

/** The old plaintext key row, exactly as the pre-sealing code wrote it. */
const legacyKeyRow = (f: string) => ({ fingerprint: f, privateKey: keyOf(f), passphrase: passOf(f) });
/** An old plaintext contact row of this owner (contactRowForm's 'legacy' shape). */
const legacyContactRow = (f: string, i: number) => ({ id: `c${i}-${f}`, owner_fingerprint: f, fingerprint: `${f.slice(0, 8)}peer${i}`.padEnd(64, '0'), name: `n${i}`, email: `e${i}@x`, public_key: `pub${i}` });

/** A device that holds the owner ONLY in the old plaintext form: an identity row, a plaintext key, optionally plaintext contacts. Nothing sealed for it anywhere. */
async function legacyOnlyOwner(contacts = 0): Promise<string> {
  await ensureSchema();
  store.lockSession();
  const f = fp();
  await putRaw('identities', { fingerprint: f, data: idData(f, 'legacy'), created_at: '2026-09-01T00:00:00.000Z' });
  await putRaw('keys', legacyKeyRow(f));
  for (let i = 0; i < contacts; i++) await putRaw('contacts', legacyContactRow(f, i));
  return f;
}
/** An owner whose key is sealed under `pass` (so an unlock with `pass` verifies it), left unlocked under `pass`. */
async function sealedOwner(pass: string): Promise<string> {
  const f = fp();
  await unlock(pass);
  await store.storeIdentity(f, idData(f, 'sealed'));
  await store.storeKey(f, keyOf(f), passOf(f));
  store.lockSession();
  await store.initSessionKey(pass); // a fresh unlock: f is verified now (its sealed key opens)
  return f;
}
/** Turn a sealed owner into the MIXED state: its key row goes back to the plaintext form, everything else it holds stays sealed under its passphrase. */
async function makeKeyLegacy(f: string): Promise<void> {
  store.lockSession();
  await putRaw('keys', legacyKeyRow(f));
}

const MARK = { name: 'L3GNAME', ofp: 'L3GOFP', data: 'L3GDATA', sfp: 'L3GSFP' } as const;
const piece = () => ({ owner_fingerprint: MARK.ofp, owner_name: MARK.name, shard: { index: 3, data: MARK.data, identity_fingerprint: MARK.sfp, threshold: 2 }, threshold: 2, total: 3 });

// ── deviceKeyState ──────────────────────────────────────────────

test('T1 classification: a sealed key is "sealed"; no key row is "none"; a plaintext key with nothing sealed (even with plaintext contacts) is "legacy-only"', async () => {
  const s = await sealedOwner(PASS_A);
  assert.equal(await stateOf(s), 'sealed');
  assert.equal(await stateOf(fp()), 'none');
  assert.equal(await stateOf(await legacyOnlyOwner(0)), 'legacy-only');
  assert.equal(await stateOf(await legacyOnlyOwner(2)), 'legacy-only', 'plaintext contacts are not a passphrase');
  store.lockSession();
});

test('T1b deviceKeyState reads only: it writes nothing and needs no session', async () => {
  const f = await legacyOnlyOwner(1);
  store.lockSession();
  const before = await dumpEverything();
  assert.equal(await stateOf(f), 'legacy-only');
  assert.equal(await dumpEverything(), before, 'nothing written');
  assert.equal(store.isSessionUnlocked(), false, 'and it did not unlock anything');
});

test('T6 a key row that is neither the sealed form nor the old plaintext form is "mixed" (fail closed), and the set step refuses it', async () => {
  const f = await legacyOnlyOwner(0);
  await putRaw('keys', { fingerprint: f, enc_version: 99, iv: 'x', ciphertext: 'y' });
  assert.equal(await stateOf(f), 'mixed');
  const before = await dumpEverything();
  await refuses(f, PASS_NEW);
  store.lockSession();
  assert.equal(await dumpEverything(), before, 'nothing written');
});

// ── mixed: a passphrase already exists somewhere for this owner ──

/** Check the added row with its own reader where supplied. Held pieces are outside the owner held set. */
const MIXED_CASES: Array<[string, (f: string) => Promise<void>, ((f: string) => Promise<boolean>)?]> = [
  ['a sealed contact', async (f) => {
    store.lockSession();
    await putRaw('contacts', legacyContactRow(f, 9));
    await unlock(PASS_A); // f is verified (its key is sealed under A), so the unlock heal seals the plaintext contact under A
    const rows = (await all<Record<string, unknown>>('contacts')).filter((r) => r.owner_fingerprint === f);
    assert.ok(rows.length === 1 && rows[0].enc_version, 'fixture: the contact is sealed under A');
  }],
  ['a sealed owner setting (held-affirms, one of OWNER_SEALED_SETTINGS)', async (f) => { await store.setHeldAffirmatives(f, {}); }],
  ['a held piece kept for someone (held_shards, holder = this owner)', async (f) => { await store.storeHeldShard(f, piece()); },
    async (f) => { const r = await store.readHeldShards(f); return r.held.length === 1 && r.unreadable === 0; }],
  ['the mailbox auth root', async (f) => { await store.storeMailboxAuthRoot(f, { generation: 1, counter: 0, root: new Uint8Array(32).fill(7) }); },
    async (f) => (await store.loadMailboxAuthRoot(f)) !== null],
];

for (const [what, make, opensUnderSession] of MIXED_CASES) {
  test(`T3/T7 a plaintext key beside ${what} under another passphrase is "mixed"; the set step refuses and writes nothing; the sealed row still opens under its passphrase`, async () => {
    const f = await sealedOwner(PASS_A);
    await deleteRaw('mailbox_auth', f); // the unlock's own mailbox root is sealed too: gone BEFORE the case adds its row, which can be a root itself
    await make(f);
    await makeKeyLegacy(f);
    await deleteRaw('device_mailbox', f); // sealedOwner's unlock made one: without this, every case here would be "mixed" because of the mailbox, not because of ${what}
    assert.equal(await stateOf(f), 'mixed');
    const before = await dumpEverything();
    await refuses(f, PASS_NEW);
    store.lockSession();
    assert.equal(await dumpEverything(), before, 'nothing written, nothing orphaned');
    await unlock(PASS_A);
    assert.equal(await (opensUnderSession ?? store.sessionOpensOwner)(f), true, 'what was sealed under A still opens under A');
    store.lockSession();
  });
}

test('T3c fixture control: the mixed cases above are isolated: the same owner with NO case row (key back to plaintext, device mailbox removed) is "legacy-only"', async () => {
  const f = await sealedOwner(PASS_A);
  await makeKeyLegacy(f);
  await deleteRaw('device_mailbox', f);
  await deleteRaw('mailbox_auth', f); // and the unlock's mailbox root, sealed for the same reason
  assert.equal(await stateOf(f), 'legacy-only', 'so in each case above, the one row it adds is what makes the owner mixed');
  store.lockSession();
});

test('T5f a browser that cannot list its databases reads as "mixed" (the notes database and a biometric blob could be there unseen); the set step refuses', async () => {
  const f = await legacyOnlyOwner(0);
  const factory = indexedDB as unknown as Record<string, unknown>;
  const list = factory.databases;
  factory.databases = undefined;
  try {
    assert.equal(await stateOf(f), 'mixed');
    await refuses(f, PASS_NEW);
  } finally { factory.databases = list; }
  assert.equal(await stateOf(f), 'legacy-only', 'with the list back, the same device is legacy-only');
  store.lockSession();
});

test('T7c EVERY member of OWNER_SEALED_SETTINGS (iterated from the exported list, so a new member gets a case by itself): a plaintext key beside only that one sealed row is "mixed", and the set step refuses and writes nothing', async () => {
  const list = store.OWNER_SEALED_SETTINGS;
  assert.ok(list.length >= 14, 'the list is the real one (14 members on dev aacf563b), not empty');
  // One REAL sealed payload, written by the app (held-affirms). deviceKeyState classifies a settings record by its sealed FORM (readHeldSet's sealedPayloadForm), so the
  // same envelope under each member's own key is that member "holding a sealed row"; whether it would open under that record's id does not change the form.
  const src = await sealedOwner(PASS_A);
  await store.setHeldAffirmatives(src, {});
  const ha = list.find((m) => m.name === 'held-affirms');
  assert.ok(ha, 'held-affirms is a member');
  const payload = (await getRaw<{ value: unknown }>('settings', ha!.settingKey(src)))?.value;
  assert.ok(payload && typeof payload === 'object', 'fixture: a real sealed settings payload');
  store.lockSession();
  for (const member of list) {
    const f = await legacyOnlyOwner(0);
    await putRaw('settings', { key: member.settingKey(f), value: payload });
    const rowLocalInvite = member.name === 'atrest-codes' || member.name === 'atrest-gate';
    assert.equal(await stateOf(f), rowLocalInvite ? 'legacy-only' : 'mixed', rowLocalInvite
      ? `${member.name}: row-local invite state is not the owner's key domain`
      : `${member.name}: a sealed ${member.name} row means a passphrase exists`);
    if (rowLocalInvite) {
      store.lockSession();
      continue; // legacy-only is allowed to set a first passphrase; this test is the refusal pin for key-domain records only
    }
    const before = await dumpEverything();
    await refuses(f, PASS_NEW, `${member.name}: refused`);
    store.lockSession();
    assert.equal(await dumpEverything(), before, `${member.name}: nothing written`);
  }
});

test('T7d a malformed row-local invite record does not turn a legacy device mixed or unreadable; key-domain malformed records still do', async () => {
  for (const key of ['atrest:codes', 'atrest:gate']) {
    const f = await legacyOnlyOwner(0);
    await putRaw('settings', { key: `${key}:${f}`, value: { enc_version: 99, iv: 'AA==', ciphertext: 'AA==' } });
    assert.equal(await stateOf(f), 'legacy-only', `${key}: operational invite state never decides the key domain`);
    store.lockSession();
  }
});

test('T7 the per-identity notes database existing at all makes the owner "mixed" (its key comes from a passphrase)', async () => {
  const f = await legacyOnlyOwner(0);
  const notes = await openNamed(`svrnty-notes-${f}`);
  notes.close();
  assert.equal(await stateOf(f), 'mixed');
  await refuses(f, PASS_NEW);
  store.lockSession();
});

test('T7 a biometric blob for this owner makes it "mixed" (it wraps a passphrase that must keep working)', async () => {
  const f = await legacyOnlyOwner(0);
  const bio = await openNamed('svrnty-biometric', (d) => { if (!d.objectStoreNames.contains('wrapped_blobs')) d.createObjectStore('wrapped_blobs', { keyPath: 'fingerprint' }); });
  await new Promise<void>((res, rej) => { const t = bio.transaction('wrapped_blobs', 'readwrite'); t.objectStore('wrapped_blobs').put({ fingerprint: f, blob: 'x' }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  bio.close();
  assert.equal(await stateOf(f), 'mixed');
  await refuses(f, PASS_NEW);
  store.lockSession();
});

test('T3b the set step refuses a "sealed" owner and a "none" owner too, writing nothing', async () => {
  const s = await sealedOwner(PASS_A);
  store.lockSession();
  const before = await dumpEverything();
  await refuses(s, PASS_NEW);
  await refuses(fp(), PASS_NEW);
  store.lockSession();
  assert.equal(await dumpEverything(), before);
});

// ── the set step ────────────────────────────────────────────────

test('T2 the set step seals the key and every plaintext contact of that owner under the NEW passphrase; nothing of the plaintext key is left in the rows', async () => {
  const f = await legacyOnlyOwner(2);
  await seal(f, PASS_NEW);
  const key = await getRaw<Record<string, unknown>>('keys', f);
  assert.ok(key && key.enc_version && typeof key.ciphertext === 'string', 'the key row is sealed');
  assert.equal('privateKey' in (key ?? {}), false, 'no plaintext field left on the row');
  assert.equal((await dumpEverything()).includes(keyMarker(f)), false, 'the plaintext key is nowhere in the database');
  const contacts = (await all<Record<string, unknown>>('contacts')).filter((r) => r.owner_fingerprint === f);
  assert.equal(contacts.length, 2);
  assert.ok(contacts.every((c) => c.enc_version && typeof c.ciphertext === 'string'), 'both contacts sealed');
  assert.equal(await stateOf(f), 'sealed');
  assert.equal(await store.verifyPassphrase(f, PASS_NEW), true, 'the new passphrase opens the key');
  assert.equal(await store.verifyPassphrase(f, PASS_OTHER), false, 'any other passphrase does not');
  store.lockSession();
});

test('T2b after the set step the device is like any sealed one: the right passphrase opens everything, a wrong one opens nothing', async () => {
  const f = await legacyOnlyOwner(1);
  await seal(f, PASS_NEW);
  await unlock(PASS_NEW);
  assert.equal(await store.sessionOpensOwner(f), true);
  assert.deepEqual(await store.loadKey(f), { privateKey: keyOf(f), passphrase: passOf(f) }, 'the same key, now sealed');
  await unlock(PASS_OTHER);
  assert.equal(await store.sessionOpensOwner(f), false);
  await assert.rejects(store.loadKey(f), 'a wrong passphrase cannot open the sealed key');
  store.lockSession();
});

test('T2c the set step heals EVERY plaintext row of that owner, not only key + contacts: pq_keys, vaults, shards and a pre-sealing held piece, each opening under the new passphrase', async () => {
  const f = await legacyOnlyOwner(1);
  await putRaw('pq_keys', { fingerprint: f, bundle: own(f).pq });
  await putRaw('vaults', { fingerprint: f, vault: { v: `vault-${f}` } });
  await putRaw('shards', { fingerprint: f, shards_data: { s: `shards-${f}` } });
  await putRaw('held_shards', { id: `h-${f}`, holder_fingerprint: f, ...piece(), received_at: '2026-09-01T00:00:00.000Z' }); // the pre-sealing plaintext shape
  assert.equal(await stateOf(f), 'legacy-only', 'plaintext rows in any store are not a passphrase');
  await seal(f, PASS_NEW);
  for (const st of ['keys', 'pq_keys', 'vaults', 'shards']) {
    const row = await getRaw<Record<string, unknown>>(st, f);
    assert.ok(row && row.enc_version && typeof row.ciphertext === 'string', `${st}: sealed`);
  }
  const held = (await all<Record<string, unknown>>('held_shards')).filter((r) => r.holder_fingerprint === f);
  assert.ok(held.length === 1 && held[0].enc_version && typeof held[0].ciphertext === 'string', 'the held piece is sealed');
  const dump = await dumpEverything();
  for (const m of [keyMarker(f), pqMarker(f), `vault-${f}`, `shards-${f}`, MARK.data]) assert.equal(dump.includes(m), false, `${m} is nowhere in plaintext`);
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(f, PASS_NEW), true, 'every held record opens under the new passphrase');
  await unlock(PASS_NEW);
  const read = await store.readHeldShards(f);
  assert.deepEqual([read.held.length, read.unreadable], [1, 0], 'the piece reads back under the new passphrase');
  store.lockSession();
});

test('T6b a device_mailbox row without the sealed form is "mixed": that store was born sealed, so a plaintext row there is malformed, not legacy', async () => {
  const f = await legacyOnlyOwner(0);
  await putRaw('device_mailbox', { fingerprint: f, mailbox: 'x' });
  assert.equal(await stateOf(f), 'mixed');
  const before = await dumpEverything();
  await refuses(f, PASS_NEW);
  store.lockSession();
  assert.equal(await dumpEverything(), before);
});

test('T7d CHOSEN exclusions, stated so a change is a visible decision: a sealed trust-line cache row and gate-claim rows (gc_salt:, gc:) do NOT make the owner "mixed", and the set step leaves them untouched (the cache resets an unreadable row; the gate-claim store is switched off)', async () => {
  const f = await legacyOnlyOwner(0);
  const sealedLooking = { iv: 'aXY=', ciphertext: 'Y3Q=', enc_version: 1 };
  const rows = [
    { key: `trust_line_tables:${f}`, value: sealedLooking },
    { key: `gc_salt:${f}`, value: JSON.stringify(sealedLooking) },
    { key: `gc:${f}:t:K1`, value: JSON.stringify(sealedLooking) },
  ];
  for (const r of rows) await putRaw('settings', r);
  assert.equal(await stateOf(f), 'legacy-only');
  await seal(f, PASS_NEW);
  for (const r of rows) assert.deepEqual(await getRaw('settings', r.key), r, `${r.key.split(':')[0]}: untouched by the set step`);
  store.lockSession();
});

test('T7b a stray contact manifest (left by an older passphrase) does not make the owner "mixed"; the set step rebuilds it, so the next unlock raises no integrity alarm', async () => {
  const f = await legacyOnlyOwner(2);
  await putRaw('settings', { key: `contact_manifest:${f}`, value: 'a-mac-from-some-older-passphrase' });
  assert.equal(await stateOf(f), 'legacy-only', 'the manifest is not a passphrase-held record (readHeldSet excludes it)');
  await seal(f, PASS_NEW);
  const m = await getRaw<{ value: unknown }>('settings', `contact_manifest:${f}`);
  assert.ok(m && typeof m.value === 'string', 'a manifest exists right after the set step (the book is anchored now, not only at the next unlock)');
  assert.notEqual(m?.value, 'a-mac-from-some-older-passphrase', 'the stray manifest was replaced');
  assert.equal((await store.getAllContacts(f)).length, 2, 'nobody is left out of a book that gets its first passphrase');
  assert.equal(await store.hasUnprotectedContactRows(f), false, 'and no line says that records are not used');
  await unlock(PASS_NEW); // the unlock verifies the manifest of every verified owner
  assert.equal(await getRaw('settings', `contact_integrity:${f}`), undefined, 'no "corrupt" flag: the rebuilt manifest verifies under the new keys');
  store.lockSession();
});

test('T10 the set step trusts nothing beyond its own session: after a lock, an unlock with ANOTHER passphrase is not verified for that owner and writes nothing for it', async () => {
  const f = await legacyOnlyOwner(0);
  await seal(f, PASS_NEW);
  store.lockSession();
  await unlock(PASS_OTHER);
  assert.equal(await store.sessionOpensOwner(f), false);
  await assert.rejects(store.storeHeldShard(f, piece()), 'a held piece cannot be kept for an owner this session does not open');
  assert.equal((await all<Record<string, unknown>>('held_shards')).some((r) => r.holder_fingerprint === f), false, 'nothing written for it');
  store.lockSession();
});

/** Make ONLY the key row's read-back fail: the ciphertext the set step produces for this owner's key (its plaintext carries pk-<fp>) will not decrypt. Everything else is untouched. */
async function withKeyReadBackFailing(f: string, run: () => Promise<void>): Promise<void> {
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const enc = subtle.encrypt, dec = subtle.decrypt;
  const hex = (b: unknown) => Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : (b as Uint8Array)).toString('hex');
  const poisoned = new Set<string>();
  subtle.encrypt = async (...a: unknown[]) => {
    const out = await enc.apply(globalThis.crypto.subtle, a);
    try { if (new TextDecoder().decode(a[2] as Uint8Array).includes(keyMarker(f))) poisoned.add(hex(out)); } catch { /* not text */ }
    return out;
  };
  subtle.decrypt = async (...a: unknown[]) => {
    if (poisoned.has(hex(a[2]))) throw new DOMException('injected: the key row does not open', 'OperationError');
    return dec.apply(globalThis.crypto.subtle, a);
  };
  try { await run(); } finally { subtle.encrypt = enc; subtle.decrypt = dec; }
}

test('T9b (S3) the read-back DECRYPTS the sealed key row: when it does not open, the set step refuses, ends locked, and the key row is back in its plaintext form (never sealed under a key nobody holds)', async () => {
  const f = await legacyOnlyOwner(1);
  await putRaw('settings', { key: `contact_manifest:${f}`, value: 'a-mac-from-some-older-passphrase' }); // the key's commit removes it: the restore must put it back too
  const owner = await store.snapshotOwnerRows(f);
  await withKeyReadBackFailing(f, async () => { await refuses(f, PASS_NEW, 'a key row that does not read back is a refusal'); });
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await getRaw('keys', f), legacyKeyRow(f), 'the plaintext key row is restored exactly');
  assert.deepEqual(await store.snapshotOwnerRows(f), owner, '377i-1 "nothing was changed": every place of the owner is as it was');
  assert.equal(await stateOf(f), 'legacy-only', 'so the set step can be tried again');
});

test('T9 a failed set step leaves the device locked and the plaintext rows as they were', async () => {
  const f = await legacyOnlyOwner(1);
  const before = await dumpEverything();
  await refuses(f, '', 'an empty passphrase is refused');
  assert.equal(store.isSessionUnlocked(), false, 'locked after a refusal');
  assert.equal(await dumpEverything(), before);
});

// ── the result, the race, the mixed unlock ─────────────────────────

/** Make ONE heal of the set step throw: every encrypt of a plaintext that carries `marker` fails. Everything else is untouched. */
async function withEncryptFailingFor(marker: string, run: () => Promise<void>): Promise<void> {
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const enc = subtle.encrypt;
  subtle.encrypt = async (...a: unknown[]) => {
    try { if (new TextDecoder().decode(a[2] as Uint8Array).includes(marker)) throw new DOMException('injected: this heal fails', 'OperationError'); } catch (e) { if (e instanceof DOMException) throw e; }
    return enc.apply(globalThis.crypto.subtle, a);
  };
  try { await run(); } finally { subtle.encrypt = enc; }
}

test('T2d a heal that throws is not swallowed: the set step says "not finished", the key is sealed and opens under the new passphrase, and the next unlock heals the rest', async () => {
  const f = await legacyOnlyOwner(0);
  await putRaw('pq_keys', { fingerprint: f, bundle: own(f).pq });
  let result: { finished: boolean; open: boolean } | undefined;
  await withEncryptFailingFor(pqMarker(f), async () => {
    assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
    result = await (ns.sealLegacyDevice as (f: string, p: string) => Promise<{ finished: boolean; open: boolean }>)(f, PASS_NEW);
  });
  assert.deepEqual(result, { finished: false, open: true }, 'not finished: one heal threw');
  assert.equal(await stateOf(f), 'sealed', 'the key is sealed');
  assert.equal(await store.verifyPassphrase(f, PASS_NEW), true, 'and opens under the new passphrase');
  assert.equal((await getRaw<Record<string, unknown>>('pq_keys', f))?.enc_version, undefined, 'the row whose heal threw is left as it was');
  await unlock(PASS_NEW); // the owner is verified by its sealed key now: the unlock heals the rest
  const pq = await getRaw<Record<string, unknown>>('pq_keys', f);
  assert.ok(pq && pq.enc_version && typeof pq.ciphertext === 'string', 'healed at the next unlock');
  store.lockSession();
});

test('T2e a finished set step says so', async () => {
  const f = await legacyOnlyOwner(1);
  assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
  assert.deepEqual(await (ns.sealLegacyDevice as (f: string, p: string) => Promise<{ finished: boolean; open: boolean }>)(f, PASS_NEW), { finished: true, open: true });
  store.lockSession();
});

test('T8 (S2) the plaintext key row changes between the classification and the seal: nothing is written, the set step refuses and ends locked', async () => {
  const f = await legacyOnlyOwner(1);
  const owner = await store.snapshotOwnerRows(f);
  const changed = { ...legacyKeyRow(f), privateKey: `changed-${f}` };
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
  const deriveKey = subtle.deriveKey;
  let fired = false;
  subtle.deriveKey = async (...a: unknown[]) => {
    if (!fired) { fired = true; await putRaw('keys', changed); } // the first derivation is the set step's unlock: after the classification, before the seal
    return deriveKey.apply(globalThis.crypto.subtle, a);
  };
  try { await refuses(f, PASS_NEW, 'a key row that changed is a refusal'); } finally { subtle.deriveKey = deriveKey; }
  assert.equal(fired, true, 'the change landed inside the set step');
  assert.deepEqual(await getRaw('keys', f), changed, 'the key row is the one the other writer left; the set step wrote nothing over it');
  const after = await store.snapshotOwnerRows(f);
  const moved = Object.keys(after).filter((k) => JSON.stringify(after[k]) !== JSON.stringify((owner as Record<string, unknown>)[k]));
  assert.deepEqual(moved, ['keys'], '377i-1: only the other writer\'s row differs; the set step changed nothing of the owner');
  assert.equal(store.isSessionUnlocked(), false, 'locked');
});

/** A mixed owner whose ONLY sealed row is an owner setting under `pass` (no sealed contact, legacy key): the case where the unlock's own verify cannot see it. */
async function settingsOnlyMixed(pass: string): Promise<string> {
  const f = await sealedOwner(pass);
  await store.setHeldAffirmatives(f, {});
  await makeKeyLegacy(f);
  await deleteRaw('device_mailbox', f); // sealedOwner's unlock made one (sealed): with it the unlock's own verify would see the owner
  await deleteRaw('mailbox_auth', f); // and the unlock's mailbox root, sealed for the same reason
  return f;
}
/** Every row this owner has anywhere the store keeps owner data (the restore's own snapshot, plus held pieces and an independent read of the mailbox auth root), for a scoped "nothing written". */
async function ownerRows(f: string): Promise<unknown> {
  return { snap: await store.snapshotOwnerRows(f), held: (await all<Record<string, unknown>>('held_shards')).filter((r) => r.holder_fingerprint === f), auth: await getRaw('mailbox_auth', f) };
}
async function deleteRaw(storeName: string, key: string): Promise<void> {
  const d = await db();
  await new Promise<void>((res, rej) => { const t = d.transaction(storeName, 'readwrite'); t.objectStore(storeName).delete(key); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  d.close();
}
async function openMixed(f: string): Promise<{ finished: boolean; open: boolean }> {
  assert.equal(typeof ns.openMixedDevice, 'function', 'openMixedDevice exists');
  return (ns.openMixedDevice as (f: string) => Promise<{ finished: boolean; open: boolean }>)(f);
}

test('T11 (B) a mixed owner opens ONLY when the session decrypts every sealed record it holds; then its plaintext key is sealed under that passphrase in the same unlock', async () => {
  const f = await settingsOnlyMixed(PASS_A);
  assert.equal(await stateOf(f), 'mixed');
  await unlock(PASS_A);
  assert.deepEqual(await openMixed(f), { finished: true, open: true });
  assert.equal(await stateOf(f), 'sealed', 'the key row was healed in this one unlock');
  assert.equal(await store.verifyPassphrase(f, PASS_A), true, 'under the passphrase that opened the owner');
  store.lockSession();
});

test('T11b a wrong passphrase on a mixed owner is refused: locked, nothing written', async () => {
  const f = await settingsOnlyMixed(PASS_A);
  store.lockSession();
  const before = await ownerRows(f);
  await unlock(PASS_OTHER);
  await assert.rejects(openMixed(f), (e: Error & { reason?: string }) => e.name === 'LegacyDeviceRefused' && e.reason === 'does-not-open');
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await ownerRows(f), before, 'nothing written for the owner (an unlock writes its own counters for other owners; the dump is scoped to this one)');
});

test('T11c an owner held under TWO passphrases is refused under both (restore is the way out): nothing written', async () => {
  const f = await settingsOnlyMixed(PASS_A);
  await unlock(PASS_OTHER);
  await store.writeDeliveryDefault(f, { v: 'another passphrase' } as never); // one more sealed record of f, under OTHER
  store.lockSession();
  const before = await ownerRows(f);
  for (const pass of [PASS_A, PASS_OTHER]) {
    await unlock(pass);
    await assert.rejects(openMixed(f), (e: Error & { reason?: string }) => e.reason === 'does-not-open', `refused under ${pass}`);
    assert.equal(store.isSessionUnlocked(), false);
  }
  assert.deepEqual(await ownerRows(f), before, 'nothing written for the owner');
});

test('T11d the unlock already healed it: a mixed owner the unlock itself verified (a sealed device mailbox) is "sealed" by the time the screen asks; accepted only when the session opens it', async () => {
  const f = await sealedOwner(PASS_A); // holds a sealed key and a sealed device mailbox under A
  await makeKeyLegacy(f);
  assert.equal(await stateOf(f), 'mixed');
  await unlock(PASS_A); // the unlock's own verify opens the device mailbox and heals the key
  assert.equal(await stateOf(f), 'sealed');
  assert.deepEqual(await openMixed(f), { finished: true, open: true });
  await unlock(PASS_OTHER);
  await assert.rejects(openMixed(f), (e: Error & { reason?: string }) => e.reason === 'does-not-open', 'a sealed owner the session does not open is refused');
  assert.equal(store.isSessionUnlocked(), false);
});

test('T11e openMixedDevice refuses a legacy-only owner (that takes the set step), an owner with no key record, and a locked session', async () => {
  const l = await legacyOnlyOwner(0);
  await unlock(PASS_A);
  await assert.rejects(openMixed(l), (e: Error & { reason?: string }) => e.reason === 'not-mixed', 'legacy-only takes the set step, never this');
  await unlock(PASS_A);
  await assert.rejects(openMixed(fp()), (e: Error & { reason?: string }) => e.reason === 'not-mixed', 'no key record');
  store.lockSession();
  await assert.rejects(openMixed(l), (e: Error & { reason?: string }) => e.reason === 'does-not-open', 'locked');
});

// ── pins: what deviceKeyState reads is the whole of what a passphrase can hold ──

import { readFileSync } from 'node:fs';
import { execSync } from 'node:child_process';
const SRC = readFileSync('src/lib/identity/client-store.ts', 'utf8');
const code = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

test('P1 every object store of the app database is accounted for exactly once: in the held set, an extra, or not owner-sealed (with the reason)', () => {
  const created = [...code(SRC).matchAll(/createObjectStore\(\s*'([a-z_]+)'/g)].map((m) => m[1]).sort();
  const heldSet = [...(code(SRC).match(/const OWNER_KEY_STORES = \[([^\]]*)\]/)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]).concat(['contacts']);
  const extras = store.LEGACY_DEVICE_EXTRAS.map((e) => e.name).filter((n) => created.includes(n));
  const notOwnerSealed: Record<string, string> = {
    identities: 'plaintext by design (the public identity card); never under a passphrase',
    settings: 'per owner, each sealed family is accounted for by P2; the rest are plaintext flags, the device salt and the epoch',
  };
  const accounted = [...heldSet, ...extras, ...Object.keys(notOwnerSealed)];
  assert.deepEqual([...accounted].sort(), created, 'each store once, none missing, none extra');
});

test('P2 every sealed settings family is accounted for: the owner records and the beacon rows are read (held set), the cache and the gate-claim replay rows are not (stated)', () => {
  const ids = new Set([...code(SRC).matchAll(/encryptContactRecord\(\s*(?:snap\.key|snapshot\(\)\.key)\s*,\s*([A-Za-z][A-Za-z0-9_]*)\s*,/g)].map((m) => m[1]));
  const listed = new Map<string, string>();
  for (const m of code(SRC).matchAll(/\{\s*name:\s*'([a-z-]+)',\s*recordId:\s*([A-Z_]+)\s*,/g)) listed.set(m[2], m[1]);
  const settingsNames = new Set<string>(store.OWNER_SEALED_SETTINGS.map((s) => s.name));
  const cacheNames = new Set(store.OWNER_SEALED_CACHES.map((s) => s.name));
  const READ = 'counted by deviceKeyState (readHeldSet)';
  const decision = (id: string): string => {
    if (id === 'id') return READ + ': the contact row';
    if (id === 'aad') return READ + ': the beacon pair and latch rows';
    if (id === 'recordId') return 'NOT counted: the gate-claim replay rows, switched off (live-book-poll opts.v2.state.persisted)';
    if (id === 'knowAad') return 'NOT counted: the Know session rows, a cache, reset when unreadable (know-session-store.ts)';
    if (id === 'holdAad') return READ + ': the identity hold rows';
    if (id === 'carrierAad') return 'NOT counted: the carrier rows, device-only transport state, reset one row at a time by the carrier\'s guard (carrier-store.ts)';
    if (id === 'OWED_UPDATES_RECORD_ID') return 'NOT counted: the owed contact-method updates, a work queue, empty with a line when unreadable (owner-sealed-settings.test.ts S1)';
    const name = listed.get(id);
    if (name && settingsNames.has(name)) return READ;
    if (name && cacheNames.has(name)) return 'NOT counted: a cache, reset when unreadable';
    return 'UNACCOUNTED';
  };
  const bad = [...ids].filter((id) => decision(id) === 'UNACCOUNTED');
  assert.deepEqual(bad, [], 'a new sealed family must be put in OWNER_SEALED_SETTINGS, OWNER_SEALED_CACHES, or decided here');
  assert.ok(ids.size >= 17, 'the scan sees the real call sites');
});

test('P2b the Know session seal site is named knowAad, so P2 accounts it as a cache and never counts it under the beacon rows\' \'aad\' rule', () => {
  const body = code(SRC).slice(code(SRC).indexOf('function knowSessionSealer('), code(SRC).indexOf('export function createKnowSessionPorts('));
  assert.ok(body.length > 0, 'the Know sealer exists');
  assert.match(body, /encryptContactRecord\(\s*snapshot\(\)\.key\s*,\s*knowAad\s*,/, 'seals under its own identifier');
  assert.match(body, /decryptContactRecord<unknown>\(\s*_sessionKey\s*,\s*knowAad\s*,/, 'opens under the same one');
  assert.doesNotMatch(body, /\baad\b/, 'a bare aad would be counted as a beacon row (held set) by P2');
});

test('P2c the carrier seal site is named carrierAad, so P2 accounts it as device-only carrier state and never counts it under the beacon rows\' \'aad\' rule', () => {
  const body = code(SRC).slice(code(SRC).indexOf('function carrierSealer('), code(SRC).indexOf('export function createCarrierStorePorts('));
  assert.ok(body.length > 0, 'the carrier sealer exists');
  assert.match(body, /encryptContactRecord\(\s*snapshot\(\)\.key\s*,\s*carrierAad\s*,/, 'seals under its own identifier');
  assert.match(body, /decryptContactRecord<unknown>\(\s*_sessionKey\s*,\s*carrierAad\s*,/, 'opens under the same one');
  assert.doesNotMatch(body, /\baad\b/, 'a bare aad would be counted as a beacon row (held set) by P2');
});

test('P3 every IndexedDB database the app opens is accounted for: the app database, the notes databases and the biometric one (an extra each)', () => {
  const sites = execSync("git grep -n 'indexedDB.open(' -- src app ':!*.test.ts' ':!*.test.tsx'", { encoding: 'utf8' }).trim().split('\n');
  const files = sites.map((l) => l.split(':')[0]).sort();
  assert.deepEqual(files, ['src/components/biometric/biometric-seam.ts', 'src/lib/identity/client-store.ts', 'src/lib/identity/client-store.ts', 'src/lib/messaging/store.ts'],
    'a new database is a new place a passphrase can hold data: account for it in LEGACY_DEVICE_EXTRAS');
  const seam = readFileSync('src/components/biometric/biometric-seam.ts', 'utf8');
  assert.match(seam, /const BIOMETRIC_DB_NAME = 'svrnty-biometric';/);
  assert.match(seam, /const BIOMETRIC_STORE = 'wrapped_blobs';/);
  assert.match(seam, /createObjectStore\(BIOMETRIC_STORE, \{ keyPath: 'fingerprint' \}\)/, 'one blob per fingerprint, read by key');
  assert.match(code(SRC), /const BIOMETRIC_DB_NAME_FOR_STATE = 'svrnty-biometric';/);
  assert.match(code(SRC), /const BIOMETRIC_STORE_FOR_STATE = 'wrapped_blobs';/);
  const notes = readFileSync('src/lib/messaging/store.ts', 'utf8');
  assert.match(notes, /const DB_NAME = 'svrnty-notes';/);
  assert.match(notes, /`\$\{DB_NAME\}-\$\{[a-zA-Z]+\}`/, 'the per-identity name is svrnty-notes-<fingerprint>');
  assert.match(code(SRC), /const notesDbNameOf = \(fingerprint: string\) => `svrnty-notes-\$\{fingerprint\}`;/);
  assert.deepEqual(store.LEGACY_DEVICE_EXTRAS.map((e) => e.name), ['held_shards', 'notes-db', 'biometric']);
});

test('P4 the verified mark is set in TWO places, each reached only after a proof: one not exported (the read-back + the unlock\'s own verify, or sessionOpensOwner), one that proves for itself', () => {
  const c = code(SRC);
  assert.equal([...c.matchAll(/_unlockVerifiedOwners\.add\(/g)].length, 2, 'two places add an owner to the verified set');
  assert.deepEqual([...c.matchAll(/_unlockVerifiedOwners = ([^;]+);/g)].map((m) => m[1]), ['new Set()', 'await ownersVerifiedBySession()', 'new Set()'], 'besides that only the unlock fills it, and it is emptied');
  // proveOwnerInSession is exported, so everything it needs is inside it: the unlock's own verify, a "no" that leaves, and the snapshot check right before the add.
  const own = c.slice(c.indexOf('export async function proveOwnerInSession('));
  const proof = own.slice(0, own.indexOf('_unlockVerifiedOwners.add('));
  assert.ok(proof.length > 0 && proof.length < 900, 'the add is inside proveOwnerInSession');
  assert.match(proof, /const snap = sealSnapshot\(\);\s*if \(!\(await sessionVerifiesOwner\(owner, \[\]\)\)\) return false; ?[^\n]*\s*try \{ assertLive\(snap\); \} catch \{ return false; \}\s*$/, 'the snapshot, the verify over the key records alone, the snapshot check, then the add');
  const at = c.lastIndexOf('_unlockVerifiedOwners.add(');
  const fn = c.lastIndexOf('async function ', at);
  assert.match(c.slice(fn, fn + 60), /^async function markVerifiedAndHealOwner\(/, 'inside markVerifiedAndHealOwner');
  assert.doesNotMatch(c, /export[^\n]*markVerifiedAndHealOwner/, 'not exported');
  assert.equal(typeof (store as Record<string, unknown>).markVerifiedAndHealOwner, 'undefined');
  assert.match(c.slice(fn, at), /assertLive\(snap\);\s*$/, 'the snapshot check is the statement right before the add (same synchronous step)');
  const callers = [...c.matchAll(/markVerifiedAndHealOwner\(/g)].length - 1;
  assert.equal(callers, 2, 'called by sealLegacyDevice and openMixedDevice only');
  const seal = c.slice(c.indexOf('export async function sealLegacyDevice'), c.indexOf('export async function openMixedDevice'));
  assert.ok(seal.indexOf('keyRecordOpens(') < seal.indexOf('sessionVerifiesOwner(') && seal.indexOf('sessionVerifiesOwner(') < seal.indexOf('markVerifiedAndHealOwner('), 'set step: read-back, then the unlock\'s verify, then the mark');
  const open = c.slice(c.indexOf('export async function openMixedDevice'), c.indexOf('// ── Restore key-domain guard'));
  assert.ok(open.indexOf('sessionOpensOwner(') > 0 && open.indexOf('sessionOpensOwner(') < open.indexOf('markVerifiedAndHealOwner('), 'mixed unlock: sessionOpensOwner, then the mark');
});

test('T12 proveUnlockFor, the screens\' one rule: legacy-only -> "needs-set-step" and locked; sealed -> opened only under the right passphrase; mixed -> the store\'s proof', async () => {
  const prove = (f: string) => {
    assert.equal(typeof ns.proveUnlockFor, 'function', 'proveUnlockFor exists');
    return (ns.proveUnlockFor as (f: string) => Promise<'opened' | 'needs-set-step'>)(f);
  };
  const l = await legacyOnlyOwner(0);
  await unlock(PASS_OTHER);
  assert.equal(await prove(l), 'needs-set-step', 'a plaintext key proves nothing, whatever was typed');
  assert.equal(store.isSessionUnlocked(), false, 'and the session is locked');
  const s = await sealedOwner(PASS_A);
  await unlock(PASS_A);
  assert.equal(await prove(s), 'opened');
  await unlock(PASS_OTHER);
  await assert.rejects(prove(s), 'a wrong passphrase on a sealed key refuses');
  assert.equal(store.isSessionUnlocked(), false);
  const m = await settingsOnlyMixed(PASS_A);
  await unlock(PASS_OTHER);
  await assert.rejects(prove(m), (e: Error & { reason?: string }) => e.reason === 'does-not-open');
  await unlock(PASS_A);
  assert.equal(await prove(m), 'opened');
  assert.equal(await stateOf(m), 'sealed', 'the mixed owner\'s key is sealed by the proof');
  store.lockSession();
});

/** Make the contact-manifest MAC of this owner's book fail: every HMAC sign whose input carries a contact id of `f` (the manifest serialises ids; the blinded index does not). */
async function withManifestSignFailing(f: string, run: () => Promise<void>): Promise<void> {
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const sign = subtle.sign;
  subtle.sign = async (...a: unknown[]) => {
    let text = '';
    try { text = new TextDecoder().decode(a[2] as Uint8Array); } catch { /* not text */ }
    if (text.includes(`-${f}`)) throw new DOMException('injected: the manifest MAC fails', 'OperationError');
    return sign.apply(globalThis.crypto.subtle, a);
  };
  try { await run(); } finally { subtle.sign = sign; }
}

test('T2f a manifest step that throws is reported (not swallowed, not hidden by the plaintext-rows check): "not finished"; the next unlock establishes the manifest, with no integrity flag', async () => {
  const f = await legacyOnlyOwner(2);
  await putRaw('settings', { key: `contact_manifest:${f}`, value: 'a-mac-from-some-older-passphrase' });
  let result: { finished: boolean; open: boolean } | undefined;
  await withManifestSignFailing(f, async () => {
    assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
    result = await (ns.sealLegacyDevice as (f: string, p: string) => Promise<{ finished: boolean; open: boolean }>)(f, PASS_NEW);
  });
  assert.deepEqual(result, { finished: false, open: true }, 'every plaintext row is sealed, but the manifest step threw');
  assert.equal(await getRaw('settings', `contact_manifest:${f}`), undefined, 'the stray manifest is gone (removed with the key), so no false alarm can follow');
  await unlock(PASS_NEW);
  assert.ok((await getRaw<{ value: unknown }>('settings', `contact_manifest:${f}`))?.value, 'the next unlock established it ("it will try again" is true)');
  assert.equal(await getRaw('settings', `contact_integrity:${f}`), undefined, 'no integrity flag');
  store.lockSession();
});

test('T11f a mixed owner\'s book is VERIFIED against the manifest it already has, never silently re-anchored: a manifest that does not match raises the integrity flag', async () => {
  const f = await settingsOnlyMixed(PASS_A);
  await putRaw('contacts', legacyContactRow(f, 3));
  const WRONG_MAC = Buffer.alloc(32, 9).toString('base64'); // a well-formed MAC that is not this book's
  await putRaw('settings', { key: `contact_manifest:${f}`, value: WRONG_MAC });
  await unlock(PASS_A);
  assert.deepEqual(await openMixed(f), { finished: true, open: true });
  assert.deepEqual(await getRaw('settings', `contact_manifest:${f}`), { key: `contact_manifest:${f}`, value: WRONG_MAC }, 'the manifest is not replaced');
  assert.equal((await getRaw<{ value: unknown }>('settings', `contact_integrity:${f}`))?.value, 'corrupt', 'the mismatch is flagged, as an unlock would');
  store.lockSession();
});

/** Lock the session from INSIDE the key row's read-back, after the decrypt succeeds: the seal commit stands and the key opens, then the session is gone. */
async function withLockAfterKeyReadBack(f: string, run: () => Promise<void>): Promise<void> {
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const enc = subtle.encrypt, dec = subtle.decrypt;
  const hex = (b: unknown) => Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : (b as Uint8Array)).toString('hex');
  const keyCt = new Set<string>();
  let fired = false;
  subtle.encrypt = async (...a: unknown[]) => {
    const out = await enc.apply(globalThis.crypto.subtle, a);
    try { if (new TextDecoder().decode(a[2] as Uint8Array).includes(keyMarker(f))) keyCt.add(hex(out)); } catch { /* not text */ }
    return out;
  };
  subtle.decrypt = async (...a: unknown[]) => {
    const out = await dec.apply(globalThis.crypto.subtle, a);
    if (!fired && keyCt.has(hex(a[2]))) { fired = true; store.lockSession(); } // auto-lock / Lock Now / a switch, right after the read-back opened
    return out;
  };
  try { await run(); } finally { subtle.encrypt = enc; subtle.decrypt = dec; }
  assert.equal(fired, true, 'the lock landed inside the step, after the read-back');
}

test('T13 (copy term T1) a lock that lands AFTER the key is sealed and read back is never "not set": the step returns not finished + not open (no refusal), ends locked, and the key opens under the new passphrase', async () => {
  const f = await legacyOnlyOwner(1);
  await putRaw('settings', { key: `contact_manifest:${f}`, value: 'a-mac-from-some-older-passphrase' });
  let result: { finished: boolean; open: boolean } | undefined;
  await withLockAfterKeyReadBack(f, async () => {
    assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
    result = await (ns.sealLegacyDevice as (f: string, p: string) => Promise<{ finished: boolean; open: boolean }>)(f, PASS_NEW);
  });
  assert.deepEqual(result, { finished: false, open: false }, 'a result (377h, then the lock view), never a refusal (377i-1 would be false)');
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.equal(await stateOf(f), 'sealed', 'the passphrase IS set');
  assert.equal(await store.verifyPassphrase(f, PASS_NEW), true, 'and opens the key');
  await unlock(PASS_NEW); // the next unlock verifies the owner by its sealed key and heals the rest
  const c = (await all<Record<string, unknown>>('contacts')).filter((r) => r.owner_fingerprint === f);
  assert.ok(c.length === 1 && c[0].enc_version, 'the contact is healed at the next unlock');
  assert.ok((await getRaw<{ value: unknown }>('settings', `contact_manifest:${f}`))?.value, 'and the manifest established');
  assert.equal(await getRaw('settings', `contact_integrity:${f}`), undefined, 'with no integrity flag');
  store.lockSession();
});

test('T9c (copy term T2) a put-back that loses its compare is reported as such ("changed-after-seal"), never as "nothing was changed"', async () => {
  const f = await legacyOnlyOwner(0);
  const other = { ...legacyKeyRow(f), privateKey: `other-writer-${f}` };
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const enc = subtle.encrypt, dec = subtle.decrypt;
  const hex = (b: unknown) => Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : (b as Uint8Array)).toString('hex');
  const keyCt = new Set<string>();
  subtle.encrypt = async (...a: unknown[]) => {
    const out = await enc.apply(globalThis.crypto.subtle, a);
    try { if (new TextDecoder().decode(a[2] as Uint8Array).includes(keyMarker(f))) keyCt.add(hex(out)); } catch { /* not text */ }
    return out;
  };
  subtle.decrypt = async (...a: unknown[]) => {
    if (keyCt.has(hex(a[2]))) { await putRaw('keys', other); throw new DOMException('injected: the read-back fails, and another writer lands', 'OperationError'); }
    return dec.apply(globalThis.crypto.subtle, a);
  };
  try {
    assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
    await assert.rejects((ns.sealLegacyDevice as (f: string, p: string) => Promise<unknown>)(f, PASS_NEW), (e: Error & { reason?: string }) => e.reason === 'changed-after-seal');
  } finally { subtle.encrypt = enc; subtle.decrypt = dec; }
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await getRaw('keys', f), other, 'the put-back did not overwrite the other writer');
});

/**
 * Act on the set step's read-back of the key row: the first readonly transaction on 'keys' after the seal commit (the first readwrite one on 'keys' while armed).
 * 'throw' makes that read fail. A row is written by ANOTHER transaction created just before it (IndexedDB runs overlapping transactions in creation order), so the
 * read-back sees another writer's row, as when a restore in another tab lands between the commit and the read.
 */
async function withKeyReadBack(act: 'throw' | Record<string, unknown>, run: () => Promise<void>): Promise<void> {
  const proto = IDBDatabase.prototype as unknown as { transaction: (this: IDBDatabase, s: string | string[], m?: IDBTransactionMode) => IDBTransaction };
  const orig = proto.transaction;
  let committed = false;
  let fired = false;
  proto.transaction = function (this: IDBDatabase, s: string | string[], m?: IDBTransactionMode) {
    const scope = Array.isArray(s) ? s : [s];
    if (!fired && scope.includes('keys')) {
      if (m === 'readwrite') committed = true;
      else if (committed) {
        fired = true;
        if (act === 'throw') throw new DOMException('injected: the read-back fails', 'UnknownError');
        orig.call(this, 'keys', 'readwrite').objectStore('keys').put(act);
      }
    }
    return orig.call(this, s, m);
  };
  try { await run(); } finally { proto.transaction = orig; }
  assert.equal(fired, true, 'the injection reached the read-back');
}
const otherWritersRow = (f: string) => ({ fingerprint: f, enc_version: 1, iv: 'b3RoZXItd3JpdGVy', ciphertext: 'aXRzLW93bi1zZWFsZWQta2V5' });
async function setStepRejects(f: string, reason: string): Promise<void> {
  assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
  await assert.rejects((ns.sealLegacyDevice as (f: string, p: string) => Promise<unknown>)(f, PASS_NEW), (e: Error & { reason?: string }) => e.reason === reason);
}

test('T9d (S1) a read-back that cannot be READ is "does not open": the put-back expects the row the commit WROTE, so it lands; "read-back", the key row and the stray manifest exactly as before', async () => {
  const f = await legacyOnlyOwner(1);
  await putRaw('settings', { key: `contact_manifest:${f}`, value: 'a-mac-from-some-older-passphrase' });
  const owner = await store.snapshotOwnerRows(f);
  await withKeyReadBack('throw', () => setStepRejects(f, 'read-back'));
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await getRaw('keys', f), legacyKeyRow(f), 'the plaintext key row is back, exactly');
  assert.deepEqual(await store.snapshotOwnerRows(f), owner, '377i-1 "nothing was changed": every place of the owner is as it was');
});

test('T9e (S1) another writer replaces the sealed row between the commit and the read-back: theirs stands byte for byte, nothing more is written; with no stray manifest removed, "changed" (377i-1 is true)', async () => {
  const f = await legacyOnlyOwner(1);
  const theirs = otherWritersRow(f);
  await withKeyReadBack(theirs, () => setStepRejects(f, 'changed'));
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await getRaw('keys', f), theirs, 'the other writer\'s row is untouched (never overwritten with the old plaintext)');
  assert.equal(await getRaw('settings', `contact_manifest:${f}`), undefined, 'no manifest written');
});

test('T9f (S1) the same with a stray manifest the commit removed: that removal stands, so it is "changed-after-seal" (not "nothing was changed"); theirs stands byte for byte', async () => {
  const f = await legacyOnlyOwner(1);
  await putRaw('settings', { key: `contact_manifest:${f}`, value: 'a-mac-from-some-older-passphrase' });
  const theirs = otherWritersRow(f);
  await withKeyReadBack(theirs, () => setStepRejects(f, 'changed-after-seal'));
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await getRaw('keys', f), theirs, 'the other writer\'s row is untouched');
  assert.equal(await getRaw('settings', `contact_manifest:${f}`), undefined, 'the stray manifest stays removed (stated in the bound: never put back under another writer)');
});

test('T14 (A-2) the unlock\'s manifest step runs per owner: one owner whose manifest cannot be signed does not skip the others', async () => {
  const x = await sealedOwner(PASS_A);
  const y = await sealedOwner(PASS_A);
  const [fa, fb] = x < y ? [x, y] : [y, x]; // real fingerprints are random: order the pair so the failing owner sorts first
  assert.ok(`c0-${fa}` < `c0-${fb}`, 'fixture: the failing owner\'s contact is read first, so it is the first owner tried');
  store.lockSession();
  await putRaw('contacts', legacyContactRow(fa, 0));
  await putRaw('contacts', legacyContactRow(fb, 0));
  await withManifestSignFailing(fa, () => unlock(PASS_A));
  assert.equal(await getRaw('settings', `contact_manifest:${fa}`), undefined, 'the failing owner has no manifest yet (tried again at the next unlock)');
  assert.ok((await getRaw<{ value: unknown }>('settings', `contact_manifest:${fb}`))?.value, 'the owner after it still got its manifest');
  store.lockSession();
});

test('T15 (copy term T3) a mixed owner with NOTHING the session could open is refused as "nothing-to-check" under ANY passphrase: its own class and line, never "wrong passphrase"; locked, nothing written', async () => {
  const { classifyUnlockFailure, unlockFailureLineFor } = await import('@/lib/identity/unlock-failure');
  const { INCORRECT_PASSPHRASE_COPY, UNLOCK_NOTHING_TO_CHECK_COPY } = await import('@/lib/identity/key-epoch-copy');
  const factory = indexedDB as unknown as Record<string, unknown>;
  const cases: Array<[string, (f: string) => Promise<() => void>]> = [
    ['the browser cannot list its databases', async () => { const list = factory.databases; factory.databases = undefined; return () => { factory.databases = list; }; }],
    ['only the notes database is under a passphrase', async (f) => { (await openNamed(`svrnty-notes-${f}`)).close(); return () => {}; }],
  ];
  for (const [label, make] of cases) {
    const f = await legacyOnlyOwner(1);
    const undo = await make(f);
    try {
      assert.equal(await stateOf(f), 'mixed', `${label}: mixed`);
      for (const pass of [PASS_A, PASS_OTHER]) {
        await unlock(pass);
        const before = await dumpEverything();
        let err: unknown;
        try { await store.proveUnlockFor(f); } catch (e) { err = e; }
        assert.equal((err as { reason?: unknown })?.reason, 'nothing-to-check', `${label}: refused as nothing-to-check, not does-not-open`);
        assert.equal(store.isSessionUnlocked(), false, `${label}: locked`);
        assert.equal(await dumpEverything(), before, `${label}: nothing written`);
        const cls = await classifyUnlockFailure(err, async () => 'legacy');
        assert.equal(cls, 'nothing-to-check', `${label}: its own class`);
        const line = unlockFailureLineFor(cls, INCORRECT_PASSPHRASE_COPY);
        assert.equal(line, UNLOCK_NOTHING_TO_CHECK_COPY, `${label}: its own line`);
        assert.notEqual(line, INCORRECT_PASSPHRASE_COPY, `${label}: never "wrong passphrase"`);
      }
    } finally { undo(); }
  }
  store.lockSession();
});

test('T15b (copy row 380) a held record svrnty can NOT READ (malformed: damaged, or another version) makes the mixed unlock "unreadable-record" under ANY passphrase, the right one included, whether or not a sealed record is held: its own class and line (380a), never 379a, never "wrong passphrase"; locked, nothing written', async () => {
  const { classifyUnlockFailure, unlockFailureLineFor } = await import('@/lib/identity/unlock-failure');
  const { INCORRECT_PASSPHRASE_COPY, UNLOCK_NOTHING_TO_CHECK_COPY, UNLOCK_UNREADABLE_RECORD_COPY } = await import('@/lib/identity/key-epoch-copy');
  const builds: Array<[string, () => Promise<string>]> = [
    ['(a) a plaintext key and a damaged mailbox row, nothing sealed', async () => { const f = await legacyOnlyOwner(1); await putRaw('device_mailbox', { fingerprint: f, mailbox: 'x' }); return f; }],
    ['(b) one sealed record the right passphrase opens, and a damaged mailbox row', async () => { const f = await settingsOnlyMixed(PASS_A); await putRaw('device_mailbox', { fingerprint: f, mailbox: 'x' }); return f; }],
    ['a sealed record, and an UNDAMAGED contact row of another version (enc_version 99)', async () => { const f = await settingsOnlyMixed(PASS_A); await putRaw('contacts', { ...legacyContactRow(f, 0), enc_version: 99, iv: 'aXY=', ciphertext: 'Y3Q=' }); return f; }],
  ];
  for (const [label, build] of builds) {
    const f = await build();
    assert.equal(await stateOf(f), 'mixed', `${label}: mixed`);
    const shown: string[] = [];
    for (const pass of [PASS_A, PASS_OTHER]) {
      await unlock(pass);
      const before = await dumpEverything();
      let err: unknown;
      try { await store.proveUnlockFor(f); } catch (e) { err = e; }
      const which = `${label}, ${pass === PASS_A ? 'right' : 'other'} passphrase`;
      assert.equal((err as { reason?: unknown })?.reason, 'unreadable-record', `${which}: unreadable-record, not nothing-to-check, not does-not-open`);
      assert.equal(store.isSessionUnlocked(), false, `${which}: locked`);
      assert.equal(await dumpEverything(), before, `${which}: nothing written`);
      // The store names the cause; the classifier reads nothing to pick the line (a form read here would throw).
      const cls = await classifyUnlockFailure(err, async () => { throw new Error('the class must come from the refusal alone'); });
      assert.equal(cls, 'unreadable-record', `${which}: its own class`);
      const line = unlockFailureLineFor(cls, INCORRECT_PASSPHRASE_COPY);
      assert.equal(line, UNLOCK_UNREADABLE_RECORD_COPY, `${which}: 380a`);
      assert.notEqual(line, UNLOCK_NOTHING_TO_CHECK_COPY, `${which}: never 379a`);
      assert.notEqual(line, INCORRECT_PASSPHRASE_COPY, `${which}: never "wrong passphrase"`);
      shown.push(JSON.stringify([(err as { reason?: unknown })?.reason, cls, line]));
    }
    assert.equal(shown[0], shown[1], `${label}: the right and another passphrase give BYTE-IDENTICAL reason, class and line (decided from forms, before any opening: no oracle)`);
  }
  store.lockSession();
});

test('T15c (copy row 380 v2, T5) 380a v2 byte for byte: 191 bytes, sha256 43c6c4b5dad1d172..., ASCII; none of the wrong-passphrase, nothing-to-check or fault lines; neither "damaged" nor "key"; "another browser" exactly once', async () => {
  const c = await import('@/lib/identity/key-epoch-copy');
  const { createHash } = await import('node:crypto');
  const s = c.UNLOCK_UNREADABLE_RECORD_COPY;
  assert.equal(Buffer.byteLength(s, 'utf8'), 191);
  assert.equal(createHash('sha256').update(s, 'utf8').digest('hex').slice(0, 16), '43c6c4b5dad1d172');
  assert.match(s, /^[\x20-\x7e]+$/, 'ASCII only');
  for (const other of [c.INCORRECT_PASSPHRASE_COPY, c.UNLOCK_NOTHING_TO_CHECK_COPY, c.UNLOCK_FAULT_COPY]) assert.notEqual(s, other);
  assert.doesNotMatch(s, /damaged|key/i);
  assert.equal(s.split('another browser').length - 1, 1, '"another browser" exactly once');
});

test('T9g a lock that lands between a read-back that does not open and the put-back does not stop the put-back (it writes the old plaintext, under no session key): "read-back", every place of the owner as it was', async () => {
  const f = await legacyOnlyOwner(1);
  const owner = await store.snapshotOwnerRows(f);
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const enc = subtle.encrypt, dec = subtle.decrypt;
  const hex = (b: unknown) => Buffer.from(b instanceof ArrayBuffer ? new Uint8Array(b) : (b as Uint8Array)).toString('hex');
  const keyCt = new Set<string>();
  let fired = false;
  subtle.encrypt = async (...a: unknown[]) => {
    const out = await enc.apply(globalThis.crypto.subtle, a);
    try { if (new TextDecoder().decode(a[2] as Uint8Array).includes(keyMarker(f))) keyCt.add(hex(out)); } catch { /* not text */ }
    return out;
  };
  subtle.decrypt = async (...a: unknown[]) => {
    if (keyCt.has(hex(a[2]))) { fired = true; store.lockSession(); throw new DOMException('injected: the read-back does not open, and a lock lands', 'OperationError'); }
    return dec.apply(globalThis.crypto.subtle, a);
  };
  try { await setStepRejects(f, 'read-back'); } finally { subtle.encrypt = enc; subtle.decrypt = dec; }
  assert.equal(fired, true, 'the injection reached the read-back');
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  assert.deepEqual(await getRaw('keys', f), legacyKeyRow(f), 'the plaintext key row is back, exactly');
  assert.deepEqual(await store.snapshotOwnerRows(f), owner, '377i-1 "nothing was changed" is true');
});

test('T16 (A-2) the manifest establish never overwrites a manifest written while it was being built: it refuses (the step says "not finished") and that manifest stays byte for byte', async () => {
  const f = await legacyOnlyOwner(2);
  const theirs = { key: `contact_manifest:${f}`, value: 'a-manifest-another-tab-wrote-meanwhile' };
  const subtle = globalThis.crypto.subtle as unknown as Record<string, (...a: unknown[]) => Promise<ArrayBuffer>>;
  const sign = subtle.sign;
  let fired = false;
  subtle.sign = async (...a: unknown[]) => {
    let text = '';
    try { text = new TextDecoder().decode(a[2] as Uint8Array); } catch { /* not text */ }
    if (!fired && text.includes(`-${f}`)) { fired = true; await putRaw('settings', theirs); } // between the establish's read (no row) and its commit
    return sign.apply(globalThis.crypto.subtle, a);
  };
  let result: { finished: boolean; open: boolean } | undefined;
  try {
    assert.equal(typeof ns.sealLegacyDevice, 'function', 'sealLegacyDevice exists');
    result = await (ns.sealLegacyDevice as (f: string, p: string) => Promise<{ finished: boolean; open: boolean }>)(f, PASS_NEW);
  } finally { subtle.sign = sign; }
  assert.equal(fired, true, 'the injection reached the establish');
  assert.equal(result?.finished, false, 'the step reports the manifest step as not finished');
  assert.deepEqual(await getRaw('settings', `contact_manifest:${f}`), theirs, 'the manifest written meanwhile is untouched');
  store.lockSession();
});

test('T9h (copy term, 379b v3) a put-back whose own write THROWS (a storage fault, no other writer) is "changed-after-seal", never "read-back" (377i-1 "nothing was changed" would be false): the step\'s own row stays', async () => {
  const f = await legacyOnlyOwner(1);
  const proto = IDBDatabase.prototype as unknown as { transaction: (this: IDBDatabase, s: string | string[], m?: IDBTransactionMode) => IDBTransaction };
  const orig = proto.transaction;
  let writes = 0;
  let fired = false;
  proto.transaction = function (this: IDBDatabase, s: string | string[], m?: IDBTransactionMode) {
    const scope = Array.isArray(s) ? s : [s];
    if (m === 'readwrite' && scope.includes('keys') && ++writes === 2) { fired = true; throw new DOMException('injected: the put-back write fails', 'UnknownError'); }
    return orig.call(this, s, m);
  };
  try {
    await withKeyReadBackFailing(f, () => setStepRejects(f, 'changed-after-seal'));
  } finally { proto.transaction = orig; }
  assert.equal(fired, true, 'the injection reached the put-back (the second write to the key store)');
  assert.equal(store.isSessionUnlocked(), false, 'locked');
  const row = await getRaw<Record<string, unknown>>('keys', f);
  assert.ok(row?.enc_version !== undefined && row?.privateKey === undefined, 'the step\'s own sealed row stays (it was not put back)');
});
