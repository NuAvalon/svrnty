// The owner's own restore in groups (addPlainFromProvenRestore), on the real store with real keys and real sealing (fake-indexeddb). The measure is the road without groups: the same backup must give the
// same book, the same holder of every index place and the same report, in the same order, whoever is in it and whoever is on the device already.
//
// Run: npx tsx --test src/lib/identity/restore-group-add.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { restoreVaultContacts, type GroupAdd } from '@/lib/contacts/restore-report';

const PASS = 'group-restore-passphrase';
const O = 'ee'.repeat(32);
const O2 = 'dd'.repeat(32);
type Keys = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
type Raw = Record<string, unknown> & { id: string };

async function keyset(i: number): Promise<Keys> {
  const passphrase = 'pw';
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name: `P${i}`, email: 'person@x.test' }], passphrase, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const decryptedIdentityKey = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
let K: Keys[] = [];
before(async () => { K = await Promise.all(Array.from({ length: 16 }, (_, i) => keyset(i))); });

async function db(): Promise<IDBDatabase> { return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
async function rawPut(name: string, value: unknown): Promise<void> {
  const d = await db();
  try { await new Promise<void>((res, rej) => { const t = d.transaction(name, 'readwrite'); t.objectStore(name).put(value); t.oncomplete = () => res(); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
const raws = async (): Promise<Raw[]> => { const d = await db(); try { return await new Promise((res, rej) => { const q = d.transaction('contacts').objectStore('contacts').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); } };
const relock = async () => { store.lockSession(); await store.initSessionKey(PASS); };
async function fresh() {
  store.lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await store.initSessionKey(PASS);
  for (const o of [O, O2]) { await store.storeIdentity(o, { name: 'owner' }); await store.storeKey(o, 'private-key-material', 'p'); }
  await relock();
}
beforeEach(fresh);

const typed = (fp: string) => fp.toUpperCase().match(/.{2}/g)!.join(':');
const entry = (name: string, k: object, more: object = {}) => ({ name, email: `${name}@x.test`, ...k, trust_level: 'known', metadata: {}, ...more });
const blocked = (c: object) => ({ ...c, ...blockPatch(c as never, true) });
const stamp = (fingerprint?: string) => ({ owner_verify: { owner_verified_at: '2026-01-01T00:00:00Z', method: 'in_person', ...(fingerprint ? { fingerprint } : {}) } });
const single = (c: never, known: () => void, tightened: () => void) => store.addContactFromProvenRestore(O, c, known, tightened);
const group = (size = store.KEYED_GROUP): GroupAdd => ({ size, add: (g) => store.addPlainFromProvenRestore(O, g) });
const taken = async (list: unknown[]) => (await store.addPlainFromProvenRestore(O, list)).map((a) => a !== null);
const names = async () => (await store.getAllContacts(O)).map((c) => c.name).sort();
/** Runs `then` once, just before the next seal is made. */
async function atFirstSeal(then: () => Promise<void> | void, run: () => Promise<void>): Promise<void> {
  const subtle = crypto.subtle, real = subtle.encrypt; let armed = true;
  subtle.encrypt = async function (this: SubtleCrypto, ...a: Parameters<SubtleCrypto['encrypt']>) { if (armed) { armed = false; await then(); } return real.apply(subtle, a); } as typeof subtle.encrypt;
  try { await run(); } finally { subtle.encrypt = real; }
  assert.equal(armed, false, 'CONTROL: something was sealed');
}

/** The book as anybody could compare it: every record without its row id and without times made during this run, and who holds an index place. */
async function bookOf(input: unknown) {
  const given = JSON.stringify(input) ?? '';
  const timeless = (v: unknown): unknown => JSON.parse(JSON.stringify(v), (_k, x) => (typeof x === 'string' && /^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(x) && !given.includes(x) ? 'now' : x));
  const people = await store.getAllContacts(O), rows = await raws();
  const holds = (id: string) => typeof rows.find((r) => r.id === id)?.fingerprint === 'string';
  return people.map((c) => { const { id, added_at, ...rest } = c; assert.ok(id && added_at); return timeless({ ...rest, holds: holds(id) }); }).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
}
const quiet = async <T>(f: () => Promise<T>): Promise<T> => { const w = console.warn; console.warn = () => {}; try { return await f(); } finally { console.warn = w; } };

function random(seed: number) { let s = seed >>> 0; return (n: number) => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return Math.floor((s / 2 ** 32) * n); }; }
/** A backup with everybody in it an old or a damaged one can hold; persons repeat, under other spellings too. */
function backup(seed: number, n: number): unknown[] {
  const r = random(seed);
  return Array.from({ length: n }, (_, i): unknown => {
    const k = K[r(K.length)], name = `e${i}`;
    const spelled = { ...k, fingerprint: [k.fingerprint, k.fingerprint, typed(k.fingerprint), k.fingerprint.slice(0, 20)][r(4)] };
    switch (r(16)) {
      case 0: return blocked(entry(name, spelled));
      case 1: return entry(name, spelled, { metadata: { blocked: true } });
      case 2: return entry(name, spelled, { trust_level: 'trusted', ...stamp(k.fingerprint) });
      case 3: return entry(name, spelled, { trust_level: 'trusted', metadata: stamp() });
      case 4: return entry(name, spelled, { trust_level: 'trusted', trusted: true });
      case 5: return entry(name, spelled, { trust_level: 'trusted', ...stamp(K[r(K.length)].fingerprint) });
      case 6: return entry(name, spelled, { metadata: { share_settings: { know_choice: 'shown', know_origin: 'hand' } } });
      case 7: return entry(name, { fingerprint: '', public_key: '' });
      case 8: return entry(name, {}, { trust_level: 'trusted' });
      case 9: return entry(name, { ...k, fingerprint: K[r(K.length)].fingerprint });
      case 10: return entry(name, { ...k, pq_kem_public_key: 'AAAA' });
      case 11: return null;
      default: return entry(name, spelled, { version: r(4), tags: ['t'] });
    }
  });
}
/** Who is on the device already: nobody, some people, or some of them blocked. */
async function here(seed: number) {
  if (seed % 3 === 0) return;
  for (const k of K.slice(0, 5)) await store.addContact(O, entry(`here ${k.fingerprint.slice(0, 4)}`, k) as never);
  if (seed % 3 === 2) for (const c of (await store.getAllContacts(O)).sort((a, b) => (a.name < b.name ? -1 : 1)).slice(0, 2)) await store.updateContact(c.id, (x) => blockPatch(x, true));
}
const SEEDS = [1, 2, 3, 4, 5, 6];
for (const seed of SEEDS) test(`G1 the same backup with and without groups: the same book, the same index places, the same report (seed ${seed})`, async () => quiet(async () => {
  const list = backup(seed, 40), seen: unknown[] = [];
  // With 7 the groups cut through the doubles; with 100 everybody is in one.
  for (const g of [undefined, group(7), group()]) {
    await fresh(); await here(seed);
    const report = await restoreVaultContacts(list, single, g);
    const book = await bookOf(list);
    await relock();
    assert.equal(await store.getContactBookIntegrity(O), 'ok', 'the signed list fits the book after a new unlock');
    seen.push({ report, book });
  }
  const first = seen[0] as { report: { restored: number; skipped: unknown[] }; book: unknown[] };
  assert.ok(first.book.length > 8 && first.report.skipped.length > 0, 'CONTROL: the backup had people to add and entries to refuse');
  for (const [i, size] of [[1, 7], [2, store.KEYED_GROUP]]) assert.deepEqual(seen[i], first, `groups of ${size}`);
}));

test('G2 who is taken: people the device does not know, with a key or without; a stamp, a Block and lost trust come with them in the same commit', async () => {
  const [a, b, c, d] = K;
  const list = [entry('plain', a), blocked(entry('blocked', b)), entry('stamped', c, { trust_level: 'trusted', ...stamp(c.fingerprint) }), entry('unproved', d, { trust_level: 'trusted' }), entry('no key', {})];
  assert.deepEqual(await store.addPlainFromProvenRestore(O, list), [{ backAsKnown: false }, { backAsKnown: false }, { backAsKnown: false }, { backAsKnown: true }, { backAsKnown: false }]);
  const by = new Map((await store.getAllContacts(O)).map((x) => [x.name, x]));
  assert.equal(by.size, 5);
  assert.equal(by.get('blocked')!.blocked, true);
  assert.equal(by.get('stamped')!.trust_level, 'trusted'); assert.ok((by.get('stamped') as { owner_verify?: unknown }).owner_verify);
  assert.notEqual(by.get('unproved')!.trust_level, 'trusted');
});

test('G3 who is left, with nothing written about them: somebody here, somebody twice, a wanted place, wrong keys, no entry at all', async () => {
  const [a, b, c, d, e] = K;
  await store.addContact(O, entry('Ann', a) as never);
  const list = [entry('Ann old', a), entry('Bob', b), entry('Bob typed', { ...b, fingerprint: typed(b.fingerprint) }), entry('wrong', { ...c, fingerprint: d.fingerprint }), null, entry('Dee', d), entry('Eve', { ...e, pq_kem_public_key: 'AAAA' })];
  assert.deepEqual(await taken(list), [false, true, false, false, false, true, false], 'a refused entry (wrong) takes nobody\'s place: Dee, whose spelling it carried, is taken');
  assert.deepEqual(await names(), ['Ann', 'Bob', 'Dee']);
});

test('G4 an earlier entry that was itself left still makes the later one of the same person wait', async () => {
  const [a] = K;
  await store.addContact(O, entry('Ann', a) as never);
  const [first] = await store.getAllContacts(O);
  // Ann is here. The first entry is left because of that, and so is the second: it must find what the first one did.
  assert.deepEqual(await taken([entry('one', a), blocked(entry('two', { ...a, fingerprint: typed(a.fingerprint) }))]), [false, false]);
  await quiet(() => restoreVaultContacts([entry('one', a), blocked(entry('two', { ...a, fingerprint: typed(a.fingerprint) }))], single, group()));
  assert.equal((await store.getContact(first.id, O))?.blocked, true); assert.deepEqual(await names(), ['Ann']);
});

test('G5 somebody twice in the backup, once blocked: blocked afterwards, in either order', async () => {
  const [a] = K, twin = { ...a, fingerprint: typed(a.fingerprint) };
  for (const list of [[entry('open', a), blocked(entry('twin', twin))], [blocked(entry('twin', twin)), entry('open', a)]]) {
    await fresh();
    const r = await restoreVaultContacts(list, single, group());
    assert.deepEqual([r.restored, r.skipped], [2, []]);
    const all = await store.getAllContacts(O); assert.equal(all.length, 1); assert.equal(all[0].blocked, true);
  }
});

test('G6 one entry that cannot be sealed: it alone is named, the others of its group are in', async () => quiet(async () => {
  const [a, b, c] = K;
  const list = [entry('a', a), entry('bad', b, { metadata: { n: BigInt(1) } }), entry('c', c)];
  assert.deepEqual(await taken(list), [false, false, false], 'the group was not written');
  assert.deepEqual(await names(), []);
  const r = await restoreVaultContacts(list, single, group());
  assert.deepEqual([r.restored, r.skipped.map((s) => s.label)], [2, ['bad']]); assert.deepEqual(await names(), ['a', 'c']);
}));

test('G7 the commit of a group fails on a taken unique place: nobody is taken for "added by somebody else", everybody comes in one by one', async () => quiet(async () => {
  const put = IDBObjectStore.prototype.put; let failed = 0;
  IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...a: Parameters<typeof put>) { if (this.name === 'contacts' && failed === 0) { failed += 1; throw new DOMException('taken', 'ConstraintError'); } return put.apply(this, a); } as typeof put;
  let r: Awaited<ReturnType<typeof restoreVaultContacts>>;
  try { r = await restoreVaultContacts([entry('a', K[0]), entry('b', K[1])], single, group()); } finally { IDBObjectStore.prototype.put = put; }
  assert.equal(failed, 1, 'CONTROL: a commit failed');
  assert.deepEqual([r.restored, r.skipped], [2, []]); assert.deepEqual(await names(), ['a', 'b']);
}));

test('G8 the app locks between two groups, or in the middle of one: what was written stays whole, the rest is refused, nothing half', async () => quiet(async () => {
  const list = K.slice(0, 6).map((k, i) => entry(`p${i}`, k));
  const g = group(3); let n = 0;
  const r = await restoreVaultContacts(list, single, { size: 3, add: async (x) => { if (n++ === 1) store.lockSession(); return g.add(x); } });
  assert.deepEqual([r.restored, r.skipped.map((s) => s.label)], [3, ['p3', 'p4', 'p5']]);
  await relock(); assert.deepEqual(await names(), ['p0', 'p1', 'p2']); assert.equal(await store.getContactBookIntegrity(O), 'ok');
  await fresh();
  let answers: unknown;
  await atFirstSeal(() => store.lockSession(), async () => { answers = await store.addPlainFromProvenRestore(O, list); });
  assert.deepEqual(answers, list.map(() => null));
  await relock(); assert.deepEqual(await names(), []);
}));

test('G9 another tab adds one of them while the group is being sealed: the group looks again, takes the others, and nobody is there twice', async () => {
  const [a, b] = K; let answers: unknown[] = [];
  await atFirstSeal(async () => { await store.addContact(O, entry('Ann, other tab', a) as never); }, async () => { answers = await store.addPlainFromProvenRestore(O, [entry('Ann', a), entry('Bob', b)]); });
  assert.deepEqual(answers, [null, { backAsKnown: false }]);
  assert.deepEqual(await names(), ['Ann, other tab', 'Bob']);
  await relock(); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});

test('G10 the owner\'s list of proven identities changes while the group is being sealed: the group is decided again from the new one', async () => {
  const key = `proven_identities:${O}`, get = IDBObjectStore.prototype.get; let reads = 0;
  // Only the reads that decide are counted, not the compares inside a commit.
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, ...a: Parameters<typeof get>) { if (a[0] === key && this.transaction.mode === 'readonly') reads += 1; return get.apply(this, a); } as typeof get;
  try {
    assert.deepEqual(await taken([entry('Ann', K[0])]), [true]);
    assert.equal(reads, 1, 'CONTROL: undisturbed, the list is read once');
    reads = 0;
    await atFirstSeal(() => rawPut('settings', { key, value: { iv: 'x', ciphertext: 'x' } }), async () => { assert.deepEqual(await taken([entry('Bob', K[1])]), [true]); });
  } finally { IDBObjectStore.prototype.get = get; }
  assert.equal(reads, 2);
});

test('G11 a row nobody can use, or one that does not open, and a taken index place: the whole group, or that person, keeps the road of today', async () => quiet(async () => {
  const [a, b, c] = K;
  await store.addContact(O, entry('Ann', a) as never);
  const [ann] = await raws(), place = ann.fingerprint;
  await rawPut('contacts', { id: 'planted', owner_fingerprint: O, name: 'planted', email: '', ...b, blocked: true, metadata: {} });
  assert.deepEqual(await taken([entry('Bob', b), entry('Cleo', c)]), [false, false], 'a planted row that says "blocked" is the single add\'s to judge');
  await fresh(); await store.addContact(O, entry('Ann', a) as never);
  const [row] = await raws(); await rawPut('contacts', { ...row, ciphertext: 'AAAA' }); await relock();
  assert.deepEqual(await taken([entry('Cleo', c)]), [false], 'a row that does not open could be anybody');
  assert.equal(typeof place, 'string');
  // Cleo's place in the index, held by Ann's row.
  await fresh(); assert.deepEqual(await taken([entry('Cleo', c)]), [true]);
  const cleo = (await raws())[0]; await store.removeContact(cleo.id); await store.addContact(O, entry('Ann', a) as never);
  await rawPut('contacts', { ...(await raws())[0], fingerprint: cleo.fingerprint });
  // Her second entry, under another spelling, would find a free place. It waits all the same: the first one comes first, also when it was left.
  assert.deepEqual(await taken([entry('Cleo', c), entry('Cleo typed', { ...c, fingerprint: typed(c.fingerprint) }), entry('Bob', b)]), [false, false, true]);
}));

test('G12 the whole book is read a fixed number of times per group, not once per person', async () => {
  const reads = async (n: number) => {
    await fresh(); await store.addContact(O, entry('here', K[15]) as never);
    const real = IDBIndex.prototype.getAll; let count = 0;
    IDBIndex.prototype.getAll = function (this: IDBIndex, ...a: Parameters<typeof real>) { if (this.name === 'owner') count += 1; return real.apply(this, a); } as typeof real;
    try { assert.ok((await taken(K.slice(0, n).map((k, i) => entry(`p${i}`, k)))).every(Boolean)); } finally { IDBIndex.prototype.getAll = real; }
    return count;
  };
  const few = await reads(2);
  assert.ok(few > 0, 'CONTROL: the reads are counted'); assert.equal(await reads(14), few);
});

test('G13 somebody whose entry here has unreadable keys and is blocked: the person keeps the road of today, and comes back blocked', async () => {
  const [a, b] = K;
  store.lockSession();
  await rawPut('contacts', { id: '0-old', owner_fingerprint: O, name: 'old Ann', email: '', ...a, pq_kem_public_key: 'AAAA', trust_level: 'known', blocked: true, metadata: {}, added_at: '2026-01-01T00:00:00Z' });
  await relock();
  assert.deepEqual((await store.getAllContacts(O)).map((c) => [c.name, c.blocked]), [['old Ann', true]], 'CONTROL: the old book opened');
  // Under another spelling than the old entry's, so that no index place gives her away: only the Block does.
  const list = [entry('Ann', { ...a, fingerprint: typed(a.fingerprint) }), entry('Bob', b)];
  assert.deepEqual(await taken(list), [false, true]);
  await restoreVaultContacts(list, single, group());
  assert.equal((await store.getContactByFingerprint(O, a.fingerprint))?.blocked, true);
});
