// src/lib/identity/know-owed-mark.test.ts
// The stored mark "everybody is owed a Know run" (trust/know-owed.ts) over the real client-store: which acts write it, which don't, and the list of inputs held
// against what the readers really read. fake-indexeddb is a test double: real-browser behaviour is not covered here. The walk that reads the mark is not here.
// Run: npx tsx --test src/lib/identity/know-owed-mark.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readPrivateKey } from 'openpgp';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { extractRawSign } from '@/lib/identity/raw-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { encodeFirst, readFirst } from '@/lib/identity/identity-chain';
import { planHoldWrite, readHold, readHoldIndex } from '@/lib/identity/identity-hold-store';
import { H2, start } from '@/lib/identity/identity-hold-test-kit';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { carrierRowId } from '@/lib/carrier/update-carrier';
import { pairKeyId } from '@/lib/carrier/update-seal';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { createKnowFill, type KnowFillCarrier } from '@/lib/trust/know-fill';
import { KNOW_INPUT_FAMILIES, KNOW_LAP_FAMILY, KNOW_OWED_FAMILY, knowInputOwner, lapBody, owedBody, parseLap, parseOwed } from '@/lib/trust/know-owed';
import * as store from '@/lib/identity/client-store';
import { STORED_THINGS } from './sealed-stores';

const FLAG = 'NEXT_PUBLIC_KNOW_TEST_BUILD';
let alice: HybridRecipient; let bob: HybridRecipient; let carol: HybridRecipient;
const A = () => alice.fingerprint;
const NOT_LATCHED = async () => false;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  process.env[FLAG] = 'true';
  store.setLinkedCarrierStoresHolder({ state: 'not-expected' });
  store.lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await store.initSessionKey('session-pass'); await store.storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await store.setActiveFingerprint(alice.fingerprint);
});
afterEach(() => { delete process.env[FLAG]; store.setLinkedCarrierStoresHolder({ state: 'not-expected' }); });

const card = (p: HybridRecipient, name: string) => ({ name, email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'unverified' });
const contact = async (fp: string) => (await store.getContactByFingerprint(A(), fp))!;
let passes = 0;
async function linkUp(fp: string): Promise<void> {
  await store.issueGatePass(A(), fp);
  const n = (++passes % 250).toString(16).padStart(2, '0');
  await store.setOutboundGatePass(A(), { peer: fp, passId: n.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${n.repeat(32)}`, seq: 1 }, NOT_LATCHED);
}
const visible = async (fp: string, on: boolean) => { const r = await contact(fp); await store.updateContact(r.id, { metadata: applyVisibility(r.metadata, on) } as never); };
async function linkedShown(p: HybridRecipient): Promise<void> {
  await store.addContact(A(), card(p, 'P') as never); await linkUp(p.fingerprint); await visible(p.fingerprint, true);
  assert.equal(await store.setPairKey(A(), p.fingerprint, '11'.repeat(32)), 'stored');
}

function rawDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
}
async function raw(storeName: string, mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest): Promise<unknown> {
  const db = await rawDb();
  try {
    return await new Promise((resolve, reject) => { const t = db.transaction(storeName, mode); const r = run(t.objectStore(storeName)); t.oncomplete = () => resolve(r.result); t.onerror = () => reject(t.error); });
  } finally { db.close(); }
}
const markRow = async (owner = A()) => (await raw('settings', 'readonly', (s) => s.get(KNOW_OWED_FAMILY + owner))) as { value: string } | undefined;

/** Everything done so far is served: the mark says "nothing owed". */
async function settle(): Promise<string> {
  const p = store.createKnowOwedPorts(A());
  const at = (await p.peek()) ?? (await p.renew(null));
  assert.ok(at !== null && (await p.clear(at)), 'setup: the mark is cleared');
  const now = await p.peek();
  assert.equal((await p.open(now))?.owed, false, 'setup: nothing is owed');
  return now!;
}
async function owed(): Promise<boolean> { const p = store.createKnowOwedPorts(A()); return (await p.open(await p.peek()))?.owed !== false; }
/** Runs `act` on a settled mark and says whether it marked. The stored value must be the same one when it didn't. */
async function marks(act: () => Promise<unknown>): Promise<boolean> {
  const was = await settle();
  await act();
  const is = await owed();
  if (!is) assert.equal((await markRow())?.value, was, 'not marked = the row was not written at all');
  return is;
}

async function chainKeys() {
  // @ts-expect-error OpenPGP accepts this curve at runtime
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored' });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint, signPub, encPub } = await mintCanonicalFingerprint({ decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey });
  return {
    bytes: Buffer.concat([signPub, encPub, kem.publicKey, signing.publicKey]), secret: { sign: extractRawSign(key).seed, sig: signing.secretKey }, pubs: Buffer.concat([signPub, signing.publicKey]),
    card: { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey), pq_sig_public_key: uint8ToBase64(signing.publicKey), name: 'Erin', email: '', trust_level: 'unverified' as const },
  };
}
/** A contact, and the first identity they proved (not recorded yet). */
async function erin() {
  const [daily, root, authority] = await Promise.all([chainKeys(), chainKeys(), chainKeys()]);
  const made = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret, everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(made.ok);
  const parsed = readFirst(made.value.first);
  assert.ok(parsed.ok);
  await store.addContact(A(), daily.card as never);
  return { fp: daily.card.fingerprint, did: Buffer.from(parsed.value.did).toString('hex'), record: () => store.recordFirstIdentity(A(), made.value.first, made.value.firstKeys) };
}
async function hold(did: string): Promise<void> {
  const ports = store.createIdentityHoldPorts(A());
  const index = await readHoldIndex(ports.deps);
  const record = { did, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false };
  assert.equal(await ports.commit(await planHoldWrite(ports.deps, index, [{ read: await readHold(ports.deps, did, index), record }])), true);
}

test('KO1 the contact row: hidden, shown, blocked, added and removed mark; a name or a note does not', { timeout: 120_000 }, async () => {
  await linkedShown(bob);
  const id = (await contact(bob.fingerprint)).id;
  assert.equal(await marks(() => visible(bob.fingerprint, false)), true, 'hidden');
  assert.equal(await marks(() => visible(bob.fingerprint, true)), true, 'shown');
  assert.equal(await marks(() => store.updateContact(id, { name: 'Another name' } as never)), false, 'a name');
  assert.equal(await marks(async () => { const r = await contact(bob.fingerprint); await store.updateContact(id, { metadata: { ...(r.metadata as object), note: 'x' } } as never); }), false, 'a note');
  assert.equal(await marks(() => store.updateContact(id, { blocked: true } as never)), true, 'blocked');
  assert.equal(await marks(() => store.unblockPerson(A(), id)), true, 'unblocked');
  assert.equal(await marks(() => store.addContact(A(), card(carol, 'C') as never)), true, 'added');
  assert.equal(await marks(async () => store.removeContact((await contact(carol.fingerprint)).id)), true, 'removed');
  assert.equal(await marks(() => store.updateContactsWithin(A(), ({ rows }) => new Map(rows.map((r) => [r.id, applyVisibility(r.metadata, false)])))), true, 'many rows in one commit');
});

test('KO1b keys that arrive later mark: a row from an old build without its post-quantum keys can be joined with a proven identity once it has them', { timeout: 120_000 }, async () => {
  const { card: full } = await chainKeys();
  const { pq_kem_public_key, pq_sig_public_key } = full;
  // Stored plain by the old build, before this book was ever sealed; the next unlock seals it.
  await raw('contacts', 'readwrite', (s) => s.put({ ...full, id: 'old-row', owner_fingerprint: A(), metadata: {}, pq_kem_public_key: '', pq_sig_public_key: '' }));
  store.lockSession(); await store.initSessionKey('session-pass');
  const stored = async () => (await store.getAllContacts(A())).find((c) => c.fingerprint === full.fingerprint);
  const old = await stored();
  assert.ok(old, 'CONTROL: the row is in the book');
  assert.equal(old.pq_kem_public_key || '', '', 'CONTROL: it has no such keys');
  assert.equal(await marks(() => store.updateContact(old.id, { pq_kem_public_key, pq_sig_public_key } as never)), true);
  assert.equal((await stored())?.pq_kem_public_key, pq_kem_public_key, 'CONTROL: now it has them');
});

test('KO1c the mark and the change land in ONE transaction', { timeout: 120_000 }, async () => {
  await linkedShown(bob);
  await settle();
  type Put = { name: string; transaction: unknown; put: (...a: unknown[]) => unknown };
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: Put } }).IDBObjectStore.prototype;
  const real = proto.put;
  const change = new Set<unknown>(); const mark = new Set<unknown>();
  proto.put = function (this: Put, ...a: unknown[]) {
    if (this.name === 'contacts') change.add(this.transaction);
    if (this.name === 'settings' && String((a[0] as { key: unknown }).key).startsWith(KNOW_OWED_FAMILY)) mark.add(this.transaction);
    return real.apply(this, a);
  };
  try { await visible(bob.fingerprint, false); } finally { proto.put = real; }
  assert.equal(change.size, 1, 'CONTROL: one commit wrote the contact');
  assert.deepEqual([mark.size, [...mark][0] === [...change][0]], [1, true]);
});

test('KO2 A STOP BETWEEN THE LATCH AND THE CONTACT ROW: the latch\'s own commit marks, and the mark is there after a restart; their latch marks too', { timeout: 120_000 }, async () => {
  await linkedShown(bob);
  const ports = store.blockLatchPortsFor(A());
  const pair = await ports.pairIdFor(bob.fingerprint);
  assert.equal(await marks(() => ports.latch.setLatched(pair, 'local')), true, 'my latch, no contact row written');
  store.lockSession(); await store.initSessionKey('session-pass');
  assert.equal(await owed(), true, 'still owed after a restart');
  assert.equal(await marks(() => store.blockLatchPortsFor(A()).latch.setLatched(pair, 'remote')), true, 'their removal of me');
  assert.equal(await marks(() => store.blockLatchPortsFor(A()).latch.clearLatched(pair, 'local')), true, 'cleared');
});

test('KO3 link, keys and hold: a pass issued or held, a pair key, a second set, a hold record and a proven identity mark', { timeout: 120_000 }, async () => {
  const e = await erin();
  assert.equal(await marks(() => store.issueGatePass(A(), e.fp)), true, 'a pass issued');
  assert.equal(await marks(() => store.setOutboundGatePass(A(), { peer: e.fp, passId: 'fa'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'fa'.repeat(32)}`, seq: 1 }, NOT_LATCHED)), true, 'a pass held');
  assert.equal(await marks(() => store.setPairKey(A(), e.fp, '22'.repeat(32))), true, 'a pair key');
  const issued = await store.readIssuedGatePasses(A());
  assert.ok(issued.state === 'ok');
  assert.equal(await marks(() => store._writeSecondSetsForTests(A(), [{ peer: e.fp, passId: issued.value[0].passId, key: 'ab'.repeat(32), state: 'leaving' }])), true, 'a second set');
  assert.equal(await marks(async () => assert.equal(await e.record(), 'recorded')), true, 'a proven identity');
  assert.equal(await marks(() => hold(e.did)), true, 'a hold record');
  assert.equal(await marks(() => store.deletePairKey(A(), e.fp)), true, 'a pair key gone');
});

test('KO4 relink: the standing row marks when it comes and when it goes; the rows a message writes do not', { timeout: 120_000 }, async () => {
  await linkedShown(bob);
  const s = store.createCarrierStorePorts(A()).store;
  const P = bob.fingerprint;
  assert.equal(await marks(() => s.setRelink(P, 'pass1')), true, 'on');
  assert.equal(await marks(() => s.setRelink(P, null)), true, 'off');
  const id = carrierRowId(P, pairKeyId(new Uint8Array(32).fill(0x11)));
  assert.equal(await marks(async () => {
    for (let i = 1; i <= 20; i++) {
      await s.putRow(id, { nextSeq: String(i), recvEpoch: null, out: [], recvHighest: String(i), held: [], ackOwedAt: i % 2 ? i : null, ended: false });
      await s.setLastPhoneAckAt(i);
    }
  }), false, 'twenty messages\' rows');
  assert.equal((await s.getRow(id))?.recvHighest, '20', 'CONTROL: the rows were written');
});

test('KO5 THE PLAIN REMOVAL: a contact of a book that could not be sealed marks too', { timeout: 120_000 }, async () => {
  // An owner this session doesn't verify: their old book stays plain, so Remove takes the plain road.
  const o = '5a'.repeat(32);
  await raw('contacts', 'readwrite', (s) => s.put({ id: 'plain-1', owner_fingerprint: o, name: 'Old', email: '', fingerprint: 'c1'.repeat(32), public_key: 'k', trust_level: 'unverified', metadata: {} }));
  assert.equal(await markRow(o), undefined, 'CONTROL: no mark yet');
  await store.removeContact('plain-1');
  assert.equal(await raw('contacts', 'readonly', (s) => s.get('plain-1')), undefined, 'CONTROL: the contact is gone');
  const p = store.createKnowOwedPorts(o);
  assert.notEqual(await p.peek(), null);
  assert.equal((await p.open(await p.peek()))?.owed, true);
});

test('KO6 Know off: no act writes a mark, and the switch is asked at each commit', { timeout: 120_000 }, async () => {
  delete process.env[FLAG];
  await linkedShown(bob);
  await visible(bob.fingerprint, false);
  await store.createCarrierStorePorts(A()).store.setRelink(bob.fingerprint, 'pass1');
  assert.equal(await markRow(), undefined);
  process.env[FLAG] = 'true';
  await visible(bob.fingerprint, true);
  assert.equal(await owed(), true);
  assert.notEqual(await markRow(), undefined, 'switched on, then a hide in the same session: the mark is there');
});

test('KO7 an act whose commit loses writes no mark', { timeout: 120_000 }, async () => {
  await linkedShown(bob);
  assert.equal(await marks(async () => {
    const id = (await contact(bob.fingerprint)).id;
    await assert.rejects(store.updateContactIfWithin(id, (c) => ({ metadata: applyVisibility(c.metadata, false) }) as never, async () => ({ expects: [{ store: 'settings', key: 'nobody-wrote-this', expected: { key: 'nobody-wrote-this', value: 1 } as never }], ops: [] })));
  }), false);
});

test('KO7b a commit that deletes a contact row without comparing it is refused, with Know on or off, and nothing is written', { timeout: 120_000 }, async () => {
  await linkedShown(bob);
  await store.addContact(A(), card(carol, 'C') as never);
  const id = (await contact(bob.fingerprint)).id;
  const other = (await contact(carol.fingerprint)).id;
  const drop = () => store.updateContactIfWithin(id, (c) => ({ metadata: applyVisibility(c.metadata, false) }) as never, async () => ({ expects: [], ops: [{ store: 'contacts', delete: other }] }));
  await assert.rejects(drop(), /deleted only by a commit that compares it/);
  delete process.env[FLAG];
  await assert.rejects(drop(), /deleted only by a commit that compares it/);
  assert.ok(await contact(carol.fingerprint), 'the row is still there');
});

test('KO8 the ports: missing and garbage are owed without a value; a clear or a place written over an older value loses; one length, and no id to read', { timeout: 120_000 }, async () => {
  const p = store.createKnowOwedPorts(A());
  assert.equal(await p.peek(), null);
  assert.equal(await p.open(null), null, 'missing: no value');
  const first = await p.renew(null);
  assert.equal(first, await p.peek());
  assert.equal(await p.renew(null), null, 'renewed over "missing" when it is there: lost');
  assert.equal((await p.open(first))?.owed, true);
  await store.addContact(A(), card(bob, 'B') as never); // marks meanwhile
  assert.equal(await p.clear(first!), false, 'a change during the walk keeps the mark');
  const second = await p.peek();
  assert.notEqual((await p.open(second))?.mark, (await p.open(first))?.mark, 'and it is another value');
  assert.equal(await p.clear(second!), true);
  const clear = await p.peek();
  assert.equal(clear!.length, second!.length, 'owed and nothing owed have one stored length');
  assert.equal((await p.open(clear))?.owed, false);
  await raw('settings', 'readwrite', (s) => s.put({ key: KNOW_OWED_FAMILY + A(), value: 'garbage' }));
  assert.equal(await p.open(await p.peek()), null, 'garbage: owed, without a value');
  assert.notEqual(await p.renew('garbage'), null, 'a fresh mark goes over it');
  await raw('settings', 'readwrite', (s) => s.put({ key: KNOW_OWED_FAMILY + A(), value: 7 }));
  assert.equal(await p.open(await p.peek()), null, 'no string: the same');
  assert.notEqual(await p.renew(await p.peek()), null);

  const mark = 'ab'.repeat(16);
  assert.deepEqual(await p.readLap(), { raw: null, lap: null });
  const none = await p.writeLap(null, { mark, start: '', last: '' });
  const some = await p.writeLap(none, { mark, start: bob.fingerprint, last: carol.fingerprint });
  assert.equal(none!.length, some!.length, 'the place has one stored length');
  assert.equal(some!.includes(bob.fingerprint) || some!.includes(carol.fingerprint), false, 'and names nobody');
  assert.equal(await p.writeLap(none, { mark, start: '', last: '' }), null, 'written over an older place: lost');
  assert.deepEqual((await p.readLap()).lap, { mark, start: bob.fingerprint, last: carol.fingerprint });
  assert.equal(await p.peek().then((r) => p.clear(r!)), true, 'CONTROL');
  assert.equal(await owed(), false, 'writing the place or clearing makes no mark');

  store.lockSession();
  await assert.rejects(p.peek()); await assert.rejects(p.renew(null)); await assert.rejects(p.readLap());
  await store.initSessionKey('session-pass');
  await assert.rejects(p.clear(clear!), 'a port from before the lock writes nothing after the unlock');
});

/** Read, and no input, each with why. A new entry here is a decision, not a fix. */
const NOT_INPUTS: Array<[RegExp, string]> = [
  [/^index_v2:/, 'which key gives the row ids: it moves names, not answers, at an unlock, before the walk'],
  [/^know_/, 'Know\'s own rows'],
  [/^carrier_row:/, 'relinkOwed ONLY, for "linked": the row\'s next tick, due at once, writes carrier_relink, which marks; until that tick no mark is there. Another field read from here for a list needs its own answer'],
];

/** What the readers behind a viewer's list touch in the database, on a book that has one of everything. */
async function readsOfAPlan(): Promise<{ settings: Set<string>; elsewhere: Set<string>; sent: number }> {
  await linkedShown(bob); await linkedShown(carol);
  const e = await erin();
  await linkUp(e.fp); await visible(e.fp, true); await store.setPairKey(A(), e.fp, 'ee'.repeat(32));
  assert.equal(await e.record(), 'recorded'); await hold(e.did);
  const ports = store.blockLatchPortsFor(A());
  await ports.latch.setLatched(await ports.pairIdFor(carol.fingerprint), 'remote');
  const issued = await store.readIssuedGatePasses(A());
  assert.ok(issued.state === 'ok');
  await store._writeSecondSetsForTests(A(), [{ peer: bob.fingerprint, passId: issued.value.find((x) => x.peer === bob.fingerprint)!.passId, key: 'ab'.repeat(32), state: 'leaving' }]);
  const stores = store.createCarrierStorePorts(A());
  store.setLinkedCarrierStoresHolder({ state: 'expected', owner: A(), stores, heldRowIds: async (peer) => [carrierRowId(peer, pairKeyId(new Uint8Array(32).fill(0x11)))] });
  let sent = 0;
  const carrier: KnowFillCarrier = { async send() { sent += 1; return { seq: BigInt(sent) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} };
  const settings = new Set<string>(); const elsewhere = new Set<string>();
  type Fn = (...a: unknown[]) => unknown;
  type Store = { name: string } & Record<string, Fn>;
  const proto = (globalThis as unknown as { IDBObjectStore: { prototype: Store } }).IDBObjectStore.prototype;
  const READS = ['get', 'getAll', 'getAllKeys', 'getKey', 'openCursor', 'openKeyCursor', 'count', 'index'] as const;
  const real = Object.fromEntries(READS.map((m) => [m, proto[m]])) as Record<(typeof READS)[number], Fn>;
  for (const m of READS) {
    proto[m] = function (this: Store, ...a: unknown[]) {
      const q = a[0];
      if (this.name === 'settings' && m !== 'index') settings.add(q && typeof q === 'object' && 'lower' in q ? String((q as { lower: unknown }).lower) : String(q));
      else elsewhere.add(this.name);
      return real[m].apply(this, a);
    };
  }
  try {
    const fill = createKnowFill(A(), carrier, { pause: async () => {} });
    await fill.book();
    const sets = createCarrierKeys(store.createCarrierKeyPorts(A()));
    for (const p of [bob.fingerprint, carol.fingerprint, e.fp]) await sets(p);
  } finally { Object.assign(proto, real); }
  return { settings, elsewhere, sent };
}

test('KO9 THE LIST OF INPUTS IS TRUE: every row the readers behind a list touch is an input that marks, a contact row, or named here with why not', { timeout: 120_000 }, async () => {
  const { settings, elsewhere } = await readsOfAPlan();
  const unlisted = (families: readonly string[]) => [...settings].filter((k) => !families.some((f) => k.startsWith(f)) && !NOT_INPUTS.some(([re]) => re.test(k))).map((k) => k.split(A()).join('<owner>')).sort();
  assert.deepEqual(unlisted(KNOW_INPUT_FAMILIES), [], 'a row is read that nobody listed: either it marks, or it is named in NOT_INPUTS with why');
  assert.deepEqual([...elsewhere], ['contacts'], 'the only other store is the contact rows');
  assert.ok([...settings].some((k) => k.startsWith('carrier_row:')), 'CONTROL: the carrier\'s rows were really read');
  for (const f of KNOW_INPUT_FAMILIES) {
    assert.ok([...settings].some((k) => k.startsWith(f)), `${f} was really read`);
    assert.notDeepEqual(unlisted(KNOW_INPUT_FAMILIES.filter((x) => x !== f)), [], `CONTROL: without ${f} in the list this test is red`);
  }
});

test('KO10 static: one place writes "owed" for an act, no input row is written around it, and nothing outside the store writes the two rows', () => {
  const src = readFileSync(join(process.cwd(), 'src/lib/identity/client-store.ts'), 'utf8');
  assert.equal((src.match(/\bknowOwedOps\(/g) ?? []).length, 2, 'its definition and sealedCommit');
  const around = src.split('\n').filter((l) => /\btx(Put|PutIfAbsent|Delete)\('(settings|contacts)'/.test(l) && /'contacts'|(gatePasses|gateOutbound|pairKeys|secondSets|provenIdentities)SettingKey|holdIndexKey|_latch|carrier_relink/.test(l));
  assert.deepEqual(around, [], 'an input row written without the mark');
  for (const f of KNOW_INPUT_FAMILIES) assert.equal(knowInputOwner(`${f}${'ab'.repeat(32)}:rest`), 'ab'.repeat(32));
  for (const k of [KNOW_OWED_FAMILY, KNOW_LAP_FAMILY, 'know_clock:', 'carrier_row:', 'identity_holdx:']) assert.equal(knowInputOwner(`${k}o`), null, k);
  assert.deepEqual(STORED_THINGS.filter((t) => /^know-(owed|lap)/.test(t.name)).map((t) => [t.held, t.snapshot]), [[undefined, undefined], [undefined, undefined]], 'the two walks go by the table (sealed-stores.ts), and it keeps them out');
  for (const head of ['async function readHeldSet(', 'export async function exportAll(', 'export async function importAll(', 'async function readLinksForVault(', 'async function snapshotOwnerRows(']) {
    const at = src.indexOf(head);
    assert.ok(at >= 0, head);
    assert.doesNotMatch(src.slice(at, src.indexOf('\n}\n', at)), /KNOW_OWED|KNOW_LAP|know_owed|know_lap/, `${head} never reads them`);
  }
});

test('KO11 the shapes: only what this code writes is read back', () => {
  const mark = '0f'.repeat(16); const x = 'a1'.repeat(32);
  assert.deepEqual(parseOwed(owedBody({ owed: true, mark })), { owed: true, mark });
  assert.deepEqual(parseLap(lapBody({ mark, start: x, last: '' })), { mark, start: x, last: '' });
  for (const bad of [null, 1, 'x', [], {}, { v: 1, s: 2, mark }, { v: 2, s: 1, mark }, { v: 1, s: 1, mark: 'x' }, { v: 1, s: 1, mark, more: 1 }]) assert.equal(parseOwed(bad), null);
  for (const bad of [null, {}, { v: 1, mark, start: x }, { v: 1, mark, start: x, last: 'x' }, { v: 1, mark: '', start: x, last: x }, { v: 1, mark, start: x, last: x, more: 1 }]) assert.equal(parseLap(bad), null);
  assert.throws(() => lapBody({ mark, start: 'bob', last: '' })); assert.throws(() => owedBody({ owed: true, mark: '' }));
});
