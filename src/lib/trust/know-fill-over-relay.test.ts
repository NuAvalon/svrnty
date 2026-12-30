// src/lib/trust/know-fill-over-relay.test.ts
// createKnowFill over the REAL client-store (against fake-indexeddb: a test double, real-browser behaviour is not covered here) on one
// phone of the relay rig, with letters really sent. Phone A is the owner whose book, viewer rows, received tables and identity hold are
// the app's own records; B and C keep theirs in memory, as in know-wiring-over-relay.test.ts. Each has a real carrier.
// What is shown: with nothing in the way both viewers get A's table; while B's identity waits in A's hold no letter leaves A for B, B's
// place is empty in the table C gets, and a table FROM B writes nothing on A; after the compare both go through; after a latch on B
// (as Block and Remove set it first) no letter leaves for B and C gets a table without B.
// And: when B and C show each other to A, A's app has their line again after a lock and an unlock (FR5).
// NOT here: a carrier built from the fill's key list
// (the rig's carriers hold the rig's keys), Block and Remove through the app's own actions, a second real-store phone.
// Run: npx tsx --test src/lib/trust/know-fill-over-relay.test.ts            (again with CARRIER_STORE=sealed)
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes, randomInt } from 'node:crypto';
import { bytesToHex } from '@noble/hashes/utils.js';
import { generateKey, readPrivateKey } from 'openpgp';
import { HOUR_MS, STORE, isBulk, makeWorld, type MakeProtocol, type RigPhone } from '@/lib/carrier/carrier-relay-test-kit';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { extractRawSign } from '@/lib/identity/raw-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { encodeFirst, readFirst } from '@/lib/identity/identity-chain';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, getContactByFingerprint, addContact, updateContact,
  issueGatePass, setOutboundGatePass, setPairKey, recordFirstIdentity, createIdentityHoldPorts, createKnowOwedPorts, createKnowTablePorts, createKnowViewerPorts, blockLatchPortsFor,
} from '@/lib/identity/client-store';
import { planHoldWrite, readHold, readHoldIndex, type HoldRecord } from '@/lib/identity/identity-hold-store';
import { H2, start } from '@/lib/identity/identity-hold-test-kit';
import { applyVisibility } from '@/lib/contacts/contact-visibility';
import { KNOW_LETTER_FIELD_BYTES } from './know-letter';
import { KNOW_SLOT_BYTES, myKnowSlot } from './know-slot';
import { decodeKnowTable } from './know-tables';
import { createSealedKnowTableStore, type KnowTableStore } from './know-table-store';
import { createKnowTies } from './know-ties';
import { createSealedKnowViewerStore, knowViewerSendRows, type KnowViewerLeaveDeps } from './know-viewer-store';
import type { KnowViewerRow } from './know-viewer-plan';
import { KNOW_FEATURE, KNOW_FULL_FEATURE, createKnowAskBudget, createKnowWiring, type KnowBookEntry, type KnowSender, type KnowReceiver } from './know-wiring';
import { createKnowFill, type KnowFill } from './know-fill';

interface Side {
  /** Phone A: the app's own records. */
  fill: KnowFill | null;
  /** Phones B and C: rows in memory. */
  mem: { book: Map<string, KnowBookEntry>; tables: KnowTableStore; sender: KnowSender; receiver: KnowReceiver } | null;
}
type Phone = RigPhone<Side>;

/** One person's keys as the identity chain wants them, and the card a contact row is made from. */
async function chainKeys() {
  // @ts-expect-error OpenPGP accepts this curve at runtime
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored' });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint, signPub, encPub } = await mintCanonicalFingerprint({ decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey });
  return {
    bytes: Buffer.concat([signPub, encPub, kem.publicKey, signing.publicKey]),
    secret: { sign: extractRawSign(key).seed, sig: signing.secretKey },
    pubs: Buffer.concat([signPub, signing.publicKey]),
    card: { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey), pq_sig_public_key: uint8ToBase64(signing.publicKey), name: 'Bea', email: '', trust_level: 'unverified' as const },
  };
}

let alice: HybridRecipient; let carol: HybridRecipient;
let bea: Awaited<ReturnType<typeof chainKeys>>;
let first: { first: Uint8Array; firstKeys: Uint8Array }; let beaDid = '';
let A = ''; let B = ''; let C = '';
before(async () => {
  const [a, c, daily, root, authority] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), chainKeys(), chainKeys(), chainKeys()]);
  alice = a; carol = c; bea = daily;
  const made = encodeFirst({ rootKeys: root.bytes, rootSecret: root.secret, everydayKeys: daily.bytes, everydaySecret: daily.secret, authorityPubs: authority.pubs });
  assert.ok(made.ok);
  first = made.value;
  const parsed = readFirst(first.first);
  assert.ok(parsed.ok);
  beaDid = Buffer.from(parsed.value.did).toString('hex');
  A = alice.fingerprint; B = bea.card.fingerprint; C = carol.fingerprint;
});
beforeEach(async () => {
  lockSession(); (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass'); await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase); await setActiveFingerprint(alice.fingerprint);
});

const NOT_LATCHED = async () => false;
/** "Nothing owed" as the starting point: a missing mark means owed, so the first look would run everybody before the test begins. */
const settled = async (owner: string) => { const p = createKnowOwedPorts(owner); const raw = await p.renew(await p.peek()); assert.ok(raw && await p.clear(raw), 'CONTROL (setup): nothing is owed'); };
const entry = (peer: string): KnowBookEntry => ({ peer, linked: true, blocked: false, latched: false, visibility: 'visible' });
let passes = 0;

async function writeHold(...records: HoldRecord[]): Promise<void> {
  const ports = createIdentityHoldPorts(A);
  const index = await readHoldIndex(ports.deps);
  const reads = [];
  for (const r of records) reads.push({ read: await readHold(ports.deps, r.did, index), record: r });
  assert.equal(await ports.commit(await planHoldWrite(ports.deps, index, reads)), true);
}
const waits = (): HoldRecord => ({ did: beaDid, input: start(), owesAsk: true, leftOut: [H2], leftOutMore: false });
const compared = (): HoldRecord => ({ did: beaDid, input: start({ mark: true }), owesAsk: false, leftOut: [H2], leftOutMore: false });

/** Sealed rows in memory for one phone (the fixture of know-wiring-over-relay.test.ts, shortened). */
function memoryRows(owner: string) {
  const rows = new Map<string, string>();
  const secret = crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const encode = (s: string) => new TextEncoder().encode(s);
  const sealer = {
    async seal(aad: string, value: unknown) {
      const iv = randomBytes(12);
      const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encode(aad) }, await secret, encode(JSON.stringify(value)));
      return Buffer.concat([iv, new Uint8Array(cipher)]).toString('base64');
    },
    async open(aad: string, blob: string) {
      const bytes = Buffer.from(blob, 'base64');
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: encode(aad) }, await secret, bytes.subarray(12));
      return JSON.parse(new TextDecoder().decode(plain));
    },
  };
  const kv = {
    async get(key: string) { return rows.get(key); },
    async swap(key: string, expected: string | undefined, next: string | undefined) {
      if (rows.get(key) !== expected) return false;
      if (next === undefined) rows.delete(key); else rows.set(key, next);
      return true;
    },
    async keys(prefix = '') { return [...rows.keys()].filter((k) => k.startsWith(prefix)); },
  };
  const rowIdOf = async (contact: string) => createHmac('sha256', `fixture:${owner}`).update(contact).digest('hex');
  return { rows, sealer, kv, rowIdOf };
}

function world() {
  const make: MakeProtocol<Side> = (p, ports) => {
    if (p.me === A) {
      // The app's own records. Each look of the rig stands for a look of the carrier's runtime.
      p.fill = createKnowFill(A, p.carrier, { now: ports.now, pause: async () => {} });
      return { receive: async () => 'unused', peerRestored: async () => 'unused', phoneAcked: async () => undefined, schedule: () => p.fill!.filler.look() };
    }
    const received = memoryRows(p.me), own = memoryRows(p.me);
    const tables = createSealedKnowTableStore({ owner: p.me, kv: received.kv, sealer: received.sealer, rowIdOf: received.rowIdOf, unlocked: () => true });
    const viewers = createSealedKnowViewerStore({ owner: p.me, rowIdOf: own.rowIdOf, kv: own.kv, sealer: own.sealer });
    const leave: KnowViewerLeaveDeps = {
      owner: p.me, rowIdOf: own.rowIdOf, keys: (prefix) => own.kv.keys(prefix), sealer: own.sealer, unlocked: () => true,
      get: async (key) => (own.rows.has(key) ? { value: own.rows.get(key) } : undefined),
    };
    async function sendRows(viewer: string, decide: (row: KnowViewerRow | null) => Promise<KnowViewerRow | null>): Promise<KnowViewerRow | null> {
      for (let i = 0; i < 8; i++) {
        const s = await knowViewerSendRows(leave, viewer, decide);
        if (!s.pins.every((pin) => (pin.row === null ? !own.rows.has(pin.key) : own.rows.get(pin.key) === pin.row.value))) continue;
        for (const x of s.writes) { if (x.blob === undefined) own.rows.delete(x.key); else own.rows.set(x.key, x.blob); }
        if (!s.wiped) return s.row;
      }
      throw new Error('a send kept losing');
    }
    const book = new Map<string, KnowBookEntry>();
    let refs = 0;
    const { receiver, sender } = createKnowWiring({
      me: p.me, carrier: p.carrier, tables, ties: createKnowTies(),
      latched: async (peer) => book.get(peer)?.latched ?? true,
      onTrustField: async () => {},
      budget: createKnowAskBudget(), now: ports.now, newRef: () => `ask-${++refs}`,
      book: async () => [...book.values()],
      keySets: async (peer) => w.keys.get(`${p.me}>${peer}`) ?? null,
      sendRows,
      readRow: async (viewer) => { const r = await viewers.read(viewer); return r.state === 'read' ? r.row : null; },
      clear: (viewer, batchId) => viewers.clear(viewer, batchId),
      trustField: async () => ({ field: new Uint8Array(KNOW_LETTER_FIELD_BYTES), isBreak: false }),
      random: { bytes: (n) => new Uint8Array(randomBytes(n)), index: (k) => randomInt(k) },
      forgetRow: (viewer) => viewers.forget(viewer),
    });
    p.mem = { book, tables, sender, receiver };
    return { receive: async () => 'unused', peerRestored: async () => 'unused', phoneAcked: async () => undefined };
  };
  const w = makeWorld<Side>({ feature: 'rig-idle', features: [KNOW_FEATURE, KNOW_FULL_FEATURE], make });
  const [a, b, c] = [A, B, C].map((me) => w.phone(me, { fill: null, mem: null }));
  a.auto = true;
  return { w, a, b, c };
}
type World = ReturnType<typeof world>['w'];

/** Whether the table `viewer` holds from `from` shows `from`'s slot for `contact` at any place. null = no table at all. */
async function holds(viewer: Phone, from: string, contact: string, w: World): Promise<boolean | null> {
  const table = await viewer.mem!.tables.tableOf(from);
  if (!table) return null;
  const slot = myKnowSlot({ K: w.keys.get(`${from}>${contact}`)!.current!.key, myFp: from, peerFp: contact, viewerFp: viewer.me });
  const { places } = decodeKnowTable(table);
  for (let o = 0; o < places.length; o += KNOW_SLOT_BYTES) if (Buffer.compare(places.subarray(o, o + KNOW_SLOT_BYTES), slot) === 0) return true;
  return false;
}
const lettersTo = (w: World, to: string, from0: number) => w.relay.log.slice(from0).filter((p) => p.from === A && p.to === to).length;
const tablesTo = (w: World, to: string, from0: number) => w.relay.log.slice(from0).filter((p) => p.from === A && p.to === to && isBulk(p.sealed)).length;

/**
 * A's book in the app's store: Bea (with her identity on the row) and Carol, both linked and shown, each with the pair key the rig drew.
 * The three phones are linked in pairs and the carriers' first contact is done. Nothing of Know is sent yet.
 */
async function linked() {
  await settled(A);
  const x = world();
  const { w, a, b, c } = x;
  await addContact(A, bea.card as never);
  assert.equal(await recordFirstIdentity(A, first.first, first.firstKeys), 'recorded');
  await addContact(A, { name: 'Carol', email: '', fingerprint: C, public_key: carol.publicKeyArmored, pq_kem_public_key: carol.pqKemPublicKey, pq_sig_public_key: carol.pqSigPublicKey, trust_level: 'unverified' } as never);
  const pairs: Array<[Phone, Phone]> = [[a, b], [a, c], [b, c]];
  for (const [p, q] of pairs) {
    const key = w.link(p, q);
    await w.meet(p, q);
    if (p.me === A) {
      await issueGatePass(A, q.me);
      const n = (++passes).toString(16).padStart(2, '0');
      await setOutboundGatePass(A, { peer: q.me, passId: n.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${n.repeat(32)}`, seq: 1 }, NOT_LATCHED);
      assert.equal(await setPairKey(A, q.me, bytesToHex(key)), 'stored');
      const row = (await getContactByFingerprint(A, q.me))!;
      await updateContact(row.id, { metadata: applyVisibility(row.metadata, true) } as never);
      assert.equal(await a.fill!.receiver.openKnowRow(q.me), 'open');
      q.mem!.book.set(A, entry(A));
      assert.equal(await q.mem!.receiver.openKnowRow(A), 'open');
    } else {
      p.mem!.book.set(q.me, entry(q.me)); q.mem!.book.set(p.me, entry(p.me));
      assert.equal(await p.mem!.receiver.openKnowRow(q.me), 'open');
      assert.equal(await q.mem!.receiver.openKnowRow(p.me), 'open');
    }
  }
  const m = await w.phase('first contact', async () => (await Promise.all(pairs.map(([p, q]) => w.epochsSet(p, q)))).every(Boolean));
  assert.ok(m.reached && m.clean, m.left);
  // CONTROL: the key the fill reads from the app's store is the key the rig's carriers and the other phones' slots use.
  for (const peer of [B, C]) assert.equal(bytesToHex((await a.fill!.keySets(peer))!.current!.key), bytesToHex(w.keys.get(`${A}>${peer}`)!.current!.key));
  return x;
}
const shown = (a: Phone) => async () => { await a.fill!.filler.nudge({ kind: 'shown' }); };

test(`FR1 nothing in the way: after a nudge both viewers hold A's table, each with the other's place lit [${STORE}]`, { timeout: 300_000 }, async () => {
  const { w, a, b, c } = await linked();
  const m = await w.phase('both tables arrive', async () => (await holds(b, A, C, w)) === true && (await holds(c, A, B, w)) === true, 2 * HOUR_MS, shown(a));
  assert.ok(m.reached && m.clean, m.left);
  assert.deepEqual(a.fill!.filler.marked(), [], 'nobody is left waiting');
});

test(`FR2 the hold, sending: while Bea's identity waits no letter leaves A for her and her place is empty in Carol's table; after the compare the next nudge sends [${STORE}]`, { timeout: 300_000 }, async () => {
  const { w, a, b, c } = await linked();
  await writeHold(waits());
  const log0 = w.relay.log.length;
  const m = await w.phase('Carol gets a table', async () => (await holds(c, A, B, w)) !== null, 2 * HOUR_MS, shown(a));
  assert.ok(m.reached && m.clean, m.left);
  assert.equal(await holds(c, A, B, w), false, 'Bea is not shown to Carol while her key is unsettled');
  assert.equal(lettersTo(w, B, log0), 0, 'nothing of any size left A for Bea');
  assert.equal(await holds(b, A, C, w), null, 'Bea holds no table from A');
  await writeHold(compared());
  const back = await w.phase('after the compare', async () => (await holds(b, A, C, w)) === true && (await holds(c, A, B, w)) === true, 2 * HOUR_MS, shown(a));
  assert.ok(back.reached && back.clean, back.left);
});

test(`FR3 the hold, receiving: a table from Bea writes nothing on A while her identity waits, and is taken after the compare without a new send [${STORE}]`, { timeout: 300_000 }, async () => {
  const { w, b } = await linked();
  await writeHold(waits());
  // Bea shows Carol to A: her table reaches A's carrier, and the guarded handler refuses it.
  const log0 = w.relay.log.length;
  const sent = await w.phase('Bea sends', () => w.relay.log.slice(log0).some((p) => p.from === B && p.to === A && isBulk(p.sealed)), 2 * HOUR_MS, async () => { await b.mem!.sender.run(A); });
  assert.ok(sent.reached, sent.left);
  for (let i = 0; i < 5; i++) await w.round();
  assert.equal(await createKnowTablePorts(A).tableOf(B), null, 'nothing of hers was stored');
  const tables0 = w.relay.log.filter((p) => p.from === B && p.to === A && isBulk(p.sealed)).length;
  await writeHold(compared());
  const taken = await w.phase('handed over again', async () => (await createKnowTablePorts(A).tableOf(B)) !== null, 2 * HOUR_MS);
  assert.ok(taken.reached, taken.left);
  assert.equal(w.relay.log.filter((p) => p.from === B && p.to === A && isBulk(p.sealed)).length, tables0, 'the carrier handed the same letter over again; Bea sent no second table');
});

test(`FR4 a latch: after Bea is latched no letter leaves A for her, and Carol gets a table without her at once [${STORE}]`, { timeout: 300_000 }, async () => {
  const { w, a, b, c } = await linked();
  const lit = await w.phase('both tables arrive', async () => (await holds(b, A, C, w)) === true && (await holds(c, A, B, w)) === true, 2 * HOUR_MS, shown(a));
  assert.ok(lit.reached && lit.clean, lit.left);
  // Block and Remove set the latch FIRST, then tell the filler the person is gone.
  const { pairIdFor, latch } = blockLatchPortsFor(A);
  await latch.setLatched(await pairIdFor(B), 'local');
  const log0 = w.relay.log.length;
  const gone = await w.phase('Carol loses the tie', async () => (await holds(c, A, B, w)) === false, 2 * HOUR_MS, async () => { await a.fill!.filler.nudge({ kind: 'gone', contact: B }); });
  assert.ok(gone.reached && gone.clean, gone.left);
  assert.equal(lettersTo(w, B, log0), 0, 'nothing left A for the latched person');
  assert.ok(tablesTo(w, C, log0) + lettersTo(w, C, log0) >= 1, 'Carol was told');
});

test(`FR5 a restart: Bea and Carol show each other to A by real letters; after a lock and an unlock A's app has their line again, before it sends anything [${STORE}]`, { timeout: 300_000 }, async () => {
  const { w, b, c } = await linked();
  const stored = async (from: string) => (await createKnowTablePorts(A).tableOf(from)) !== null;
  const m = await w.phase('both tables reach A', async () => (await stored(B)) && (await stored(C)), 2 * HOUR_MS, async () => { await b.mem!.sender.run(A); await c.mem!.sender.run(A); });
  assert.ok(m.reached && m.clean, m.left);
  lockSession(); await initSessionKey('session-pass');
  // The next session's fill, over the same records. Its carrier only counts.
  const seen: string[] = [];
  const next: KnowFill = createKnowFill(A, { async send() { seen.push(next.pairs.read().state); return { seq: BigInt(seen.length) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} }, { pause: async () => {} });
  assert.equal(next.pairs.read().state, 'unreadable', 'CONTROL: nothing is known before the stored tables are read');
  await next.filler.repair();
  assert.deepEqual(next.pairs.read(), { state: 'ok', value: [[B, C].sort()] });
  assert.ok(seen.length > 0, 'CONTROL: the repair sent something');
  assert.ok(seen.every((x) => x === 'ok'), 'the lines came before the first letter');
});

test(`W10 the walk through the fill's own ports: a viewer whose letter is waiting is run first at the unlock, before any other viewer [${STORE}]`, { timeout: 300_000 }, async () => {
  await linked();
  lockSession(); await initSessionKey('session-pass');
  // The viewer that the book reads LAST is the one whose letter waits: in book order she would run last, with the walk she runs first.
  const reader: KnowFill = createKnowFill(A, { async send() { return { seq: BigInt(1) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} });
  const order = (await reader.book()).map((e) => e.peer).filter((p) => p === B || p === C);
  assert.equal(order.length, 2, 'CONTROL: both are in the book');
  const [early, late] = order;
  // A first session's fill whose sends to the late one fail: her letter stays waiting on A's records; the early one's goes.
  const first: KnowFill = createKnowFill(A, { async send(out) { if (out.peer === late) throw new Error('stopped'); return { seq: BigInt(1) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} }, { pause: async () => {} });
  await first.filler.nudge({ kind: 'shown' }).catch(() => {});
  const waitingOf = async (p: string) => { const r = await createKnowViewerPorts(A).read(p); return r.state === 'read' ? r.row.pending.length : -1; };
  assert.ok((await waitingOf(late)) > 0, 'CONTROL: a letter for the late one is waiting');
  // The late one is hidden while no fill runs: the early one's table changes, so her run at the next unlock has a letter to send.
  const row = (await getContactByFingerprint(A, late))!;
  await updateContact(row.id, { metadata: applyVisibility(row.metadata, false) } as never);
  lockSession(); await initSessionKey('session-pass');
  const peers: string[] = [];
  const next: KnowFill = createKnowFill(A, { async send(out) { peers.push(out.peer); return { seq: BigInt(peers.length) }; }, onDeliver() {}, onRowReset() {}, onPhoneAcked() {} }, { pause: async () => {} });
  await next.filler.repair();
  assert.equal(peers[0], late, 'the viewer with a letter waiting went first');
  assert.equal(await waitingOf(late), 0, 'and her letter is no longer waiting');
  assert.ok(peers.includes(early), 'CONTROL: the early one had a letter to send at the unlock');
});
