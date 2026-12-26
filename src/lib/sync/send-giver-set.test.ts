// src/lib/sync/send-giver-set.test.ts
// The giver's deposit of its set: only after the giver's commit, read from the sealed lists at the moment of sending, sealed afresh every time, refused for a
// person removed or blocked since. Real store (fake-indexeddb, a test double), real hybrid seal and open; the relay is a stub. Alice is the giver and owns this
// device; Bob is the joiner. The last test runs both ends on two separate stores.
// Run: npx tsx --test src/lib/sync/send-giver-set.test.ts

import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { openMailboxEnvelope } from '@/lib/crypto/mailbox-envelope';
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import { admitContact } from '@/lib/trust/admit-contact';
import { acceptGiverSet } from '@/lib/trust/giver-set-accept';
import { giverSetMacOk, parseGiverSetBytes, GIVER_SET_MAC_DOMAIN, GIVER_SET_WIRE_BYTES, type GiverSetWire } from '@/lib/trust/giver-set-wire';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, updateContact, removeContact, getContactByFingerprint, createBeaconPorts, commitExtra,
  readIssuedGatePasses, listLiveGatePasses, getOutboundGatePass, isPeerLatched, isLinked, giverSetRows, giverSetToSend, joinerSetRows, makeFreshJoinerSet,
  issueGatePass, setOutboundGatePass, setPairKey, readUnansweredSets, parseUnansweredSets, giverSetAnswered, markSetDelivered, readSecondSets, type JoinerSetDecision,
} from '@/lib/identity/client-store';
import { asMailboxEnvelopePackage, type EnvelopeOpener } from './hybrid-dual-read';
import { createGateReplayStore, createGateSession, type V2GateConfig } from './mailbox-v2-transport';
import { _routeV2SendWithLiveForTests, type RouteArgs, type SiteRoute } from './v2-send-route';
import { buildGiverSetDeposit, sendGiverSet, sendUnansweredSets, GIVER_SET_RESEND_GAP_MS, GIVER_SET_LATE_GAP_MS, type GiverSetSendDeps, type SendUnansweredDeps } from './send-giver-set';
import { setAnsweredBy, toConsumeV2 } from './live-book-poll';
import { buildGatedPlaintext } from '@/lib/crypto/gate-frame';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import { epochOf } from './mailbox-v2-transport';

let alice: HybridRecipient; // the giver: the owner of this device
let bob: HybridRecipient; // the joiner
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });

const card = (r: HybridRecipient, name: string) => ({
  name, email: '', fingerprint: r.fingerprint, public_key: r.publicKeyArmored, pq_kem_public_key: r.pqKemPublicKey, pq_sig_public_key: r.pqSigPublicKey, trust_level: 'known', metadata: {},
}) as never;
const freshStore = () => new (indexedDB.constructor as new () => IDBFactory)();
async function openDevice(factory: IDBFactory, owner: HybridRecipient): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = factory;
  await initSessionKey('session-pass');
  await storeKey(owner.fingerprint, owner.privateKeyArmored, owner.passphrase);
  await setActiveFingerprint(owner.fingerprint);
}
beforeEach(async () => {
  await openDevice(freshStore(), alice);
  await addContact(alice.fingerprint, card(bob, 'Bob'));
});

const hex = (n: number, fill: string) => fill.repeat(n);
const MY_MAILBOX = 'mbx2_' + hex(64, 'a');
/** The relay both devices are on, and another one. Each device says its own origin through the function it is handed. */
const ORIGIN = 'https://relay.example';
const OTHER_ORIGIN = 'https://other.example';
const carried = (k: string, seq = 1) => ({ pass: hex(64, k), passId: hex(32, k), seq, mailboxId: 'mbx2_' + hex(64, k), pairKey: hex(63, k) + '0' });
/** Alice's Admit of Bob's set: her commit (the set rows on their own; the contact is in the book already). */
async function admit(set: ReturnType<typeof carried>, nonce: string): Promise<string> {
  let road = '';
  await commitExtra(() => giverSetRows(alice.fingerprint, { fingerprint: bob.fingerprint, inviteNonce: nonce, publicKeyArmored: bob.publicKeyArmored }, set, (d) => { road = d; }));
  return road;
}
const GATE: V2GateConfig = { epochMs: 3_600_000, envelopeTtlMs: 7 * 24 * 3_600_000 };
interface Posted { url: string; mailbox_id: string; blob: string }
function relay(status = 200): { posted: Posted[]; fetchImpl: typeof fetch } {
  const posted: Posted[] = [];
  const fetchImpl = (async (url: string, init?: { body?: string }) => {
    posted.push({ url: String(url), ...(JSON.parse(init?.body ?? '{}') as { mailbox_id: string; blob: string }) });
    return new Response('{}', { status });
  }) as unknown as typeof fetch;
  return { posted, fetchImpl };
}
const depsFor = (owner: HybridRecipient, over: Partial<GiverSetSendDeps> = {}): GiverSetSendDeps => ({
  recipient: async (o, peer) => {
    const c = await getContactByFingerprint(o, peer);
    return c ? { publicKeyArmored: c.public_key, pqKemPublicKey: c.pq_kem_public_key, admitted: admitContact(c) } : null;
  },
  isLatched: (o, peer) => isPeerLatched(o, peer),
  readSet: (o, peer) => giverSetToSend(o, peer),
  mailboxId: async () => (owner === alice ? MY_MAILBOX : 'mbx2_' + hex(64, 'b')),
  relayOrigin: () => ORIGIN,
  relayBase: 'http://relay.test/api/relay',
  gate: GATE,
  route: (a) => _routeV2SendWithLiveForTests(a, true), // the shipped flag is a constant false; S10 shows what that does
  ...over,
});
const bobOpens: EnvelopeOpener = (pkg) => openMailboxEnvelope(pkg, bob.hybrid.secrets, bob.hybrid.myFp);
/** Bob's own gate over his mailbox: only a frame gated by a pass in `book` is let through, and what comes out is the body without the frame. */
const bobsGate = (mailboxId: string, book: Array<{ passId: string; pass: Uint8Array }>) =>
  createGateSession({ mailboxId, config: GATE, book: async () => book, dedupe: createGateReplayStore() });
async function openAsBob(sent: Posted, set: { passId: string; pass: string }): Promise<GiverSetWire | null> {
  const pkg = asMailboxEnvelopePackage(sent.blob);
  const inner = pkg ? await bobsGate(sent.mailbox_id, [{ passId: set.passId, pass: hexToBytes(set.pass) }]).wrap(bobOpens)(pkg) : null;
  if (inner) assert.equal(inner.length, GIVER_SET_WIRE_BYTES, 'the sealed body has the fixed size');
  return inner ? parseGiverSetBytes(inner) : null;
}
const issuedToBob = async () => { const r = await readIssuedGatePasses(alice.fingerprint); return (r.state === 'ok' ? r.value : []).filter((p) => p.peer === bob.fingerprint); };

test('S1 before the giver\'s commit nothing leaves: no set is committed, so nothing is sealed and nothing is posted', async () => {
  const { posted, fetchImpl } = relay();
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl })), { ok: false, status: 'no-set' });
  assert.equal(posted.length, 0);
  assert.equal(await giverSetToSend(alice.fingerprint, bob.fingerprint), null);
});

test('S1b a set is committed only when ALL THREE lists name the person: with any one of them missing nothing is read as a set and nothing leaves', async () => {
  const theirs = { peer: bob.fingerprint, passId: hex(32, 'c'), pass: hex(64, 'c'), peerMailboxId: 'mbx2_' + hex(64, 'c'), seq: 1 };
  const plant = { book: () => issueGatePass(alice.fingerprint, bob.fingerprint), out: () => setOutboundGatePass(alice.fingerprint, theirs, async () => false), pair: () => setPairKey(alice.fingerprint, bob.fingerprint, hex(64, '7')) };
  const { posted, fetchImpl } = relay();
  for (const missing of ['book', 'out', 'pair'] as const) {
    await openDevice(freshStore(), alice);
    await addContact(alice.fingerprint, card(bob, 'Bob'));
    for (const list of ['book', 'out', 'pair'] as const) if (list !== missing) await plant[list]();
    assert.equal(await giverSetToSend(alice.fingerprint, bob.fingerprint), null, `no ${missing} entry: no set`);
    assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl })), { ok: false, status: 'no-set' }, `no ${missing} entry: nothing leaves`);
  }
  assert.equal(posted.length, 0);
  // control: the same three writes together ARE a set, so each refusal above was for the one missing list
  await openDevice(freshStore(), alice);
  await addContact(alice.fingerprint, card(bob, 'Bob'));
  await plant.book(); await plant.out(); await plant.pair();
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl })), { ok: true, status: 200 });
  assert.equal(posted.length, 1);
});

test('S2 after the commit: one deposit to the joiner\'s mailbox, sealed to the joiner, whose body is what the sealed lists hold and verifies under the set\'s key', async () => {
  const set = carried('c', 9);
  assert.equal(await admit(set, 'nonce-1'), 'new');
  const [mine] = await issuedToBob();
  const { posted, fetchImpl } = relay();
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl })), { ok: true, status: 200 });
  assert.equal(posted.length, 1);
  assert.equal(posted[0].url, 'http://relay.test/api/relay/envelope');
  assert.equal(posted[0].mailbox_id, set.mailboxId, 'the address his answer carried');
  assert.notEqual(posted[0].mailbox_id, deriveMailboxId(bob.fingerprint), 'never the one anybody can compute from his card');
  const wire = await openAsBob(posted[0], set);
  assert.ok(wire, 'Bob opens it');
  const { mac: _mac, ...fields } = wire;
  void _mac;
  assert.deepEqual(fields, {
    setPassId: set.passId, giverPassId: mine.passId, giverPass: mine.pass, giverPassSeq: mine.seq, giverMailboxId: MY_MAILBOX,
    relayOrigin: ORIGIN, giverFingerprint: alice.fingerprint, joinerFingerprint: bob.fingerprint,
  });
  assert.equal(giverSetMacOk(wire, set.pairKey), true);
  assert.equal(asMailboxEnvelopePackage(posted[0].blob) !== null, true, 'the hybrid mailbox envelope, like every other deposit');
  assert.equal(await openMailboxEnvelope(asMailboxEnvelopePackage(posted[0].blob)!, alice.hybrid.secrets, alice.hybrid.myFp).catch(() => null), null, 'nobody but the joiner opens it');
});

test('S3 "send again" reads the lists again and seals afresh: two copies of one message differ on the wire, and a set admitted in between is the one that leaves', async () => {
  await admit(carried('c'), 'nonce-1');
  const { posted, fetchImpl } = relay();
  const deps = depsFor(alice, { fetchImpl });
  await sendGiverSet(alice.fingerprint, bob.fingerprint, deps);
  await sendGiverSet(alice.fingerprint, bob.fingerprint, deps);
  assert.notEqual(posted[0].blob, posted[1].blob);
  const [p0, p1] = [asMailboxEnvelopePackage(posted[0].blob)!, asMailboxEnvelopePackage(posted[1].blob)!] as unknown as Array<Record<string, string>>;
  for (const field of ['epk', 'kem_ct', 'nonce', 'ct']) assert.notEqual(p0[field], p1[field], `${field} is fresh`);
  assert.equal(posted[0].blob.length, posted[1].blob.length, 'and the same length');
  assert.deepEqual(await openAsBob(posted[0], carried('c')), await openAsBob(posted[1], carried('c')), 'the same body inside');
  let reads = 0;
  const counting = depsFor(alice, { fetchImpl, readSet: (o, p) => { reads += 1; return giverSetToSend(o, p); } });
  await sendGiverSet(alice.fingerprint, bob.fingerprint, counting);
  const next = carried('d', 0);
  assert.equal(await admit(next, 'nonce-2'), 'new-leaving');
  await sendGiverSet(alice.fingerprint, bob.fingerprint, counting);
  assert.equal(reads, 2, 'one read of the lists per send');
  assert.equal(await openAsBob(posted[3], carried('c')), null, 'not gated by the old set\'s pass');
  const wire = await openAsBob(posted[3], next);
  assert.ok(wire);
  const passes = await issuedToBob();
  assert.equal(passes.length, 2, 'the new set\'s pass and the leaving one');
  assert.equal(wire.setPassId, next.passId);
  assert.equal(wire.giverPassId, passes[1].passId, 'the newest pass, never the leaving set\'s');
  assert.equal(giverSetMacOk(wire, next.pairKey), true, 'under the new set\'s key');
  assert.equal(giverSetMacOk(wire, carried('c').pairKey), false);
});

test('S4 refused for a person blocked, latched or removed since, before anything is read or sealed; and for a missing key, mailbox or a failed read', async () => {
  await admit(carried('c'), 'nonce-1');
  const { posted, fetchImpl } = relay();
  let reads = 0;
  const deps = (over: Partial<GiverSetSendDeps> = {}) => depsFor(alice, { fetchImpl, readSet: (o, p) => { reads += 1; return giverSetToSend(o, p); }, ...over });
  const send = (over: Partial<GiverSetSendDeps> = {}) => sendGiverSet(alice.fingerprint, bob.fingerprint, deps(over));
  const row = await getContactByFingerprint(alice.fingerprint, bob.fingerprint);
  assert.ok(row);
  await updateContact(row.id, { blocked: true } as never);
  assert.deepEqual(await send(), { ok: false, status: 'blocked' });
  await updateContact(row.id, { blocked: false } as never);
  const ports = createBeaconPorts(alice.fingerprint);
  const pair = await ports.pairIdFor(bob.fingerprint);
  await ports.latch.setLatched(pair, 'local');
  assert.deepEqual(await send(), { ok: false, status: 'blocked' });
  await ports.latch.clearLatched(pair, 'local');
  assert.deepEqual(await send({ isLatched: async () => { throw new Error('the latch is unreadable'); } }), { ok: false, status: 'latch-check-failed' });
  assert.deepEqual(await send({ isLatched: async () => null as never }), { ok: false, status: 'blocked' }, 'an answer that is not a plain no refuses');
  assert.deepEqual(await send({ recipient: async () => { throw new Error('the book is unreadable'); } }), { ok: false, status: 'read-failed' });
  assert.equal(reads, 0, 'none of those read the set');
  assert.deepEqual(await send({ recipient: async (o, p) => ({ ...(await depsFor(alice).recipient(o, p))!, pqKemPublicKey: undefined }) }), { ok: false, status: 'no-pq-key' });
  assert.equal(reads, 0);
  assert.deepEqual(await send({ mailboxId: async () => null }), { ok: false, status: 'no-mailbox' });
  assert.deepEqual(await send({ mailboxId: async () => 'mbx_' + hex(64, 'a') }), { ok: false, status: 'encrypt-failed' }, 'not a v2 mailbox id: no body is built');
  assert.deepEqual(await send({ readSet: async () => { throw new Error('a pass record is unreadable'); } }), { ok: false, status: 'read-failed' });
  assert.equal(posted.length, 0, 'nothing was posted by any refusal');
  assert.deepEqual(await send(), { ok: true, status: 200 }, 'control: the same person, open again');
  await removeContact(row.id);
  const gone = await send();
  assert.equal(gone.ok, false, 'a removed person gets nothing');
  assert.equal(posted.length, 1);
});

test('S5 a relay refusal and a network failure are reported, never thrown; no status, error, log or posted field carries the pass, the pair key or the tag key', async () => {
  const set = { ...carried('c'), mailboxId: 'mbx2_' + hex(64, '9') }; // its own value: the address is outside the seal, and must not look like the pass
  await admit(set, 'nonce-1');
  const [mine] = await issuedToBob();
  const logged: string[] = [];
  const names = ['log', 'info', 'warn', 'error', 'debug'] as const;
  const real = names.map((n) => console[n]);
  names.forEach((n) => { console[n] = (...a: unknown[]) => { logged.push(a.map((x) => (x instanceof Error ? `${x.message} ${x.stack}` : typeof x === 'string' ? x : JSON.stringify(x))).join(' ')); }; });
  const results: unknown[] = [];
  try {
    results.push(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl: relay(503).fetchImpl })));
    results.push(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl: (async () => { throw new Error('offline'); }) as unknown as typeof fetch })));
    results.push(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { mailboxId: async () => 'not a mailbox' })));
    results.push(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { recipient: async () => ({ publicKeyArmored: 'not a key', pqKemPublicKey: bob.pqKemPublicKey, admitted: true }) })));
    results.push(await buildGiverSetDeposit(alice.fingerprint, bob.fingerprint, depsFor(alice, { readSet: async () => ({ setPassId: set.passId, passId: mine.passId, pass: mine.pass + 'zz', seq: 1, pairKey: set.pairKey }) })));
  } finally { names.forEach((n, i) => { console[n] = real[i]; }); }
  assert.deepEqual(results, [{ ok: false, status: 503 }, { ok: false, status: 'network-error' }, { ok: false, status: 'encrypt-failed' }, { ok: false, status: 'encrypt-failed' }, { refused: 'encrypt-failed' }]);
  const said = [...logged, JSON.stringify(results)].join('\n');
  const macKey = bytesToHex(hkdf(sha256, hexToBytes(set.pairKey), undefined, utf8ToBytes(GIVER_SET_MAC_DOMAIN), 32));
  const secrets = [set.pairKey, macKey, mine.pass, set.pass].flatMap((h) => [h, h.toUpperCase(), Buffer.from(h, 'hex').toString('base64')]);
  for (const secret of secrets) assert.equal(said.includes(secret), false, 'a key or a pass was said');
  // The posted deposit itself carries them only inside the seal: the blob the relay stores names neither.
  const { posted, fetchImpl } = relay();
  assert.equal((await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl }))).ok, true);
  for (const secret of secrets) assert.equal(JSON.stringify(posted).includes(secret), false, 'a key or a pass is outside the seal');
});

test('S6 the lists the send reads: unreadable or locked throws (never "no set"); a pass that belongs to a second set is never the one sent', async () => {
  await admit(carried('c'), 'nonce-1');
  const [first] = await issuedToBob();
  // Alice is ALSO Bob's joiner through a later Grow: her own waiting set's pass is the newest in the book, and it is not the one this message carries.
  let waiting: JoinerSetDecision | 'leaving' | null = null;
  await commitExtra(() => joinerSetRows(alice.fingerprint, bob.fingerprint, makeFreshJoinerSet(), (d) => { waiting = d; }));
  assert.equal((await issuedToBob()).at(-1)?.passId, (waiting as unknown as JoinerSetDecision).passId);
  assert.equal((await giverSetToSend(alice.fingerprint, bob.fingerprint))?.passId, first.passId);
  await openDevice(freshStore(), alice);
  await addContact(alice.fingerprint, card(bob, 'Bob'));
  await admit(carried('c'), 'nonce-1');
  const [again] = await issuedToBob();
  await admit(carried('d', 0), 'nonce-2'); // the first set is leaving now
  const sent = await giverSetToSend(alice.fingerprint, bob.fingerprint);
  assert.ok(sent);
  assert.notEqual(sent.passId, again.passId);
  assert.deepEqual([sent.setPassId, sent.pairKey], [carried('d').passId, carried('d').pairKey]);
  await assert.rejects(giverSetToSend(alice.fingerprint, 'not-a-person'), /canonical/);
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: `pair_keys:${alice.fingerprint}`, value: 'garbage' }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  await assert.rejects(giverSetToSend(alice.fingerprint, bob.fingerprint), /unreadable/);
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl: relay().fetchImpl })), { ok: false, status: 'read-failed' });
  lockSession();
  await assert.rejects(giverSetToSend(alice.fingerprint, bob.fingerprint), /locked/i);
});

test('S7 two stores, end to end: the joiner\'s set, the giver\'s Admit and send, the joiner\'s accept; then each holds a pass the other\'s book lists as live', async () => {
  const aliceStore = indexedDB as IDBFactory; // this test's fresh store: Alice's device, Bob already in her book
  const bobStore = freshStore();
  // Bob's device: Alice is a contact, and his Accept commits a waiting set for her.
  await openDevice(bobStore, bob);
  await addContact(bob.fingerprint, card(alice, 'Alice'));
  let made: JoinerSetDecision | 'leaving' | null = null;
  await commitExtra(() => joinerSetRows(bob.fingerprint, alice.fingerprint, makeFreshJoinerSet(), (d) => { made = d; }));
  const set = made as unknown as JoinerSetDecision;
  assert.equal(await isLinked(bob.fingerprint, alice.fingerprint), false);
  // Alice's device: her Admit commits Bob's set (as his answer carried it), and only then her set leaves.
  await openDevice(aliceStore, alice);
  assert.equal(await admit({ pass: set.pass, passId: set.passId, seq: set.seq, mailboxId: 'mbx2_' + hex(64, 'b'), pairKey: set.key }, 'nonce-1'), 'new');
  assert.equal(await isLinked(alice.fingerprint, bob.fingerprint), true);
  const { posted, fetchImpl } = relay();
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl })), { ok: true, status: 200 });
  const aliceLive = (await listLiveGatePasses(alice.fingerprint)).map((p) => p.passId);
  const aliceHolds = await getOutboundGatePass(alice.fingerprint, bob.fingerprint);
  // Bob's device takes it.
  await openDevice(bobStore, bob);
  assert.equal(posted[0].mailbox_id, 'mbx2_' + hex(64, 'b'));
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, posted[0].blob, bobOpens, () => ORIGIN), { taken: null, why: 'not-this-type' }, 'an opener without the gate takes nothing');
  const open = bobsGate(posted[0].mailbox_id, await listLiveGatePasses(bob.fingerprint)).wrap(bobOpens); // his real book, his waiting set's pass in it
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, posted[0].blob, open, () => OTHER_ORIGIN), { taken: null, why: 'other-relay' }, 'a joiner on another relay does not take it');
  assert.equal(await getOutboundGatePass(bob.fingerprint, alice.fingerprint), null);
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, posted[0].blob, open, () => ORIGIN), { taken: 'completed' });
  const bobHolds = await getOutboundGatePass(bob.fingerprint, alice.fingerprint);
  assert.ok(bobHolds && aliceLive.includes(bobHolds.passId), 'the pass Bob stored is live in Alice\'s book');
  assert.equal(bobHolds.peerMailboxId, MY_MAILBOX, 'with her v2 mailbox id');
  assert.ok(aliceHolds && (await listLiveGatePasses(bob.fingerprint)).map((p) => p.passId).includes(aliceHolds.passId), 'and the pass Alice holds is live in Bob\'s');
  assert.equal(await isLinked(bob.fingerprint, alice.fingerprint), true);
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, posted[0].blob, open, () => ORIGIN), { taken: 'unchanged' }, 'the same message delivered again');
});

test('S9 the body says which relay the giver is on: asked from the caller\'s function at every send, carried only inside the seal; no origin, or one in another spelling, and nothing is read, sealed or posted', async () => {
  await admit(carried('c'), 'nonce-1');
  const { posted, fetchImpl } = relay();
  let asks = 0;
  let current: string | null = ORIGIN;
  let reads = 0;
  const deps = depsFor(alice, { fetchImpl, relayOrigin: () => { asks += 1; return current; }, readSet: (o, p) => { reads += 1; return giverSetToSend(o, p); } });
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, deps), { ok: true, status: 200 });
  assert.equal((await openAsBob(posted[0], carried('c')))?.relayOrigin, ORIGIN);
  current = OTHER_ORIGIN;
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, deps), { ok: true, status: 200 });
  assert.equal((await openAsBob(posted[1], carried('c')))?.relayOrigin, OTHER_ORIGIN, 'the origin of THIS send, never one remembered');
  assert.equal(asks, 2, 'asked once per send');
  for (const p of posted) {
    assert.deepEqual(Object.keys(p).sort(), ['blob', 'mailbox_id', 'url'], 'the deposit is the mailbox id and the sealed blob, nothing else');
    const outside = JSON.stringify(p); // everything the relay is handed, and where
    for (const word of ['relay.example', 'other.example', 'relay_origin']) assert.equal(outside.includes(word), false, `${word} is not outside the seal`);
  }
  assert.equal(posted[0].blob.length, posted[1].blob.length, 'and the sealed size does not follow the origin');
  reads = 0;
  for (const [what, source] of [
    ['none', () => null], ['empty', () => ''], ['with a path', () => ORIGIN + '/api/relay'], ['no scheme', () => 'relay.example'], ['in capitals', () => 'HTTPS://RELAY.EXAMPLE'],
    ['a source that throws', () => { throw new Error('no window'); }],
  ] as Array<[string, () => string | null]>) {
    assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, { ...deps, relayOrigin: source }), { ok: false, status: 'no-origin' }, what);
  }
  assert.equal(posted.length, 2, 'no refusal posted anything');
  assert.equal(reads, 0, 'and none read the lists');
});

test('S10 no v2 road, no message: the shipped flag, no gate config, no row for the person, a hold or a block each post NOTHING, and none falls back to the old address', async () => {
  await admit(carried('c'), 'nonce-1');
  const { posted, fetchImpl } = relay();
  const send = (over: Partial<GiverSetSendDeps>) => sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl, ...over }));
  const says = (r: SiteRoute) => async (): Promise<SiteRoute> => r;
  assert.deepEqual(await send({ route: undefined }), { ok: false, status: 'no-v2-road' }, 'the real route helper with the shipped flag');
  assert.deepEqual(await send({ gate: undefined }), { ok: false, status: 'no-v2-road' }, 'no gate config');
  assert.deepEqual(await send({ ports: { readOutbound: async () => ({ state: 'absent' }), isLatched: async () => false } }), { ok: false, status: 'no-v2-road' }, 'the row went after the set was read');
  assert.deepEqual(await send({ ports: { readOutbound: async () => ({ state: 'unreadable' }), isLatched: async () => false } }), { ok: false, status: 'hold' });
  assert.deepEqual(await send({ ports: { readOutbound: async () => ({ state: 'absent' }), isLatched: async () => true } }), { ok: false, status: 'blocked' }, 'blocked while the body was built');
  assert.deepEqual(await send({ route: says({ kind: 'hold', reason: 'planner-threw' }) }), { ok: false, status: 'hold' });
  assert.equal(posted.length, 0, 'nothing was posted by any of them');
  assert.deepEqual(await send({}), { ok: true, status: 200 }, 'control: the same person over the v2 road');
});

test('S11 what is sealed is the gated frame: the joiner\'s gate refuses it under any other pass, and an old mailbox\'s opener finds no set in it', async () => {
  const set = carried('c');
  await admit(set, 'nonce-1');
  const { posted, fetchImpl } = relay();
  await sendGiverSet(alice.fingerprint, bob.fingerprint, depsFor(alice, { fetchImpl }));
  assert.ok(await openAsBob(posted[0], set), 'control: his own pass opens it');
  assert.equal(await openAsBob(posted[0], { passId: set.passId, pass: hex(64, 'e') }), null, 'another pass under the same id');
  assert.equal(await openAsBob(posted[0], carried('d')), null, 'another set');
  assert.equal(await openAsBob({ ...posted[0], mailbox_id: 'mbx2_' + hex(64, 'f') }, set), null, 'moved to another mailbox');
  const bare = await bobOpens(asMailboxEnvelopePackage(posted[0].blob)!);
  assert.ok(bare && bare.length > GIVER_SET_WIRE_BYTES, 'the frame is in front of the body');
  assert.equal(parseGiverSetBytes(bare), null);
});

test('S12 the body and the frame name one set: when another set was admitted between the two reads nothing leaves, and the next send is whole', async () => {
  await admit(carried('c'), 'nonce-1');
  const { posted, fetchImpl } = relay();
  let raced = false;
  const deps = depsFor(alice, { fetchImpl, route: async (a: RouteArgs) => {
    if (!raced) { raced = true; assert.equal(await admit(carried('d', 0), 'nonce-2'), 'new-leaving'); }
    return _routeV2SendWithLiveForTests(a, true);
  } });
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, deps), { ok: false, status: 'set-changed' });
  assert.equal(posted.length, 0);
  assert.deepEqual(await sendGiverSet(alice.fingerprint, bob.fingerprint, deps), { ok: true, status: 200 });
  assert.equal((await openAsBob(posted[0], carried('d')))?.setPassId, carried('d').passId);
});

// ── Dark: the send is built and tested, and nothing shipped can reach it ────────────────────────────────────────────────────────────────────────────────────
const ROOT = join(__dirname, '..', '..', '..');
/** Every source file of the repository that is not a test: the app's pages and routes, src, scripts and the root files. */
function shipped(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) shipped(p, out);
    else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(name) && !/\.(test|spec)\.[a-z]+$/.test(name)) out.push(p);
  }
  return out;
}

test('S8 the send has ONE door: only giver-set-again.ts (behind the shipped-off switch, its test A1) imports the send module by any spelling, and nobody names its two inner functions', () => {
  const all = shipped(ROOT).map((f) => ({ file: relative(ROOT, f), text: readFileSync(f, 'utf8') }));
  const self = 'src/lib/sync/send-giver-set.ts';
  assert.ok(all.some((f) => f.file === self), 'control: the module itself is among the files read');
  // Any quoted module path (no white space in it) that ends in the module's name: a static import, a re-export, a dynamic import(), a require(), with or without an extension.
  const quoted = /['"`][^'"`\s]*send-giver-set(?:\.[a-z]+)?['"`]/;
  assert.deepEqual(all.filter((f) => quoted.test(f.text)).map((f) => f.file), ['src/lib/trust/giver-set-again.ts']);
  for (const name of ['sendGiverSet', 'buildGiverSetDeposit']) {
    assert.deepEqual(all.filter((f) => new RegExp(`\\b${name}\\b`).test(f.text)).map((f) => f.file), [self], name);
  }
  // control: the same two matchers find a module that IS imported, and the scan reaches the pages and the scripts
  const live = /['"`][^'"`\s]*send-joiner-response(?:\.[a-z]+)?['"`]/;
  assert.ok(all.filter((f) => live.test(f.text)).length > 0, 'control: the joiner\'s answer has importers and the matcher finds them');
  assert.ok(all.filter((f) => /\bsendJoinerResponse\b/.test(f.text)).length > 1);
  assert.ok(all.some((f) => f.file.startsWith('app/')) && all.some((f) => f.file.startsWith('scripts/')));
  assert.equal(quoted.test("import('../sync/send-giver-set')") && quoted.test('export * from "@/lib/sync/send-giver-set.ts"') && quoted.test('require(`./send-giver-set`)'), true, 'control: every spelling is matched');
});

// ── sent, not answered: the mark, and sending again ──
const marks = async () => { const r = await readUnansweredSets(alice.fingerprint); assert.notEqual(r.state, 'unreadable'); return r.state === 'ok' ? r.value : []; };
const again = (over: Partial<SendUnansweredDeps> = {}): SendUnansweredDeps => ({ ...depsFor(alice), unanswered: marks, delivered: markSetDelivered, ...over });
const T0 = 1_800_000_000_000;

test('U1 the Admit writes the mark in its own commit; the same set again writes none; making a set as a JOINER writes none', async () => {
  assert.deepEqual(await marks(), []);
  await commitExtra(() => joinerSetRows(alice.fingerprint, bob.fingerprint, makeFreshJoinerSet(), () => {}));
  assert.deepEqual(await marks(), [], 'the joiner\'s own set is not a set this device sends');
  await openDevice(freshStore(), alice);
  await addContact(alice.fingerprint, card(bob, 'Bob'));
  const rows = await giverSetRows(alice.fingerprint, { fingerprint: bob.fingerprint, inviteNonce: 'n0', publicKeyArmored: bob.publicKeyArmored }, carried('c'), () => {});
  assert.ok(rows.ops.some((o) => 'value' in o && (o.value as { key?: string }).key === `unanswered_sets:${alice.fingerprint}`), 'the mark rides the commit of the set');
  assert.equal(await admit(carried('c'), 'n1'), 'new');
  const [mine] = await issuedToBob();
  assert.deepEqual(await marks(), [{ peer: bob.fingerprint, passId: mine.passId, sentAt: null, copies: 0 }]);
  await giverSetAnswered(alice.fingerprint, mine.passId);
  assert.equal(await admit(carried('c'), 'n2'), 'same');
  assert.deepEqual(await marks(), [], 'an answered set that is offered again stays answered');
});

test('U2 sent at once; not again before the gap; again after it, sealed afresh; a clock that went back sends', async () => {
  await admit(carried('c'), 'n1');
  const { posted, fetchImpl } = relay();
  const at = (now: number) => sendUnansweredSets(alice.fingerprint, again({ fetchImpl, now: () => now }));
  assert.equal(await at(T0), 1);
  assert.equal((await marks())[0].sentAt, T0);
  assert.equal(await at(T0), 0);
  assert.equal(await at(T0 + GIVER_SET_RESEND_GAP_MS - 1), 0);
  assert.equal(posted.length, 1);
  assert.equal(await at(T0 + GIVER_SET_RESEND_GAP_MS), 1);
  assert.equal(await at(T0 - 1), 1);
  assert.equal(new Set(posted.map((p) => p.blob)).size, 3);
});

test('U3 a copy the relay did not take is not counted as sent: the next event sends it', async () => {
  await admit(carried('c'), 'n1');
  const down = (async () => { throw new Error('offline'); }) as unknown as typeof fetch;
  assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl: down, now: () => T0 })), 0);
  for (const status of [429, 500]) assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl: relay(status).fetchImpl, now: () => T0 })), 0);
  assert.equal((await marks())[0].sentAt, null);
  const up = relay();
  assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl: up.fetchImpl, now: () => T0 + 1 })), 1);
  assert.equal(up.posted.length, 1);
});

test('U4 a second set replaces the mark, and a mark of a set that is not the current one sends nothing', async () => {
  await admit(carried('c'), 'n1');
  const [old] = await marks();
  assert.equal(await admit(carried('d'), 'n2'), 'new-leaving');
  const now = await marks();
  assert.equal(now.length, 1);
  assert.notEqual(now[0].passId, old.passId);
  const { posted, fetchImpl } = relay();
  assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl, unanswered: async () => [old] })), 0);
  assert.equal(posted.length, 0);
  assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl })), 1);
});

test('U5 only a frame the gate cleared under the pass issued IN that set answers it, once it is settled; then nothing is sent', async () => {
  await admit(carried('c'), 'n1');
  const [mine] = await issuedToBob();
  const other = { passId: hex(32, 'e'), pass: hexToBytes(hex(64, 'e')) };
  const aliceOpens: EnvelopeOpener = (pkg) => openMailboxEnvelope(pkg, alice.hybrid.secrets, alice.hybrid.myFp);
  const session = createGateSession({ mailboxId: MY_MAILBOX, config: GATE, book: async () => [{ passId: mine.passId, pass: hexToBytes(mine.pass) }, other], dedupe: createGateReplayStore() });
  const frame = async (pass: Uint8Array, passId: string) => sealLivingBookHybrid(
    buildGatedPlaintext(pass, hexToBytes(passId), MY_MAILBOX, epochOf(Date.now(), GATE.epochMs), crypto.getRandomValues(new Uint8Array(16)), new TextEncoder().encode('{}')), alice.publicKeyArmored, alice.pqKemPublicKey!);
  const settle = toConsumeV2({ mailboxId: MY_MAILBOX, signPoll: async () => ({}), signAck: async () => ({}) }, session, {} as never, setAnsweredBy(alice.fingerprint, session)).settle!;
  const open = session.wrap(aliceOpens);
  const wrong = await frame(other.pass, other.passId), forged = await frame(other.pass, mine.passId), right = await frame(hexToBytes(mine.pass), mine.passId);
  for (const blob of [wrong, forged]) { await open(asMailboxEnvelopePackage(blob)!); await settle(blob); }
  assert.equal(session.passOf(wrong), other.passId);
  assert.equal(session.passOf(forged), null, 'my pass id under another pass is not cleared');
  await settle(right); // never opened: the gate has not decided it
  assert.equal((await marks()).length, 1, 'still not answered');
  assert.ok(await open(asMailboxEnvelopePackage(right)!));
  assert.equal((await marks()).length, 1, 'cleared by the gate, not settled yet');
  await settle(right);
  assert.deepEqual(await marks(), []);
  const { posted, fetchImpl } = relay();
  assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl })), 0);
  assert.equal(posted.length, 0);
});

test('U6 a mark that cannot be cleared never holds back the ack, and is tried again on the next frame', async (t) => {
  t.mock.method(console, 'error', () => {});
  let calls = 0;
  const tell = setAnsweredBy(alice.fingerprint, { passOf: () => hex(32, 'c') }, async () => { calls += 1; if (calls === 1) throw new Error('locked'); });
  await tell('a'); await tell('b'); await tell('c');
  assert.equal(calls, 2, 'failed, tried again, then once is enough');
});

test('U7 a removed person has no mark; an answer that lands during a send is not undone by it', async () => {
  await admit(carried('c'), 'n1');
  const [m] = await marks();
  const { fetchImpl } = relay();
  const answeredMeanwhile = (async (...a: Parameters<typeof fetch>) => { await giverSetAnswered(alice.fingerprint, m.passId); return fetchImpl(...a); }) as typeof fetch;
  assert.equal(await sendUnansweredSets(alice.fingerprint, again({ fetchImpl: answeredMeanwhile })), 1);
  assert.deepEqual(await marks(), []);
  await admit(carried('d'), 'n2');
  assert.equal((await marks()).length, 1);
  const c = await getContactByFingerprint(alice.fingerprint, bob.fingerprint);
  await removeContact(c!.id, { personSetsOf: bob.fingerprint }); // as the app's Remove does
  assert.deepEqual(await marks(), []);
});

test('U8 two events at once send one copy; no timer; the strict reader refuses every other shape', async () => {
  await admit(carried('c'), 'n1');
  const { posted, fetchImpl } = relay();
  const n = await Promise.all([1, 2, 3].map(() => sendUnansweredSets(alice.fingerprint, again({ fetchImpl }))));
  assert.deepEqual([n.reduce((a, b) => a + b), posted.length], [1, 1]);
  assert.doesNotMatch(readFileSync(join(process.cwd(), 'src/lib/sync/send-giver-set.ts'), 'utf8'), /setTimeout|setInterval/);
  const good = { peer: hex(64, 'a'), passId: hex(32, 'b'), sentAt: null, copies: 0 };
  assert.deepEqual(parseUnansweredSets([good]), [good]);
  for (const bad of [null, {}, [null], [good, good], [{ ...good, x: 1 }], [{ peer: good.peer, passId: good.passId, sentAt: null }], [{ ...good, copies: 1 }], [{ ...good, sentAt: 5 }], [{ ...good, sentAt: 5, copies: 1.5 }], [{ ...good, peer: 'A' }], [{ ...good, passId: hex(64, 'b') }], [{ ...good, sentAt: -1 }], [{ ...good, sentAt: 1.5 }], [{ ...good, sentAt: '1' }]]) assert.equal(parseUnansweredSets(bad), null);
});

test('U9 after four copies the gap is a day; a tap sends at once, for the tapped person only; a month away is at most 34 copies', async () => {
  await admit(carried('c'), 'n1');
  const { posted, fetchImpl } = relay();
  const at = (now: number, tapped?: string) => sendUnansweredSets(alice.fingerprint, again({ fetchImpl, now: () => now, tapped }));
  let now = T0;
  for (let i = 0; i < 4; i++, now += GIVER_SET_RESEND_GAP_MS) assert.equal(await at(now), 1);
  assert.equal((await marks())[0].copies, 4);
  assert.equal(await at(now), 0, 'six hours are not enough any more');
  assert.equal(await at(now, hex(64, 'e')), 0, 'a tap for somebody else');
  assert.equal(await at(now, bob.fingerprint), 1, 'a tap for him');
  assert.equal(await at(now + GIVER_SET_LATE_GAP_MS - 1), 0);
  assert.equal(await at(now + GIVER_SET_LATE_GAP_MS), 1);
  assert.equal(posted.length, 6);
  let mark = { peer: bob.fingerprint, passId: (await marks())[0].passId, sentAt: null as number | null, copies: 0 }, sent = 0;
  for (let hour = 0; hour < 30 * 24; hour++) { // the app is opened every hour for 30 days
    sent += await sendUnansweredSets(alice.fingerprint, again({ fetchImpl, now: () => T0 + hour * 3_600_000, unanswered: async () => [mark], delivered: async (_o, _p, _i, a) => { mark = { ...mark, sentAt: a, copies: mark.copies + 1 }; } }));
  }
  assert.ok(sent > 25 && sent <= 34, `${sent} copies`);
});

test('U10 one person\'s answer, delivery, new set or removal never touches another person\'s mark', async () => {
  const eve = hex(64, 'e');
  await commitExtra(() => giverSetRows(alice.fingerprint, { fingerprint: eve, inviteNonce: 'e1', publicKeyArmored: 'eve' }, carried('9'), () => {}));
  const [hers] = await marks();
  assert.equal(hers.peer, eve);
  await admit(carried('c'), 'n1');
  const of = async (peer: string) => (await marks()).find((m) => m.peer === peer);
  assert.deepEqual(await of(eve), hers, 'Bob\'s Admit');
  const his = (await of(bob.fingerprint))!;
  await markSetDelivered(alice.fingerprint, bob.fingerprint, his.passId, T0);
  assert.deepEqual([await of(eve), await of(bob.fingerprint)], [hers, { ...his, sentAt: T0, copies: 1 }], 'Bob\'s delivery');
  await giverSetAnswered(alice.fingerprint, his.passId);
  assert.deepEqual(await marks(), [hers], 'Bob\'s answer');
  await admit(carried('d'), 'n2');
  await removeContact((await getContactByFingerprint(alice.fingerprint, bob.fingerprint))!.id, { personSetsOf: bob.fingerprint });
  assert.deepEqual(await marks(), [hers], 'Bob\'s removal');
});

test('U11 the answer to a replacing set retires every older one in the same commit; an older set\'s own pass, or an answer that a newer Admit overtook, retires nothing', async () => {
  const second = async () => { const r = await readSecondSets(alice.fingerprint); return r.state === 'ok' ? r.value.map((e) => [e.state, e.passId]) : []; };
  await admit(carried('c'), 'n1');
  const [first] = await issuedToBob();
  await admit(carried('d'), 'n2');
  const [mark] = await marks();
  assert.deepEqual(await second(), [['leaving', first.passId]]);
  await giverSetAnswered(alice.fingerprint, first.passId);
  assert.deepEqual([await second(), await marks()], [[['leaving', first.passId]], [mark]], 'a frame under the old pass proves nothing about the new set');
  assert.deepEqual((await issuedToBob()).map((p) => p.passId).sort(), [first.passId, mark.passId].sort());
  // a third set lands: the second one's pass is now the one that leaves, and its answer must not retire it
  await admit(carried('e'), 'n3');
  const [newest] = await marks();
  await giverSetAnswered(alice.fingerprint, mark.passId);
  assert.deepEqual([await second(), await marks()], [[['leaving', first.passId], ['leaving', mark.passId]], [newest]]);
  await giverSetAnswered(alice.fingerprint, newest.passId);
  assert.deepEqual([await second(), await marks()], [[], []]);
  assert.deepEqual((await issuedToBob()).map((p) => p.passId), [newest.passId], 'the old pass left the book');
});

test('U12 an answer and a newer Admit at the same moment: whichever lands first, the newer set stays unanswered and the one it replaced stays leaving', async () => {
  for (let round = 0; round < 6; round++) {
    await openDevice(freshStore(), alice);
    await addContact(alice.fingerprint, card(bob, 'Bob'));
    await admit(carried('c'), 'n1');
    await admit(carried('d'), 'n2');
    const [mark] = await marks();
    const race = [() => giverSetAnswered(alice.fingerprint, mark.passId), async () => { while (!(await commitExtra(() => giverSetRows(alice.fingerprint, { fingerprint: bob.fingerprint, inviteNonce: 'n3', publicKeyArmored: bob.publicKeyArmored }, carried('e'), () => {})))); }];
    await Promise.all((round % 2 ? race.reverse() : race).map((f) => f()));
    const [now] = await marks();
    assert.notEqual(now.passId, mark.passId);
    const r = await readSecondSets(alice.fingerprint);
    assert.deepEqual(r.state === 'ok' && r.value.map((e) => [e.state, e.passId]), [['leaving', mark.passId]]);
  }
});

test('U13 Bob\'s answer and a delivery to somebody else at the same moment: his mark goes, and her count is not written back to what it was', async () => {
  const eve = hex(64, 'e');
  for (let round = 0; round < 6; round++) {
    await openDevice(freshStore(), alice);
    await addContact(alice.fingerprint, card(bob, 'Bob'));
    await commitExtra(() => giverSetRows(alice.fingerprint, { fingerprint: eve, inviteNonce: 'e1', publicKeyArmored: 'eve' }, carried('9'), () => {}));
    const [hers] = await marks();
    await admit(carried('c'), 'n1');
    const his = (await marks()).find((m) => m.peer === bob.fingerprint)!;
    const race = [() => giverSetAnswered(alice.fingerprint, his.passId), () => markSetDelivered(alice.fingerprint, eve, hers.passId, T0)];
    await Promise.all((round % 2 ? race.reverse() : race).map((f) => f()));
    assert.deepEqual(await marks(), [{ ...hers, sentAt: T0, copies: 1 }], `round ${round}`);
  }
});
