// src/lib/sync/consume-mailbox-giver-set.test.ts
// The joiner's poll takes the giver's set: only on the v2 mailbox, only when the gate cleared it. Real store (fake-indexeddb, a test double), real seal, open and gate; the relay is a stub.
// Bob is the joiner and owns this device; Alice is the giver.
// Run: npx tsx --test src/lib/sync/consume-mailbox-giver-set.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { hexToBytes } from '@noble/hashes/utils.js';
import { ownBuildOrigin } from '@/lib/config/domain';
import { buildGatedPlaintext } from '@/lib/crypto/gate-frame';
import { newMsgNonce } from '@/lib/crypto/gate-token';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import {
  addContact, commitExtra, getContactByFingerprint, getOutboundGatePass, giverSetAnswered, initSessionKey, isLinked, joinerSetRows, listLiveGatePasses, lockSession, makeFreshJoinerSet, readSecondSets, setActiveFingerprint, storeKey,
  updateContact, type JoinerSetDecision,
} from '@/lib/identity/client-store';
import { encodeGiverSet } from '@/lib/trust/giver-set-wire';
import { createAttributionBook } from './attribution-book';
import { consumeInboundContactUpdates, type ConsumeDeps, type GiverSetSeam } from './consume-mailbox';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { buildGiverSetSeam, setAnsweredBy, toConsumeV2 } from './live-book-poll';
import { createGateReplayStore, createGateSession, epochOf, type V2GateConfig } from './mailbox-v2-transport';

let alice: HybridRecipient;
let bob: HybridRecipient;
let set: JoinerSetDecision;
const hex = (n: number, c: string) => c.repeat(n);
const GATE: V2GateConfig = { epochMs: 3_600_000, envelopeTtlMs: 7 * 24 * 3_600_000 };
const BOBS_BOX = 'mbx2_' + hex(64, 'b');
const ORIGIN = 'https://relay.example';
const THEIRS = { passId: hex(32, 'e'), pass: hex(64, 'e'), box: 'mbx2_' + hex(64, 'a') };
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(bob.fingerprint, bob.privateKeyArmored, bob.passphrase);
  await setActiveFingerprint(bob.fingerprint);
  await addContact(bob.fingerprint, { name: 'Alice', email: '', fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored, pq_kem_public_key: alice.pqKemPublicKey, pq_sig_public_key: alice.pqSigPublicKey, trust_level: 'known', metadata: {} } as never);
  await commitExtra(() => joinerSetRows(bob.fingerprint, alice.fingerprint, makeFreshJoinerSet(), (d) => { set = d as JoinerSetDecision; })); // his Accept: a waiting set
});

/** Alice's message, gated by Bob's pass for this set (or by another one). */
async function message(over: { gatedBy?: { passId: string; pass: string }; key?: string } = {}): Promise<string> {
  const g = over.gatedBy ?? set;
  const body = new TextEncoder().encode(encodeGiverSet({ setPassId: set.passId, giverPassId: THEIRS.passId, giverPass: THEIRS.pass, giverPassSeq: 5, giverMailboxId: THEIRS.box, relayOrigin: ORIGIN, giverFingerprint: alice.fingerprint, joinerFingerprint: bob.fingerprint }, over.key ?? set.key));
  return sealLivingBookHybrid(buildGatedPlaintext(hexToBytes(g.pass), hexToBytes(g.passId), BOBS_BOX, epochOf(Date.now(), GATE.epochMs), newMsgNonce(), body), bob.publicKeyArmored, bob.pqKemPublicKey);
}
interface Ran { acked: string[]; rows: unknown[]; asked: number }
/** One poll of Bob's mailbox holding `blobs`. v2: with the real gate and the real seam unless one is given. */
async function poll(blobs: string[], opts: { v2?: boolean; seam?: Partial<GiverSetSeam>; opened?: () => void; origin?: () => string | null; ended?: () => boolean } = {}): Promise<Ran> {
  const out: Ran = { acked: [], rows: [], asked: 0 };
  const owner = { fingerprint: bob.fingerprint, publicKeyArmored: bob.publicKeyArmored, privateKeyArmored: bob.privateKeyArmored, passphrase: bob.passphrase, ...(opts.ended ? { cycle: { get ended() { return opts.ended!(); } } as never } : {}) };
  const session = createGateSession({ mailboxId: BOBS_BOX, config: GATE, book: () => listLiveGatePasses(bob.fingerprint), dedupe: createGateReplayStore() });
  const letters = new Set<string>(); // as in the app's cycle (its wiring is pinned in G9 and in live-book-poll-v2.test.ts)
  const real = buildGiverSetSeam({ ...owner, cycle: undefined }, { secrets: bob.hybrid.secrets, myFp: bob.hybrid.myFp }, session, undefined, opts.origin ?? (() => ORIGIN), (b) => letters.add(b));
  const seam: GiverSetSeam = { ...real, ...opts.seam };
  const deps: ConsumeDeps = {
    owner, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay',
    giverSet: { verify: async (b) => { out.asked += 1; const w = await seam.verify(b); if (w) opts.opened?.(); return w; }, accept: (w) => seam.accept(w) },
    deadLetter: { record: async (r) => { out.rows.push(r); return r; }, clear: async () => {} },
    fetchImpl: (async (url: string, init?: RequestInit) => {
      if (String(url).includes('/queue')) return new Response(JSON.stringify(blobs.map((blob, i) => ({ envelope_id: `e${i}`, blob }))), { status: 200 });
      out.acked.push(...(JSON.parse(String(init?.body)) as { envelope_ids: string[] }).envelope_ids);
      return new Response('{}', { status: 200 });
    }) as unknown as typeof fetch,
    ...(opts.v2 === false ? {} : { v2: toConsumeV2({ mailboxId: BOBS_BOX, signPoll: async () => ({}), signAck: async () => ({}) }, session, createAttributionBook(), setAnsweredBy(bob.fingerprint, session, giverSetAnswered, (b) => letters.has(b))) }),
  };
  await consumeInboundContactUpdates(deps);
  return out;
}
const linked = () => isLinked(bob.fingerprint, alice.fingerprint);

test('G1 the poll completes the link: the giver\'s message is taken, acked, leaves no row, and both ways are open', async () => {
  assert.equal(await linked(), false);
  const r = await poll([await message()]);
  assert.deepEqual([r.acked, r.rows], [['e0'], []]);
  assert.equal(await linked(), true);
  const held = await getOutboundGatePass(bob.fingerprint, alice.fingerprint);
  assert.deepEqual([held?.passId, held?.pass, held?.peerMailboxId], [THEIRS.passId, THEIRS.pass, THEIRS.box]);
});

test('G2 a second copy (a fresh seal, as "send again" makes) changes nothing and is acked too', async () => {
  const r = await poll([await message(), await message()]);
  assert.deepEqual([r.acked.sort(), r.rows], [['e0', 'e1'], []]);
  assert.equal(await linked(), true);
});

test('G3 the gate decides first: a message under a pass this phone never issued is not taken, though the body and its tag are right', async () => {
  const r = await poll([await message({ gatedBy: { passId: hex(32, '7'), pass: hex(64, '7') } })]);
  assert.deepEqual([r.acked, r.rows], [['e0'], []]);
  assert.equal(await linked(), false);
});

test('G4 refused for what it is: a wrong tag, a blocked giver, a giver on another relay. Acked, no row, nothing stored, and no way to tell which from outside', async () => {
  assert.deepEqual((await poll([await message({ key: hex(64, '8') })])).acked, ['e0'], 'a wrong tag');
  assert.deepEqual((await poll([await message()], { origin: () => 'https://other.example' })).acked, ['e0'], 'another relay');
  const row = await getContactByFingerprint(bob.fingerprint, alice.fingerprint);
  await updateContact(row!.id, { blocked: true } as never);
  const r = await poll([await message()]);
  assert.deepEqual([r.acked, r.rows], [['e0'], []], 'a blocked giver');
  assert.equal(await getOutboundGatePass(bob.fingerprint, alice.fingerprint), null);
});

test('G5 what this phone cannot decide stays on the relay: its own origin unknown, another identity open, a store that fails. Not acked, no row; the next poll takes it', async () => {
  const blob = await message();
  assert.deepEqual(await poll([blob], { origin: () => null }), { acked: [], rows: [], asked: 1 });
  assert.deepEqual(await poll([blob], { seam: { accept: async () => { throw new Error('disk'); } } }), { acked: [], rows: [], asked: 1 });
  await setActiveFingerprint(alice.fingerprint);
  assert.deepEqual(await poll([blob]), { acked: [], rows: [], asked: 1 }, 'another identity is open');
  await setActiveFingerprint(bob.fingerprint);
  assert.equal(await linked(), false);
  assert.deepEqual((await poll([blob])).acked, ['e0'], 'control');
  assert.equal(await linked(), true);
});

test('G6 on the v1 mailbox the seam is never asked, even when one is passed', async () => {
  const r = await poll([await message()], { v2: false });
  assert.equal(r.asked, 0);
  assert.equal(await linked(), false);
});

test('G7 a seam whose opener went around the gate is never applied: the body is right, the gate never cleared the blob', async () => {
  let accepted = 0;
  const wire = { setPassId: set.passId } as never;
  const r = await poll([await message()], { seam: { verify: async () => wire, accept: async () => { accepted += 1; return 'taken'; } } });
  assert.deepEqual([accepted, r.rows], [0, []]);
});

test('G8 a lock that lands after the message was opened writes nothing and leaves it on the relay', async () => {
  let ended = false;
  let accepted = 0;
  const accept = async () => { accepted += 1; return 'taken' as const; };
  const blob = await message();
  // The real opener and the real gate: the gate has cleared the blob, so only the lock can stop it.
  const r = await poll([blob], { seam: { accept }, opened: () => { ended = true; }, ended: () => ended });
  assert.deepEqual([ended, accepted, r.acked], [true, 0, []]);
  await poll([blob], { seam: { accept } });
  assert.equal(accepted, 1, 'control: without the lock the same blob is applied');
});

test('G9 the builder makes the seam only with a gate, and the origin it compares with is this build\'s own', () => {
  const src = readFileSync(new URL('./live-book-poll.ts', import.meta.url), 'utf8');
  assert.equal(src.split('buildGiverSetSeam(').length - 1, 2, 'its definition and one use');
  assert.ok(src.includes('giverSet: gate ? buildGiverSetSeam(owner, hybrid, gate, legs, ownBuildOrigin, (blob) => letters.add(blob)) : undefined,'));
  assert.ok(src.includes('ownOrigin: () => string | null = ownBuildOrigin,'));
  assert.equal(ownBuildOrigin('https://svrnty.example/app?x=1'), 'https://svrnty.example');
  assert.equal(ownBuildOrigin('http://localhost:3000'), 'http://localhost:3000');
  for (const bad of ['', 'svrnty.example', 'ftp://svrnty.example']) assert.equal(ownBuildOrigin(bad), null, bad);
});

test('G10 the giver\'s own letter is no ordinary message: it completes the new link and the old set goes on receiving; the first ordinary message under the new one ends the old set', async () => {
  await poll([await message()]); // the first link
  const first = set;
  await commitExtra(() => joinerSetRows(bob.fingerprint, alice.fingerprint, makeFreshJoinerSet(), (d) => { set = d as JoinerSetDecision; }, undefined, undefined, false, 'a new invite'));
  assert.notEqual(set.passId, first.passId);
  const under = async (body: Uint8Array) => sealLivingBookHybrid(buildGatedPlaintext(hexToBytes(set.pass), hexToBytes(set.passId), BOBS_BOX, epochOf(Date.now(), GATE.epochMs), newMsgNonce(), body), bob.publicKeyArmored, bob.pqKemPublicKey);
  const letter = await under(new TextEncoder().encode(encodeGiverSet({ setPassId: set.passId, giverPassId: 'ab'.repeat(16), giverPass: 'cd'.repeat(32), giverPassSeq: 6, giverMailboxId: THEIRS.box, relayOrigin: ORIGIN, giverFingerprint: alice.fingerprint, joinerFingerprint: bob.fingerprint }, set.key)));
  const sets = async () => { const r = await readSecondSets(bob.fingerprint); assert.notEqual(r.state, 'unreadable'); return r.state === 'ok' ? r.value.map((e) => [e.passId, e.state]) : []; };
  const r = await poll([letter]);
  assert.deepEqual([r.acked, r.rows], [['e0'], []]);
  assert.equal((await getOutboundGatePass(bob.fingerprint, alice.fingerprint))?.passId, 'ab'.repeat(16), 'control: the letter was taken');
  assert.deepEqual(await sets(), [[first.passId, 'leaving']], 'what Alice wrote under the old set may still be on its way');
  await poll([await under(new TextEncoder().encode('{}'))]);
  assert.deepEqual(await sets(), [], 'now she writes under the new one: the old set is over');
});
