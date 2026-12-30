// src/lib/sync/consume-mailbox-carrier.test.ts
// The seam from the mailbox to the update carrier (S1 to S16). Real seal, open, gate, pass book and persisted claim store (fake-indexeddb, a test double); the relay is a stub
// and the carrier a stand-in that records what it was handed. Bob owns this device; Alice sends.
// Run: npx tsx --test src/lib/sync/consume-mailbox-carrier.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { CARRIER_LETTER_V1_TYPE, CARRIER_SEALED_SIZES, carrierLetter } from '@/lib/carrier/carrier-letter';
import { carrierMinBytesPerWindow, carrierTransportDepsFor } from '@/lib/carrier/carrier-binding';
import { createCarrierTransport } from '@/lib/carrier/carrier-transport';
import { carrierTakes, createCarrierSeam, type CarrierSeam, type RunningCarrier } from '@/lib/carrier/carrier-seam';
import type { ReceiveResult } from '@/lib/carrier/update-carrier';
import { buildGatedPlaintext } from '@/lib/crypto/gate-frame';
import { newMsgNonce } from '@/lib/crypto/gate-token';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import { addContact, commitExtra, getGateClaimStore, initSessionKey, joinerSetRows, listLiveGatePasses, lockSession, makeFreshJoinerSet, peerOfIssuedGatePass, setActiveFingerprint, storeKey, type JoinerSetDecision } from '@/lib/identity/client-store';
import { CLAIM_LEASE_MS } from './gate-claim-store';
import { createAttributionBook } from './attribution-book';
import { consumeInboundContactUpdates, type ConsumeDeps } from './consume-mailbox';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { buildCarrierSeam, toConsumeV2, type CarrierPollPort } from './live-book-poll';
import { createGateReplayStore, createGateSession, epochOf, type V2GateConfig } from './mailbox-v2-transport';

let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient; // in Bob's book before Alice, with a pass of her own
let set: JoinerSetDecision;
const GATE: V2GateConfig = { epochMs: 3_600_000, envelopeTtlMs: 7 * 24 * 3_600_000 };
const BOX = 'mbx2_' + 'b'.repeat(64);
const letter: CarrierPollPort['letter'] = carrierLetter;
const TYPE = CARRIER_LETTER_V1_TYPE;
const SIZE = CARRIER_SEALED_SIZES[0];
/** The letter's spelling of a cell (RFC 4648 base64, padded), from node's own encoder. */
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const CELL = Uint8Array.from({ length: SIZE }, (_, i) => (i * 7) & 0xff);

before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const realNow = Date.now;
/** The clock goes on by `ms` (the claim's lease is read from it). */
const later = (ms: number) => { const at = Date.now; Date.now = () => at() + ms; };
beforeEach(async () => {
  Date.now = realNow;
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(bob.fingerprint, bob.privateKeyArmored, bob.passphrase);
  await setActiveFingerprint(bob.fingerprint);
  for (const [name, who] of [['Carol', carol], ['Alice', alice]] as const) {
    await addContact(bob.fingerprint, { name, email: '', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'known', metadata: {} } as never);
    await commitExtra(() => joinerSetRows(bob.fingerprint, who.fingerprint, makeFreshJoinerSet(), (d) => { set = d as JoinerSetDecision; })); // Alice's comes last: `set` is hers
  }
});

/** A letter of Alice's under the pass Bob issued to her. */
async function sealed(body: unknown = { type: TYPE, cell: b64(CELL) }): Promise<string> {
  return sealLivingBookHybrid(buildGatedPlaintext(hexToBytes(set.pass), hexToBytes(set.passId), BOX, epochOf(Date.now(), GATE.epochMs), newMsgNonce(), new TextEncoder().encode(JSON.stringify(body))), bob.publicKeyArmored, bob.pqKemPublicKey);
}
type Got = { peer: string; cell: string };
function carrier(answer: (n: number) => ReceiveResult | Promise<ReceiveResult> = () => 'delivered', log: string[] = []) {
  const got: Got[] = [];
  const run: RunningCarrier = { owner: bob.fingerprint, carrier: { receive: async (peer, cell) => { got.push({ peer, cell: bytesToHex(cell) }); log.push('receive'); return answer(got.length); } } };
  return { got, run };
}
interface Ran { acked: string[]; rows: unknown[]; log: string[]; fetches: number }
/** One poll of Bob's mailbox. Every call is a new gate session (a cycle) on the same persisted claim store. */
async function poll(blobs: string[], current: () => RunningCarrier | null, o: { v2?: false; seam?: Partial<CarrierSeam>; opened?: () => void; ended?: () => boolean; ids?: string[]; log?: string[] } = {}): Promise<Ran> {
  const out: Ran = { acked: [], rows: [], log: o.log ?? [], fetches: 0 };
  const owner = { fingerprint: bob.fingerprint, publicKeyArmored: bob.publicKeyArmored, privateKeyArmored: bob.privateKeyArmored, passphrase: bob.passphrase, ...(o.ended ? { cycle: { get ended() { return o.ended!(); } } as never } : {}) };
  const session = createGateSession({ mailboxId: BOX, config: GATE, book: () => listLiveGatePasses(bob.fingerprint), persisted: getGateClaimStore(bob.fingerprint), takes: carrierTakes(TYPE, bob.fingerprint, current) });
  const v2 = toConsumeV2({ mailboxId: BOX, signPoll: async () => ({}), signAck: async () => ({}) }, session, createAttributionBook());
  const seam: CarrierSeam = { ...buildCarrierSeam({ ...owner, cycle: undefined }, { secrets: bob.hybrid.secrets, myFp: bob.hybrid.myFp }, session, { current, letter }), ...o.seam };
  const deps: ConsumeDeps = {
    owner, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay',
    carrier: { verify: async (b) => { const w = await seam.verify(b); if (w) o.opened?.(); return w; }, accept: (w) => seam.accept(w) },
    deadLetter: { record: async (r) => { out.rows.push(r); return r; }, clear: async () => {} },
    fetchImpl: (async (url: string, init?: RequestInit) => {
      out.fetches += 1;
      if (String(url).includes('/queue')) return new Response(JSON.stringify(blobs.map((blob, i) => ({ envelope_id: o.ids?.[i] ?? `e${i}`, blob }))), { status: 200 });
      out.log.push('ack');
      out.acked.push(...(JSON.parse(String(init?.body)) as { envelope_ids: string[] }).envelope_ids);
      return new Response('{}', { status: 200 });
    }) as unknown as typeof fetch,
    ...(o.v2 === false ? {} : { v2: { ...v2, settle: async (b: string) => { out.log.push('settle'); await v2.settle!(b); } } }),
  };
  await consumeInboundContactUpdates(deps);
  return out;
}

test('S1 the running tab: handed over once, to the pass\'s contact, byte for byte; settled before the ack; no row', async () => {
  const log: string[] = [];
  const c = carrier(undefined, log);
  const r = await poll([await sealed()], () => c.run, { log });
  assert.deepEqual(c.got, [{ peer: alice.fingerprint, cell: bytesToHex(CELL) }]);
  assert.deepEqual([r.acked, r.rows, r.log], [['e0'], [], ['receive', 'settle', 'ack']]);
});

test('S2 the contact is the one the pass was issued to, not the first in the book; a letter that names somebody is not of the form', async () => {
  const c = carrier();
  await poll([await sealed()], () => c.run);
  assert.deepEqual(c.got.map((g) => g.peer), [alice.fingerprint]);
  const r = await poll([await sealed({ type: TYPE, cell: b64(CELL), peer: carol.fingerprint })], () => c.run, { ids: ['named'] });
  assert.deepEqual([r.acked, c.got.length], [['named'], 1]);
});

test('S16 the store names the person behind one pass and nothing else: the right one of two, null for an unknown id, a throw when locked', async () => {
  const who = await peerOfIssuedGatePass(bob.fingerprint, set.passId);
  assert.equal(who, alice.fingerprint);
  assert.equal(await peerOfIssuedGatePass(bob.fingerprint, 'f'.repeat(32)), null);
  lockSession();
  await assert.rejects(() => peerOfIssuedGatePass(bob.fingerprint, set.passId), /locked/i);
});

test('S3 every answer of the carrier is final: acked once, never handed over again', async () => {
  for (const a of ['delivered', 'held', 'duplicate', 'ack', 'marker', 'pending', 'refused'] as const) {
    const c = carrier(() => a);
    const blob = await sealed();
    assert.deepEqual((await poll([blob], () => c.run, { ids: [`x-${a}`] })).acked, [`x-${a}`], a);
    await poll([blob], () => c.run, { ids: [`x-${a}`] });
    assert.equal(c.got.length, 1, `${a}: a second listing is no second hand-over`);
  }
});

test('S4 a throw of the carrier leaves the letter: no settle, no ack, no row; it waits out its claim, then the next poll hands it over', async () => {
  const c = carrier((n) => { if (n === 1) throw new Error('disk'); return 'delivered'; });
  const blob = await sealed();
  const first = await poll([blob], () => c.run);
  assert.deepEqual([first.acked, first.rows, first.log.includes('settle')], [[], [], false]);
  later(CLAIM_LEASE_MS - 30_000);
  assert.deepEqual([(await poll([blob], () => c.run)).acked, c.got.length], [[], 1], 'still claimed: not handed over, not acked');
  later(31_000);
  assert.deepEqual((await poll([blob], () => c.run)).acked, ['e0']);
  assert.equal(c.got.length, 2);
});

test('S5 the turn is lost between the yes and the hand-over: the carrier is not called, no settle, no ack; with the turn back it is taken when the claim is over', async () => {
  const c = carrier();
  let turn = true;
  const blob = await sealed();
  const r = await poll([blob], () => (turn ? c.run : null), { opened: () => { turn = false; } }); // the gate has cleared and claimed it by then
  assert.deepEqual([turn, c.got.length, r.acked, r.log.includes('settle')], [false, 0, [], false]);
  later(CLAIM_LEASE_MS + 1_000);
  assert.deepEqual((await poll([blob], () => c.run)).acked, ['e0'], 'control');
  assert.equal(c.got.length, 1);
});

test('S6 another owner\'s carrier runs at the hand-over: never given Bob\'s letter', async () => {
  const c = carrier();
  const other = carrier();
  let switched = false;
  const r = await poll([await sealed()], () => (switched ? { ...other.run, owner: alice.fingerprint } : c.run), { opened: () => { switched = true; } });
  assert.deepEqual([switched, c.got.length, other.got.length, r.acked], [true, 0, 0, []]);
});

test('S7 a lock while receive runs: no ack before it has ended, and none when it ends in a throw', async () => {
  const log: string[] = [];
  let end!: (e: Error) => void;
  let started!: () => void;
  const inside = new Promise<void>((res) => { started = res; });
  const c = carrier(() => new Promise<ReceiveResult>((_, rej) => { end = rej; started(); }), log);
  const p = poll([await sealed()], () => c.run, { log });
  await inside;
  assert.deepEqual(log, ['receive']);
  end(new Error('the carrier is over'));
  assert.deepEqual((await p).acked, []);
});

test('S8 a tab that doesn\'t run the carrier leaves the letter unclaimed: another tab takes it at once', async () => {
  const c = carrier();
  const blob = await sealed();
  const r = await poll([blob], () => null);
  assert.deepEqual([r.acked, r.rows, r.log], [[], [], []]);
  assert.deepEqual((await poll([blob], () => c.run)).acked, ['e0'], 'at once: it was never claimed');
  assert.equal(c.got.length, 1);
  const kept = carrier(() => { throw new Error('disk'); });
  assert.equal(r.fetches, (await poll([await sealed()], () => kept.run)).fetches, 'no request more than for any letter that stays');
});

test('S9 the carrier\'s type without a cell of its form is consumed quietly and never handed over', async () => {
  const c = carrier();
  const bad = [{ type: TYPE }, { type: TYPE, cell: '' }, { type: TYPE, cell: 'zz' }, { type: TYPE, cell: b64(CELL) + 'AAAA' }, { type: TYPE, cell: bytesToHex(CELL) }, { type: TYPE, cell: 7 }];
  const r = await poll(await Promise.all(bad.map((b) => sealed(b))), () => c.run);
  assert.deepEqual([r.acked.sort(), r.rows, c.got.length], [['e0', 'e1', 'e2', 'e3', 'e4', 'e5'], [], 0]);
});

test('S10 the question needs the persisted replay store: a session with the in-memory one refuses to be made', () => {
  const c = carrier();
  assert.throws(() => createGateSession({ mailboxId: BOX, config: GATE, book: async () => [], dedupe: createGateReplayStore(), takes: carrierTakes(TYPE, bob.fingerprint, () => c.run) }), /persisted/);
});

test('S11 one letter listed under two envelope ids: handed over once, both acked', async () => {
  const c = carrier();
  const blob = await sealed();
  const r = await poll([blob, blob], () => c.run);
  assert.deepEqual([r.acked.sort(), c.got.length], [['e0', 'e1'], 1]);
});

test('S12 only the poll names the seam, only the app\'s own start (off until Know\'s switch) hands the poll a carrier, and on the v1 mailbox it is never asked', async () => {
  const files = (dir: string): string[] => readdirSync(dir).flatMap((n) => { const p = join(dir, n); return statSync(p).isDirectory() ? files(p) : /\.tsx?$/.test(n) && !/\.test\.tsx?$/.test(n) ? [p] : []; });
  const src = join(__dirname, '../..');
  const naming = files(src).filter((f) => /carrier-seam'/.test(readFileSync(f, 'utf8'))).map((f) => f.slice(src.length + 1)).sort();
  assert.deepEqual(naming, ['lib/sync/consume-mailbox.ts', 'lib/sync/live-book-poll.ts']);
  const passing = files(src).filter((f) => !f.endsWith('live-book-poll.ts') && /CarrierPollPort|buildCarrierSeam/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(passing.map((f) => f.slice(src.length + 1)), ['lib/trust/carrier-app.ts']);
  const c = carrier();
  await poll([await sealed()], () => c.run, { v2: false });
  assert.equal(c.got.length, 0);
});

test('S13 a lock that lands after the letter was opened: nothing is handed over and it stays on the relay', async () => {
  const c = carrier();
  let ended = false;
  const r = await poll([await sealed()], () => c.run, { opened: () => { ended = true; }, ended: () => ended });
  assert.deepEqual([ended, c.got.length, r.acked], [true, 0, []]);
});

test('S14 a seam whose opener went around the gate is never applied', async () => {
  const c = carrier();
  let accepted = 0;
  const blob = await sealed();
  await poll([blob], () => c.run, { seam: { verify: async () => ({ blob, cell: CELL }), accept: async () => { accepted += 1; return 'taken'; } } });
  assert.deepEqual([accepted, c.got.length], [0, 0]);
});

test('S15 a pass that left the book between the gate and the hand-over (a Remove) names nobody: consumed quietly, not handed over', async () => {
  const c = carrier();
  const seam = createCarrierSeam({ owner: bob.fingerprint, current: () => c.run, open: async () => ({ cell: CELL }), passOf: () => set.passId, peerOfPass: async () => null, now: () => 0 });
  assert.equal(await seam.accept({ blob: 'x', cell: CELL }), 'refused');
  const unread = createCarrierSeam({ owner: bob.fingerprint, current: () => c.run, open: async () => ({ cell: CELL }), passOf: () => set.passId, peerOfPass: async () => { throw new Error('unreadable'); }, now: () => 0 });
  await assert.rejects(unread.accept({ blob: 'x', cell: CELL }), 'a book that can\'t be read is no answer');
  assert.equal(c.got.length, 0);
});

test('S17 the whole road: the binding\'s own transport posts the cell, and Bob\'s poll hands exactly that cell to his carrier, from Alice', async () => {
  const posted: { mailbox_id: string; blob: string }[] = [];
  const t = createCarrierTransport(carrierTransportDepsFor(alice.fingerprint, {
    recipient: async (peer) => (peer === bob.fingerprint ? { publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, dids: ['did:svrnty:bob'] } : null),
    isLatched: async () => false,
    keysUnsettled: async (dids) => dids.map(() => false),
    gate: GATE as never,
    // the plan Alice's planner makes from the pass Bob issued her (the planner itself is tested in v2-send-route): this seam stands in for it
    route: (async ({ body }: { body: Uint8Array }) => ({ kind: 'v2', mailboxId: BOX, plaintext: buildGatedPlaintext(hexToBytes(set.pass), hexToBytes(set.passId), BOX, epochOf(Date.now(), GATE.epochMs), newMsgNonce(), body) })) as never,
    fetch: async (_url, init) => { posted.push(JSON.parse(String(init.body))); return { status: 200 }; },
    relayBase: 'http://relay.test/api/relay', now: () => Date.now(), count: () => {},
    maxPerWindow: 8, smallReserveCells: 1, maxBytesPerWindow: carrierMinBytesPerWindow(1), windowMs: 60_000, postTimeoutMs: 1000, callBudgetMs: 3000, restMs: 60_000, holdMs: 60_000,
  }));
  const replies = await t.depositBatch([{ peer: bob.fingerprint, sealed: CELL }]);
  assert.deepEqual(replies.map((r) => r.mailboxAck), [true], 'posted and acked by the relay stub');
  assert.equal(posted.length, 1);
  assert.equal(posted[0].mailbox_id, BOX, 'to the box the plan named');
  const c = carrier();
  const r = await poll([posted[0].blob], () => c.run);
  assert.deepEqual(c.got, [{ peer: alice.fingerprint, cell: bytesToHex(CELL) }], 'handed over once, to the pass\'s contact, byte for byte');
  assert.deepEqual([r.acked, r.rows], [['e0'], []]);
  assert.equal(new TextEncoder().encode(posted[0].blob).length, t.storedSize(CELL.length), 'the stored size the carrier counted is the envelope as posted');
});
