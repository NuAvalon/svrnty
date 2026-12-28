// src/lib/sync/live-book-poll-v2.test.ts
// 2B-4b-2b: the BUILDER side of the v2 mailbox, DARK. One wrap point for the gate, a classical leg that refuses on v2, a builder that builds only when ALL FOUR
// conditions hold, the own mailbox zeroed when the cycle drops or the build fails, and a DUAL POLL whose two cycles are independent: a v2 failure never stops v1
// and never lets the account read "Caught up"; a v1 failure never skips v2. Nothing here turns v2 on: the live flag is a constant false.
// Run: npx tsx --test src/lib/sync/live-book-poll-v2.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readKey } from 'openpgp';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import type { NoteWireV0 } from '@/lib/messaging/types';
import { sealNoteClassicalFixture } from '@/lib/messaging/seal-classical-fixture';
import { initSessionKey, issueGatePass, lockSession, storeMailboxAuthRoot, getGateClaimStore } from '@/lib/identity/client-store';
import { mailboxRootFromMasterSecret } from '@/lib/crypto/mailbox-auth-seed';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import { __resetPollStatusForTest, getPollRefusedReport, REFUSED_POLLS_BEFORE_NOTICE } from '@/lib/notes/poll-status-events';
import { consumeInboundContactUpdates, type ConsumeDeps, type ConsumeV2, type ConsumeV2Verdict, type NoteResponseSeam } from './consume-mailbox';
import { ClaimSaltStale, type ClaimAnswer } from './gate-claim-store';
import { buildGatedPlaintext } from '@/lib/crypto/gate-frame';
import { deriveMailboxIdV2, generateMailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { createAttributionBook } from './attribution-book';
import { isMailboxV2Live, createGateReplayStore, deriveOwnMailboxV2, _secretBuffersForTests, _createGateSessionWithClockForTests, type GateSession, type V2GateConfig } from './mailbox-v2-transport';
import { makeUnlockCycle, type UnlockCycle } from '@/lib/crypto/unlock-cycle';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import type { GatedEnvelopeOpener } from './hybrid-dual-read';
import {
  openHybridForCycle,
  buildNoteSeam,
  buildReceiptSeam,
  buildContactUpdateDecrypt,
  cycleDroppingHybrid,
  guardOwnForBuild,
  worseStatus,
  toConsumeV2,
  createV2PollerState,
  releaseV2PollerState,
  sweepAfterCycle,
  buildConsumeDepsV2,
  _buildConsumeDepsV2WithForTests,
  _runV2CycleForTests,
  _resetRequestSharesForTests,
  passKeyOf,
  pollLiveBookOnce,
  startLiveBookPolling,
  v2OffsetMs,
  V2_CYCLE_DEADLINE_MS,
  V2_OFFSET_MIN_MS,
  V2_OFFSET_MAX_MS,
  type PollOnceStatus,
  type PollTimers,
} from './live-book-poll';

// These tests poll far faster than real time: every look at the clock is a new minute, so this app's own limit of requests is not what they meet (consume-mailbox-pages.test.ts has it).
let minute = 0;
_resetRequestSharesForTests(() => (minute += 61_000));

const REPO = join(__dirname, '..', '..', '..');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CFG: V2GateConfig = { epochMs: 1000, envelopeTtlMs: 3000 };
const V2ID = 'mbx2_builder_test';
const NOW = '2026-10-30T12:00:00.000Z';
const HYBRID = JSON.stringify({ v: 1, alg: 'X25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM', mailbox_fp: 'ab'.repeat(32), epk: 'e', kem_ct: 'k', nonce: 'n', ct: 'c' });
const fakeNoteWire = (from = 'BOBFP'): NoteWireV0 => ({ type: NOTE_WIRE_TYPE, note_id: 'n1', thread_id: 't1', from_fingerprint: from, sent_at: '2026-10-09T00:00:00.000Z', body: 'hello over the wire', participant_kind: 'human' });

let alice: HybridRecipient;
let OWNER: ConsumeDeps['owner'];
before(async () => {
  alice = await mintHybridRecipient();
  const passphrase = 'pw-v2-builder';
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name: 'b', email: 'b@x.test' }],
    passphrase,
    format: 'armored',
  });
  OWNER = { fingerprint: (await readKey({ armoredKey: publicKey })).getFingerprint().toUpperCase(), publicKeyArmored: publicKey, privateKeyArmored: privateKey, passphrase };
});
const aliceOwner = (): ConsumeDeps['owner'] => ({ fingerprint: alice.fingerprint, publicKeyArmored: alice.publicKeyArmored, privateKeyArmored: alice.privateKeyArmored, passphrase: alice.passphrase });

/** A stand-in for the gate session: records how it was used; its wrapped opener is whatever the test says. */
function fakeGate(opener: GatedEnvelopeOpener = async () => null) {
  const calls = { wrap: 0 };
  const gate: GateSession = {
    wrap: () => {
      calls.wrap++;
      return opener;
    },
    passOf: () => null,
    verdictOf: () => null,
    bind: () => undefined,
    settle: async () => undefined,
    takeCounts: () => ({}),
    takesLeft: () => false,
  };
  return { gate, calls };
}

// ---- the wrap point and the refusing classical leg ----

test('B1 openHybridForCycle: with a gate the opener IS the gate\'s wrapped opener (the one wrap point); without a gate no wrap happens (control)', async () => {
  const wrapped: GatedEnvelopeOpener = async () => new Uint8Array([7]);
  const g = fakeGate(wrapped);
  const open = openHybridForCycle({}, alice.hybrid, g.gate);
  assert.equal(open, wrapped, 'exactly what the gate returned, nothing in between');
  assert.equal(g.calls.wrap, 1);
  const g0 = fakeGate(wrapped);
  const plain = openHybridForCycle({}, alice.hybrid);
  assert.notEqual(plain, wrapped);
  assert.equal(g0.calls.wrap, 0, 'no gate: nothing was wrapped');
});

test('B2 note seam: a REAL classical note blob that opens without a gate is REFUSED with one (no classical fallback on v2); the hybrid leg goes through the gate\'s opener', async () => {
  const blob = await sealNoteClassicalFixture(fakeNoteWire(), alice.publicKeyArmored);
  const control = buildNoteSeam(aliceOwner(), undefined, alice.hybrid);
  assert.equal((await control.verify(blob))?.note_id, 'n1', 'control: the classical leg opens it');
  const g = fakeGate(async () => null);
  const gated = buildNoteSeam(aliceOwner(), undefined, alice.hybrid, undefined, undefined, undefined, g.gate);
  assert.equal(await gated.verify(blob), null, 'with a gate the classical leg refuses');
  // the hybrid leg: a package-shaped blob goes to the gate's wrapped opener, whose body is parsed as the note
  const body = new TextEncoder().encode(JSON.stringify(fakeNoteWire()));
  const g2 = fakeGate(async () => body);
  const viaGate = buildNoteSeam(aliceOwner(), undefined, alice.hybrid, undefined, undefined, undefined, g2.gate);
  assert.equal((await viaGate.verify(HYBRID))?.note_id, 'n1', 'the hybrid leg reads what the GATE returned');
});

test('B3 receipt seam (hybrid only): with a gate its opener is the gate\'s wrapped opener; without one nothing is wrapped (control)', () => {
  const g = fakeGate();
  buildReceiptSeam(aliceOwner(), alice.hybrid, undefined, undefined, g.gate);
  assert.equal(g.calls.wrap, 1);
  const g0 = fakeGate();
  buildReceiptSeam(aliceOwner(), alice.hybrid);
  assert.equal(g0.calls.wrap, 0);
});

test('B4 contact-update decrypt: with a gate the classical leg is a REFUSING leg (the classical decryptor is never called); without one it is the fallback it always was (control)', async () => {
  let classicalCalls = 0;
  const classical = (async () => {
    classicalCalls++;
    return 'OPENED';
  }) as never;
  const g = fakeGate();
  const gated = buildContactUpdateDecrypt(aliceOwner(), alice.hybrid, classical, undefined, g.gate);
  assert.equal(await gated('-----BEGIN PGP MESSAGE-----\nclassical'), null);
  assert.equal(classicalCalls, 0, 'the classical decryptor never ran on v2');
  assert.equal(g.calls.wrap, 1, 'and its hybrid leg is the gate\'s wrapped opener');
  const plain = buildContactUpdateDecrypt(aliceOwner(), alice.hybrid, classical);
  assert.equal(await plain('-----BEGIN PGP MESSAGE-----\nclassical'), 'OPENED');
  assert.equal(classicalCalls, 1, 'control: without a gate the classical leg is the fallback');
});

// ---- the adapter, the guard, the drop hook ----

test('B5 toConsumeV2: id and signers pass through, the verdict is the session\'s own answer (accepted, refused, fault, unseen) read ONCE per call, counts pass through, the book is the poller\'s', async () => {
  const asked: string[] = [];
  const answers: Record<string, ConsumeV2Verdict | null> = { a: { kind: 'accepted' }, p: { kind: 'policy', reason: 'no-match' }, f: { kind: 'fault', cause: 'book' }, u: null };
  const session = { verdictOf: (b: string) => (asked.push(b), answers[b] ?? null), takeCounts: () => ({ 'no-match': 1 }), takesLeft: () => asked.length === 4 };
  const own = { mailboxId: V2ID, signPoll: async () => ({ h: 'poll' }), signAck: async (ids: string[]) => ({ h: `ack:${ids.length}` }) };
  const book = createAttributionBook();
  const c: ConsumeV2 = toConsumeV2(own, session as never, book);
  assert.equal(c.mailboxId, V2ID);
  assert.deepEqual(await c.signPoll(1), { h: 'poll' });
  assert.deepEqual(await c.signAck(['x', 'y'], 1), { h: 'ack:2' });
  for (const k of ['a', 'p', 'f', 'u']) assert.deepEqual(c.verdictOf(k), answers[k], k);
  assert.deepEqual(asked, ['a', 'p', 'f', 'u'], 'one read per call, none added');
  assert.equal(c.takesLeft?.(), true, 'and so is whether this tab takes what it left');
  asked.pop();
  assert.equal(c.takesLeft?.(), false, 'asked anew each time');
  assert.deepEqual(c.takeCounts(), { 'no-match': 1 });
  assert.equal(c.attribution, book);
});

test('B7 the own mailbox is ZEROED: guardOwnForBuild drops it when the build throws or builds nothing, and leaves it for the cycle when the build succeeds; the cycle\'s drop calls it exactly once', async () => {
  const mk = () => {
    const c = { drops: 0 };
    return { c, own: { drop: () => void c.drops++ } };
  };
  const a = mk();
  await assert.rejects(guardOwnForBuild(a.own, async () => { throw new Error('build died'); }), /build died/);
  assert.equal(a.c.drops, 1, 'a throwing build drops it');
  const b = mk();
  assert.equal(await guardOwnForBuild(b.own, async () => null), null);
  assert.equal(b.c.drops, 1, 'a build that yields nothing drops it');
  const c2 = mk();
  assert.equal(await guardOwnForBuild(c2.own, async () => 'deps'), 'deps');
  assert.equal(c2.c.drops, 0, 'a successful build keeps it for the cycle');
  const d = mk();
  let baseDrops = 0;
  const base = { ended: false, key: async () => ({ privateKey: 'k', passphrase: 'p' }), drop: () => void baseDrops++ } as unknown as UnlockCycle;
  const cycle = cycleDroppingHybrid(base, () => undefined, () => d.own.drop());
  cycle.drop();
  assert.deepEqual([baseDrops, d.c.drops], [1, 1], 'the cycle\'s drop ends the cycle AND drops the own mailbox');
  const plain = cycleDroppingHybrid(base, () => undefined);
  plain.drop();
  assert.equal(d.c.drops, 1, 'control: without the hook nothing else is dropped');
});

test('B6 buildConsumeDepsV2 builds only when ALL FOUR hold, each missing alone gives null before any vault work: flag off (the real flag), no explicit gate config, no kem pub, no stored root', async () => {
  const state = createV2PollerState();
  const ident = (kem?: string) => ({ identity: { fingerprint: 'F'.repeat(40), public_key: OWNER.publicKeyArmored }, ...(kem ? { post_quantum: { kem_public_key: kem, sig_public_key: 's' } } : {}) });
  assert.equal(await buildConsumeDepsV2(ident('k'), { gate: CFG, state }), null, 'the REAL flag is a constant false');
  assert.equal(await _buildConsumeDepsV2WithForTests(ident('k'), { state } as never, true), null, 'no explicit gate config (there is no default)');
  assert.equal(await _buildConsumeDepsV2WithForTests(ident(), { gate: CFG, state }, true), null, 'no kem pub: v2 is hybrid only');
  await initSessionKey('pw-builder-test');
  assert.equal(await _buildConsumeDepsV2WithForTests(ident('k'), { gate: CFG, state }, true), null, 'no stored root');
  releaseV2PollerState(state);
});

// ---- the dual poll ----

const okStore = { lookup: async () => null, persist: async () => {} };
const noteSeam = (blob: string): NoteResponseSeam => ({
  verify: async (b) => (b === blob ? ({ type: NOTE_WIRE_TYPE, note_id: `n-${blob}`, thread_id: 't1', from_fingerprint: 'CLAIMED', sent_at: NOW, body: 'x', participant_kind: 'human' } as never) : null),
  accept: async (w) => ({ note_id: w.note_id, thread_id: 't1', from_fingerprint: 'AB'.repeat(20) }) as never,
});
/** One relay for one mailbox: lists one envelope (not in the listing right after its ack; the next round gets it again), records polls and acks into the shared order log. */
function relay(tag: string, order: string[], opts: { blob?: string; status?: number; throws?: boolean } = {}) {
  const log = { polls: 0, acks: [] as string[], pollHeaders: [] as unknown[] };
  const blob = opts.blob ?? `${tag}-note`;
  let justAcked = false;
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (opts.throws) throw new Error(`${tag} network down`);
    if (String(url).includes('/queue')) {
      log.polls++;
      log.pollHeaders.push(init?.headers);
      order.push(`${tag}:poll`);
      if (opts.status && opts.status !== 200) return new Response('{}', { status: opts.status });
      const left = justAcked ? [] : [{ envelope_id: `${tag}-e1`, blob }];
      justAcked = false;
      return new Response(JSON.stringify(left), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    const ids = JSON.parse(String(init?.body ?? '{}')).envelope_ids as string[];
    log.acks.push(...ids);
    justAcked = true;
    order.push(`${tag}:ack`);
    return new Response(JSON.stringify({ deleted: ids.length }), { status: 200 });
  }) as unknown as typeof fetch;
  return { log, fetchImpl, blob };
}
const v1Deps = (r: ReturnType<typeof relay>): ConsumeDeps => ({ owner: OWNER, decrypt: async () => null, store: okStore, relayBase: 'http://relay.test/api/relay', now: () => NOW, fetchImpl: r.fetchImpl, note: noteSeam(r.blob) });
const v2Deps = (r: ReturnType<typeof relay>, extra: Partial<ConsumeDeps> = {}): ConsumeDeps => {
  const v2: ConsumeV2 = {
    mailboxId: V2ID,
    signPoll: async () => ({ 'x-owner-auth-v2': 'poll' }),
    signAck: async () => ({ 'x-owner-auth-v2': 'ack' }),
    verdictOf: () => ({ kind: 'accepted' }),
    takeCounts: () => ({}),
    attribution: createAttributionBook(),
  };
  return { ...v1Deps(r), v2, ...extra };
};
const IDENT = { identity: { fingerprint: 'F'.repeat(40), public_key: 'pub' } };
const noSleep = async (): Promise<void> => {};

test('B8 ISOLATION (v2 never hurts v1): a v2 builder that THROWS, a v2 consume that THROWS and a v2 relay that REFUSES each leave v1 polled, accepted and acked, and the account is NEVER "ok" ("Caught up")', async () => {
  const cases: Array<[string, (order: string[]) => Parameters<typeof pollLiveBookOnce>[1]]> = [
    ['the v2 builder throws', (order) => ({ buildDeps: async () => v1Deps(relay('v1', order)), buildDepsV2: async () => { throw new Error('v2 builder died'); }, v2: { gate: CFG }, sleep: noSleep })],
    ['the v2 consume throws', (order) => ({ buildDeps: async () => v1Deps(relay('v1', order)), buildDepsV2: async () => v2Deps(relay('v2', order, { throws: true })), v2: { gate: CFG }, sleep: noSleep })],
    ['the v2 relay refuses (401)', (order) => ({ buildDeps: async () => v1Deps(relay('v1', order)), buildDepsV2: async () => v2Deps(relay('v2', order, { status: 401 })), v2: { gate: CFG }, sleep: noSleep })],
  ];
  for (const [name, mk] of cases) {
    __resetPollStatusForTest();
    const order: string[] = [];
    const v1 = relay('v1', order);
    const opts = { ...mk(order), buildDeps: async () => v1Deps(v1) };
    const status = await pollLiveBookOnce(IDENT, opts);
    assert.deepEqual(v1.log.acks, ['v1-e1'], `${name}: v1 was polled and its mail acked`);
    assert.notEqual(status, 'ok', `${name}: never "Caught up"`);
  }
});

test('B8b the SCHEDULED tick is isolated the same way: a v2 builder that throws leaves v1 acked and the loop ALIVE (the next poll is scheduled)', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  const delays: number[] = [];
  const timers: PollTimers = { set: (_fn, ms) => (delays.push(ms), { ms }), clear: () => {} };
  let v2Asked = 0;
  const h = startLiveBookPolling(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => { v2Asked++; throw new Error('v2 builder died'); }, v2: { gate: CFG }, sleep: noSleep, timers, random: () => 0.5 });
  await until(() => v1.log.acks.length > 0 && delays.length > 0 && v2Asked > 0);
  h.stop();
  assert.ok(v2Asked >= 1, 'the v2 builder WAS asked (and died)');
  assert.deepEqual(v1.log.acks, ['v1-e1'], 'v1 acked');
  assert.ok(delays.length > 0, 'the next poll was scheduled: one bad v2 cycle did not end the loop');
});

test('B9 ISOLATION (v1 never hides v2): a v1 poll that THROWS does not skip the v2 cycle (v2 is polled and its mail acked), and the v1 error still propagates to the caller', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order, { throws: true });
  const v2 = relay('v2', order);
  await assert.rejects(pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => v2Deps(v2), v2: { gate: CFG }, sleep: noSleep }), /v1 network down/);
  assert.deepEqual(v2.log.acks, ['v2-e1'], 'v2 still ran, accepted and acked');
});

test('B10 worseStatus: "ok" only when BOTH are ok; the worse of two otherwise, in the order ok < checked-waiting < busy < unreadable < rejected < locked; symmetric and idempotent', () => {
  const order: PollOnceStatus[] = ['ok', 'checked-waiting', 'busy', 'unreadable', 'rejected', 'locked'];
  for (let i = 0; i < order.length; i++) {
    assert.equal(worseStatus(order[i], order[i]), order[i], 'idempotent');
    for (let j = 0; j < order.length; j++) {
      assert.equal(worseStatus(order[i], order[j]), order[Math.max(i, j)], `${order[i]} vs ${order[j]}`);
      assert.equal(worseStatus(order[i], order[j]), worseStatus(order[j], order[i]), 'symmetric');
    }
  }
});

test('B11 CONTROL: with v2 absent (every production run today) there is ONE round, no v2 builder call, and the status is v1\'s own', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  let v2Builds = 0;
  const status = await pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => (v2Builds++, null) });
  assert.equal(v2Builds, 0, 'no v2 opts: the v2 builder is never even asked');
  assert.deepEqual(order, ['v1:poll', 'v1:ack', 'v1:poll']);
  assert.equal(status, 'ok');
});

test('B12 v1 runs FIRST and UNGATED: its envelope is consumed with no verdict at all, and every v1 call precedes the first v2 call', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  const v2 = relay('v2', order);
  const status = await pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => v2Deps(v2), v2: { gate: CFG }, sleep: noSleep });
  assert.deepEqual(order, ['v1:poll', 'v1:ack', 'v1:poll', 'v2:poll', 'v2:ack', 'v2:poll']);
  assert.equal(status, 'ok', 'both cycles ok: the account may read "Caught up"');
});

test('B14 DARK BY DEFAULT: even with an explicit gate config, the real builder returns null while the live flag is false, so only v1 is ever polled', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  const status = await pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), v2: { gate: CFG }, sleep: noSleep });
  assert.deepEqual(order, ['v1:poll', 'v1:ack', 'v1:poll']);
  assert.equal(status, 'ok');
});

test('B16 LK-1 the v2 cycle is DECORRELATED from v1: its own fetch with NO request header in common with v1 (an ack POST\'s default content-type excepted, stated), and it starts after an offset DRAWN PER TICK inside [MIN, MAX], never right after v1', async () => {
  const delays: number[] = [];
  const results: Array<{ v1: unknown; v2: unknown; order: string[] }> = [];
  for (const r of [0.1, 0.9]) {
    __resetPollStatusForTest();
    const order: string[] = [];
    const v1 = relay('v1', order);
    const v2 = relay('v2', order);
    const sleep = async (ms: number) => {
      delays.push(ms);
      order.push('sleep');
    };
    await pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => v2Deps(v2), v2: { gate: CFG }, sleep, random: () => r });
    results.push({ v1: v1.log.pollHeaders[0], v2: v2.log.pollHeaders[0], order });
  }
  for (const x of results) assert.deepEqual(x.order, ['v1:poll', 'v1:ack', 'v1:poll', 'sleep', 'v2:poll', 'v2:ack', 'v2:poll'], 'v1, then a pause, then v2: never right after');
  assert.equal(delays.length, 2);
  for (const d of delays) assert.ok(d >= V2_OFFSET_MIN_MS && d <= V2_OFFSET_MAX_MS && d > 0, `offset ${d} inside [${V2_OFFSET_MIN_MS}, ${V2_OFFSET_MAX_MS}]`);
  assert.notEqual(delays[0], delays[1], 'drawn PER TICK: two ticks, two offsets');
  assert.equal(v2OffsetMs(() => 0), V2_OFFSET_MIN_MS);
  assert.equal(v2OffsetMs(() => 0.9999999), V2_OFFSET_MAX_MS);
  const h1 = results[0].v1 as Record<string, string>;
  const h2 = results[0].v2 as Record<string, string>;
  assert.notEqual(h1, h2, 'not the same headers object');
  assert.ok(h1 && h2 && Object.keys(h2).length > 0);
  const shared = Object.keys(h2).filter((k) => k in h1);
  assert.deepEqual(shared, [], 'the two requests share NO header name at all (a GET carries only its own signed auth header)');
  assert.equal('x-owner-auth-v2' in h1, false, 'the v2 auth header is absent from the v1 request');
  assert.equal(h2['x-owner-auth-v2'], 'poll', 'the v2 request carries its own auth header');
  assert.equal(Object.keys(h1).some((k) => k in h2), false, 'and none of the v1 headers appears on the v2 request');
});

test('B10b the poll\'s status is the WORSE of the two cycles in BOTH directions: v1 refused + v2 ok => rejected (never ok), v1 ok + v2 refused => rejected', async () => {
  for (const [name, v1Status, v2Status] of [['v1 refused, v2 ok', 401, 200], ['v1 ok, v2 refused', 200, 401]] as const) {
    __resetPollStatusForTest();
    const order: string[] = [];
    const v1 = relay('v1', order, { status: v1Status });
    const v2 = relay('v2', order, { status: v2Status });
    const status = await pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => v2Deps(v2), v2: { gate: CFG }, sleep: noSleep });
    assert.equal(status, 'rejected', name);
  }
});

test('B17 W-sess and the poller\'s state, pinned in the source (the positive build needs the vault, so a test cannot run it): ONE gate session is created INSIDE buildConsumeDeps (per cycle, never at module level) with the poller\'s replay store, the adapter gets the poller\'s attribution book, v2 passes NO joiner seam, and stop() releases the poller\'s state', () => {
  const code = noComments(readFileSync(join(REPO, 'src/lib/sync/live-book-poll.ts'), 'utf8'));
  const start = code.indexOf('export async function buildConsumeDeps(');
  const end = code.indexOf('export async function guardOwnForBuild');
  assert.ok(start > 0 && end > start, 'the builder region was found');
  assert.equal((code.match(/createGateSession\(/g) ?? []).length, 1, 'exactly one session constructor call');
  const at = code.indexOf('createGateSession(');
  assert.ok(at > start && at < end, 'and it sits INSIDE buildConsumeDeps: a session per cycle, never a module-level one');
  const region = code.slice(start, end);
  assert.match(region, /dedupe: opts\.v2\.state\.dedupe/, 'the replay store is the POLLER\'s, not one made per cycle');
  assert.match(region, /toConsumeV2\(opts\.v2\.own, gate, opts\.v2\.state\.attribution, setAnsweredBy\(fingerprint, gate, giverSetAnswered, \(blob\) => letters\.has\(blob\)\)\)/, 'the attribution book is the POLLER\'s, and the giver\'s letter is no answer');
  assert.match(region, /joiner: gate \? undefined : buildJoinerSeam/, 'v2 passes no joiner seam');
  assert.match(code, /if \(v2State\) releaseV2PollerState\(v2State\)/, 'stop() releases the poller\'s state');
  assert.doesNotMatch(code.slice(0, start), /createGateSession\(|createGateReplayStore\(\)\s*;?\s*\n\s*export async function buildConsumeDeps/, 'nothing at module level builds a session');
});

test('B18 the SCHEDULED tick reports the WORSE of the two cycles: three ticks with v1 healthy and v2 REFUSED raise the refusal notice (a v2 failure is not silence); the same ticks with v2 healthy do not; the tick still reports v1 alone when v2 is absent', async () => {
  const ticks = async (v2Status: number | null) => {
    __resetPollStatusForTest();
    for (let i = 0; i < REFUSED_POLLS_BEFORE_NOTICE; i++) {
      const order: string[] = [];
      const v1 = relay('v1', order);
      const v2 = relay('v2', order, { status: v2Status ?? 200 });
      const delays: number[] = [];
      const timers: PollTimers = { set: (_fn, ms) => (delays.push(ms), { ms }), clear: () => {} };
      const h = startLiveBookPolling(IDENT, { buildDeps: async () => v1Deps(v1), ...(v2Status === null ? {} : { buildDepsV2: async () => v2Deps(v2), v2: { gate: CFG }, sleep: noSleep }), timers, random: () => 0.5 });
      await until(() => delays.length > 0);
      h.stop();
    }
    return getPollRefusedReport().refused;
  };
  assert.equal(await ticks(401), true, 'v1 ok + v2 refused, three ticks in a row: the notice is raised');
  assert.equal(await ticks(200), false, 'control: v2 healthy: no notice');
  assert.equal(await ticks(null), false, 'control: v2 absent: v1 alone, no notice');
});

// ---- the v2 cycle has a HARD DEADLINE: a v2 fetch that never answers must END the cycle, not stall the poller ----

/** A relay whose v2 poll HANGS until the test releases it; after the release it answers like the normal relay (one envelope), so a LATE answer is observable. */
function hangingRelay(tag: string, order: string[]) {
  const base = relay(tag, order);
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  const signals: Array<AbortSignal | null | undefined> = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (String(url).includes('/queue')) {
      order.push(`${tag}:hang`);
      signals.push(init?.signal);
      await held;
    }
    return (base.fetchImpl as unknown as (u: string, i?: RequestInit) => Promise<Response>)(url, init);
  }) as unknown as typeof fetch;
  return { ...base, fetchImpl, release, signals };
}
/** A deadline the test fires by hand (the injected clock for the cycle's hard deadline); it records the ms it was asked for. */
function manualDeadline() {
  const asked: number[] = [];
  let fire!: () => void;
  const p = new Promise<void>((r) => (fire = r));
  return { asked, fire, deadline: (ms: number): Promise<void> => (asked.push(ms), p) };
}
/** How long a wait in this file may take before it counts as a real hang. It measures the code, not the machine: every wait ends as soon as its answer is there, and a busy
 *  machine has needed more than 3 s. It stays BELOW the cycle's own 30 s deadline (B19c), or a poll that ignored the test's clock would end by itself and look right. */
const HANG_MS = 25_000;
/** Wait until `cond` holds, or until HANG_MS is over. It judges nothing: the test's own checks do. */
const until = async (cond: () => boolean): Promise<void> => {
  for (const end = Date.now() + HANG_MS; !cond() && Date.now() < end; ) await new Promise((r) => setTimeout(r, 5));
};
const within = async <T>(p: Promise<T>, what: string): Promise<T> => {
  let t: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([p, new Promise<never>((_, rej) => (t = setTimeout(() => rej(new Error(`HUNG: ${what}`)), HANG_MS)))]); // a REAL timer: it keeps the loop alive, so a hang reads as this failure, not as a cancelled test
  } finally {
    clearTimeout(t);
  }
};
const waitFor = async (cond: () => boolean, what: string): Promise<void> => {
  await until(cond);
  assert.ok(cond(), what);
};
const PASS_B19 = 'pw-builder-test';
/** v2 deps whose owner cycle really zeroes a REAL own mailbox when it is dropped, and counts every apply (a stored row, a note accepted) so a late answer is visible. */
async function realOwnV2Deps(r: ReturnType<typeof relay>) {
  await initSessionKey(PASS_B19);
  const fp = 'c0'.repeat(32);
  await storeMailboxAuthRoot(fp, { generation: 0, counter: 1, root: mailboxRootFromMasterSecret(randomBytes(32), 0) });
  const own = (await deriveOwnMailboxV2(fp))!;
  const applied = { persists: 0, accepts: 0 };
  const cycle = cycleDroppingHybrid(makeUnlockCycle(OWNER.privateKeyArmored, OWNER.passphrase), () => undefined, () => own.drop());
  const note = noteSeam(r.blob);
  const deps: ConsumeDeps = {
    ...v2Deps(r),
    owner: { ...OWNER, cycle },
    store: { lookup: async () => null, persist: async () => void applied.persists++ },
    note: { ...note, accept: async (w, ...rest) => (applied.accepts++, (note.accept as (...a: unknown[]) => Promise<never>)(w, ...rest)) },
  };
  return { deps, own, applied, secrets: _secretBuffersForTests(own) };
}

test('B19 a v2 fetch that NEVER answers is ENDED by the named deadline: v1 is still reported, the status is not "ok", the own mailbox secrets read ALL ZERO at the deadline, and a LATE answer applies and acks NOTHING; control: a fast v2 is unchanged', async () => {
  __resetPollStatusForTest();
  const unhandled: unknown[] = [];
  const onUnhandled = (e: unknown): void => void unhandled.push(e);
  process.on('unhandledRejection', onUnhandled);
  try {
    const order: string[] = [];
    const v1 = relay('v1', order);
    const v2 = hangingRelay('v2', order);
    const own2 = await realOwnV2Deps(v2);
    const dl = manualDeadline();
    // the builder takes the fetch the cycle hands it (as the real builder does), so the cycle's abort signal really reaches the request
    const run = pollLiveBookOnce(IDENT, { fetchImpl: v2.fetchImpl, buildDeps: async () => v1Deps(v1), buildDepsV2: async (_id, o) => ({ ...own2.deps, fetchImpl: o?.fetchImpl ?? own2.deps.fetchImpl }), v2: { gate: CFG }, sleep: noSleep, v2Deadline: dl.deadline });
    await waitFor(() => order.includes('v2:hang'), 'the v2 poll reached the hanging relay');
    assert.equal(await Promise.race([run, new Promise((r) => setTimeout(() => r('still pending'), 40))]), 'still pending', 'control: BEFORE the deadline the call is still waiting on the hung v2 fetch');
    assert.equal(own2.secrets.some((b) => b.some((x) => x !== 0)), true, 'control: the own mailbox secrets are LIVE while the cycle runs');
    assert.equal(v2.signals.length, 1, 'the v2 request carries a signal');
    assert.equal(v2.signals[0]?.aborted, false, 'control: the request is not aborted before the deadline');
    dl.fire();
    const status = await within(run, 'the poll never returned: the deadline did not end the v2 cycle');
    assert.equal(v2.signals[0]?.aborted, true, 'the deadline ABORTS the hung request (the drop below is what makes a late answer a no-op even if a fetch ignores the signal)');
    assert.deepEqual(dl.asked, [V2_CYCLE_DEADLINE_MS], 'the cycle asked for exactly the NAMED deadline, once');
    assert.deepEqual(v1.log.acks, ['v1-e1'], 'v1 was polled and acked');
    assert.equal(status, 'checked-waiting', 'v1 reported, and the account is NOT "ok" (Caught up): the v2 mailbox state is unknown');
    assert.equal(own2.secrets.every((b) => b.every((x) => x === 0)), true, '(ii) at the deadline BOTH own mailbox secret buffers are zero (read through the test hook, not inferred)');
    v2.release(); // the hung fetch now answers, LATE
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(v2.log.polls, 1, 'the late answer was produced');
    assert.deepEqual(v2.log.acks, [], '(iii) a late answer acks NOTHING');
    assert.deepEqual(own2.applied, { persists: 0, accepts: 0 }, '(iii) and applies NOTHING (no row stored, no note accepted)');
    assert.deepEqual(unhandled, [], 'the abandoned cycle leaves no unhandled rejection');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
  // control: a FAST v2 is unchanged: acked, applied, "ok", and the deadline never fires
  __resetPollStatusForTest();
  const order2: string[] = [];
  const v1b = relay('v1', order2);
  const v2b = relay('v2', order2);
  const never = manualDeadline();
  const fast = await realOwnV2Deps(v2b);
  const ok = await within(pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1b), buildDepsV2: async () => fast.deps, v2: { gate: CFG }, sleep: noSleep, v2Deadline: never.deadline }), 'the fast control hung');
  assert.equal(ok, 'ok');
  assert.deepEqual(v2b.log.acks, ['v2-e1'], 'control: the fast v2 acked');
  assert.equal(fast.applied.accepts, 1, 'control: and applied its note');
});

test('B19d a v2 BUILDER that answers only AFTER the deadline is dropped, not run: the late deps are never polled and their own mailbox secrets are zeroed', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  const v2 = relay('v2', order);
  const late = await realOwnV2Deps(v2);
  let letBuild!: () => void;
  const buildGate = new Promise<void>((r) => (letBuild = r));
  const dl = manualDeadline();
  let asked = 0;
  const run = pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => (asked++, await buildGate, late.deps), v2: { gate: CFG }, sleep: noSleep, v2Deadline: dl.deadline });
  await waitFor(() => asked === 1, 'the v2 builder was asked');
  dl.fire();
  assert.equal(await within(run, 'the poll never returned: a hung builder was not ended by the deadline'), 'checked-waiting');
  assert.equal(late.secrets.some((b) => b.some((x) => x !== 0)), true, 'control: nothing was built yet, the secrets are untouched until the late result arrives');
  letBuild(); // the builder answers LATE
  await waitFor(() => late.secrets.every((b) => b.every((x) => x === 0)), 'the late deps were dropped: their own mailbox secrets are zeroed');
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(v2.log.polls, 0, 'the late deps were never polled');
  assert.deepEqual(late.applied, { persists: 0, accepts: 0 });
});

test('B19e a FAST v2 cycle with the DEFAULT deadline leaves no timer behind (the 30 s deadline timer is cancelled when the cycle finishes first)', async () => {
  __resetPollStatusForTest();
  const timeouts = (): number => process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length;
  const order: string[] = [];
  const v1 = relay('v1', order);
  const v2 = relay('v2', order);
  const fast = await realOwnV2Deps(v2);
  const before = timeouts();
  const status = await within(pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => fast.deps, v2: { gate: CFG }, sleep: noSleep }), 'the fast cycle with the default deadline hung');
  assert.equal(status, 'ok');
  assert.equal(timeouts() <= before, true, `no deadline timer is left running (before ${before}, after ${timeouts()})`);
});

test('B19f a deadline that cannot be ARMED ends the cycle BEFORE anything is built: the v2 builder is never asked (no live cycle is left without a deadline or a handler), v1 is still reported, and the status is not "ok"', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  let asked = 0;
  const status = await within(
    pollLiveBookOnce(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => (asked++, null), v2: { gate: CFG }, sleep: noSleep, v2Deadline: () => { throw new Error('no deadline clock'); } }),
    'the poll hung',
  );
  assert.equal(asked, 0, 'the builder was never asked: the deadline is armed FIRST');
  assert.deepEqual(v1.log.acks, ['v1-e1'], 'v1 was polled and acked');
  assert.equal(status, 'checked-waiting', 'a cycle that could not be bounded is not "Caught up"');
});

test('B19b the SCHEDULED tick survives a hung v2 fetch: after the deadline the tick finishes, the NEXT tick is scheduled and RUNS (v1 polled again), nothing stays in flight', async () => {
  __resetPollStatusForTest();
  const order: string[] = [];
  const v1 = relay('v1', order);
  const v2 = hangingRelay('v2', order);
  const dl = manualDeadline();
  const scheduled: Array<() => void> = [];
  const timers: PollTimers = { set: (fn) => (scheduled.push(fn), { n: scheduled.length }), clear: () => {} };
  const h = startLiveBookPolling(IDENT, { buildDeps: async () => v1Deps(v1), buildDepsV2: async () => (await realOwnV2Deps(v2)).deps, v2: { gate: CFG }, sleep: noSleep, v2Deadline: dl.deadline, timers, random: () => 0.5 });
  try {
    // the first tick starts at once (startLiveBookPolling polls immediately); each tick schedules the next
    await waitFor(() => order.includes('v2:hang'), 'the tick reached the hanging v2 poll');
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(scheduled.length, 0, 'control: BEFORE the deadline no next tick is scheduled (the tick is stuck on the hung v2 fetch)');
    dl.fire();
    await waitFor(() => scheduled.length === 1, 'the next tick was scheduled after the deadline');
    scheduled.shift()!(); // the NEXT tick runs
    await waitFor(() => v1.log.polls >= 3, 'the next tick ran: v1 was polled again (a round with a letter is two requests)');
  } finally {
    h.stop();
    v2.release();
  }
});

test('B19c the deadline is NAMED and PINNED: V2_CYCLE_DEADLINE_MS is 30 s, longer than the largest v2 offset, and the cycle uses it by name (no bare number in the race)', () => {
  assert.equal(V2_CYCLE_DEADLINE_MS, 30_000);
  assert.ok(V2_CYCLE_DEADLINE_MS > V2_OFFSET_MAX_MS, 'the deadline is not shorter than the offset it follows');
  assert.ok(HANG_MS < V2_CYCLE_DEADLINE_MS, 'a wait in these tests gives up before the real deadline could end a hung cycle for it');
  const code = noComments(readFileSync(join(REPO, 'src/lib/sync/live-book-poll.ts'), 'utf8'));
  assert.match(code, /V2_CYCLE_DEADLINE_MS/);
  const start = code.indexOf('async function runV2Cycle');
  const region = code.slice(start, code.indexOf('let pollOnceV2State'));
  assert.match(region, /\.drop\(\)/, 'the cycle is dropped on the deadline path');
  assert.doesNotMatch(region, /\b30_?000\b/, 'no bare deadline number inside the cycle');
});

// ---- identity switch, headless ----

test('B15 an identity switch clears the v2 state: after a session lock a replay claim and an attribution count made under identity A are GONE for identity B', () => {
  const state = createV2PollerState();
  assert.equal(state.dedupe.claim('k', 1, 10), true);
  assert.equal(state.dedupe.claim('k', 1, 10), false, 'A\'s claim is live');
  const note = (): string[] => {
    state.attribution.note('x', 'opener');
    return state.attribution.settle({ healthy: true, present: new Set(['x']), resolved: new Set() });
  };
  assert.deepEqual(note(), []);
  assert.deepEqual(note(), []);
  lockSession();
  assert.equal(state.dedupe.claim('k', 1, 10), true, 'B can claim what A had claimed: no A state is visible');
  assert.deepEqual(note(), [], 'and A\'s two counts are gone: the third throw is B\'s FIRST');
  releaseV2PollerState(state);
  const released = createV2PollerState();
  assert.equal(released.dedupe.claim('r', 1, 10), true);
  releaseV2PollerState(released);
  lockSession();
  assert.equal(released.dedupe.claim('r', 1, 10), false, 'a RELEASED state is no longer registered: a lock does not reach it (no leak of stopped pollers)');
  const separate = createGateReplayStore();
  assert.equal(separate.claim('k', 1, 10), true, 'control: an independent store is untouched by the registry');
});

test('B13 headless NEVER gets a v2 cycle: headless-client.ts sets no deps.v2 and imports neither the transport, the builder nor the attribution book', () => {
  const code = noComments(readFileSync(join(REPO, 'src/lib/headless/headless-client.ts'), 'utf8'));
  assert.doesNotMatch(code, /\bv2\s*:/);
  assert.doesNotMatch(code, /mailbox-v2-transport|buildConsumeDepsV2|attribution-book|live-book-poll/);
});

// ---- the persisted replay store behind the v2 poller, still dark: the flag is a constant false and nothing in the app asks for it ----------------------------------------------------------------------

test('W1 the persisted store is OFF unless asked: a poller state is in-memory by default, and the builder gives the gate EXACTLY ONE store (persisted only behind state.persisted); the live flag is untouched', () => {
  const plain = createV2PollerState();
  assert.equal((plain as { persisted?: boolean }).persisted === true, false, 'in-memory by default');
  const asked = createV2PollerState({ persisted: true } as never);
  assert.equal((asked as { persisted?: boolean }).persisted, true);
  releaseV2PollerState(plain);
  releaseV2PollerState(asked);
  const src = noComments(readFileSync(join(REPO, 'src/lib/sync/live-book-poll.ts'), 'utf8'));
  assert.match(src, /opts\.v2\.state\.persisted \? \{ persisted: getGateClaimStore\(fingerprint\) \} : \{ dedupe: opts\.v2\.state\.dedupe \}/, 'one store or the other, never both');
  assert.equal((src.match(/getGateClaimStore\(/g) ?? []).length, 3, 'the registry is reached in three places only: the gate session, the sweep and the tidy after a cycle');
  assert.equal(isMailboxV2Live(), false, 'the live flag is still a constant false');
});

test('W2 the sweep trigger: once per unlock (the first cycle after it), again after a store-reset, never otherwise; fire-and-forget and CAUGHT (a rejecting sweep is no unhandled rejection); a session lock re-arms it', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (e: unknown): void => { unhandled.push(e); };
  process.on('unhandledRejection', onUnhandled);
  try {
    const state = createV2PollerState({ persisted: true } as never);
    let sweeps = 0;
    let counts: Record<string, number> = {};
    let mode: 'ok' | 'stale' | 'locked' = 'ok';
    const store = {
      takeCounts: () => { const c = counts; counts = {}; return c; },
      sweepOrphans: async () => { sweeps++; if (mode === 'stale') throw new ClaimSaltStale(); if (mode === 'locked') throw new Error('the replay store is locked'); return { removed: 0, more: false }; },
    };
    sweepAfterCycle(state, store);
    assert.equal(sweeps, 1, 'the first cycle after an unlock sweeps');
    sweepAfterCycle(state, store);
    assert.equal(sweeps, 1, 'a quiet second cycle does not');
    counts = { 'store-reset': 1 };
    sweepAfterCycle(state, store);
    assert.equal(sweeps, 2, 'a store-reset in the cycle sweeps again');
    counts = { 'salt-stale': 3 };
    sweepAfterCycle(state, store);
    assert.equal(sweeps, 2, 'other counts do not');
    mode = 'stale';
    counts = { 'store-reset': 1 };
    sweepAfterCycle(state, store);
    mode = 'locked';
    counts = { 'store-reset': 1 };
    sweepAfterCycle(state, store);
    assert.equal(sweeps, 4);
    sweepAfterCycle(state, null); // no store (not persisted): nothing to do, nothing thrown
    await new Promise((r) => setImmediate(r));
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(unhandled, [], 'a stale or locked sweep that nobody awaited is CAUGHT');
    lockSession();
    mode = 'ok';
    sweepAfterCycle(state, store);
    assert.equal(sweeps, 5, 'a session lock re-arms the once-per-unlock sweep');
    releaseV2PollerState(state);
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('W3 source pin: the v2 cycle sweeps only for a persisted state, only AFTER its consume, and never awaits the sweep', () => {
  const src = noComments(readFileSync(join(REPO, 'src/lib/sync/live-book-poll.ts'), 'utf8'));
  const a = src.indexOf('async function runV2Cycle');
  assert.ok(a > 0);
  const body = src.slice(a, src.indexOf('\n}\n', a));
  const iConsume = body.indexOf('consumeInboundContactUpdates(built)');
  const iSweep = body.indexOf('runSweepTrigger(');
  assert.ok(iConsume > 0 && iSweep > iConsume, 'the sweep comes after the consume');
  assert.match(body, /state\.persisted \? runSweepTrigger\(state, \(\) => getGateClaimStore\(built\.owner\.fingerprint\)\)/, 'and only for a persisted state, the store fetched INSIDE the trigger (a throwing fetch is the trigger\'s to catch)');
  assert.doesNotMatch(body, /await (runSweepTrigger|sweepAfterCycle)/, 'and it is not awaited');
  assert.doesNotMatch(body, /\bsweepAfterCycle\(/, 'the cycle goes through the catching trigger, never the bare one');
  const iTidy = body.indexOf('if (state.persisted) void tidyAfterCycle(built.owner.fingerprint, opts.v2!.gate.epochMs, atMs, summary);');
  assert.ok(iTidy > iSweep, 'the tidy, too: only for a persisted state, after the consume, never awaited, by the gate\'s own epoch');
  assert.match(body, /const atMs = Date\.now\(\);\s*const summary = await consumeInboundContactUpdates\(built\);/, 'and by the clock read right before the poll the relay judged');
  assert.equal((src.match(/listLiveGatePasses\(/g) ?? []).length, 3, 'the gate session, the tidy and the key of the passes read ONE list');
  assert.match(src, /book: \(\) => listLiveGatePasses\(fingerprint\)/);
  assert.match(src, /passIds: async \(\) => \(await listLiveGatePasses\(fingerprint\)\)\.map/);
});

test('W4 ClaimSaltStale through the REAL gate session, toConsumeV2 and the consume loop: the envelope is HELD (a fault), NOT acked, RETRIED next cycle; the retry wins once and is settled BEFORE it is acked', async () => {
  const MBX = deriveMailboxIdV2(generateMailboxAuthKeypair());
  const passId = randomBytes(16);
  const pass = randomBytes(32);
  const pkg = { v: 1, alg: 'x', mailbox_fp: 'a'.repeat(64), epk: 'epk-w4', kem_ct: 'AA', nonce: 'n-w4', ct: 'AA' };
  const blob = JSON.stringify(pkg);
  const frame = buildGatedPlaintext(pass, passId, MBX, 100, randomBytes(16), new TextEncoder().encode('hello'));
  const log: string[] = [];
  const answers: Array<ClaimAnswer | Error> = [new ClaimSaltStale(), 'won'];
  const persisted = {
    claim: async (): Promise<ClaimAnswer> => { const a = answers.shift()!; if (a instanceof Error) throw a; log.push('claim'); return a; },
    settle: async (): Promise<void> => { log.push('settle'); },
  };
  const acks: string[][] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    if (String(url).includes('/queue')) return new Response(JSON.stringify([{ envelope_id: 'id-w4', blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (String(url).includes('/ack')) { const ids = (JSON.parse(String(init?.body ?? '{}')) as { envelope_ids: string[] }).envelope_ids; acks.push(ids); log.push('ack'); return new Response(JSON.stringify({ deleted: ids.length }), { status: 200 }); }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  const cycle = async () => {
    const session = _createGateSessionWithClockForTests({ mailboxId: MBX, config: { epochMs: 1000, envelopeTtlMs: 3000 }, book: async () => [{ passId: bytesToHex(passId), pass }], persisted } as never, () => 100_500);
    const v2 = toConsumeV2({ mailboxId: MBX, signPoll: async () => ({ 'x-owner-auth-v2': 'p' }), signAck: async () => ({ 'x-owner-auth-v2': 'a' }) }, session, createAttributionBook());
    const note: NoteResponseSeam = {
      verify: async (b) => ((await session.wrap(async () => frame)(JSON.parse(b))) ? ({ type: NOTE_WIRE_TYPE, note_id: 'n-w4', thread_id: 't1', from_fingerprint: 'CLAIMED', sent_at: '2026-10-30T12:00:00.000Z', body: 'x', participant_kind: 'human' } as never) : null),
      accept: async (w) => ({ note_id: w.note_id, thread_id: 't1', from_fingerprint: 'AB'.repeat(20) }) as never,
    };
    const deps = { owner: { fingerprint: 'F'.repeat(40), publicKeyArmored: '', privateKeyArmored: 'not a key', passphrase: 'x' }, decrypt: async () => null, store: { lookup: async () => null, persist: async () => {} }, relayBase: 'http://relay.test/api/relay', now: () => '2026-10-30T12:00:00.000Z', v2, note, fetchImpl } as unknown as ConsumeDeps;
    return consumeInboundContactUpdates(deps);
  };
  const s1 = await cycle();
  assert.deepEqual(acks, [], 'a stale claim: nothing acked');
  assert.equal(s1.acked, 0);
  assert.deepEqual(s1.gateFaults, { dedupe: 1 }, 'counted as a held fault, not a refusal');
  const s2 = await cycle();
  assert.deepEqual(acks, [['id-w4']], 'the retry is acked');
  assert.deepEqual(log, ['claim', 'settle', 'ack'], 'claim, then settle, THEN the ack');
  assert.equal(s2.acked, 1);
});

test('W5 a sweep that NEVER settles holds nothing: the trigger returns at once with nothing to wait on, the sweep WAS started, awaiting the call itself finishes, and the trigger stays spent (a stalled sweep cannot stall a cycle\'s acks or its return)', async () => {
  const state = createV2PollerState({ persisted: true } as never);
  let started = 0;
  const hung = { takeCounts: () => ({}), sweepOrphans: (): Promise<unknown> => { started++; return new Promise<never>(() => {}); } };
  const returned = sweepAfterCycle(state, hung) as unknown;
  assert.equal(started, 1, 'the sweep was started');
  assert.deepEqual(returned, {}, 'and the trigger hands back the counts it took (a plain record), nothing to wait on (not a promise)');
  assert.equal(typeof (returned as { then?: unknown }).then, 'undefined', 'not a thenable');
  // The behavioural form of "the cycle never waits for the sweep": even a caller that AWAITED the trigger (the mutant that makes it async and awaits the sweep) must get its answer while the sweep is still hung.
  const again = createV2PollerState({ persisted: true } as never);
  await within(Promise.resolve(sweepAfterCycle(again, hung) as unknown), 'awaiting the trigger waited for a sweep that never settles');
  assert.equal(started, 2, 'the second state started its own sweep');
  sweepAfterCycle(state, hung);
  assert.equal(started, 2, 'and a spent trigger does not start another while the first still hangs');
  assert.equal(state.swept, true);
});

// ---- the cycle REPORTS the claim store's counts and the sweep trigger can never change a cycle: a REAL persisted cycle through the test-only seam, the per-owner store's methods stalled, counted or broken from outside.
type OwnerStore = ReturnType<typeof getGateClaimStore>;
const CANON_OWNER = 'd1'.repeat(32); // the shape a real identity id has (hex of a SHA-256); the fixture owner above is a legacy 40-hex one, which the replay store refuses by design
async function realCycle(o: { patch?: (s: OwnerStore) => void; fingerprint?: string; swept?: boolean; persisted?: boolean; state?: ReturnType<typeof createV2PollerState> } = {}) {
  __resetPollStatusForTest();
  const v2 = relay('v2', []);
  const fast = await realOwnV2Deps(v2);
  const store = getGateClaimStore(CANON_OWNER);
  const saved = { takeCounts: store.takeCounts, sweepOrphans: store.sweepOrphans };
  const state = o.state ?? createV2PollerState({ persisted: o.persisted ?? true } as never);
  if (!o.state) state.swept = o.swept ?? false;
  o.patch?.(store);
  const deps = { ...fast.deps, owner: { ...fast.deps.owner, fingerprint: o.fingerprint ?? CANON_OWNER } };
  try {
    const summary = await within(_runV2CycleForTests(IDENT, { buildDepsV2: async () => deps, v2: { gate: CFG }, sleep: noSleep }, state), 'the persisted cycle hung');
    return { summary, acks: v2.log.acks.length, state };
  } finally {
    Object.assign(store, saved);
  }
}
const quietly = async <T>(f: () => Promise<T>): Promise<{ out: T; logged: string[] }> => {
  const logged: string[] = [];
  const orig = console.error;
  console.error = (...a: unknown[]) => { logged.push(a.map(String).join(' ')); };
  try {
    return { out: await f(), logged };
  } finally {
    console.error = orig;
  }
};

test('W6 a REAL persisted cycle whose sweep NEVER settles still returns, acked and ok, in time: the cycle does not wait for the sweep', async () => {
  let started = 0;
  const { out: r } = await quietly(() => realCycle({ patch: (s) => { s.sweepOrphans = (): Promise<never> => { started++; return new Promise<never>(() => {}); }; } }));
  assert.equal(started, 1, 'the first cycle after an unlock started the sweep');
  assert.equal(r.summary?.status, 'ok');
  assert.equal(r.acks, 1, 'the envelope was acked');
  assert.equal(r.state.swept, true);
});

test('W7 the cycle takes the store\'s counts ONCE and REPORTS them: store-reset and salt-stale are in that cycle\'s summary, in one numbers-only log line, and a store-reset starts the sweep again; a quiet cycle reports nothing', async () => {
  let taken = 0;
  let sweeps = 0;
  const { out: r, logged } = await quietly(() => realCycle({
    swept: true, // already swept this unlock: only a store-reset may start another
    patch: (s) => {
      s.takeCounts = () => { taken++; return { 'store-reset': 1, 'salt-stale': 2, 'orphans-swept': 3 }; };
      s.sweepOrphans = async () => { sweeps++; return { removed: 0, more: false }; };
    },
  }));
  assert.equal(taken, 1, 'taken ONCE per cycle (a second take would read an already-cleared record)');
  assert.deepEqual(r.summary?.storeCounts, { 'store-reset': 1, 'salt-stale': 2, 'orphans-swept': 3 }, 'every count is in the cycle\'s summary');
  assert.equal(sweeps, 1, 'and the SAME counts fed the sweep decision: a store-reset sweeps again');
  const line = logged.filter((l) => /claim store/.test(l));
  assert.equal(line.length, 1, 'one log line');
  assert.match(line[0], /store-reset=1/);
  assert.match(line[0], /salt-stale=2/);
  assert.doesNotMatch(line[0], /[0-9a-f]{16}/i, 'numbers only: no id, key or fingerprint');
  const q = await quietly(() => realCycle({ swept: true, patch: (s) => { s.takeCounts = () => ({}); s.sweepOrphans = async () => { sweeps++; return { removed: 0, more: false }; }; } }));
  assert.equal(q.out.summary?.storeCounts, undefined, 'control: a quiet cycle carries no counts');
  assert.equal(q.logged.filter((l) => /claim store/.test(l)).length, 0, 'and logs nothing');
  assert.equal(sweeps, 1, 'and does not sweep again');
});

test('W8 the sweep trigger can NEVER change a cycle whose envelopes were already applied and acked: a store that cannot be fetched, a takeCounts that throws and a sweep that throws SYNCHRONOUSLY each leave the cycle ok and acked', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (e: unknown): void => { unhandled.push(e); };
  process.on('unhandledRejection', onUnhandled);
  try {
    const cases: Array<[string, Parameters<typeof realCycle>[0]]> = [
      ['the store cannot be fetched (a non-canonical owner THROWS)', { fingerprint: 'not-canonical' }],
      ['takeCounts throws', { patch: (s) => { s.takeCounts = () => { throw new Error('counts are gone'); }; } }],
      ['sweepOrphans throws synchronously', { patch: (s) => { s.sweepOrphans = (() => { throw new Error('no sweep today'); }) as never; } }],
    ];
    for (const [why, o] of cases) {
      const { out: r } = await quietly(() => realCycle(o));
      assert.equal(r.summary?.status, 'ok', why);
      assert.equal(r.summary?.polled, 1, `${why}: the cycle still reports what it polled`);
      assert.equal(r.acks, 1, `${why}: acked`);
    }
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(unhandled, [], 'and none leaves an unhandled rejection');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('W9 the test-only cycle seam is referenced by TEST files only: no shipped file can run a cycle with a state of its own choosing', () => {
  const files: string[] = [];
  const walkAll = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name === '.next') continue;
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walkAll(full);
      else files.push(full);
    }
  };
  for (const r of ['src', 'app']) walkAll(join(REPO, r));
  // the repo root's own code files (middleware.ts ships; next.config.ts and the configs build the app): a walk of src and app alone never reaches them
  for (const n of readdirSync(REPO)) if (statSync(join(REPO, n)).isFile() && /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(n)) files.push(join(REPO, n));
  assert.ok(files.some((f) => f.endsWith('/middleware.ts')) && files.some((f) => f.endsWith('/next.config.ts')), 'the scan reaches the repo root\'s own code files');
  const isTest = (f: string): boolean => /\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f);
  const re = /_runV2CycleForTests/;
  const hits = (list: Array<[string, string]>, allow: (f: string) => boolean): string[] => list.filter(([f, t]) => !isTest(f) && !allow(f) && re.test(noComments(t))).map(([f]) => f);
  const read = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f)).map((f): [string, string] => [f, readFileSync(f, 'utf8')]);
  assert.ok(read.length > 500, 'the scan saw the tree');
  assert.deepEqual(hits(read, (f) => f.endsWith('src/lib/sync/live-book-poll.ts')), [], 'no shipped file but the poll itself references the seam');
  assert.deepEqual(hits([['planted/shipped.ts', 'import { _runV2CycleForTests } from "x";']], () => false), ['planted/shipped.ts'], 'control: a shipped file that names the seam IS found');
  assert.deepEqual(hits([['middleware.ts', 'import { _runV2CycleForTests } from "@/lib/sync/live-book-poll";']], () => false), ['middleware.ts'], 'control: a middleware.ts at the root that names the seam IS found');
  assert.deepEqual(hits([['planted/c.ts', '// _runV2CycleForTests is for tests']], () => false), [], 'control: a comment is not a reference');
});

test('W10 a cycle whose state is NOT persisted never touches the claim store: no take, no sweep, no counts in its summary, however loud the store is', async () => {
  let touched = 0;
  const { out: r } = await quietly(() => realCycle({
    persisted: false,
    patch: (s) => {
      s.takeCounts = () => { touched++; return { 'store-reset': 9 }; };
      s.sweepOrphans = async () => { touched++; return { removed: 0, more: false }; };
    },
  }));
  assert.equal(touched, 0, 'the claim store is not read or swept by an in-memory cycle');
  assert.equal(r.summary?.storeCounts, undefined);
  assert.equal(r.summary?.status, 'ok');
  assert.equal(r.state.swept, false, 'and the sweep trigger stays unspent');
});

test('W11 a sweep that throws SYNCHRONOUSLY loses nothing: the counts already taken (a store-reset included) are still in that cycle\'s summary and its log line, and the sweep is NOT marked done, so the next cycle tries it again', async () => {
  let attempts = 0;
  const { out: r, logged } = await quietly(() => realCycle({
    patch: (s) => {
      s.takeCounts = () => ({ 'store-reset': 1 });
      s.sweepOrphans = (() => { attempts++; throw new Error('no sweep today'); }) as never;
    },
  }));
  assert.equal(r.summary?.status, 'ok');
  assert.equal(r.acks, 1);
  assert.equal(attempts, 1, 'the sweep was tried');
  assert.deepEqual(r.summary?.storeCounts, { 'store-reset': 1 }, 'the counts survive a sweep that cannot start');
  assert.equal(logged.filter((l) => /claim store: store-reset=1/.test(l)).length, 1, 'and the log line is written');
  assert.equal(r.state.swept, false, 'a sweep that never started is not a sweep that ran');
  let second = 0;
  const { out: r2 } = await quietly(() => realCycle({ state: r.state, patch: (s) => { s.takeCounts = () => ({}); s.sweepOrphans = async () => { second++; return { removed: 0, more: false }; }; } }));
  assert.equal(second, 1, 'the NEXT cycle tries the sweep again');
  assert.equal(r2.state.swept, true, 'and once it has started the trigger is spent');
});

test('B19 PACE: letters that only wait on the relay do not keep the poll busy; the loop slows down to the idle pace. A letter we finish with keeps it quick', async () => {
  const pace = async (held: boolean) => {
    __resetPollStatusForTest();
    const order: string[] = [];
    const v2 = relay('v2', order);
    const emptyV1 = (async () => new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } })) as unknown as typeof fetch;
    const delays: number[] = [];
    const timers: PollTimers = { set: (fn, ms) => { delays.push(ms); if (delays.length < 12) setImmediate(fn); return { ms }; }, clear: () => {} };
    const waiting = (): ConsumeDeps => { const d = v2Deps(v2); return { ...d, note: undefined, v2: { ...d.v2!, holdUnknownPass: true, verdictOf: () => ({ kind: 'policy', reason: 'unknown-pass' }) } }; };
    const h = startLiveBookPolling(IDENT, { buildDeps: async () => ({ ...v1Deps(relay('v1', order)), fetchImpl: emptyV1 }), buildDepsV2: async () => (held ? waiting() : v2Deps(v2)), v2: { gate: CFG }, sleep: noSleep, timers, random: () => 0.5 });
    await until(() => delays.length >= 12);
    h.stop();
    assert.ok(v2.log.polls >= 10, 'the relay was polled each time');
    assert.equal(v2.log.acks.length > 0, !held);
    return delays;
  };
  const held = await pace(true);
  assert.equal(Math.max(...held.slice(-2)), 15_000, `the idle pace is reached: ${held.join(' ')}`);
  const busy = await pace(false);
  assert.equal(Math.max(...busy), 1_500, `control: ${busy.join(' ')}`);
});

// ---- a mailbox in pages: what the pollers share and what they don't ----

/** A big mailbox of letters that stay, on a relay that answers in pages; `asks` = the `after` of each request. */
function bigBox(tag: string, n: number) {
  const asks: string[] = [];
  const ids = Array.from({ length: n }, (_, i) => `${tag}${i + 1}`);
  const fetchImpl = (async (url: string) => {
    const after = new URL(String(url)).searchParams.get('after') ?? '';
    asks.push(after);
    const at = ids.indexOf(after);
    return new Response(JSON.stringify(ids.slice(at + 1, at + 49).map((id) => ({ envelope_id: id, blob: id }))), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof fetch;
  const deps = (): ConsumeDeps => {
    const d = v2Deps({ log: { polls: 0, acks: [], pollHeaders: [] }, fetchImpl, blob: 'none' });
    return { ...d, note: undefined, v2: { ...d.v2!, mailboxId: `mbx2_${tag}`, verdictOf: () => ({ kind: 'policy', reason: 'epoch-window' }) } };
  };
  return { asks, deps };
}

test('PG1 90 requests a minute for v1 and 90 for v2, never one pot: a full v1 mailbox takes nothing from v2, and pull-to-refresh counts with the poller', async () => {
  try {
    _resetRequestSharesForTests(() => 1);
    const [v1, v2] = [bigBox('one', 5000), bigBox('two', 60)];
    const opts = { buildDeps: async () => v1.deps(), buildDepsV2: async () => v2.deps(), v2: { gate: CFG }, sleep: noSleep };
    await pollLiveBookOnce(IDENT, opts);
    assert.ok(v1.asks.length > 80 && v1.asks.length <= 90, `${v1.asks.length} for v1`);
    assert.equal(v2.asks.length, 3);
    const before = v1.asks.length;
    const h = startLiveBookPolling(IDENT, { ...opts, timers: { set: () => ({}), clear: () => {} } });
    await until(() => v2.asks.length >= 4);
    h.stop();
    assert.equal(v1.asks.length, before, 'v1 has no room left in this minute, for the ticking poller either');
    assert.ok(v2.asks.length > 3, 'v2 has');
  } finally {
    _resetRequestSharesForTests(() => (minute += 61_000));
  }
});

test('PG2 each poller has its own places, for v1 and for v2: pull-to-refresh never moves those of the ticking poller; a lock ends them all', async () => {
  let ms = 0;
  try {
    _resetRequestSharesForTests(() => ms);
    const [v1, v2] = [bigBox('ein', 5000), bigBox('zwei', 5000)];
    const opts = { buildDeps: async () => v1.deps(), buildDepsV2: async () => v2.deps(), v2: { gate: CFG }, sleep: noSleep };
    const ticks: Array<() => void> = [];
    const h = startLiveBookPolling(IDENT, { ...opts, timers: { set: (fn) => { ticks.push(fn); return {}; }, clear: () => {} } });
    const settled = async (n: number) => { await until(() => ticks.length >= n); assert.equal(ticks.length, n); };
    const firstAsks = async (run: () => Promise<unknown>) => { ms += 61_000; v1.asks.length = 0; v2.asks.length = 0; await run(); return [v1.asks[0], v2.asks[0]]; };
    await settled(1);
    const pull = await firstAsks(() => pollLiveBookOnce(IDENT, opts));
    assert.deepEqual(pull, ['', ''], 'the pull begins at the start');
    const tick = await firstAsks(async () => { ticks[0](); await settled(2); });
    assert.ok(tick[0] !== '' && tick[1] !== '', `the ticking poller goes on: ${tick}`);
    const pull2 = await firstAsks(() => pollLiveBookOnce(IDENT, opts));
    assert.ok(pull2[0] !== '' && pull2[1] !== '', 'and so does the pull, from its own places');
    lockSession();
    assert.deepEqual(await firstAsks(() => pollLiveBookOnce(IDENT, opts)), ['', '']);
    assert.deepEqual(await firstAsks(async () => { ticks[1](); await settled(3); }), ['', '']);
    h.stop();
  } finally {
    _resetRequestSharesForTests(() => (minute += 61_000));
  }
});

test('PG3 the key of the known passes: the same while nothing changes, another one after a new pass, none while locked', async () => {
  await initSessionKey('pw-builder-test');
  const fp = 'd1'.repeat(32);
  const one = await passKeyOf(fp);
  assert.equal(typeof one, 'string');
  assert.equal(await passKeyOf(fp), one);
  await issueGatePass(fp, 'e2'.repeat(32));
  const two = await passKeyOf(fp);
  assert.notEqual(two, one);
  assert.equal(await passKeyOf(fp), two);
  lockSession();
  assert.equal(await passKeyOf(fp), null);
});
