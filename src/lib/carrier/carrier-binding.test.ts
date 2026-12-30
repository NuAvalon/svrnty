// src/lib/carrier/carrier-binding.test.ts — the carrier's way out for one owner: the ports createCarrierTransport needs, and the size the relay stores.
// Run: npx tsx --test src/lib/carrier/carrier-binding.test.ts
// The route here is a stand-in that frames whatever body it is given, as the real planner does; the real planner and the real seam run in the whole-road test.

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, bytesToHex } from '@noble/hashes/utils.js';
import { buildGatedPlaintext, parseGateFrame } from '@/lib/crypto/gate-frame';
import { openMailboxEnvelope } from '@/lib/crypto/mailbox-envelope';
import { deriveMailboxIdV2, generateMailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { restoreV1, type MailboxEnvelopePackageV2 } from '@/lib/sync/hybrid-dual-read';
import type { SiteRoute, RouteArgs } from '@/lib/sync/v2-send-route';
import { CARRIER_SEALED_SIZES, parseCarrierLetter } from './carrier-letter';
import { carrierTransportDepsFor, carrierLargestBody, carrierMinBytesPerWindow, carrierSmallBody, CARRIER_ENVELOPE_SIZE, CARRIER_SMALL_SEALED_MAX, type CarrierBindingPorts, type CarrierRecipient } from './carrier-binding';

const OWNER = 'aa'.repeat(32);
const PEER = 'bb'.repeat(32);
const MBX = deriveMailboxIdV2(generateMailboxAuthKeypair());
const OTHER_MBX = deriveMailboxIdV2(generateMailboxAuthKeypair());
const pass = randomBytes(32);
const passId = randomBytes(16);
const EPOCH = 100;

let bob: HybridRecipient;
before(async () => {
  bob = await mintHybridRecipient();
});

/** The planner's answer for a body: framed under the pass, for `box`. */
const v2For = (box: string) => (a: RouteArgs): SiteRoute => ({ kind: 'v2', mailboxId: box, plaintext: buildGatedPlaintext(pass, passId, box, EPOCH, randomBytes(16), a.body) });

type Over = Partial<CarrierBindingPorts> & { routes?: ((a: RouteArgs) => SiteRoute)[] };
function setup(over: Over = {}) {
  const counted: string[] = [];
  const routeCalls: RouteArgs[] = [];
  const unsettledAsked: (readonly string[])[] = [];
  const routes = over.routes ?? [v2For(MBX)];
  const recipient: CarrierRecipient = { publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, dids: ['did:svrnty:bob'] };
  const ports: CarrierBindingPorts = {
    recipient: async () => recipient,
    isLatched: async () => false,
    keysUnsettled: async (dids) => { unsettledAsked.push(dids); return dids.map(() => false); },
    gate: { epochMs: 1000, envelopeTtlMs: 3000 } as CarrierBindingPorts['gate'],
    route: async (a) => { routeCalls.push(a); return routes[Math.min(routeCalls.length - 1, routes.length - 1)](a); },
    fetch: async () => ({ status: 201 }),
    relayBase: '/api/relay',
    now: () => EPOCH * 1000,
    count: (r) => counted.push(r),
    maxPerWindow: 8, smallReserveCells: 1, maxBytesPerWindow: 524_288, windowMs: 1000, callBudgetMs: 5000, restMs: 60_000, holdMs: 60_000, postTimeoutMs: 30_000,
    ...over,
  };
  return { deps: carrierTransportDepsFor(OWNER, ports), counted, routeCalls, unsettledAsked };
}
const cellOf = (n: number) => ({ peer: PEER, sealed: Uint8Array.from({ length: n }, (_, i) => (i * 131 + 7) & 0xff) });
const SMALL = CARRIER_SEALED_SIZES[0];

/** Opens a deposit as Bob's phone does: the owner's own mailbox fp put back, his secrets, then the gate frame, then the letter. */
async function open(bytes: Uint8Array) {
  const blob = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const pkg = restoreV1(JSON.parse(blob) as MailboxEnvelopePackageV2, bob.hybrid.myFp);
  assert.ok(pkg, 'a v2 package');
  const plaintext = await openMailboxEnvelope(pkg!, bob.hybrid.secrets, bob.hybrid.myFp);
  assert.ok(plaintext, 'Bob opens it');
  const frame = parseGateFrame(plaintext);
  assert.ok(frame.ok, 'behind a gate frame');
  return { frame: frame as Extract<typeof frame, { ok: true }>, letter: parseCarrierLetter((frame as Extract<typeof frame, { ok: true }>).body) };
}

test('B1 routeFor passes the planner\'s class through: v2 with its id, hold, blocked, v1 (the transport sends none but v2); it plans with an empty body only to learn the box', async () => {
  const cases: [SiteRoute, { route: string; mailboxId?: string }][] = [
    [{ kind: 'v2', mailboxId: MBX, plaintext: new Uint8Array(0) }, { route: 'v2', mailboxId: MBX }],
    [{ kind: 'hold', reason: 'latch-unknown' }, { route: 'hold' }],
    [{ kind: 'blocked' }, { route: 'blocked' }],
    [{ kind: 'v1' }, { route: 'v1' }],
  ];
  for (const [answer, want] of cases) {
    const s = setup({ routes: [() => answer] });
    const got = await s.deps.routeFor(PEER);
    assert.deepEqual({ route: got.route, ...(got.mailboxId ? { mailboxId: got.mailboxId } : {}) }, want, answer.kind);
    assert.equal(s.routeCalls[0].peer, PEER);
    assert.equal(s.routeCalls[0].owner, OWNER);
    assert.equal(s.routeCalls[0].body.length, 0, 'the first ask plans an empty body');
  }
  const dark = setup({ gate: undefined, route: undefined });
  assert.equal((await dark.deps.routeFor(PEER)).route, 'v1', 'no gate config = the road is dark: v1, which the transport never sends');
});

test('B2 the deposit opens, as Bob, to exactly the letter of the cell behind a frame under the planned pass; a v2 package, mailbox_fp never on the wire', async () => {
  const s = setup();
  const cell = cellOf(SMALL);
  const bytes = await s.deps.sealForBox(cell, MBX);
  assert.equal('mailbox_fp' in JSON.parse(new TextDecoder().decode(bytes)), false, 'v2: no mailbox_fp');
  const { frame, letter } = await open(bytes);
  assert.equal(bytesToHex(frame.passId), bytesToHex(passId), 'the frame carries the planned pass id');
  assert.ok(letter && letter.cell, 'a carrier letter');
  assert.deepEqual(Array.from(letter!.cell!), Array.from(cell.sealed), 'exactly the cell');
  assert.equal(s.routeCalls.length, 1, 'the seal asks the route once more');
  assert.ok(s.routeCalls[0].body.length > 0, 'the seal plans the letter itself');
});

test('B3 no deposit, a throw (the transport counts seal-error), when: no ML-KEM key, no recipient, keys unsettled, the hold check throws; never a classical seal', async () => {
  const cell = cellOf(SMALL);
  const base = { publicKeyArmored: '', pqKemPublicKey: '', dids: ['did:svrnty:bob'] } as CarrierRecipient;
  const withBob = (r: Partial<CarrierRecipient>) => async () => ({ ...base, publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, ...r }) as CarrierRecipient;
  const cases: [string, Over][] = [
    ['no ML-KEM key', { recipient: withBob({ pqKemPublicKey: undefined }) }],
    ['empty ML-KEM key', { recipient: withBob({ pqKemPublicKey: '' }) }],
    ['no recipient', { recipient: async () => null }],
    ['keys unsettled', { keysUnsettled: async (d) => d.map(() => true) }],
    ['one of two DIDs unsettled', { recipient: withBob({ dids: ['did:a', 'did:b'] }), keysUnsettled: async () => [false, true] }],
    ['hold check throws', { keysUnsettled: async () => { throw new Error('locked'); } }],
    ['hold check answers the wrong length', { keysUnsettled: async () => [] }],
  ];
  for (const [what, over] of cases) {
    const s = setup(over);
    await assert.rejects(Promise.resolve(s.deps.sealForBox(cell, MBX)), /./, what);
  }
  const ok = setup({ recipient: withBob({ dids: ['did:a', 'did:b'] }) });
  await ok.deps.sealForBox(cell, MBX);
  assert.deepEqual(ok.unsettledAsked, [['did:a', 'did:b']], 'control: every DID of the person is asked, once per seal');
});

test('B3b no DID on any row: the letter goes only when the four keys give exactly this person; the hold is not asked; an unread book throws', async () => {
  const mine = (r: Partial<CarrierRecipient>) => async () => ({ publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey, dids: [], ...r }) as CarrierRecipient;
  const asBob = { peer: bob.fingerprint, sealed: cellOf(SMALL).sealed };
  const ok = setup({ recipient: mine({}) });
  const env = await ok.deps.sealForBox(asBob, MBX);
  assert.ok(env.length > 0, 'no DID and the keys give this person: sealed');
  assert.deepEqual(ok.unsettledAsked, [], 'no DID: the hold has nothing to be asked for');
  const other = await mintHybridRecipient();
  const cases: [string, Over, { peer: string; sealed: Uint8Array }][] = [
    ["one person's keys under another's id", { recipient: mine({}) }, cellOf(SMALL)],
    ['no ML-DSA key', { recipient: mine({ pqSigPublicKey: undefined }) }, asBob],
    ["another person's ML-DSA key", { recipient: mine({ pqSigPublicKey: other.pqSigPublicKey }) }, asBob],
    ["another person's ML-KEM key", { recipient: mine({ pqKemPublicKey: other.pqKemPublicKey }) }, asBob],
    ['the book could not be read (the port throws)', { recipient: async () => { throw new Error('identity list unreadable'); } }, asBob],
  ];
  for (const [what, over, cell] of cases) {
    const s = setup(over);
    await assert.rejects(Promise.resolve(s.deps.sealForBox(cell, MBX)), /./, what);
    assert.deepEqual(s.unsettledAsked, [], `${what}: nothing asked, nothing sealed`);
  }
});

test('B4 two seals of one cell are two different envelopes (fresh seal and fresh frame each time)', async () => {
  const s = setup();
  const cell = cellOf(SMALL);
  const a = new TextDecoder().decode(await s.deps.sealForBox(cell, MBX));
  const b = new TextDecoder().decode(await s.deps.sealForBox(cell, MBX));
  assert.notEqual(a, b);
});

test('B5 the latch is the store\'s: answered as asked, and a throw is passed on (the transport counts latch-error and holds)', async () => {
  assert.equal(await setup({ isLatched: async () => true }).deps.isLatched(PEER), true);
  assert.equal(await setup({ isLatched: async () => false }).deps.isLatched(PEER), false);
  await assert.rejects(setup({ isLatched: async () => { throw new Error('unreadable'); } }).deps.isLatched(PEER), /unreadable/);
});

test('B7 the second route must be v2 for the very box the transport handed: another mailbox, v1, hold or blocked at the seal = nothing sealed', async () => {
  const cell = cellOf(SMALL);
  const cases: [string, (a: RouteArgs) => SiteRoute][] = [
    ['another mailbox', v2For(OTHER_MBX)],
    ['v1 at the seal', () => ({ kind: 'v1' })],
    ['hold at the seal', () => ({ kind: 'hold', reason: 'store-unreadable' })],
    ['blocked at the seal', () => ({ kind: 'blocked' })],
  ];
  for (const [what, second] of cases) {
    const s = setup({ routes: [second] });
    await assert.rejects(Promise.resolve(s.deps.sealForBox(cell, MBX)), /./, what);
  }
  const s = setup({ routes: [() => ({ kind: 'v1' })] });
  assert.equal((await s.deps.routeFor(PEER)).route, 'v1');
  await assert.rejects(Promise.resolve(s.deps.sealForBox(cell, MBX)), /./, 'both answers v1: still nothing sealed');
});

test('B8 storedSize answers the fixed envelope length per class, equal to a real seal\'s length; any other length throws', async () => {
  assert.deepEqual(Object.keys(CARRIER_ENVELOPE_SIZE).map(Number).sort((a, b) => a - b), [...CARRIER_SEALED_SIZES].sort((a, b) => a - b), 'one answer per class, no other');
  const s = setup();
  for (const n of CARRIER_SEALED_SIZES) {
    const real = (await s.deps.sealForBox(cellOf(n), MBX)).length;
    assert.equal(s.deps.storedSize(n), real, `class ${n}`);
    assert.ok(Number.isInteger(s.deps.storedSize(n)) && s.deps.storedSize(n) >= n);
  }
  for (const bad of [0, 1, SMALL - 1, SMALL + 1, 8349, -348, 348.5, NaN]) assert.throws(() => s.deps.storedSize(bad), /./, String(bad));
});

test('B11 an envelope longer than the size announced for its class is not sent (seal-error)', async () => {
  const s = setup({ envelopeSizes: { ...CARRIER_ENVELOPE_SIZE, [SMALL]: CARRIER_ENVELOPE_SIZE[SMALL] - 1 } });
  await assert.rejects(Promise.resolve(s.deps.sealForBox(cellOf(SMALL), MBX)), /./);
  const ok = setup({ envelopeSizes: { ...CARRIER_ENVELOPE_SIZE } });
  await ok.deps.sealForBox(cellOf(SMALL), MBX);
});

test('B12 static: only the app\'s own start imports the binding, no v1 sender, the v2 seal only', () => {
  const src = readFileSync(join(process.cwd(), 'src/lib/carrier/carrier-binding.ts'), 'utf8');
  assert.match(src, /sealForV2Box/, 'the v2 seal');
  assert.doesNotMatch(src, /sealLivingBookHybrid|sendNoteToPeer|send-note|retry-queue/, 'no v1 sender, no v1 seal');
  const users: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) { if (name !== 'node_modules') walk(p); continue; }
      if (!/\.(ts|tsx)$/.test(name) || /\.test\.tsx?$/.test(name) || /test-kit|fixture/.test(name)) continue;
      if (p.endsWith('carrier-binding.ts')) continue;
      if (/carrier-binding/.test(readFileSync(p, 'utf8'))) users.push(p);
    }
  };
  walk(join(process.cwd(), 'src'));
  assert.deepEqual(users.map((p) => p.slice(process.cwd().length + 1)), ['src/lib/trust/carrier-app.ts'], 'the app\'s own start alone, off until Know\'s switch');
});

test('B14 the byte limit must hold the largest body this binding can post (its largest envelope inside {mailbox_id, blob}, escaping included), else it does not construct', async () => {
  const s = setup();
  const largest = Math.max(...CARRIER_SEALED_SIZES);
  const blob = new TextDecoder().decode(await s.deps.sealForBox(cellOf(largest), MBX));
  const real = new TextEncoder().encode(JSON.stringify({ mailbox_id: MBX, blob })).length;
  assert.ok(carrierLargestBody() >= real, `the bound ${carrierLargestBody()} holds the real largest body ${real}`);
  assert.throws(() => setup({ maxBytesPerWindow: carrierMinBytesPerWindow(1) - 1 }), /./, 'one byte short of the largest body and the reserve: refused');
  for (const bad of [0, -1, NaN, 1.5]) assert.throws(() => setup({ maxBytesPerWindow: bad }), /./, String(bad));
  assert.equal(setup({ maxBytesPerWindow: carrierMinBytesPerWindow(1) }).deps.maxBytesPerWindow, carrierMinBytesPerWindow(1), 'exactly enough: built, passed through');
});

test('B15 the reserve: small = up to the letter class, the small-body bound holds a real small seal, the reserve passes through, and a reserve below one cell is refused', async () => {
  const s = setup({ smallReserveCells: 3, maxBytesPerWindow: carrierMinBytesPerWindow(3) });
  assert.equal(s.deps.smallSealedMax, CARRIER_SMALL_SEALED_MAX);
  assert.ok(CARRIER_SEALED_SIZES.filter((n) => n <= CARRIER_SMALL_SEALED_MAX).length === 2 && Math.max(...CARRIER_SEALED_SIZES) > CARRIER_SMALL_SEALED_MAX, 'two small classes, one bulk');
  assert.equal(s.deps.smallReserveCells, 3);
  assert.equal(s.deps.smallBodyMaxBytes, carrierSmallBody());
  const blob = new TextDecoder().decode(await s.deps.sealForBox(cellOf(CARRIER_SMALL_SEALED_MAX), MBX));
  const real = new TextEncoder().encode(JSON.stringify({ mailbox_id: MBX, blob })).length;
  assert.ok(carrierSmallBody() >= real && carrierSmallBody() < carrierLargestBody(), `the small bound ${carrierSmallBody()} holds a real small body ${real}`);
  assert.equal(carrierMinBytesPerWindow(3), carrierLargestBody() + 3 * carrierSmallBody());
  for (const bad of [0, -1, 1.5, NaN]) assert.throws(() => setup({ smallReserveCells: bad }), /./, `reserve ${bad}`);
});
