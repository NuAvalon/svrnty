// src/lib/sync/v2-send-route.test.ts
// 4d-2: the SITE-FACING route helper. It is the ONLY caller of planV2Send and owns every rule a send site must not get wrong: dark (no gate, or the live flag false) is v1 with ZERO reads; a
// classical owner or a keyless peer is v1 (an explicit, tested decision: they have no v2 and cannot be latched); a TYPO of a canonical id THROWS (never v1); the planner's routes map 1:1;
// ANY planner throw is a HOLD, never v1; and the two calls a note send makes (a pre-flight, then the real one) must be the SAME class or the message is held.
// Run: npx tsx --test src/lib/sync/v2-send-route.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { hexToBytes } from '@noble/hashes/utils.js';
import { decideGated } from '@/lib/crypto/gate-frame';
import { initSessionKey, blockLatchPortsFor, isPeerLatched, setOutboundGatePass, readOutboundGatePasses, type OutboundGatePass } from '@/lib/identity/client-store';
import { createGateReplayStore, epochOf, type V2GateConfig } from './mailbox-v2-transport';
import { routeV2Send, _routeV2SendWithLiveForTests, sameRouteClass, frameFromPlan, type RouteArgs, type RoutePorts, type SiteRoute } from './v2-send-route';

const REPO = join(__dirname, '..', '..', '..');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CFG: V2GateConfig = { epochMs: 86_400_000, envelopeTtlMs: 7 * 86_400_000 };
const NOW = Date.now();
const OWNER = 'f'.repeat(64);
const idOf = (i: number): string => i.toString(16).padStart(2, '0').repeat(32);
const rowOf = (i: number, tag = 1): OutboundGatePass => ({
  peer: idOf(i),
  passId: (i.toString(16).padStart(2, '0') + tag.toString(16).padStart(2, '0')).repeat(8),
  pass: (tag.toString(16).padStart(2, '0') + i.toString(16).padStart(2, '0')).repeat(16),
  peerMailboxId: 'mbx2_' + i.toString(16).padStart(2, '0').repeat(32),
  seq: tag,
});
const BODY = new TextEncoder().encode('{"type":"svrnty-note-v0","body":"hi"}');
type Read = Awaited<ReturnType<RoutePorts['readOutbound']>>;

function spyPorts(over: { read?: () => Promise<Read>; latched?: () => Promise<boolean | null>; rows?: OutboundGatePass[] } = {}) {
  const calls: string[] = [];
  const ports: RoutePorts = {
    readOutbound: async () => { calls.push('read'); return over.read ? over.read() : { state: 'ok', value: over.rows ?? [rowOf(1)] }; },
    isLatched: async () => { calls.push('latch'); return over.latched ? over.latched() : false; },
    nonce: () => new Uint8Array(16).fill(9),
  };
  return { ports, calls };
}
const args = (ports: RoutePorts | undefined, extra: Partial<RouteArgs> = {}): RouteArgs => ({ owner: OWNER, peer: idOf(1), body: BODY, now: NOW, gate: CFG, ports, ...extra });
const live = (a: RouteArgs): Promise<SiteRoute> => _routeV2SendWithLiveForTests(a, true);

test('R1 DARK: no gate config, or the live flag false (it is a constant), is v1 with ZERO reads: no store read, no latch query, no planner call (the real ports are never even loaded)', async () => {
  const a = spyPorts();
  assert.deepEqual(await live(args(a.ports, { gate: undefined })), { kind: 'v1' }, 'no gate config');
  assert.deepEqual(await routeV2Send(args(a.ports)), { kind: 'v1' }, 'the PUBLIC entry: a gate config but the flag is a constant false');
  assert.deepEqual(await _routeV2SendWithLiveForTests(args(a.ports), false), { kind: 'v1' }, 'flag false, gate present');
  assert.deepEqual(a.calls, [], 'nothing was read or asked');
  assert.deepEqual(await routeV2Send({ owner: OWNER, peer: idOf(1), body: BODY, now: NOW, gate: undefined }), { kind: 'v1' }, 'and with no ports given at all, nothing real is touched');
});

test('R2 a classical owner (40-hex), a keyless or legacy peer (40-hex, empty, a name) is v1 and nothing is read: they have no v2 and cannot be latched; the decision lives HERE, once', async () => {
  for (const [owner, peer] of [['a'.repeat(40), idOf(1)], [OWNER, 'a'.repeat(40)], [OWNER, ''], [OWNER, 'fp-them'], ['fp-me', 'fp-them'], ['', idOf(1)]] as const) {
    const a = spyPorts();
    assert.deepEqual(await live(args(a.ports, { owner, peer })), { kind: 'v1' }, JSON.stringify([owner, peer]));
    assert.deepEqual(a.calls, [], 'nothing was read');
  }
});

test('R3 a TYPO of a canonical id THROWS (a caller bug, never v1): the upper-case or padded form of an owner or of a peer, with letters so the case really differs; nothing is read', async () => {
  const peer = idOf(0xab);
  const bads = [peer.toUpperCase(), ' ' + peer, peer + ' ', peer + '\n'];
  for (const bad of bads) {
    const a = spyPorts({ latched: async () => true });
    await assert.rejects(live(args(a.ports, { peer: bad })), /canonical|typo/i, `peer ${JSON.stringify(bad)}`);
    await assert.rejects(live(args(a.ports, { owner: bad })), /canonical|typo/i, `owner ${JSON.stringify(bad)}`);
    assert.deepEqual(a.calls, [], 'nothing was read');
  }
});

test('R4 the planner\'s routes map 1:1: a row -> v2 (the plaintext is ACCEPTED by the real decideGated, the address is the peer\'s v2 id); no row -> v1; latched -> blocked; an unknown latch, an unreadable list and a refused config -> hold with its reason', async () => {
  const row = rowOf(1);
  const v2 = await live(args(spyPorts({ rows: [row] }).ports));
  assert.equal(v2.kind, 'v2');
  if (v2.kind === 'v2') {
    assert.equal(v2.mailboxId, row.peerMailboxId);
    const d = decideGated({ plaintext: v2.plaintext, mailboxId: row.peerMailboxId, nowEpoch: epochOf(NOW, CFG.epochMs), epochMs: CFG.epochMs, envelopeTtlMs: CFG.envelopeTtlMs, book: [{ passId: row.passId, pass: hexToBytes(row.pass) }], dedupe: createGateReplayStore() });
    assert.equal(d.accept, true, 'the receive side accepts what the helper built');
    assert.deepEqual(d.accept ? Array.from(d.body) : null, Array.from(BODY));
  }
  assert.deepEqual(await live(args(spyPorts({ read: async () => ({ state: 'absent' }) }).ports)), { kind: 'v1' });
  assert.deepEqual(await live(args(spyPorts({ rows: [rowOf(2)] }).ports)), { kind: 'v1' }, 'a row for someone else');
  assert.deepEqual(await live(args(spyPorts({ latched: async () => true }).ports)), { kind: 'blocked' });
  assert.deepEqual(await live(args(spyPorts({ read: async () => ({ state: 'absent' }), latched: async () => true }).ports)), { kind: 'blocked' }, 'latched with no row is still blocked, not v1');
  assert.deepEqual(await live(args(spyPorts({ latched: async () => null }).ports)), { kind: 'hold', reason: 'latch-unknown' });
  assert.deepEqual(await live(args(spyPorts({ latched: async () => { throw new Error('x'); } }).ports)), { kind: 'hold', reason: 'latch-unknown' });
  assert.deepEqual(await live(args(spyPorts({ read: async () => ({ state: 'unreadable' }) }).ports)), { kind: 'hold', reason: 'store-unreadable' });
  assert.deepEqual(await live(args(spyPorts().ports, { gate: { epochMs: 0, envelopeTtlMs: 1 } as V2GateConfig })), { kind: 'hold', reason: 'bad-config' });
});

test('R5 ANY planner THROW is a HOLD, never v1: a locked store, a body that is not bytes, a nonce of the wrong width, a ports object missing a function; and none of them is "no pass"', async () => {
  const locked = spyPorts({ read: async () => { throw new Error('Session locked'); } });
  assert.deepEqual(await live(args(locked.ports)), { kind: 'hold', reason: 'planner-threw' }, 'a locked store');
  assert.deepEqual(await live(args(spyPorts().ports, { body: 'not bytes' as unknown as Uint8Array })), { kind: 'hold', reason: 'planner-threw' }, 'bad body');
  const badNonce: RoutePorts = { ...spyPorts().ports, nonce: () => new Uint8Array(3) };
  assert.deepEqual(await live(args(badNonce)), { kind: 'hold', reason: 'planner-threw' }, 'a nonce of the wrong width');
  assert.deepEqual(await live(args({ isLatched: async () => false } as unknown as RoutePorts)), { kind: 'hold', reason: 'planner-threw' }, 'missing store port');
  assert.deepEqual(await live(args(spyPorts().ports, { now: Number.NaN })), { kind: 'hold', reason: 'planner-threw' }, 'bad clock');
});

test('R6 a HELD message is re-planned from scratch: the retry, once the fault clears, gets the route the store says THEN: v2 while the row is there, v1 only if the row is gone', async () => {
  let broken = true;
  let rows: OutboundGatePass[] = [rowOf(1)];
  const ports: RoutePorts = { readOutbound: async () => { if (broken) throw new Error('Session locked'); return { state: 'ok', value: rows }; }, isLatched: async () => false, nonce: () => new Uint8Array(16).fill(1) };
  assert.deepEqual(await live(args(ports)), { kind: 'hold', reason: 'planner-threw' });
  broken = false;
  assert.equal((await live(args(ports))).kind, 'v2', 'the retry goes on v2, never v1');
  rows = [];
  assert.equal((await live(args(ports))).kind, 'v1', 'and only a store that now says "no pass" gives v1');
});

test('R7 sameRouteClass: the pre-flight and the real call must be the SAME class: v1/v1, or v2/v2 with the same mailbox id; every other pair is NOT the same (v2 then v1, v1 then v2, a changed id, blocked, hold)', () => {
  const v2a: SiteRoute = { kind: 'v2', mailboxId: rowOf(1).peerMailboxId, plaintext: new Uint8Array(1) };
  const v2b: SiteRoute = { kind: 'v2', mailboxId: rowOf(2).peerMailboxId, plaintext: new Uint8Array(1) };
  const v1: SiteRoute = { kind: 'v1' };
  const blocked: SiteRoute = { kind: 'blocked' };
  const hold: SiteRoute = { kind: 'hold', reason: 'latch-unknown' };
  assert.equal(sameRouteClass(v1, v1), true);
  assert.equal(sameRouteClass(v2a, { ...v2a, plaintext: new Uint8Array(5) }), true, 'v2 and v2 with the same id (the plaintext differs: the pre-flight had an empty body)');
  for (const [x, y] of [[v2a, v1], [v1, v2a], [v2a, v2b], [v2a, blocked], [v1, blocked], [v2a, hold], [v1, hold], [blocked, blocked], [hold, hold], [blocked, v1], [hold, v2a]] as const) assert.equal(sameRouteClass(x, y), false, `${x.kind}/${y.kind}`);
});

test('R8 isPeerLatched reads the LIVE latch and ANY kind refuses: removed, frozen -> latched; none -> not; an unreadable latch or pair id THROWS (the planner turns a throw into "unknown")', async () => {
  const mk = (kind: unknown, over: { throwKind?: boolean; throwPair?: boolean } = {}) => ({
    pairIdFor: async (id: string) => { if (over.throwPair) throw new Error('locked'); return `pair-${id.slice(0, 4)}`; },
    kindOf: async () => { if (over.throwKind) throw new Error('latch unreadable'); return kind as never; },
  });
  assert.equal(await isPeerLatched(OWNER, idOf(1), mk('removed')), true);
  assert.equal(await isPeerLatched(OWNER, idOf(1), mk('frozen')), true);
  assert.equal(await isPeerLatched(OWNER, idOf(1), mk(null)), false);
  await assert.rejects(isPeerLatched(OWNER, idOf(1), mk(null, { throwKind: true })), /latch/);
  await assert.rejects(isPeerLatched(OWNER, idOf(1), mk(null, { throwPair: true })), /locked/);
  await assert.rejects(isPeerLatched(OWNER, ' ' + idOf(1), mk(null)), /canonical/i, 'a non-canonical peer is never looked up loosely');
});

test('R9 isPeerLatched against the REAL latch and the REAL store: a Block\'s latch makes it true, nobody else; and a route built on the real ports refuses a latched person and routes an unlatched one with a stored row to v2', async () => {
  await initSessionKey('v2-send-route-test-pass');
  const owner = 'e1'.repeat(32);
  const [a, b] = [idOf(0x31), idOf(0x32)];
  const { pairIdFor, latch } = blockLatchPortsFor(owner);
  assert.equal(await isPeerLatched(owner, a), false, 'control: nobody is latched yet');
  await latch.setLatched(await pairIdFor(a), 'local');
  assert.equal(await isPeerLatched(owner, a), true, 'the blocked person');
  assert.equal(await isPeerLatched(owner, b), false, 'someone else');
  const e = (peer: string): OutboundGatePass => ({ ...rowOf(0x31), peer, peerMailboxId: 'mbx2_' + peer });
  await setOutboundGatePass(owner, e(b), async () => false);
  assert.equal((await readOutboundGatePasses(owner)).state, 'ok');
  const real = (peer: string) => _routeV2SendWithLiveForTests({ owner, peer, body: BODY, now: NOW, gate: CFG }, true);
  assert.equal((await real(b)).kind, 'v2', 'the REAL default ports: an unlatched person with a stored row');
  assert.equal((await real(a)).kind, 'blocked', 'the REAL default ports: the latched person');
});

test('R11 frameFromPlan hands a seal the plan\'s plaintext ONLY for exactly the bytes the plan was built from: one byte different, a different length, an empty array or a longer one all THROW (a mismatch is a bug: nothing is sealed)', () => {
  const planned = new Uint8Array([1, 2, 3, 4]);
  const plan = { plaintext: new Uint8Array([9, 9, 9, 9, 9]) };
  const frame = frameFromPlan(plan, planned);
  assert.deepEqual(Array.from(frame(new Uint8Array([1, 2, 3, 4]))), [9, 9, 9, 9, 9], 'the same bytes: the plan\'s plaintext');
  for (const bad of [new Uint8Array([1, 2, 3, 5]), new Uint8Array([1, 2, 3]), new Uint8Array([1, 2, 3, 4, 5]), new Uint8Array(0), new Uint8Array([0, 2, 3, 4])]) {
    assert.throws(() => frame(bad), /not the bytes the v2 plan was built from/, JSON.stringify(Array.from(bad)));
  }
});

function walkAll(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkAll(full, out);
    else out.push(full);
  }
}
test('R10 ONE caller: no shipped file but v2-send-route.ts references planV2Send, and the route helper\'s own test entry is named by tests only (a planted file is found: control)', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walkAll(join(REPO, r), files);
  const shipped = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.(test|fixtures)\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f)).map((f) => f.slice(REPO.length + 1)); // *.fixtures.* = test code (mailbox-v2-transport.test.ts V4b)
  const text = (f: string): string => noComments(readFileSync(join(REPO, f), 'utf8'));
  const callers = shipped.filter((f) => !f.endsWith('src/lib/sync/v2-send-plan.ts') && /\bplanV2Send\b/.test(text(f)));
  assert.deepEqual(callers, ['src/lib/sync/v2-send-route.ts'], 'the route helper is the only caller of the planner');
  const testEntry = shipped.filter((f) => !f.endsWith('src/lib/sync/v2-send-route.ts') && /_routeV2SendWithLiveForTests/.test(text(f)));
  assert.deepEqual(testEntry, [], 'no shipped file names the live-forcing test entry');
  const hit = (src: string): boolean => /\bplanV2Send\b/.test(noComments(src));
  assert.equal(hit('import { planV2Send } from "x";'), true, 'control: the scan finds a reference');
  assert.equal(hit('// planV2Send is not called here'), false, 'control: a comment is not a reference');
  const route = text('src/lib/sync/v2-send-route.ts');
  assert.doesNotMatch(route, /\bsetTimeout\b|\bsetInterval\b|Date\.now|new Date\(|Math\.random|\bfetch\(|console\./, 'the helper reads no clock, makes no request, logs nothing (the clock arrives as `now`)');
  assert.match(route, /await import\('@\/lib\/identity\/client-store'\)/, 'the real ports load the store LAZILY, so a dark or headless send never imports it');
  assert.doesNotMatch(route.replace(/await import\('@\/lib\/identity\/client-store'\)/g, ''), /from '@\/lib\/identity\/client-store'/, 'and there is no static import of it');
});
