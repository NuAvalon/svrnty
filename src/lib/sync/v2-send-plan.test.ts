// src/lib/sync/v2-send-plan.test.ts
// 4d-1: the v2 SEND PLANNER. Pure and dark: given a peer, a body, the clock and the gate config it decides a ROUTE, and for v2 builds the sealed plaintext (the frame, then the body) and
// the address. It reads the owner's outbound pass and the LIVE latch through injected ports, builds nothing for a latched person, never returns or logs the pass, and caches nothing.
// The ROUTE is the type, so a v1 send cannot be taken by accident: ONLY 'v1-no-pass' (the list was read and holds no row for this person) may lead to v1.
// Interop is proven against the REAL receive side (decideGated). Rulings: the reviewer/283, the reviewer/279/280/282.
// Run: npx tsx --test src/lib/sync/v2-send-plan.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { decideGated, buildGatedPlaintext, GATE_FRAME_BYTES, parseGateFrame } from '@/lib/crypto/gate-frame';
import { createGateReplayStore, epochOf, type V2GateConfig } from './mailbox-v2-transport';
import { planV2Send, isCanonicalPeerId, _planV2SendWithFrameBuilderForTests, type V2SendDeps, type V2SendRoute } from './v2-send-plan';
import type { OutboundGatePass } from '@/lib/identity/client-store';

const REPO = join(__dirname, '..', '..', '..');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CFG: V2GateConfig = { epochMs: 60_000, envelopeTtlMs: 300_000 };
const OWNER = 'f'.repeat(64);
const NOW = 1_800_000_000_000;
const peerOf = (i: number): string => i.toString(16).padStart(2, '0').repeat(32);
const rowOf = (i: number, tag = 1): OutboundGatePass => ({
  peer: peerOf(i),
  passId: (i.toString(16).padStart(2, '0') + tag.toString(16).padStart(2, '0')).repeat(8),
  pass: (tag.toString(16).padStart(2, '0') + i.toString(16).padStart(2, '0')).repeat(16),
  peerMailboxId: 'mbx2_' + i.toString(16).padStart(2, '0').repeat(32),
  seq: tag,
});
const BODY = new TextEncoder().encode('hello over the gated wire');
type Read = Awaited<ReturnType<V2SendDeps['readOutbound']>>;

/** Ports that record the ORDER of every call, so a test can say what happened before what. */
function ports(over: { read?: () => Promise<Read>; latched?: () => Promise<boolean | null>; nonce?: () => Uint8Array; rows?: OutboundGatePass[] } = {}) {
  const calls: string[] = [];
  const rows = over.rows ?? [rowOf(1)];
  const deps: V2SendDeps = {
    readOutbound: async (owner) => {
      calls.push(`read:${owner === OWNER ? 'owner' : owner}`);
      return over.read ? over.read() : { state: 'ok', value: rows };
    },
    isLatched: async (peer) => {
      calls.push(`latched:${peer.slice(0, 2)}`);
      return over.latched ? over.latched() : false;
    },
    nonce: () => {
      calls.push('nonce');
      return over.nonce ? over.nonce() : new Uint8Array(16).fill(7);
    },
  };
  return { deps, calls };
}
const plan = (deps: V2SendDeps, peer = peerOf(1), extra: Partial<Parameters<typeof planV2Send>[0]> = {}): Promise<V2SendRoute> => planV2Send({ owner: OWNER, peer, body: BODY, now: NOW, config: CFG, deps, ...extra });
const asV2 = (r: V2SendRoute): { route: 'v2'; mailboxId: string; plaintext: Uint8Array } => {
  assert.equal(r.route, 'v2', 'a v2 route');
  return r as { route: 'v2'; mailboxId: string; plaintext: Uint8Array };
};

test('P1 INTEROP with the REAL receive side: a planned plaintext is ACCEPTED by decideGated under the receiver\'s matching book entry and returns the body; the address is the peer\'s v2 mailbox id; each tampering is refused with its own reason', async () => {
  const row = rowOf(1);
  const r = asV2(await plan(ports({ rows: [row] }).deps));
  assert.equal(r.mailboxId, row.peerMailboxId);
  assert.equal(r.plaintext.length, GATE_FRAME_BYTES + BODY.length, 'the frame, then the body, nothing else');
  const book = [{ passId: row.passId, pass: hexToBytes(row.pass) }];
  const recv = (plaintext: Uint8Array, over: { mailboxId?: string; nowMs?: number; book?: typeof book; dedupe?: ReturnType<typeof createGateReplayStore> } = {}) =>
    decideGated({ plaintext, mailboxId: over.mailboxId ?? row.peerMailboxId, nowEpoch: epochOf(over.nowMs ?? NOW, CFG.epochMs), epochMs: CFG.epochMs, envelopeTtlMs: CFG.envelopeTtlMs, book: over.book ?? book, dedupe: over.dedupe ?? createGateReplayStore() });
  const ok = recv(r.plaintext);
  assert.equal(ok.accept, true);
  assert.deepEqual(ok.accept ? Array.from(ok.body) : null, Array.from(BODY), 'the receiver gets exactly the body');
  const refused = (d: ReturnType<typeof recv>): string => (d.accept ? 'accepted' : d.reason);
  assert.equal(refused(recv(r.plaintext, { mailboxId: 'mbx2_' + '99'.repeat(32) })), 'no-match', 'another mailbox id: the MAC is bound to the address');
  assert.equal(refused(recv(r.plaintext, { nowMs: NOW + 10 * 60 * 60 * 1000 })), 'epoch-window', 'far outside the window');
  assert.equal(refused(recv(r.plaintext, { book: [] })), 'unknown-pass', 'a receiver that never issued this pass');
  const flipped = r.plaintext.slice();
  flipped[GATE_FRAME_BYTES - 1] ^= 1;
  assert.equal(refused(recv(flipped)), 'no-match', 'one flipped MAC byte');
  const bodyFlip = r.plaintext.slice();
  bodyFlip[GATE_FRAME_BYTES] ^= 1;
  assert.equal(refused(recv(bodyFlip)), 'no-match', 'one flipped body byte: the MAC covers the body');
  assert.equal(refused(recv(r.plaintext.slice(0, GATE_FRAME_BYTES - 1))), 'short-frame');
  const dedupe = createGateReplayStore();
  assert.equal(recv(r.plaintext, { dedupe }).accept, true);
  assert.equal(refused(recv(r.plaintext, { dedupe })), 'duplicate', 'the same plaintext twice is a replay');
  const frame = parseGateFrame(r.plaintext);
  assert.ok(frame.ok);
  assert.equal(frame.ok ? bytesToHex(frame.passId) : '', row.passId, 'the frame names the pass id');
  assert.equal(frame.ok ? frame.epoch : -1, epochOf(NOW, CFG.epochMs), 'the epoch is the receive side\'s own epochOf over the injected clock');
});

test('P8 the ROUTE mapping, over every reason: ONLY "v1-no-pass" leads to v1; a latched person gets nothing on either path; every local fault is a HOLD; a locked store THROWS', async () => {
  const row = rowOf(1);
  const route = async (over: Parameters<typeof ports>[0], peer = peerOf(1), extra: Partial<Parameters<typeof planV2Send>[0]> = {}): Promise<unknown> => {
    const { deps } = ports(over);
    const r = await plan(deps, peer, extra);
    return r.route === 'v2' ? { route: 'v2' } : r;
  };
  assert.deepEqual(await route({ rows: [row] }), { route: 'v2' });
  assert.deepEqual(await route({ read: async () => ({ state: 'absent' }) }), { route: 'v1-no-pass' }, 'the list was READ and is absent: no pass');
  assert.deepEqual(await route({ rows: [rowOf(2)] }), { route: 'v1-no-pass' }, 'the list holds no row for THIS person');
  assert.deepEqual(await route({ rows: [row], latched: async () => true }), { route: 'none-latched' }, 'latched, with a row: nothing');
  assert.deepEqual(await route({ read: async () => ({ state: 'absent' }), latched: async () => true }), { route: 'none-latched' }, 'latched, with NO row: still nothing, not v1 (a v1 send to a blocked person says you are alive)');
  assert.deepEqual(await route({ rows: [row], latched: async () => null }), { route: 'hold', reason: 'latch-unknown' });
  assert.deepEqual(await route({ read: async () => ({ state: 'absent' }), latched: async () => null }), { route: 'hold', reason: 'latch-unknown' }, 'an unknown latch holds even with no row: never v1 to a possibly-blocked person');
  assert.deepEqual(await route({ rows: [row], latched: async () => { throw new Error('the latch cannot be read'); } }), { route: 'hold', reason: 'latch-unknown' }, 'a throwing latch reader is unknown, not "not latched"');
  assert.deepEqual(await route({ read: async () => ({ state: 'unreadable' }) }), { route: 'hold', reason: 'store-unreadable' }, 'an UNREADABLE list is a fault, never "no pass"');
  assert.deepEqual(await route({ rows: [row] }, peerOf(1), { config: { epochMs: 0, envelopeTtlMs: 1 } as V2GateConfig }), { route: 'hold', reason: 'bad-config' });
  assert.deepEqual(await route({ rows: [row] }, peerOf(1), { config: undefined as unknown as V2GateConfig }), { route: 'hold', reason: 'bad-config' }, 'no config: no default, a hold');
  assert.deepEqual(await route({ read: async () => ({ state: 'absent' }) }, peerOf(1), { config: undefined as unknown as V2GateConfig }), { route: 'v1-no-pass' }, 'a config problem cannot change who gets a v1 send: no row, no v2 needed');
  assert.deepEqual(await route({ rows: [row], latched: async () => true }, peerOf(1), { config: undefined as unknown as V2GateConfig }), { route: 'none-latched' }, 'and cannot turn a latched person into a hold');
  await assert.rejects(plan(ports({ read: async () => { throw new Error('Session locked'); } }).deps), /locked/i, 'a locked store THROWS (never no-pass, never v1)');
  // the type-level promise, checked at runtime over every outcome above: only one answer is a v1 route
  const all: V2SendRoute[] = [
    await plan(ports({ read: async () => ({ state: 'absent' }) }).deps),
    await plan(ports({ latched: async () => true }).deps),
    await plan(ports({ latched: async () => null }).deps),
    await plan(ports({ read: async () => ({ state: 'unreadable' }) }).deps),
    await plan(ports().deps, peerOf(1), { config: undefined as unknown as V2GateConfig }),
    await plan(ports().deps),
  ];
  assert.deepEqual(all.filter((r) => r.route.startsWith('v1')).map((r) => r.route), ['v1-no-pass'], 'exactly one of the six answers can lead to v1');
});

test('P2 a peer that is not a canonical durable id is a CALLER BUG: the planner THROWS before any read, it is never "no pass" and never a v1 route, and it does not canonicalize (one domain, W1): an upper-case or padded form of a LATCHED person\'s id sails past nothing; keyless and legacy ids are the SITE\'s explicit decision (isCanonicalPeerId)', async () => {
  const real = peerOf(0xab); // letters, so an upper-cased copy really differs
  for (const bad of ['', 'not-hex', real.toUpperCase(), ' ' + real, real + ' ', real + '\n', real.slice(1), real + 'a', 'a'.repeat(40)]) {
    const { deps, calls } = ports();
    await assert.rejects(plan(deps, bad), /canonical/i, JSON.stringify(bad));
    assert.deepEqual(calls, [], `${JSON.stringify(bad)}: nothing was read, nothing was asked`);
  }
  // NEG: the person IS latched, and the caller passes a typo of the id. The latch reader (like the real one) only knows the canonical form. No route is returned at all.
  const latchedOnlyCanonical = ports({ latched: async () => true });
  for (const typo of [real.toUpperCase(), ' ' + real, real + ' ']) {
    await assert.rejects(plan(latchedOnlyCanonical.deps, typo), /canonical/i, 'a typo of a latched id cannot reach a v1 send');
  }
  assert.equal((await plan(latchedOnlyCanonical.deps, real)).route, 'none-latched', 'control: the canonical form of the same person IS found latched');
  assert.equal(isCanonicalPeerId(real), true);
  for (const no of ['', 'x', real.toUpperCase(), ' ' + real, real.slice(1), 'a'.repeat(40), 7 as unknown as string, null as unknown as string]) assert.equal(isCanonicalPeerId(no), false, JSON.stringify(no));
});

test('P11 the OWNER is a canonical durable id too: an upper-case, padded, short or legacy owner THROWS before any read (it would make the store look under the wrong key, read "absent", and route EVERY contact to v1: a silent downgrade of the whole book); the real owner, with a real row, still plans', async () => {
  const rows = [rowOf(1)];
  const byOwner = (calls: string[]): V2SendDeps => ({
    readOutbound: async (o) => { calls.push(`read:${o.slice(0, 3)}`); return o === OWNER ? { state: 'ok', value: rows } : { state: 'absent' }; }, // like the real store: another key has no list
    isLatched: async () => false,
    nonce: () => new Uint8Array(16).fill(3),
  });
  for (const bad of [OWNER.toUpperCase(), ' ' + OWNER, OWNER + ' ', OWNER.slice(1), 'F'.repeat(40), '', 'owner']) {
    const calls: string[] = [];
    await assert.rejects(planV2Send({ owner: bad, peer: peerOf(1), body: BODY, now: NOW, config: CFG, deps: byOwner(calls) }), /canonical/i, JSON.stringify(bad));
    assert.deepEqual(calls, [], `${JSON.stringify(bad)}: nothing was read`);
  }
  const ok: string[] = [];
  assert.equal((await planV2Send({ owner: OWNER, peer: peerOf(1), body: BODY, now: NOW, config: CFG, deps: byOwner(ok) })).route, 'v2', 'control: the canonical owner plans');
  assert.deepEqual(ok, ['read:fff']);
  const typo: string[] = [];
  const asked = await byOwner(typo).readOutbound(OWNER.toUpperCase());
  assert.deepEqual(asked, { state: 'absent' }, 'control: the store WOULD have answered "absent" for the typo, which the planner would have turned into v1-no-pass for everyone');
});

test('P3 L2, the ORDER: the store is read, THEN the live latch, and only then is a frame built (the nonce is drawn); a latched person never reaches the frame; the latch is asked for exactly this peer, once, per send', async () => {
  const a = ports();
  asV2(await plan(a.deps));
  assert.deepEqual(a.calls, ['read:owner', 'latched:01', 'nonce'], 'store, latch, frame');
  const b = ports({ latched: async () => true });
  await plan(b.deps);
  assert.deepEqual(b.calls, ['read:owner', 'latched:01'], 'a latched person: no nonce was drawn, no frame was built');
  const c = ports({ latched: async () => null });
  await plan(c.deps);
  assert.equal(c.calls.includes('nonce'), false, 'an unknown latch: no frame');
  const d = ports({ read: async () => ({ state: 'unreadable' }) });
  await plan(d.deps);
  assert.deepEqual(d.calls, ['read:owner'], 'an unreadable store: the latch is not even asked');
});

test('P4 the pass NEVER leaves: not in the plan (bytes or strings), not in any route, not in a thrown error, not on the console, in either hex case or as raw bytes', async () => {
  const row = rowOf(3, 9);
  const secrets = [hexToBytes(row.pass), Buffer.from(row.pass, 'utf8'), Buffer.from(row.pass.toUpperCase(), 'utf8')];
  const logs: string[] = [];
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug };
  for (const k of Object.keys(saved) as Array<keyof typeof saved>) console[k] = (...a: unknown[]) => void logs.push(a.map((x) => String(x)).join(' '));
  const seen: Array<Uint8Array | string> = [];
  try {
    const outcomes: V2SendRoute[] = [
      await plan(ports({ rows: [row] }).deps, row.peer),
      await plan(ports({ rows: [row], latched: async () => true }).deps, row.peer),
      await plan(ports({ rows: [row], latched: async () => null }).deps, row.peer),
      await plan(ports({ rows: [row] }).deps, row.peer, { config: undefined as unknown as V2GateConfig }),
    ];
    for (const o of outcomes) {
      seen.push(o.route === 'v2' ? Buffer.concat([Buffer.from(o.plaintext), Buffer.from(o.mailboxId)]) : JSON.stringify(o));
      if (o.route === 'v2') seen.push(JSON.stringify({ ...o, plaintext: undefined }), JSON.stringify(Object.keys(o))); // every OTHER field of the route too, not only the bytes
    }
    assert.deepEqual(Object.keys(outcomes[0]).sort(), ['mailboxId', 'plaintext', 'route'], 'a v2 route carries exactly these three fields');
    try {
      await plan(ports({ read: async () => { throw new Error('Session locked'); }, rows: [row] }).deps, row.peer);
    } catch (e) { seen.push(String((e as Error).stack ?? e)); }
    try {
      await plan(ports({ rows: [row] }).deps, row.peer, { body: 'not bytes' as unknown as Uint8Array });
    } catch (e) { seen.push(String((e as Error).stack ?? e)); }
  } finally {
    Object.assign(console, saved);
  }
  assert.ok(seen.length >= 8, 'control: eight outputs were inspected');
  for (const out of seen) for (const s of secrets) assert.equal(Buffer.from(out as never).includes(Buffer.from(s)), false, 'the pass appears in an output');
  assert.equal(logs.some((l) => l.includes(row.pass) || l.includes(row.pass.toUpperCase())), false, 'and in a console line');
  // control: the byte search can find the pass when it IS there
  assert.equal(Buffer.concat([Buffer.from([1, 2, 3]), Buffer.from(hexToBytes(row.pass))]).includes(Buffer.from(secrets[0])), true);
});

test('P5 PURE: no timer, no clock, no random, no network, no storage, no console in the module (the clock and the nonce arrive through the ports), and it imports only the gate primitives, the transport\'s epochOf and checkConfig, and TYPES from the store', () => {
  const src = noComments(readFileSync(join(REPO, 'src/lib/sync/v2-send-plan.ts'), 'utf8'));
  assert.doesNotMatch(src, /\bsetTimeout\b|\bsetInterval\b|Date\.now|new Date\(|Math\.random|performance\.now|\bfetch\(|indexedDB|localStorage|sessionStorage|console\./, 'no timer, clock, random, network, storage or console');
  const imports = [...src.matchAll(/^import\s+(type\s+)?[\s\S]*?from\s+'([^']+)';/gm)].map((m) => `${m[1] ? 'type ' : ''}${m[2]}`).sort();
  assert.deepEqual(imports, ['./mailbox-v2-transport', '@/lib/crypto/gate-frame', '@/lib/crypto/gate-token', 'type @/lib/identity/client-store'].sort(), 'the import list is exactly this');
  assert.match(src, /import \{[^}]*\bepochOf\b[^}]*\bcheckConfig\b[^}]*\} from '\.\/mailbox-v2-transport'|import \{[^}]*\bcheckConfig\b[^}]*\bepochOf\b[^}]*\} from '\.\/mailbox-v2-transport'/, 'the epoch and the config check are the RECEIVE side\'s own');
  assert.doesNotMatch(src, /Math\.floor|gateEpochMs|epochAt\(/, 'no private epoch computation, never gateEpochMs() (it throws until the pick)');
});

test('P6 NOTHING is cached: two plans with the store changed between them each see the CURRENT row (a replaced pass changes the frame\'s pass id; a removed row is v1-no-pass; a latch that appears is none-latched)', async () => {
  let rows: OutboundGatePass[] = [rowOf(1, 1)];
  let latched = false;
  const deps: V2SendDeps = { readOutbound: async () => ({ state: 'ok', value: rows }), isLatched: async () => latched, nonce: () => new Uint8Array(16).fill(1) };
  const idOf = (r: V2SendRoute): string => { const f = parseGateFrame(asV2(r).plaintext); return f.ok ? bytesToHex(f.passId) : ''; };
  assert.equal(idOf(await plan(deps)), rowOf(1, 1).passId);
  rows = [rowOf(1, 2)];
  assert.equal(idOf(await plan(deps)), rowOf(1, 2).passId, 'the replaced pass is used at once');
  latched = true;
  assert.equal((await plan(deps)).route, 'none-latched', 'a block that landed since the last send');
  latched = false;
  rows = [];
  assert.equal((await plan(deps)).route, 'v1-no-pass', 'a removed row');
});

test('P7 the nonce is FRESH per message and sits where the receiver reads it, the frame is rebuilt per send (two plans of one body share no nonce and no MAC), the plaintext is a fresh buffer each time, and the default nonce is 16 random bytes', async () => {
  let n = 0;
  const deps = ports({ nonce: () => new Uint8Array(16).fill(++n) }).deps;
  const a = asV2(await plan(deps)).plaintext;
  const b = asV2(await plan(deps)).plaintext;
  const fa = parseGateFrame(a), fb = parseGateFrame(b);
  assert.ok(fa.ok && fb.ok);
  if (fa.ok && fb.ok) {
    assert.deepEqual(Array.from(fa.msgNonce), Array(16).fill(1));
    assert.deepEqual(Array.from(fb.msgNonce), Array(16).fill(2));
    assert.notDeepEqual(Array.from(fa.mac), Array.from(fb.mac), 'a different nonce gives a different MAC');
  }
  a[0] ^= 0xff;
  assert.equal(asV2(await plan(deps)).plaintext[0], 1, 'mutating a returned plaintext changes nothing later');
  const real: V2SendDeps = { readOutbound: async () => ({ state: 'ok', value: [rowOf(1)] }), isLatched: async () => false };
  const x = parseGateFrame(asV2(await plan(real)).plaintext), y = parseGateFrame(asV2(await plan(real)).plaintext);
  assert.ok(x.ok && y.ok);
  if (x.ok && y.ok) assert.notDeepEqual(Array.from(x.msgNonce), Array.from(y.msgNonce), 'the default nonce is random per send');
  const bad = ports({ nonce: () => new Uint8Array(15) }).deps;
  await assert.rejects(plan(bad), /./, 'a nonce of the wrong width is a programmer error: it throws, it is never sent');
});

test('P9 programmer errors THROW (a body that is not bytes, a clock that is not a whole number of ms, missing ports), they are not routes', async () => {
  const { deps } = ports();
  await assert.rejects(plan(deps, peerOf(1), { body: 'x' as unknown as Uint8Array }), /./);
  for (const now of [Number.NaN, -1, 1.5, Infinity]) await assert.rejects(plan(deps, peerOf(1), { now }), /./, `now = ${now}`);
  await assert.rejects(plan({ isLatched: async () => false } as unknown as V2SendDeps), /./, 'no store port');
  await assert.rejects(plan({ readOutbound: async () => ({ state: 'absent' }) } as unknown as V2SendDeps), /./, 'no latch port: there is NO default that says "not latched"');
});

test('P10 a HELD message is never later sent on v1 because a fault cleared for an UNRELATED reason: the retry re-plans from scratch and gets the route the store says THEN (the planner keeps no memory of the hold)', async () => {
  const row = rowOf(1);
  let rows: OutboundGatePass[] = [row];
  for (const fault of ['latch-unknown', 'store-unreadable', 'bad-config'] as const) {
    let broken = true;
    const deps: V2SendDeps = {
      readOutbound: async () => (fault === 'store-unreadable' && broken ? { state: 'unreadable' } : { state: 'ok', value: rows }),
      isLatched: async () => (fault === 'latch-unknown' && broken ? null : false),
      nonce: () => new Uint8Array(16).fill(5),
    };
    const cfg = fault === 'bad-config' && broken ? (undefined as unknown as V2GateConfig) : CFG;
    const held = await plan(deps, row.peer, { config: cfg });
    assert.deepEqual(held, { route: 'hold', reason: fault }, `${fault}: held`);
    broken = false; // the fault clears; the row is STILL there
    rows = [row];
    assert.equal((await plan(deps, row.peer)).route, 'v2', `${fault}: the retry goes on v2, never v1`);
    rows = []; // the row is gone by the time of the retry (the person re-issued, or was removed): the store says no pass THEN
    assert.equal((await plan(deps, row.peer)).route, 'v1-no-pass', `${fault}: the retry gets what the store says now`);
    rows = [row];
  }
});

test('P12 the copy of the pass (and of its id) made for ONE send is ZEROED when the plan is built, also when the frame builder THROWS, read through a spy on the buffers handed to the builder; the frame is still correct (byte-equal to the real planner\'s); a control shows the builder received the REAL pass', async () => {
  const row = rowOf(1);
  const seen: Array<{ pass: Uint8Array; passId: Uint8Array; liveAtCall: boolean }> = [];
  const spy: typeof buildGatedPlaintext = (pass, passId, ...rest) => {
    seen.push({ pass, passId, liveAtCall: pass.some((x) => x !== 0) && passId.some((x) => x !== 0) });
    return buildGatedPlaintext(pass, passId, ...rest);
  };
  const args = () => ({ owner: OWNER, peer: row.peer, body: BODY, now: NOW, config: CFG, deps: ports({ rows: [row] }).deps });
  const spied = await _planV2SendWithFrameBuilderForTests(args(), spy);
  assert.equal(spied.route, 'v2');
  assert.equal(seen.length, 1, 'the builder was called once');
  assert.equal(seen[0].liveAtCall, true, 'control: the builder was handed the REAL pass and id (not zeros)');
  assert.deepEqual(Array.from(seen[0].pass), Array(32).fill(0), 'the pass copy is zero after the plan returns');
  assert.deepEqual(Array.from(seen[0].passId), Array(16).fill(0), 'and so is the id copy');
  const real = await planV2Send(args());
  assert.deepEqual(Array.from(asV2(spied).plaintext), Array.from(asV2(real).plaintext), 'zeroing the copies did not touch the frame: byte-equal to the real planner\'s');
  // a builder that THROWS: the copies are still zeroed, and the failure surfaces (never a route)
  const boom: typeof buildGatedPlaintext = (pass, passId) => {
    seen.push({ pass, passId, liveAtCall: pass.some((x) => x !== 0) });
    throw new Error('the frame builder failed');
  };
  await assert.rejects(_planV2SendWithFrameBuilderForTests(args(), boom), /frame builder failed/);
  assert.equal(seen.length, 2);
  assert.deepEqual(Array.from(seen[1].pass), Array(32).fill(0), 'zeroed also when the builder throws');
  assert.deepEqual(Array.from(seen[1].passId), Array(16).fill(0));
});

function walkAll(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkAll(full, out);
    else out.push(full);
  }
}
test('P12b the frame-builder test entry is referenced by TESTS only: no shipped file but the planner itself names it (a caller could otherwise swap the framing)', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walkAll(join(REPO, r), files);
  const offenders = files
    .filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !f.endsWith('src/lib/sync/v2-send-plan.ts'))
    .filter((f) => /_planV2SendWithFrameBuilderForTests/.test(noComments(readFileSync(f, 'utf8'))))
    .map((f) => f.slice(REPO.length + 1));
  assert.deepEqual(offenders, [], 'no shipped file references the frame-builder test entry');
  const src = noComments(readFileSync(join(REPO, 'src/lib/sync/v2-send-plan.ts'), 'utf8'));
  assert.match(src, /export async function planV2Send\([^)]*\)[^{]*\{\s*return planWith\([^,]+, buildGatedPlaintext\)/, 'the public planner always uses the REAL frame builder');
});
