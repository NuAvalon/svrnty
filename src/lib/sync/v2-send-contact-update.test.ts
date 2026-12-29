// src/lib/sync/v2-send-contact-update.test.ts
// 4d-3a: the contact-update send (contact-update-envelope.ts + send-contact-update.ts), DARK. Real keys, real hybrid sealing, the REAL receive-side decision (decideGated) and the REAL
// recipient verification (verifyIncomingContactUpdate); the only fakes are the relay (fetchImpl) and the outbound-pass / latch PORTS. Pinned:
//   per recipient, ONE route call with the real bytes: v2 = a framed deposit to the recipient's v2 mailbox id (accepted by decideGated); no-pass = today's v1 deposit; latched = skipped
//   'blocked'; every hold = skipped 'held'; the batch NEVER aborts on a skip and a hold never throws out of the builder; a failed v2 POST is only collected (no second POST on any path);
//   absent `v2` = the route is never called; a typo of a canonical id throws before any POST; classical / keyless recipients are v1; nothing is logged with a fingerprint.
// Run: npx tsx --test src/lib/sync/v2-send-contact-update.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { hexToBytes } from '@noble/hashes/utils.js';
import { decideGated } from '@/lib/crypto/gate-frame';
import { openLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import { verifyIncomingContactUpdate, type KnownContactIdentity } from '@/lib/trust/contact-update';
import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import type { OutboundGatePass } from '@/lib/identity/client-store';
import { buildContactUpdateDeposits, sendContactUpdate, type ContactUpdateOwner, type ContactUpdateRecipient } from './send-contact-update';
import { contactUpdateWireBytes, encryptContactUpdateTo, parseContactUpdateWire, openpgpEnvelopeDecryptor } from './contact-update-envelope';
import { buildContactUpdateDecrypt } from './live-book-poll';
import { mintHybridRecipient, type HybridRecipient } from './hybrid-test-fixture';
import { createGateReplayStore, createGateSession, epochOf, type V2GateConfig } from './mailbox-v2-transport';
import { _routeV2SendWithLiveForTests, type RouteArgs, type RoutePorts, type SiteRoute } from './v2-send-route';

const REPO = join(__dirname, '..', '..', '..');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const CFG: V2GateConfig = { epochMs: 86_400_000, envelopeTtlMs: 7 * 86_400_000 };
const ALLOW = () => true;
const CHANGE = { version: 1, delta: { display_name: 'Alice Q.' }, updated_at: '2026-11-30T00:00:00Z' };

let owner: ContactUpdateOwner;
let ownerPub: string;
let A: HybridRecipient, B: HybridRecipient, C: HybridRecipient, D: HybridRecipient;
const asRecipient = (r: HybridRecipient): ContactUpdateRecipient => ({ fingerprint: r.fingerprint, publicKeyArmored: r.publicKeyArmored, pqKemPublicKey: r.pqKemPublicKey });
before(async () => {
  const o = await mintHybridRecipient();
  ownerPub = o.publicKeyArmored;
  owner = { fingerprint: o.fingerprint, epoch: 1, privateKeyArmored: o.privateKeyArmored, passphrase: o.passphrase };
  [A, B, C, D] = [await mintHybridRecipient(), await mintHybridRecipient(), await mintHybridRecipient(), await mintHybridRecipient()];
});
const known = (): KnownContactIdentity => ({ fingerprint: owner.fingerprint, epoch: 1, version: 0, classicalPublicKeyArmored: ownerPub });
const rowFor = (peer: string, hex: string): OutboundGatePass => ({ peer, passId: 'c0'.repeat(16), pass: 'd1'.repeat(32), peerMailboxId: 'mbx2_' + hex.repeat(32), seq: 1 });

type Read = Awaited<ReturnType<RoutePorts['readOutbound']>>;
/** Ports for ONE batch: a row per entry of `rows`; `latched` answers per peer. The calls are logged. */
function ports(rows: OutboundGatePass[], over: { latched?: (peer: string) => boolean | null | 'throw'; read?: () => Promise<Read>; nonce?: () => Uint8Array } = {}) {
  const calls: string[] = [];
  const p: RoutePorts = {
    readOutbound: async () => { calls.push('read'); return over.read ? over.read() : { state: 'ok', value: rows }; },
    isLatched: async (peer) => {
      calls.push('latch:' + peer.slice(0, 4));
      const a = over.latched ? over.latched(peer) : false;
      if (a === 'throw') throw new Error('latch unreadable');
      return a;
    },
    nonce: over.nonce ?? (() => new Uint8Array(16).fill(6)),
  };
  return { p, calls };
}
const liveRoute = (log: string[]) => async (a: RouteArgs): Promise<SiteRoute> => { log.push('route:' + a.peer.slice(0, 4)); return _routeV2SendWithLiveForTests(a, true); };
const v2opts = (p: RoutePorts, log: string[], gate: V2GateConfig = CFG) => ({ v2: { gate, ports: p }, route: liveRoute(log) });

test('U0 control: the minted fingerprints are canonical 64-hex (anything else is a classical owner or a keyless recipient and goes v1)', () => {
  for (const fp of [owner.fingerprint, A.fingerprint, B.fingerprint]) assert.match(fp, /^[0-9a-f]{64}$/);
});

test('S1 the seal seam: encryptContactUpdateTo with NO frame seals exactly contactUpdateWireBytes (today\'s JSON); a frame is applied once to exactly those bytes; a throwing frame seals nothing', async () => {
  const { deposits } = await buildContactUpdateDeposits(CHANGE, owner, [asRecipient(A)], ALLOW);
  const signed = parseContactUpdateWire(new TextDecoder().decode((await openLivingBookHybrid(deposits[0].blob, A.hybrid.secrets, A.hybrid.myFp))!))!;
  assert.deepEqual(Array.from(contactUpdateWireBytes(signed)), Array.from(new TextEncoder().encode(JSON.stringify(signed))), 'the helper IS today\'s encoding');
  const open = async (blob: string) => (await openLivingBookHybrid(blob, A.hybrid.secrets, A.hybrid.myFp))!;
  assert.deepEqual(Array.from(await open(await encryptContactUpdateTo(signed, A.publicKeyArmored, A.pqKemPublicKey))), Array.from(contactUpdateWireBytes(signed)), 'default bytes unchanged');
  const seen: Uint8Array[] = [];
  const framed = await open(await encryptContactUpdateTo(signed, A.publicKeyArmored, A.pqKemPublicKey, (b) => { seen.push(b); return new Uint8Array([5, 5, ...b]); }));
  assert.equal(seen.length, 1, 'applied once');
  assert.deepEqual(Array.from(seen[0]), Array.from(contactUpdateWireBytes(signed)), 'to exactly the default bytes');
  assert.deepEqual(Array.from(framed), [5, 5, ...contactUpdateWireBytes(signed)]);
  await assert.rejects(encryptContactUpdateTo(signed, A.publicKeyArmored, A.pqKemPublicKey, () => { throw new Error('frame failed'); }), /frame failed/);
});

test('U1 a MIXED batch: A (a row) -> a v2 deposit to A\'s v2 id, opened with A\'s secrets and ACCEPTED by the real decideGated, its body verifying to the exact delta; B (no row) -> today\'s v1 deposit; C (latched, even WITH a row) -> skipped "blocked"; D (latch unknown) -> skipped "held"; the batch continues past every skip', async () => {
  const rowA = rowFor(A.fingerprint, 'aa');
  const pp = ports([rowA, rowFor(C.fingerprint, 'cc')], { latched: (peer) => (peer === C.fingerprint ? true : peer === D.fingerprint ? null : false) });
  const log: string[] = [];
  const { deposits, skipped } = await buildContactUpdateDeposits(CHANGE, owner, [asRecipient(A), asRecipient(C), asRecipient(D), asRecipient(B)], ALLOW, v2opts(pp.p, log));
  assert.deepEqual(deposits.map((d) => d.mailbox_id), [rowA.peerMailboxId, deriveMailboxId(B.fingerprint)], 'A on its v2 id, B on its v1 id, in batch order');
  assert.deepEqual(skipped, [{ fingerprint: C.fingerprint, reason: 'blocked' }, { fingerprint: D.fingerprint, reason: 'held' }]);
  const plain = (await openLivingBookHybrid(deposits[0].blob, A.hybrid.secrets, A.hybrid.myFp))!;
  const d = decideGated({ plaintext: plain, mailboxId: rowA.peerMailboxId, nowEpoch: epochOf(Date.now(), CFG.epochMs), epochMs: CFG.epochMs, envelopeTtlMs: CFG.envelopeTtlMs, book: [{ passId: rowA.passId, pass: hexToBytes(rowA.pass) }], dedupe: createGateReplayStore() });
  assert.equal(d.accept, true, 'the receive side accepts A\'s deposit');
  const signed = parseContactUpdateWire(new TextDecoder().decode(d.accept ? d.body : new Uint8Array()));
  assert.ok(signed, 'the body is the signed update');
  const v = await verifyIncomingContactUpdate(signed!, known());
  assert.deepEqual(v.delta, { display_name: 'Alice Q.' });
  assert.deepEqual(log, ['route:' + A.fingerprint.slice(0, 4), 'route:' + C.fingerprint.slice(0, 4), 'route:' + D.fingerprint.slice(0, 4), 'route:' + B.fingerprint.slice(0, 4)], 'ONE route call per recipient, none for a recipient the existing checks already skipped');
});

test('U7 END TO END: the v2 deposit built here is opened by the REAL receive-side contact-update opener (buildContactUpdateDecrypt over a REAL gate session, A\'s real hybrid secrets) and verifies to the exact delta; the session\'s verdict is "accepted"; the SAME blob a second time is refused (a replay); and the receive-side opener WITHOUT a gate (the v1 opener) cannot read a v2 deposit', async () => {
  const rowA = rowFor(A.fingerprint, 'aa');
  const { deposits } = await buildContactUpdateDeposits(CHANGE, owner, [asRecipient(A)], ALLOW, v2opts(ports([rowA]).p, []));
  assert.equal(deposits.length, 1);
  assert.equal(deposits[0].mailbox_id, rowA.peerMailboxId);
  const session = () => createGateSession({ mailboxId: rowA.peerMailboxId, config: CFG, book: async () => [{ passId: rowA.passId, pass: hexToBytes(rowA.pass) }], dedupe: createGateReplayStore() });
  const classical = openpgpEnvelopeDecryptor(A.privateKeyArmored, A.passphrase);
  const gate = session();
  const signed = await buildContactUpdateDecrypt({}, A.hybrid, classical, undefined, gate)(deposits[0].blob);
  assert.ok(signed, 'the real receive-side opener opens a v2 deposit');
  const v = await verifyIncomingContactUpdate(signed!, known());
  assert.deepEqual(v.delta, { display_name: 'Alice Q.' }, 'the exact delta');
  assert.deepEqual(gate.verdictOf(deposits[0].blob), { kind: 'accepted' });
  assert.deepEqual(await buildContactUpdateDecrypt({}, A.hybrid, classical, undefined, gate)(deposits[0].blob), signed, 'the session decides ONCE per envelope: the same blob read again is the same answer (equal content: each read parses afresh)');
  const dedupe = createGateReplayStore();
  const s1 = createGateSession({ mailboxId: rowA.peerMailboxId, config: CFG, book: async () => [{ passId: rowA.passId, pass: hexToBytes(rowA.pass) }], dedupe });
  const s2 = createGateSession({ mailboxId: rowA.peerMailboxId, config: CFG, book: async () => [{ passId: rowA.passId, pass: hexToBytes(rowA.pass) }], dedupe });
  assert.ok(await buildContactUpdateDecrypt({}, A.hybrid, classical, undefined, s1)(deposits[0].blob), 'the first read is accepted');
  assert.equal(await buildContactUpdateDecrypt({}, A.hybrid, classical, undefined, s2)(deposits[0].blob), null, 'a REPLAY of the same deposit (a second session over the same replay store) is refused');
  assert.equal(await buildContactUpdateDecrypt({}, A.hybrid, classical, undefined, undefined)(deposits[0].blob), null, 'the v1 opener (no gate) cannot read a v2 deposit: the frame is not JSON');
});

test('U2 EVERY hold reason is a per-recipient skip "held" and the batch continues; the builder never throws for a hold: latch null, latch throws, store unreadable, locked store, a refused config (the recipient HAS a pass), a planner throw (bad nonce)', async () => {
  const rowA = rowFor(A.fingerprint, 'aa');
  const cases: Array<[string, ReturnType<typeof ports>, V2GateConfig | undefined]> = [
    ['latch null', ports([rowA], { latched: () => null }), undefined],
    ['latch throws', ports([rowA], { latched: () => 'throw' }), undefined],
    ['store unreadable', ports([rowA], { read: async () => ({ state: 'unreadable' }) }), undefined],
    ['locked store', ports([rowA], { read: async () => { throw new Error('Session locked'); } }), undefined],
    ['config refused', ports([rowA]), { epochMs: 0, envelopeTtlMs: 1 } as V2GateConfig],
    ['planner threw (a nonce of the wrong width)', ports([rowA], { nonce: () => new Uint8Array(3) }), undefined],
  ];
  for (const [name, pp, gate] of cases) {
    const { deposits, skipped } = await buildContactUpdateDeposits(CHANGE, owner, [asRecipient(A), asRecipient(B)], ALLOW, v2opts(pp.p, [], gate));
    const heldFps = skipped.filter((s) => s.reason === 'held').map((s) => s.fingerprint);
    assert.ok(heldFps.includes(A.fingerprint), `${name}: A is held`);
    assert.equal(deposits.some((d) => d.mailbox_id === rowA.peerMailboxId || d.mailbox_id === deriveMailboxId(A.fingerprint)), false, `${name}: nothing was deposited for A on ANY path (never v1)`);
  }
});

test('U3 the whole send: ONE POST per deposit, A on its v2 id, B on the v1 id, NOTHING for C or D; and a FAILED v2 POST (4xx, 5xx, a network error) is only collected: exactly one POST for it, no second POST, nothing on the v1 id', async () => {
  const rowA = rowFor(A.fingerprint, 'aa');
  for (const status of [200, 429, 502, 'net'] as const) {
    const posts: Array<{ mailbox_id: string }> = [];
    const fetchImpl = (async (_u: string, init?: RequestInit) => {
      const b = JSON.parse(String(init?.body ?? '{}'));
      posts.push({ mailbox_id: b.mailbox_id });
      if (status === 'net' && b.mailbox_id === rowA.peerMailboxId) throw new Error('network down');
      return new Response('{}', { status: b.mailbox_id === rowA.peerMailboxId && typeof status === 'number' ? status : 200 });
    }) as unknown as typeof fetch;
    const pp = ports([rowA], { latched: (peer) => (peer === C.fingerprint ? true : peer === D.fingerprint ? null : false) });
    const r = await sendContactUpdate(CHANGE, owner, [asRecipient(A), asRecipient(B), asRecipient(C), asRecipient(D)], ALLOW, { fetchImpl, ...v2opts(pp.p, []) });
    assert.deepEqual(posts.map((p) => p.mailbox_id), [rowA.peerMailboxId, deriveMailboxId(B.fingerprint)], `status ${status}: exactly two POSTs, each deposit once`);
    assert.equal(posts.filter((p) => p.mailbox_id === deriveMailboxId(A.fingerprint)).length, 0, `status ${status}: A never on the v1 id`);
    if (status === 200) assert.deepEqual(r.deposited, [rowA.peerMailboxId, deriveMailboxId(B.fingerprint)]);
    else assert.deepEqual(r.failed.map((f) => f.mailbox_id), [rowA.peerMailboxId], `status ${status}: the failed v2 deposit is collected, nothing else`);
    assert.deepEqual(r.skipped.map((s) => s.reason), ['blocked', 'held']);
  }
});

test('U4 DARK: with no `v2` option the route helper is never called, the ports are never touched, and the plan is today\'s (every deposit on its v1 id); a classical / keyless recipient is v1 with the ports untouched even WITH `v2`', async () => {
  const pp = ports([rowFor(A.fingerprint, 'aa')]);
  const log: string[] = [];
  const dark = await buildContactUpdateDeposits(CHANGE, owner, [asRecipient(A), asRecipient(B)], ALLOW, { route: liveRoute(log) });
  assert.deepEqual(dark.deposits.map((d) => d.mailbox_id), [deriveMailboxId(A.fingerprint), deriveMailboxId(B.fingerprint)]);
  assert.deepEqual(log, [], 'the route helper was never called');
  assert.deepEqual(pp.calls, []);
  const keyless: ContactUpdateRecipient = { ...asRecipient(B), fingerprint: 'a'.repeat(40) };
  const k = await buildContactUpdateDeposits(CHANGE, owner, [keyless], ALLOW, v2opts(pp.p, log));
  assert.deepEqual(k.deposits.map((d) => d.mailbox_id), [deriveMailboxId('a'.repeat(40))], 'a 40-hex (legacy) recipient goes to the v1 id');
  assert.deepEqual(pp.calls, [], 'and the ports were never touched');
});

test('U5 a TYPO of a canonical recipient id (upper-case with letters, padded) THROWS before anything is sent: a caller bug, never v1', async () => {
  const typo = ' ' + A.fingerprint.replace(/[a-f]/, (c) => c.toUpperCase());
  const pp = ports([rowFor(A.fingerprint, 'aa')]);
  await assert.rejects(buildContactUpdateDeposits(CHANGE, owner, [{ ...asRecipient(A), fingerprint: typo }], ALLOW, v2opts(pp.p, [])), /canonical|typo/i);
  assert.deepEqual(pp.calls, [], 'nothing was read');
});

test('U6 PRIVACY: a held or blocked recipient\'s fingerprint is never logged: the console output of a whole mixed batch holds no fingerprint, and the three send files contain no console call', async () => {
  const logs: string[] = [];
  const saved = { log: console.log, info: console.info, warn: console.warn, error: console.error, debug: console.debug };
  for (const k of Object.keys(saved) as Array<keyof typeof saved>) console[k] = (...a: unknown[]) => void logs.push(a.map((x) => String(x)).join(' '));
  try {
    const pp = ports([rowFor(A.fingerprint, 'aa')], { latched: (peer) => (peer === C.fingerprint ? true : peer === D.fingerprint ? null : false) });
    await buildContactUpdateDeposits(CHANGE, owner, [asRecipient(A), asRecipient(C), asRecipient(D), asRecipient(B)], ALLOW, v2opts(pp.p, []));
  } finally { Object.assign(console, saved); }
  for (const r of [A, B, C, D]) assert.equal(logs.some((l) => l.includes(r.fingerprint)), false, 'no fingerprint on the console');
  for (const f of ['src/lib/sync/send-contact-update.ts', 'src/lib/sync/contact-update-envelope.ts']) assert.doesNotMatch(noComments(readFileSync(join(REPO, f), 'utf8')), /console\./, `${f}: no console call`);
});

function walkAll(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkAll(full, out);
    else out.push(full);
  }
}
test('D1 DARK: no shipped file passes a `v2` or `route` option to sendContactUpdate / buildContactUpdateDeposits (SoverentityFrontend\'s 4-argument call is untouched), and the route helper is used by exactly the five sites so far', () => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walkAll(join(REPO, r), files);
  const shipped = files.filter((f) => /\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f) && !/\.test\.(ts|tsx|js|jsx|mjs|cjs)$/.test(f)).map((f) => f.slice(REPO.length + 1));
  const text = (f: string): string => noComments(readFileSync(join(REPO, f), 'utf8'));
  for (const fn of ['sendContactUpdate', 'buildContactUpdateDeposits']) {
    for (const f of shipped.filter((s) => new RegExp(`\\b${fn}\\(`).test(text(s)) && !/sync\/send-contact-update\.ts$/.test(s))) {
      const t = text(f);
      for (let from = t.indexOf(`${fn}(`); from >= 0; from = t.indexOf(`${fn}(`, from + 1)) {
        const end = t.indexOf(');', from);
        const region = t.slice(from, end < 0 ? from + 600 : end);
        assert.doesNotMatch(region, /\bv2\s*:/, `${f}: ${fn} is called without a v2 option`);
        assert.doesNotMatch(region, /\broute\s*:/, `${f}: ${fn} is called without the route test seam`);
      }
    }
  }
  const users = shipped.filter((f) => /v2-send-route|routeV2Send/.test(text(f)) && !f.endsWith('src/lib/sync/v2-send-route.ts')).sort();
  assert.deepEqual(users, ['src/lib/carrier/carrier-binding.ts', 'src/lib/messaging/receipt-emit.ts', 'src/lib/messaging/transport.ts', 'src/lib/sync/send-contact-update.ts', 'src/lib/sync/send-giver-set.ts'], 'the five sites so far (M3 added the giver\'s set, then the carrier\'s binding)');
});
