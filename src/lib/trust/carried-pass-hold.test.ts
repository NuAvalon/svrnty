// src/lib/trust/carried-pass-hold.test.ts
// #1105 M1c (ARCH OK Archie 647, SEC terms Flint 622/627/646): the GIVER's handling of a joiner's carried pass at the Gate. A new arrival's pass
// is HELD in memory (first hold wins per exact arrival), a redelivery of the same arrival is a no-op or a reported conflict, a waiting arrival
// from another invite is dropped and reported, and so is an EXISTING contact's (storing it would feed live send routing before go-live; the
// outbound writers stay dark, gate-outbound-passes.test.ts O11). Nothing is written to any store. Holds die on lock and identity switch. Reports carry person + kind only. Fixture namespaces are disjoint (owner, joiners and values never share a byte pattern).
// Run: npx tsx --test src/lib/trust/carried-pass-hold.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { lockSession, setActiveFingerprint, type ContactRecord, type GateArrival, type IssuedCodeMap } from '@/lib/identity/client-store';
import { clearAllHolds, holdCarried, holdEpoch, takeGateReports, takeHeld, dropHeld, type GateReport } from './carried-pass-hold';
import { acceptJoinerAtGate, carriedPassDepsFor, type CarriedPassDeps } from './grow-gate';
import type { JoinerCarriedPass, PendingJoiner } from './joiner-response';

const OWNER = '0a'.repeat(32);
const BOB = '0b'.repeat(32);
const OTHER_OWNER = '0e'.repeat(32);
const NONCE = 'invite-m1c-one';
const NONCE2 = 'invite-m1c-two';
// Stand-in values, never real material; distinct per field and from every id above.
const C1: JoinerCarriedPass = { pass: 'a1'.repeat(32), passId: 'b2'.repeat(16), seq: 7_001, mailboxId: 'mbx2_' + 'c3'.repeat(32), pairKey: 'd4'.repeat(32) };
const C2: JoinerCarriedPass = { pass: 'a5'.repeat(32), passId: 'b6'.repeat(16), seq: 7_002, mailboxId: 'mbx2_' + 'c7'.repeat(32), pairKey: 'd8'.repeat(32) };
const NEEDLES = [C1, C2].flatMap((c) => [c.pass, c.passId, c.mailboxId, c.pairKey, String(c.seq)]);

const pjOf = (carried?: JoinerCarriedPass, nonce = NONCE): PendingJoiner => ({
  fingerprint: BOB, epoch: 0, publicKeyArmored: 'BOBPUB', displayName: 'Bob', inviteNonce: nonce, ts: '2026-12-05T00:00:00.000Z',
  ...(carried ? { carriedPass: { ...carried } } : {}),
});
const codes = (): IssuedCodeMap => ({ [OWNER]: { [NONCE]: { acceptUntil: Date.now() + 60_000, accepted: [], cap: 1, channel: 'remote' } } } as IssuedCodeMap);
const waitingArrival = (nonce: string) => ({ fingerprint: BOB, inviteNonce: nonce } as GateArrival);

type Calls = { reports: GateReport[]; enqueued: unknown[] };
function harness(opts: { contact?: boolean; waiting?: GateArrival | null } = {}) {
  const calls: Calls = { reports: [], enqueued: [] };
  const store = {
    getContactByFingerprint: async () => (opts.contact ? ({ id: 'c-bob' } as ContactRecord) : null),
    getGateArrival: async () => opts.waiting ?? null,
    enqueueGateArrival: async (_o: string, a: GateArrival) => { calls.enqueued.push(a); },
    recordAcceptedJoiner: async () => undefined,
  } as unknown as Parameters<typeof acceptJoinerAtGate>[3];
  const deps: CarriedPassDeps = {
    hold: holdCarried,
    report: (r) => { calls.reports.push(r); },
  };
  return { calls, store, deps };
}

beforeEach(() => { clearAllHolds(); });

// ── The hold module ────────────────────────────────────────────────────────────────────────────────────────────────
test('H1 a new arrival is held; takeHeld returns it and consumes it (a second take is null)', async () => {
  const h = harness();
  assert.deepEqual(await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps), { ignited: true });
  assert.equal(h.calls.enqueued.length, 1, 'control: enqueued as before');
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
  assert.equal(takeHeld(OWNER, NONCE, BOB), null, 'consumed');
  assert.deepEqual(h.calls.reports, []);
});

test('H1b the hold never aliases the caller\'s object, in or out', () => {
  const mine = { ...C1 };
  assert.equal(holdCarried(OWNER, NONCE, BOB, mine, holdEpoch()), 'held');
  mine.pairKey = 'ee'.repeat(32);
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('H1c the key is the exact arrival: another nonce, owner or joiner reads nothing', () => {
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  assert.equal(takeHeld(OWNER, NONCE2, BOB), null);
  assert.equal(takeHeld(OTHER_OWNER, NONCE, BOB), null);
  assert.equal(takeHeld(OWNER, NONCE, '0c'.repeat(32)), null);
  dropHeld(OWNER, NONCE, BOB);
  assert.equal(takeHeld(OWNER, NONCE, BOB), null, 'dropHeld forgets it');
});

test('H2 redelivery of the SAME arrival with an equal pass: no-op, no report', async () => {
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  const h = harness({ waiting: waitingArrival(NONCE) });
  assert.equal(await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps), null);
  assert.deepEqual(h.calls.reports, []);
  assert.equal(h.calls.enqueued.length, 0);
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('H2b redelivery of the same arrival after the hold was lost (page reload): held again', async () => {
  const h = harness({ waiting: waitingArrival(NONCE) });
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps);
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('H3 redelivery of the same arrival with a DIFFERENT pass: reported hold-conflict, the FIRST kept', async () => {
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  const h = harness({ waiting: waitingArrival(NONCE) });
  await acceptJoinerAtGate(OWNER, pjOf(C2), codes(), h.store, h.deps);
  assert.deepEqual(h.calls.reports, [{ person: BOB, kind: 'hold-conflict' }]);
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('H3b "same" needs all five fields equal: a pass differing in ANY one field is a conflict, the first kept', () => {
  for (const f of ['pass', 'passId', 'seq', 'mailboxId', 'pairKey'] as const) {
    clearAllHolds();
    holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
    const one = { ...C1, [f]: C2[f] } as JoinerCarriedPass;
    assert.equal(holdCarried(OWNER, NONCE, BOB, one, holdEpoch()), 'conflict', f);
    assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1, f);
  }
});

test('H4 a waiting arrival from ANOTHER invite: dropped + reported other-arrival; the held one untouched', async () => {
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  const h = harness({ waiting: waitingArrival(NONCE) });
  await acceptJoinerAtGate(OWNER, pjOf(C2, NONCE2), codes(), h.store, h.deps);
  assert.deepEqual(h.calls.reports, [{ person: BOB, kind: 'other-arrival' }]);
  assert.equal(takeHeld(OWNER, NONCE2, BOB), null, 'the other invite\'s pass is not held');
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('H5 lock (lockSession) and an identity switch (setActiveFingerprint) forget every hold and report', async () => {
  await import('./carried-pass-hold-lock');
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  holdCarried(OTHER_OWNER, NONCE, BOB, C2, holdEpoch());
  lockSession();
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
  assert.equal(takeHeld(OTHER_OWNER, NONCE, BOB), null);
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  try { await setActiveFingerprint(OTHER_OWNER); } catch { /* the write needs IndexedDB; the hook fires first */ }
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
});

test('H5b without a carried pass every branch behaves as before and holds nothing', async () => {
  for (const o of [{}, { waiting: waitingArrival(NONCE) }, { contact: true }]) {
    const h = harness(o);
    await acceptJoinerAtGate(OWNER, pjOf(), codes(), h.store, h.deps);
    assert.equal(takeHeld(OWNER, NONCE, BOB), null);
    assert.deepEqual(h.calls.reports, []);
  }
});

// ── Late fill (Apollo 664): a lock or switch INSIDE an await of acceptJoinerAtGate ─────────────────────────────────────
// The hold, a carried-pass write and a report all happen AFTER an await. The session epoch is read before the first await; if a lock, logout
// or identity switch lands in between, none of the three may happen (the key and pass must not outlive the session; a report names a person).
function lateHarness(o: Parameters<typeof harness>[0], during: 'contact' | 'arrival' | 'enqueue', act: () => void) {
  const h = harness(o);
  const s = h.store as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
  const name = during === 'contact' ? 'getContactByFingerprint' : during === 'arrival' ? 'getGateArrival' : 'enqueueGateArrival';
  const real = s[name];
  s[name] = async (...a: unknown[]) => { act(); return real(...a); };
  return h;
}
const switchIdentity = () => { void setActiveFingerprint(OTHER_OWNER).catch(() => undefined); };

test('LF0 control: nothing happens in the await gap, so the new arrival is held', async () => {
  const h = lateHarness({}, 'enqueue', () => undefined);
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps);
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('LF1 a LOCK inside the arrival\'s write: no hold is left behind', async () => {
  await import('./carried-pass-hold-lock');
  const h = lateHarness({}, 'enqueue', () => lockSession());
  assert.deepEqual(await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps), { ignited: true }, 'control: the arrival itself still goes through');
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
});

test('LF2 an IDENTITY SWITCH inside the arrival\'s write: no hold is left behind', async () => {
  await import('./carried-pass-hold-lock');
  const h = lateHarness({}, 'enqueue', switchIdentity);
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps);
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
});

test('LF3 a lock inside the read of a waiting arrival (redelivery of the same invite): no hold is left behind', async () => {
  await import('./carried-pass-hold-lock');
  const h = lateHarness({ waiting: waitingArrival(NONCE) }, 'arrival', () => lockSession());
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps);
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
});

test('LF4 after a lost hold, the NEXT delivery of the same arrival is held (fails closed: the joiner re-sends)', async () => {
  await import('./carried-pass-hold-lock');
  const h = lateHarness({}, 'enqueue', () => lockSession());
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps);
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
  const h2 = harness({ waiting: waitingArrival(NONCE) });
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h2.store, h2.deps);
  assert.deepEqual(takeHeld(OWNER, NONCE, BOB), C1);
});

test('LF5 a report that would be filed after a lock or switch is dropped (it names a person)', async () => {
  await import('./carried-pass-hold-lock');
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  for (const act of [() => lockSession(), switchIdentity]) {
    const h = lateHarness({ waiting: waitingArrival(NONCE) }, 'arrival', act);
    await acceptJoinerAtGate(OWNER, pjOf(C2, NONCE2), codes(), h.store, h.deps);
    assert.deepEqual(h.calls.reports, [], 'the other-arrival report is not filed');
  }
  const ctl = harness({ waiting: waitingArrival(NONCE) });
  await acceptJoinerAtGate(OWNER, pjOf(C2, NONCE2), codes(), ctl.store, ctl.deps);
  assert.deepEqual(ctl.calls.reports, [{ person: BOB, kind: 'other-arrival' }], 'control: filed when nothing changed');
});

test('LF6 an existing contact, lock or switch inside the book read: the existing-contact report is not filed', async () => {
  await import('./carried-pass-hold-lock');
  for (const act of [() => lockSession(), switchIdentity]) {
    const h = lateHarness({ contact: true }, 'contact', act);
    await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps);
    assert.deepEqual(h.calls.reports, []);
  }
  const ctl = harness({ contact: true });
  await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), ctl.store, ctl.deps);
  assert.deepEqual(ctl.calls.reports, [{ person: BOB, kind: 'existing-contact' }], 'control: filed when nothing changed');
});

test('LF7 holdCarried refuses a stale epoch directly: \'stale\', nothing held', () => {
  const e = holdEpoch();
  clearAllHolds();
  assert.equal(holdCarried(OWNER, NONCE, BOB, C1, e), 'stale');
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
  assert.equal(holdCarried(OWNER, NONCE, BOB, C1, holdEpoch()), 'held', 'control: the current epoch holds');
});

// ── An existing contact ────────────────────────────────────────────────────────────────────────────────────────────
test('H6 an EXISTING contact\'s carried pass is dropped + reported existing-contact: nothing held, nothing enqueued, the code slot still consumed', async () => {
  const h = harness({ contact: true });
  const cm = codes();
  assert.equal(await acceptJoinerAtGate(OWNER, pjOf(C1), cm, h.store, h.deps), null);
  assert.deepEqual(h.calls.reports, [{ person: BOB, kind: 'existing-contact' }]);
  assert.equal(takeHeld(OWNER, NONCE, BOB), null);
  assert.equal(h.calls.enqueued.length, 0);
  assert.deepEqual(cm[OWNER][NONCE].accepted, [BOB], 'control: the accept is recorded as before');
});

test('H6b static (O11 kept, Archie 683): grow-gate.ts names no pass or pair-key store function and no latch lookup', () => {
  const gg = readFileSync(join(process.cwd(), 'src/lib/trust/grow-gate.ts'), 'utf8');
  for (const name of ['setOutboundGatePass', 'getOutboundGatePass', 'deleteOutboundGatePass', 'readOutboundGatePasses', 'restoreCarriedOutboundPasses', 'setPairKey', 'getPairKey', 'deletePairKey', 'isPeerLatched']) {
    assert.equal(new RegExp(`\\b${name}\\b`).test(gg), false, name);
  }
});

test('H7c a throwing hold never throws out of the Gate; it is reported as hold-conflict and the arrival still enqueues', async () => {
  const h = harness();
  h.deps.hold = () => { throw new Error('boom'); };
  assert.deepEqual(await acceptJoinerAtGate(OWNER, pjOf(C1), codes(), h.store, h.deps), { ignited: true });
  assert.deepEqual(h.calls.reports, [{ person: BOB, kind: 'hold-conflict' }]);
});

// ── Reports carry person + kind only ───────────────────────────────────────────────────────────────────────────────
test('H8 every report from every branch has exactly {person, kind} and none of the carried values', async () => {
  const all: GateReport[] = [];
  const runs: Array<[Parameters<typeof harness>[0], JoinerCarriedPass, string]> = [
    [{ waiting: waitingArrival(NONCE) }, C2, NONCE],
    [{ waiting: waitingArrival(NONCE) }, C2, NONCE2],
    [{ contact: true }, C1, NONCE],
  ];
  holdCarried(OWNER, NONCE, BOB, C1, holdEpoch());
  for (const [o, c, n] of runs) {
    const h = harness(o);
    await acceptJoinerAtGate(OWNER, pjOf(c, n), codes(), h.store, h.deps);
    all.push(...h.calls.reports);
  }
  assert.equal(all.length, 3, 'control: every run reported');
  for (const r of all) assert.deepEqual(Object.keys(r).sort(), ['kind', 'person']);
  const text = JSON.stringify(all);
  for (const v of NEEDLES) assert.equal(text.includes(v), false);
});

test('H8b the production report sink keeps person + kind only (a copy), and lock clears it', async () => {
  await import('./carried-pass-hold-lock');
  const deps = carriedPassDepsFor();
  takeGateReports();
  const r = { person: BOB, kind: 'existing-contact', extra: C1.pairKey } as unknown as GateReport;
  deps.report(r);
  assert.deepEqual(takeGateReports(), [{ person: BOB, kind: 'existing-contact' }]);
  assert.deepEqual(takeGateReports(), [], 'taken once');
  deps.report({ person: BOB, kind: 'other-arrival' });
  lockSession();
  assert.deepEqual(takeGateReports(), []);
});

test('H8c the production deps are exactly the in-memory hold and the report sink: nothing that writes a store', () => {
  const deps = carriedPassDepsFor();
  assert.deepEqual(Object.keys(deps).sort(), ['hold', 'report']);
  assert.equal(deps.hold, holdCarried);
});

// ── Static ─────────────────────────────────────────────────────────────────────────────────────────────────────────
const src = (p: string) => readFileSync(join(process.cwd(), p), 'utf8');

test('H9 static: the hold module imports only a type and names no storage, no console, no error carrying a field', () => {
  const s = src('src/lib/trust/carried-pass-hold.ts');
  const imports = s.match(/^import .*$/gm) ?? [];
  assert.deepEqual(imports, ["import type { JoinerCarriedPass } from './joiner-response';"]);
  assert.doesNotMatch(s, /localStorage|sessionStorage|indexedDB|setItem|client-store|\bconsole\.|new Error|throw /);
});

test('H9b static: the lock module registers once; grow-gate loads it; package.json never declares it side-effect free', () => {
  assert.equal((src('src/lib/trust/carried-pass-hold-lock.ts').match(/^onSessionLock\(clearAllHolds\);$/gm) ?? []).length, 1);
  assert.match(src('src/lib/trust/grow-gate.ts'), /^import '@\/lib\/trust\/carried-pass-hold-lock';$/m);
  const se = (JSON.parse(src('package.json')) as { sideEffects?: unknown }).sideEffects;
  assert.ok(se === undefined || se === true || (Array.isArray(se) && se.some((x) => typeof x === 'string' && x.includes('carried-pass-hold-lock'))));
});

test('H9c static (Flint 622 b): grow-gate.ts and live-book-poll.ts\'s joiner seam have no console call; no carriedPass in an Error or event', () => {
  const gg = src('src/lib/trust/grow-gate.ts');
  assert.doesNotMatch(gg, /\bconsole\./);
  assert.doesNotMatch(gg, /new Error\([^)]*(carried|pj\b|pairKey|\.pass\b)/);
  for (const m of gg.match(/emitContactChange\([^)]*\)/g) ?? []) assert.doesNotMatch(m, /carried|pj|pass|pairKey/, m);
  const lbp = src('src/lib/sync/live-book-poll.ts');
  const seam = lbp.slice(lbp.indexOf('export function buildJoinerSeam'), lbp.indexOf('export interface NoteSeamDeps'));
  assert.ok(seam.length > 100, 'control: the seam was found');
  assert.doesNotMatch(seam, /\bconsole\./);
});
