// src/lib/trust/carried-pass-hold.test.ts
// What the giver's Gate REPORTS about a carried set (M1c). A report is person + kind only, lives in memory, and is never filed for a session that has ended.
// Where the set itself is kept, and which answer counts, is tested on the real store in held-answers-store.test.ts.
// Run: npx tsx --test src/lib/trust/carried-pass-hold.test.ts
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { lockSession, setActiveFingerprint, type ContactRecord, type GateAnswerResult, type GateArrival, type IssuedCodeMap } from '@/lib/identity/client-store';
import { clearAllHolds, holdEpoch, noteGateReport, takeGateReports, type GateReport } from './carried-pass-hold';
import { acceptJoinerAtGate, type GateStore } from './grow-gate';
import type { JoinerCarriedPass, PendingJoiner } from './joiner-response';

const OWNER = '0a'.repeat(32);
const BOB = '0b'.repeat(32);
const OTHER_OWNER = '0e'.repeat(32);
const NONCE = 'invite-m1c-one';
// Stand-in values, never real material; distinct per field and from every id above.
const C1: JoinerCarriedPass = { pass: 'a1'.repeat(32), passId: 'b2'.repeat(16), seq: 7_001, mailboxId: 'mbx2_' + 'c3'.repeat(32), pairKey: 'd4'.repeat(32) };
const NEEDLES = [C1.pass, C1.passId, C1.mailboxId, C1.pairKey, String(C1.seq)];

const pjOf = (carried?: JoinerCarriedPass): PendingJoiner => ({
  fingerprint: BOB, epoch: 0, publicKeyArmored: 'BOBPUB', displayName: 'Bob', inviteNonce: NONCE, ts: '2026-12-05T00:00:00.000Z', ...(carried ? { carriedPass: { ...carried } } : {}),
});
const codes = (): IssuedCodeMap => ({ [OWNER]: { [NONCE]: { acceptUntil: Date.now() + 60_000, accepted: [], cap: 1, channel: 'remote' } } } as IssuedCodeMap);

function harness(o: { contact?: boolean; result?: Partial<GateAnswerResult>; during?: 'contact' | 'commit'; act?: () => void } = {}) {
  const reports: GateReport[] = [];
  const taken: unknown[][] = [];
  const store: GateStore = {
    getContactByFingerprint: async () => { if (o.during === 'contact') o.act?.(); return o.contact ? ({ id: 'c-bob' } as ContactRecord) : null; },
    getGateArrival: async () => { throw new Error('the one commit decides who waits'); },
    enqueueGateArrival: async () => { throw new Error('the one commit writes the arrival'); },
    takeAnswerAtGate: async (...a) => { taken.push(a); if (o.during === 'commit') o.act?.(); return { taken: 'new', pinConflict: false, startedAfresh: false, ...o.result }; },
    recordAcceptedJoiner: async () => undefined,
  };
  return { reports, taken, run: (c: JoinerCarriedPass | undefined = C1, cm = codes(), repeat = false) => acceptJoinerAtGate(OWNER, pjOf(c), cm, store, (r) => { reports.push(r); }, repeat) };
}
const switchIdentity = () => { void setActiveFingerprint(OTHER_OWNER).catch(() => undefined); };

beforeEach(() => { clearAllHolds(); });

test('H1 the whole answer goes to the ONE commit: owner, arrival, invite, person, its set, and whether it is a repeat', async () => {
  for (const repeat of [false, true]) {
    const h = harness();
    assert.deepEqual(await h.run(C1, codes(), repeat), { ignited: true });
    assert.equal(h.taken.length, 1);
    const [owner, arrival, code, person, carried, onlyIfWaiting] = h.taken[0] as [string, GateArrival, string, string, JoinerCarriedPass, boolean];
    assert.deepEqual([owner, arrival.fingerprint, arrival.inviteNonce, code, person, carried, onlyIfWaiting], [OWNER, BOB, NONCE, NONCE, BOB, C1, repeat]);
    for (const v of NEEDLES) assert.equal(JSON.stringify(arrival).includes(v), false, 'nothing of the set is in the arrival');
  }
  const none = harness();
  await none.run(undefined as never);
  assert.ok(none.taken.length === 1);
});

test('H2 which outcomes are reported, and which one is a new arrival', async () => {
  for (const [taken, kinds, ignited] of [
    ['new', [], true], ['refilled', [], false], ['replaced', [], false], ['same', [], false], ['no-set', [], false], ['not-waiting', [], false],
    ['older', ['other-arrival'], false], ['out-of-range', ['out-of-range'], false],
  ] as const) {
    const h = harness({ result: { taken } });
    assert.deepEqual(await h.run(), ignited ? { ignited: true } : null, taken);
    assert.deepEqual(h.reports, kinds.map((kind) => ({ person: BOB, kind })), taken);
  }
  const h = harness({ result: { taken: 'new', startedAfresh: true } });
  await h.run();
  assert.deepEqual(h.reports, [{ person: BOB, kind: 'held-restarted' }]);
});

test('H3 a lock or an identity switch during the commit: the report is not filed (it names a person)', async () => {
  await import('./carried-pass-hold-lock');
  for (const act of [() => lockSession(), switchIdentity]) {
    const h = harness({ result: { taken: 'older', startedAfresh: true }, during: 'commit', act });
    await h.run();
    assert.deepEqual(h.reports, []);
  }
  const ctl = harness({ result: { taken: 'older' }, during: 'commit' });
  await ctl.run();
  assert.deepEqual(ctl.reports, [{ person: BOB, kind: 'other-arrival' }], 'control: filed when nothing changed');
});

test('H4 an EXISTING contact: the set is dropped and reported, the commit is not asked, the place on the invite is used; a repeat does nothing at all; no report after a lock or a switch', async () => {
  await import('./carried-pass-hold-lock');
  const h = harness({ contact: true });
  const cm = codes();
  assert.equal(await h.run(C1, cm), null);
  assert.deepEqual([h.reports, h.taken.length, cm[OWNER][NONCE].accepted], [[{ person: BOB, kind: 'existing-contact' }], 0, [BOB]]);
  const r = harness({ contact: true });
  const cm2 = codes();
  assert.equal(await r.run(C1, cm2, true), null);
  assert.deepEqual([r.reports, r.taken.length, cm2[OWNER][NONCE].accepted], [[], 0, []]);
  for (const act of [() => lockSession(), switchIdentity]) {
    const l = harness({ contact: true, during: 'contact', act });
    await l.run();
    assert.deepEqual(l.reports, []);
  }
});

test('H5 every report has exactly {person, kind} and none of the carried values', async () => {
  const all: GateReport[] = [];
  for (const o of [{ result: { taken: 'older' } }, { result: { taken: 'out-of-range' } }, { result: { startedAfresh: true } }, { contact: true }] as const) {
    const h = harness(o);
    await h.run();
    all.push(...h.reports);
  }
  assert.equal(all.length, 4, 'control: every run reported');
  for (const r of all) assert.deepEqual(Object.keys(r).sort(), ['kind', 'person']);
  for (const v of NEEDLES) assert.equal(JSON.stringify(all).includes(v), false);
});

test('H6 the report list keeps person + kind only (a copy), is taken once, keeps the newest 32, and a lock clears it and moves the epoch', async () => {
  await import('./carried-pass-hold-lock');
  noteGateReport({ person: BOB, kind: 'existing-contact', extra: C1.pairKey } as unknown as GateReport);
  assert.deepEqual(takeGateReports(), [{ person: BOB, kind: 'existing-contact' }]);
  assert.deepEqual(takeGateReports(), []);
  for (let i = 0; i < 40; i++) noteGateReport({ person: String(i), kind: 'other-arrival' });
  assert.deepEqual(takeGateReports().map((r) => r.person), Array.from({ length: 32 }, (_, i) => String(i + 8)));
  noteGateReport({ person: BOB, kind: 'other-arrival' });
  const e = holdEpoch();
  lockSession();
  assert.deepEqual([takeGateReports(), holdEpoch() > e], [[], true]);
});

const src = (p: string) => readFileSync(join(process.cwd(), p), 'utf8');

test('H7 static: grow-gate.ts names no pass or pair-key store function and no latch lookup', () => {
  const gg = src('src/lib/trust/grow-gate.ts');
  for (const name of ['setOutboundGatePass', 'getOutboundGatePass', 'deleteOutboundGatePass', 'readOutboundGatePasses', 'restoreCarriedOutboundPasses', 'setPairKey', 'getPairKey', 'deletePairKey', 'isPeerLatched', 'readHeldAnswers']) {
    assert.equal(new RegExp(`\\b${name}\\b`).test(gg), false, name);
  }
});

test('H8 static: the report module imports nothing and names no storage, no console, no error', () => {
  const s = src('src/lib/trust/carried-pass-hold.ts');
  assert.deepEqual(s.match(/^import .*$/gm) ?? [], []);
  assert.doesNotMatch(s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, ''), /localStorage|sessionStorage|indexedDB|setItem|client-store|\bconsole\.|new Error|throw /);
});

test('H9 static: the lock module registers once; grow-gate loads it; package.json never declares it side-effect free', () => {
  assert.equal((src('src/lib/trust/carried-pass-hold-lock.ts').match(/^onSessionLock\(clearAllHolds\);$/gm) ?? []).length, 1);
  assert.match(src('src/lib/trust/grow-gate.ts'), /^import '@\/lib\/trust\/carried-pass-hold-lock';$/m);
  const se = (JSON.parse(src('package.json')) as { sideEffects?: unknown }).sideEffects;
  assert.ok(se === undefined || se === true || (Array.isArray(se) && se.some((x) => typeof x === 'string' && x.includes('carried-pass-hold-lock'))));
});

test('H10 static: grow-gate.ts and live-book-poll.ts\'s joiner seam have no console call; no carried set in an Error or event', () => {
  const gg = src('src/lib/trust/grow-gate.ts');
  assert.doesNotMatch(gg, /\bconsole\./);
  assert.doesNotMatch(gg, /new Error\([^)]*(carried|pj\b|pairKey|\.pass\b)/);
  for (const m of gg.match(/emitContactChange\([^)]*\)/g) ?? []) assert.doesNotMatch(m, /carried|pj|pass|pairKey/, m);
  const lbp = src('src/lib/sync/live-book-poll.ts');
  const seam = lbp.slice(lbp.indexOf('export function buildJoinerSeam'), lbp.indexOf('export interface NoteSeamDeps'));
  assert.ok(seam.length > 100, 'control: the seam was found');
  assert.doesNotMatch(seam, /\bconsole\./);
  assert.match(seam, /acceptAgain: async \(pj: PendingJoiner\): Promise<void> => \{ await acceptJoinerAtGate\(ownFp, pj, codes, undefined, undefined, true\); \},/, 'a repeat is always handed on as a repeat');
});
