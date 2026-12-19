// Flint's round-7 probes against ring core-003 @ 3a67e09d. Pure logic, a fake signer. They ASSERT: a red line is a finding.
// Everything is delivered again and again, in several orders, until nothing moves, so no difference is a matter of waiting.
// PREDICTED by reading, before any run: L1 green for a short history and red for a long one; L2 red; L3 green (control); L4 (the creator's removal) red.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRingDelta, deriveRingIdLocal, ringDeltaDigestHex, type RingDeltaV1, type RingDeltaOp } from './ring-delta';
import { emptyRingView, observeSet, reduceRingDelta, speakSet, type RingReducerPorts, type RingView } from './ring-reducer';
import { bytesToHex } from '@noble/hashes/utils.js';
const fp = (c: string) => c.repeat(64); const A = fp('a'), C = fp('c'), D = fp('d'), M = fp('e'), N = fp('f'), X = fp('1'), S = fp('2'), T = fp('3');
const NAME: Record<string, string> = { [A]: 'A', [C]: 'C', [D]: 'D', [M]: 'M', [N]: 'N', [X]: 'X', [S]: 'S', [T]: 'T' }; const nm = (f: string) => NAME[f] ?? f.slice(0, 4);
const RL = 'flint probe ring', RR = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', RING = deriveRingIdLocal(RL, A, RR);
type Book = { strangers?: string[]; blocked?: string[] };
const ports = (b: Book): RingReducerPorts => ({ verify: (f, dg, s) => s === `${f}:${bytesToHex(dg)}`, isAdmitted: (f) => !(b.strangers ?? []).includes(f), isBlocked: (f) => (b.blocked ?? []).includes(f), selfFp: D });
const mk = (op: RingDeltaOp, issuer: string, subject: string, parents: RingDeltaV1[], w: Record<string, unknown> = {}): RingDeltaV1 =>
  buildRingDelta({ v: 1, ring_id_local: RING, op, subject_fp: subject, issuer_fp: issuer, witness: { card_epoch: 1, edge: 'mutual', ...(op === 'join_ack' && parents.length === 0 ? { ring_label: RL, ring_random: RR } : {}), ...w } as never }, parents, (dg) => `${issuer}:${bytesToHex(dg)}`);
const ack = (who: string, inv: RingDeltaV1, more: RingDeltaV1[] = []) => mk('join_ack', who, who, [inv, ...more], { invite_digest: ringDeltaDigestHex(inv) });
const feed = (ds: RingDeltaV1[], b: Book) => { let v = emptyRingView(RING); const p = ports(b); for (let i = 0; i < 14; i++) { const n = v.valid_digests.size, q = v.pool.size; for (const d of ds) v = reduceRingDelta(v, d, p).view; if (i > 1 && n === v.valid_digests.size && q === v.pool.size) break; } return v; };
const set = (fs: Iterable<string>) => [...fs].map(nm).sort().join('') || '(nobody)';
const live = (v: RingView) => set([...((v.effect as unknown as { ring_members?: RingView['effect']['members'] }).ring_members ?? v.effect.members).values()].filter((m) => !m.removed).map((m) => m.fp));
const row = (id: string, want: string, read: (v: RingView) => string, ds: RingDeltaV1[], b: Book) => test(id, () => {
  const vs = [feed(ds, b), feed([...ds].reverse(), b)], got = vs.map(read);
  console.log(`ROW ${got.every((x) => x === want) && vs.every((v) => v.waiting.size === 0) ? 'as it should be' : 'WRONG          '} | ${id} | ${got.join(' / ')} | wanted ${want} | waiting for ever ${vs.map((v) => v.waiting.size).join('/')} | held ${vs.map((v) => v.pool.size).join('/')} of ${ds.length}`);
  for (const x of got) assert.equal(x, want); for (const v of vs) assert.equal(v.waiting.size, 0);
});
const send = (v: RingView) => set(speakSet(v));
const g = mk('join_ack', A, A, []), iC = mk('invite', A, C, [g]), iX = mk('invite', A, X, [iC]), iM = mk('invite', A, M, [iX]), gM = mk('grant_admin', A, M, [iM]), iD = mk('invite', A, D, [gM]), aD = ack(D, iD);
const base = [g, iC, iX, iM, gM, iD, aD];

const until = (ds: RingDeltaV1[], p: RingReducerPorts) => { let v = emptyRingView(RING), still = 0; for (let i = 0; i < 60 && still < 3; i++) { const n = v.valid_digests.size, q = v.pool.size; for (const d of ds) v = reduceRingDelta(v, d, p).view; still = n === v.valid_digests.size && q === v.pool.size ? still + 1 : 0; } return v; };
const say = (ok: boolean, id: string, text: string) => console.log(`ROW ${ok ? 'as it should be' : 'WRONG          '} | ${id} ${text}`);
// L1: my contact M is an admin and invites me. The creator is somebody I don't know, and made k changes before that (a group with k people invited one by one looks the same).
for (const k of [20, 50, 63, 70, 120]) test(`L1 the creator is not my contact and made ${k} changes before I was invited: I must get in`, () => {
  const ds = [g]; for (let i = 0; i < k; i++) ds.push(mk('meta', A, A, [ds[ds.length - 1]], { card_epoch: i + 2 })); const m = mk('invite', A, M, [ds[ds.length - 1]]), gr = mk('grant_admin', A, M, [m]), i = mk('invite', M, D, [gr]); ds.push(m, gr, i, ack(D, i));
  const p = ports({ strangers: [A] }); const vs = [until(ds, p), until([...ds].reverse(), p)]; const c = until(ds, ports({})); const got = vs.map(live), want = live(c);
  say(got.every((x) => x === want), `L1 ${k}`, `| in the ring: ${got.join(' / ')} | wanted ${want} | waiting for ever ${vs.map((v) => v.waiting.size).join('/')} | held ${vs.map((v) => v.pool.size).join('/')} of ${ds.length}`); assert.equal(c.waiting.size, 0); for (const x of got) assert.equal(x, want);
});
// L2: X is a member. X mints ids and lets each of X's own changes name a chain of 200 of their changes. Two phones get the same changes in another order.
const chains = (count: number) => { const out: { x: RingDeltaV1; chain: RingDeltaV1[] }[] = []; let n = 0; for (let c = 0; c < count; c++) { let below: RingDeltaV1 = aD; const chain: RingDeltaV1[] = []; for (let i = 0; i < 200; i++) { const f = (0x2000000 + n++).toString(16).padStart(64, '8'); below = mk('meta', f, f, [below]); chain.push(below); } out.push({ x: mk('meta', X, X, [below]), chain: chain.reverse() }); } return out; };
const everybody = new Set([A, C, D, M, N, X, S, T]); const open: RingReducerPorts = { ...ports({}), isAdmitted: (f) => everybody.has(f) };
const flat = (cs: { x: RingDeltaV1; chain: RingDeltaV1[] }[]) => cs.flatMap((c) => [c.x, ...c.chain]);
for (const count of [4, 6]) test(`${count === 4 ? 'L3 control: 800' : 'L2 1,200'} minted changes behind ${count} changes of one member: two phones with the same changes must hold the same ring`, () => {
  const cs = chains(count), p1 = until([...base, ...flat(cs)], open), p2 = until([...base, ...flat([...cs].reverse())], open); const okOn = (v: RingView) => cs.map((c, i) => v.valid_digests.has(ringDeltaDigestHex(c.x)) ? i + 1 : 0).filter(Boolean);
  // the creator's phone is phone 1. It names the newest changes it holds, as everybody does, and removes X.
  const k = mk('kick', A, X, [aD, ...cs.filter((c) => p1.valid_digests.has(ringDeltaDigestHex(c.x))).map((c) => c.x)].slice(0, 8)); const a1 = until([...base, ...flat(cs), k], open), a2 = until([...base, ...flat([...cs].reverse()), k], open);
  const same = live(a1) === live(a2); say(same && !live(a2).includes('X'), count === 4 ? 'L3' : 'L2', `| X's changes that count: phone 1 ${okOn(p1)}, phone 2 ${okOn(p2)} | after the creator removes X: phone 1 ${live(a1)}, phone 2 ${live(a2)} | waiting for ever ${a1.waiting.size}/${a2.waiting.size}`);
  assert.equal(live(a2), live(a1)); assert.ok(!live(a2).includes('X'));
});
// L5: which facts does the beginning alone give?
test('L5 (shown, not judged) the beginning of the ring from a creator I do not know, alone', () => { const v = until([g], ports({ strangers: [A] })); const w = until([g], ports({})); console.log(`ROW shown           | L5 held ${v.pool.size} of 1 when the creator is a stranger, ${w.pool.size} of 1 when not; its digest matches the ring id by construction: ${deriveRingIdLocal(RL, A, RR) === RING}`); });
// L6: Z has never been invited, but is a contact on one of the two phones. X names a change of Z's, the creator names X's change (if it counts on the creator's phone) and removes X.
test('L6 an id that was never invited, a contact on one phone and unknown on the other: both phones must hold the same ring', () => {
  const Z = fp('9'), z = mk('meta', Z, Z, [aD]), x = mk('meta', X, X, [z]); const withZ = ports({}), without = ports({ strangers: [Z] }); const first = until([...base, z, x], withZ);
  const k = mk('kick', A, X, first.valid_digests.has(ringDeltaDigestHex(x)) ? [x] : [aD]); const all = [...base, z, x, k]; const vs = [withZ, without].flatMap((p) => [until(all, p), until([...all].reverse(), p)]); const got = vs.map(live);
  say(got.every((r) => r === 'ACDM'), 'L6', `| X's change counts where Z is a contact: ${first.valid_digests.has(ringDeltaDigestHex(x))} | ring ${got.join(' / ')} | wanted ACDM`); for (const r of got) assert.equal(r, 'ACDM');
});
// L7: no made-up ids. X, a member, makes 1,300 changes of their own, more than one person's share. The creator names one that counts on the creator's phone and removes X.
test('L7 a member with more changes than their share: the creator\'s removal must count on every phone', () => {
  const many: RingDeltaV1[] = []; for (let i = 0; i < 1300; i++) many.push(mk('meta', X, X, [aD], { card_epoch: i + 2 })); const p1 = until([...base, ...many], open); const named = many.find((d) => p1.valid_digests.has(ringDeltaDigestHex(d)))!;
  const k = mk('kick', A, X, [named]); const a1 = until([...base, ...many, k], open), a2 = until([...base, ...[...many].reverse(), k], open); const ok = live(a1) === 'ACDM' && live(a2) === 'ACDM';
  say(ok, 'L7', `| after the creator removes X: phone 1 ${live(a1)}, phone 2 ${live(a2)} | held ${a1.pool.size}/${a2.pool.size} of ${base.length + 1301} | waiting for ever ${a1.waiting.size}/${a2.waiting.size}`); assert.ok(ok);
});
// L8 guards the fix for L7: one change of C names 1,300 changes of X. No more than C's own share may be held on top of X's.
test('L8 one change that names 1,300 changes of somebody else: the namer pays, up to their own share', () => {
  const many: RingDeltaV1[] = []; for (let i = 0; i < 3400; i++) many.push(mk('meta', X, X, [aD], { card_epoch: i + 2 })); const c = mk('meta', C, C, many.slice(0, 3300)); let v = emptyRingView(RING); for (const d of [...base, c, ...[...many].reverse()]) v = reduceRingDelta(v, d, open).view;
  const held = [...v.pool.values()].filter((d) => d.issuer_fp === X).length; say(held <= 2112, 'L8', `| changes of X held ${held}, allowed 1,024 + 64 + 1,024`); assert.ok(held <= 2112);
});
