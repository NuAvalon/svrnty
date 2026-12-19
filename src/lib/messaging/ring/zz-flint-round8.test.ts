// Flint's round-8 probes against ring core-003 @ 84a9ca7e. Pure logic, a fake signer. They ASSERT: a red line is a finding.
// PREDICTED by reading, before any run: every control green; G1 G1b G2 G2b G3 G4 G5 G6 red.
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

const everybody = new Set([A, C, D, M, N, X, S, T]); const open: RingReducerPorts = { ...ports({}), isAdmitted: (f) => everybody.has(f) };
const has = (v: RingView, d: RingDeltaV1) => v.valid_digests.has(ringDeltaDigestHex(d));
// Somebody whom the ring counts as a member must be able to speak. The converse is not required:
// a powerless invitation can still introduce evidence, but that evidence has no membership effect
// (Flint's round-8 correction to his own first check).
const agree = (id: string, ds: RingDeltaV1[], who: string, answer: RingDeltaV1, wantIn?: boolean) => test(id, () => {
  const vs = [until(ds, open), until([...ds].reverse(), open)]; const got = vs.map((v) => ({ inRing: live(v).includes(nm(who)), speaks: has(v, answer) }));
  const ok = got.every((x) => (!x.inRing || x.speaks) && (wantIn === undefined || x.inRing === wantIn)); say(ok, id, `| ${got.map((x) => `in the ring ${x.inRing}, own answer counts ${x.speaks}`).join(' / ')} | admins ${vs.map((v) => set(v.effect.admins)).join(' / ')}`); assert.ok(ok);
});
const lv = mk('leave', A, A, [aD]);
{ const i = mk('invite', M, S, [lv]), a = ack(S, i); agree('G1 control: the creator has left, admin M invites S', [...base, lv, i, a], S, a, true); }
{ const r = mk('revoke_admin', A, M, [lv]), i = mk('invite', M, S, [r]), a = ack(S, i); agree('G1 the creator has left and THEN signs a revocation of M; M names it and invites S', [...base, lv, r, i, a], S, a); }
{ const r = mk('revoke_admin', A, M, [aD]), i = mk('invite', M, S, [lv, r]), a = ack(S, i); agree('G1b the same, with the revocation beside the leave', [...base, lv, r, i, a], S, a); }
const lm = mk('leave', M, M, [aD]), im2 = mk('invite', A, M, [lm]), am2 = ack(M, im2), back = [...base, lm, im2, am2];
const kicked = (id: string, ds: RingDeltaV1[], wantOut: boolean) => test(id, () => { const vs = [until(ds, open), until([...ds].reverse(), open)]; const out = vs.map((v) => !live(v).includes('C')); const ok = out.every((x) => x === wantOut);
  say(ok, id, `| C is out: ${out.join(' / ')}, wanted ${wantOut} | admins ${vs.map((v) => set(v.effect.admins)).join(' / ')}`); assert.ok(ok); });
kicked('G2 control: admin M removes C', [...base, mk('kick', M, C, [aD])], true);
{ const r = mk('revoke_admin', A, M, [aD]); kicked('G2 control: M, no longer admin, removes C', [...base, r, mk('kick', M, C, [r])], false); }
kicked('G2 M was admin, left, came back as an ordinary member, and removes C', [...back, mk('kick', M, C, [am2])], false);
{ const i = mk('invite', M, S, [am2]), a = ack(S, i); agree('G2b the same M invites S', [...back, i, a], S, a); }
{ const ia = mk('invite', M, A, [lv]), aa = ack(A, ia), i = mk('invite', A, S, [aa]), a = ack(S, i); agree('G3 the creator left, came back through M, and invites S', [...base, lv, ia, aa, i, a], S, a); }
test('G4 a revoked admin leaves the revocation out: what their made-up people say must stay inside one share', () => {
  const r = mk('revoke_admin', A, M, [aD]); const ds: RingDeltaV1[] = [...base, r]; let n = 0; const minted = new Set<string>([M]);
  for (let k = 0; k < 5; k++) { const f = (0x3000000 + n++).toString(16).padStart(64, '8'); minted.add(f); const i = mk('invite', M, f, [aD]), a = ack(f, i); ds.push(i, a); for (let j = 0; j < 260; j++) ds.push(mk('meta', f, f, [a], { card_epoch: j + 2 })); }
  let v = emptyRingView(RING); for (const d of ds) v = reduceRingDelta(v, d, open).view; const held = [...v.pool.values()].filter((d) => minted.has(d.issuer_fp)).length;
  say(held <= 1088, 'G4', `| held from M's made-up people after the revocation: ${held}, one share is 1,024 + 64 | in the ring ${live(v)}`); assert.ok(held <= 1088); });
test('G5 FOUR changes of one member name 1,000 changes each of somebody else: the namer pays, up to their own share', () => {
  const many: RingDeltaV1[] = []; for (let i = 0; i < 5200; i++) many.push(mk('meta', X, X, [aD], { card_epoch: i + 2 })); const cs = [0, 1, 2, 3].map((k) => mk('meta', C, C, many.slice(k * 1000, (k + 1) * 1000)));
  let v = emptyRingView(RING); for (const d of [...base, ...cs, ...[...many].reverse()]) v = reduceRingDelta(v, d, open).view; const held = [...v.pool.values()].filter((d) => d.issuer_fp === X).length;
  say(held <= 2112, 'G5', `| changes of X held ${held}, allowed 1,024 + 64 + 1,024`); assert.ok(held <= 2112); });
for (const full of [false, true]) test(`G6 ${full ? "the creator's own share is full" : 'control: room in the share'}: the removal of a flooding member must count on every phone`, () => {
  const own: RingDeltaV1[] = []; if (full) for (let i = 0; i < 1024; i++) own.push(mk('meta', A, A, [aD], { card_epoch: i + 2 })); const many: RingDeltaV1[] = []; for (let i = 0; i < 1300; i++) many.push(mk('meta', X, X, [aD], { card_epoch: i + 2 })); const k = mk('kick', A, X, [many[0]]);
  const go = (ds: RingDeltaV1[]) => { let v = emptyRingView(RING); for (let p = 0; p < 2; p++) for (const d of ds) v = reduceRingDelta(v, d, open).view; for (let p = 0; p < 3; p++) for (const d of [many[0], k]) v = reduceRingDelta(v, d, open).view; return v; };
  const vs = [go([...base, ...own, ...many, k]), go([...base, ...own, ...[...many].reverse(), k])]; const ok = vs.every((v) => !live(v).includes('X')); say(ok, full ? 'G6' : 'G6 control', `| ring ${vs.map(live).join(' / ')} | the removal waits: ${vs.map((v) => v.waiting.has(ringDeltaDigestHex(k))).join(' / ')}`); assert.ok(ok); });
