// Flint's round-9 probes against ring core-003 @ 7bc49cdb (who pays for a guest). Pure logic, a fake signer. They ASSERT: a red line is a finding.
// PREDICTED by reading, before any run: controls green; K1 K2 K3-self K3-pair K4 K5 red; K6 unsure. MEASURED: K1 K3-pair K4 K5 K6 red. I was wrong about K2 (the guest's own answer rescues the invitation) and K3-self (nobody can invite themselves).
// K7 was added afterwards. It is open in the trial fix too.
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
const hx = ringDeltaDigestHex; const count = (v: RingView, who: string) => [...v.valid_digests].filter((h) => v.pool.get(h)?.issuer_fp === who).length;
const run = (ds: RingDeltaV1[], passes = 3, p: RingReducerPorts = open) => { let v = emptyRingView(RING); for (let i = 0; i < passes; i++) for (const d of ds) v = reduceRingDelta(v, d, p).view; return v; };
const metas = (who: string, on: RingDeltaV1[], n: number, from = 2) => Array.from({ length: n }, (_, i) => mk('meta', who, who, on, { card_epoch: i + from }));
// M is an honest admin who invites S in the same moment in which the creator takes M's admin role back. S is not in the ring; M is an ordinary member.
const r = mk('revoke_admin', A, M, [aD]), iS = mk('invite', M, S, [aD]), aS = ack(S, iS); const scene = [...base, r, iS, aS];
for (const flood of [false, true]) test(`K1 ${flood ? 'the guest signs 1,030 removals that do nothing' : 'control'}: M must be able to leave`, () => {
  const fl = flood ? Array.from({ length: 1030 }, (_, i) => mk('kick', S, C, [aS], { card_epoch: i + 2 })) : []; const go = mk('leave', M, M, [r]);
  const vs = [run([...scene, ...fl, go]), run([...scene, go, ...fl])]; const ok = vs.every((v) => !live(v).includes('M')); say(ok, flood ? 'K1' : 'K1 control', `| ring ${vs.map(live).join(' / ')} (flood first / leave first), wanted without M`); assert.ok(ok); });
for (const flood of [false, true]) test(`K2 ${flood ? 'the guest signs 1,100 small changes' : 'control'}: M, admin again, invites T`, () => {
  const fl = flood ? metas(S, [aS], 1100) : []; const g2 = mk('grant_admin', A, M, [r]), iT = mk('invite', M, T, [g2]), aT = ack(T, iT);
  const vs = [run([...scene, ...fl, g2, iT, aT]), run([...scene, g2, iT, aT, ...fl])]; const ok = vs.every((v) => live(v).includes('T')); say(ok, flood ? 'K2' : 'K2 control', `| ring ${vs.map(live).join(' / ')} (flood first / invitation first), wanted with T`); assert.ok(ok); });
const lower = (than: RingDeltaV1, make: (n: number) => RingDeltaV1) => { for (let n = 2; n < 4000; n++) { const d = make(n); if (hx(d) < hx(than)) return d; } throw new Error('no lower hash found'); };
for (const kind of ['plain', 'self', 'pair'] as const) test(`K3 five made-up guests, ${kind}: what they say must stay inside one share`, () => {
  const ds: RingDeltaV1[] = [...base, r]; const minted = new Set<string>(); for (let k = 0; k < 5; k++) { const s = (0x4000000 + 2 * k).toString(16).padStart(64, '8'), t = (0x4000001 + 2 * k).toString(16).padStart(64, '8'); minted.add(s);
    const i = mk('invite', M, s, [aD]), a = ack(s, i); ds.push(i, a); let on: RingDeltaV1[] = [a];
    if (kind === 'self') { const own = lower(i, (n) => mk('invite', s, s, [a], { card_epoch: n })); ds.push(own); on = [a, own]; }
    if (kind === 'pair') { const it = mk('invite', M, t, [aD]), at = ack(t, it), st = lower(it, (n) => mk('invite', s, t, [a], { card_epoch: n })), ts = lower(i, (n) => mk('invite', t, s, [at, st], { card_epoch: n })); ds.push(it, at, st, ts); on = [a, ts]; }
    ds.push(...metas(s, on, 300)); }
  const v = run(ds, 1); const held = [...v.pool.values()].filter((d) => minted.has(d.issuer_fp)).length; const ok = held <= 1088; say(ok, `K3 ${kind}`, `| held from five made-up people: ${held} of ${5 * 300 + 5}, one share is 1,024 + 64`); assert.ok(ok); });
test('K4 a contact who is not in the ring sends layers of three changes whose oldest parent is missing: the work per change must not explode', () => {
  const lost = mk('meta', N, N, [aD], { card_epoch: 9999 }); let layer = [lost], v = run(base, 1); const got: string[] = []; let worst = 0;
  for (let depth = 1; depth <= 11; depth++) { const next = metas(N, layer, 3, depth * 10); for (const d of next) { let reads = 0; class Counting extends Map<string, RingDeltaV1> { get(k: string) { reads++; return super.get(k); } } v = reduceRingDelta({ ...v, pool: new Counting(v.pool) }, d, open).view; worst = reads; } got.push(`${depth}: ${worst}`); layer = next; }
  const ok = worst < 20000; say(ok, 'K4', `| look-ups for ONE arriving change, by depth | ${got.join(' | ')} | waiting ${v.waiting.size}`); assert.ok(ok); });
for (const far of [false, true]) test(`K5 ${far ? 'S and M have 600 changes each' : 'control: 300 each'}, then the creator invites S properly: every phone must end with all of them`, () => {
  const n = far ? 600 : 300, mine = metas(M, [r], n), hers = metas(S, [aS], n), i2 = mk('invite', A, S, [r, aS]), a2 = ack(S, i2);
  const vs = [run([...scene, i2, a2, ...mine, ...hers], 4), run([...scene, ...mine, ...hers, i2, a2], 4)]; const got = vs.map((v) => count(v, S)); const ok = got[0] === got[1]; say(ok, far ? 'K5' : 'K5 control', `| changes of S in use ${got.join(' / ')} (invited first / invited last), after four deliveries of everything | in the ring ${vs.map((v) => live(v).includes('S')).join(' / ')} | on hold for ever ${vs.map((v) => v.cap_deferred.size).join(' / ')}`); assert.ok(ok); });
for (const knows of ['everybody', 'the creator only'] as const) test(`K6 a newcomer who knows ${knows} loads an honest history of 1,400 changes`, () => {
  const who = [A, C, X, M], old = who.flatMap((f) => metas(f, [gM], 350)); const p: RingReducerPorts = knows === 'everybody' ? open : { ...ports({}), isAdmitted: (f) => f === A }; const ds = [g, iC, iX, iM, gM, ...old, iD, aD];
  const vs = [run(ds, 40, p), run([...ds].reverse(), 40, p)]; const got = vs.map((v) => v.valid_digests.size); const ok = got.every((x) => x === ds.length); say(ok, `K6 ${knows}`, `| in use ${got.join(' / ')} of ${ds.length} (oldest first / newest first)`); assert.ok(ok); });
test('K7 OPEN, also in trial9: the same flood reaches a newcomer BEFORE she has answered, so her phone does not know the ring yet', () => {
  const r0 = mk('revoke_admin', A, M, [gM]); const ds: RingDeltaV1[] = [g, iC, iX, iM, gM, r0]; const minted = new Set<string>(); for (let k = 0; k < 5; k++) { const s = (0x5000000 + k).toString(16).padStart(64, '8'); minted.add(s); const i = mk('invite', M, s, [gM]), a = ack(s, i); ds.push(i, a, ...metas(s, [a], 300)); }
  const v = run([...ds, iD, aD], 3); const held = [...v.pool.values()].filter((d) => minted.has(d.issuer_fp)).length; const ok = held <= 1088 && live(v).includes('D'); say(ok, 'K7', `| held from five made-up people: ${held} of 1505 | the newcomer is in: ${live(v).includes('D')}`); assert.ok(ok); });
