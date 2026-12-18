// Flint's probes against ring core-003 @ 08880806. Pure logic, a fake signer, nothing leaves the process. Each attack has an honest control.
import { test } from 'node:test';
import { buildRingDelta, deriveRingIdLocal, ringDeltaDigestHex, type RingDeltaV1, type RingDeltaOp } from './ring-delta';
import { emptyRingView, reduceRingDelta, speakSet, type RingReducerPorts, type RingView } from './ring-reducer';
import { bytesToHex } from '@noble/hashes/utils.js';
const fp = (c: string) => c.repeat(64); const A = fp('a'), B = fp('b'), C = fp('c'), D = fp('d'), M = fp('e'), N = fp('f');
const NAME: Record<string, string> = { [A]: 'A', [B]: 'B', [C]: 'C', [D]: 'D', [M]: 'M', [N]: 'N' }; const nm = (f: string | null) => (f ? NAME[f] ?? f.slice(0, 4) : 'none');
const RING_LABEL = 'flint probe ring'; const RING_RANDOM = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'; const RING = deriveRingIdLocal(RING_LABEL, A, RING_RANDOM);
const ports = (self: string): RingReducerPorts => ({ verify: (f, dg, s) => s === `${f}:${bytesToHex(dg)}`, isAdmitted: () => true, selfFp: self });
const mk = (op: RingDeltaOp, issuer: string, subject: string, parents: RingDeltaV1[], w: Record<string, unknown> = {}): RingDeltaV1 =>
  buildRingDelta({ v: 1, ring_id_local: RING, op, subject_fp: subject, issuer_fp: issuer, witness: { card_epoch: 1, edge: 'mutual', ...(op === 'join_ack' && parents.length === 0 ? { ring_label: RING_LABEL, ring_random: RING_RANDOM } : {}), ...w } as never }, parents, (dg) => `${issuer}:${bytesToHex(dg)}`);
const play = (self: string, ds: RingDeltaV1[]) => { let view = emptyRingView(RING); const out: string[] = []; for (const d of ds) { const r = reduceRingDelta(view, d, ports(self)); view = r.view; out.push(r.outcome.kind); } return { view, out }; };
const who = (v: RingView) => speakSet(v).map(nm).sort().join(''); const adm = (v: RingView) => [...v.effect.admins].map(nm).sort().join('');
const say = (id: string, ...x: unknown[]) => console.log(`PROBE ${id} | ${x.join(' | ')}`);
const both = (self: string, ds: RingDeltaV1[]) => { const f = play(self, ds).view, r = play(self, [...ds].reverse()).view; return `creator ${nm(f.effect.creator_fp)} speak ${who(f)} admins ${adm(f)}${who(f) === who(r) && adm(f) === adm(r) ? '' : ` !! reversed order: speak ${who(r)} admins ${adm(r)}`}`; };
const g = mk('join_ack', A, A, []);

test('T takeover by a kicked member', () => {
  const ib = mk('invite', A, B, [g]), ic = mk('invite', A, C, [ib]), id = mk('invite', A, D, [ic]), k = mk('kick', A, B, [id]); const honest = [g, ib, ic, id, k];
  say('T0 control, D after the kick', both(D, honest));
  const gB = mk('join_ack', B, B, []); let tip = gB; const chain = [gB]; for (let i = 0; i < 6; i++) { tip = mk('meta', B, B, [tip]); chain.push(tip); }
  const mine = mk('invite', B, D, [tip]);
  say('T1 B signs an own genesis and invites D, same ring id', 'D sees', both(D, [...honest, ...chain, mine])); say('T2 the same set at C, who got no such invite', both(C, [...honest, ...chain, mine]));
  say('T3 the same at the CREATOR, B invites A', both(A, [...honest, ...chain, mk('invite', B, A, [tip])]));
});
test('R demoted admin, backdated', () => {
  const im = mk('invite', A, M, [g]), ic = mk('invite', A, C, [im]), gr = mk('grant_admin', A, M, [ic]), rv = mk('revoke_admin', A, M, [gr]);
  say('R0 control, M kicks C AFTER the demotion, naming it', both(D, [g, im, ic, gr, rv, mk('kick', M, C, [rv])]));
  let n = 0, kick = mk('kick', M, C, [gr], { card_epoch: 1 }); while (ringDeltaDigestHex(kick) > ringDeltaDigestHex(rv)) kick = mk('kick', M, C, [gr], { card_epoch: 1 + ++n });
  say(`R1 M kicks C, signed after the demotion but naming only the grant (same epoch, ${n} tries for a lower digest)`, both(D, [g, im, ic, gr, rv, kick]));
  const m = mk('meta', A, A, [gr]), rv2 = mk('revoke_admin', A, M, [m]); say('R2 one more delta before the demotion: no tries needed', both(D, [g, im, ic, gr, m, rv2, mk('kick', M, C, [gr])])); say('R3 and M invites N the same way', both(D, [g, im, ic, gr, m, rv2, mk('invite', M, N, [gr])]));
});
test('L an admin removes a later admin', () => {
  const im = mk('invite', A, M, [g]), inn = mk('invite', A, N, [im]), gm = mk('grant_admin', A, M, [inn]), x = mk('meta', A, A, [gm]), gn = mk('grant_admin', A, N, [x]);
  say('L0 control, M kicks N naming the grant', both(D, [g, im, inn, gm, x, gn, mk('kick', M, N, [gn])])); say('L1 M kicks N, naming only his own grant', both(D, [g, im, inn, gm, x, gn, mk('kick', M, N, [gm])]));
});
test('K kicked admin comes back', () => {
  const im = mk('invite', A, M, [g]), ic = mk('invite', A, C, [im]), gr = mk('grant_admin', A, M, [ic]), k = mk('kick', A, M, [gr]), again = mk('invite', A, M, [k]);
  say('K1 kicked admin M is invited back as a member', both(D, [g, im, ic, gr, k, again])); say('K2 and kicks C, with no new grant', both(D, [g, im, ic, gr, k, again, mk('kick', M, C, [again])]));
});
test('V two leaves', () => {
  const im = mk('invite', A, M, [g]), ic = mk('invite', A, C, [im]); const l1 = mk('leave', M, M, [ic]), l2 = mk('leave', M, M, [ic], { card_epoch: 2 });
  say('V0 control, one leave', both(D, [g, im, ic, l1])); const set = [g, im, ic, l1, l2]; let tip: RingDeltaV1 = ic; const r: string[] = [];
  for (let i = 0; i < 6; i++) { r.push(`${set.length} deltas: ${who(play(D, set).view)}`); tip = mk('meta', C, C, [tip]); set.push(tip); } say('V1 M signs two leaves that do not name each other, then C says something', r.join(', '));
  const set2 = [g, im, ic, l1, l2, mk('kick', A, M, [ic])]; say('V2 the creator kicks M as well', both(D, set2));
});
test('Q the waiting queue', () => {
  const ghost = (i: number) => mk('meta', A, A, [], { card_epoch: 10_000 + i }); const base = [g, mk('invite', A, B, [g])];
  let v = play(D, base).view; const bump = (d: RingDeltaV1) => { const r = reduceRingDelta(v, d, ports(D)); v = r.view; return r.outcome; };
  let w = mk('meta', B, B, [ghost(0)]); bump(w); for (let i = 0; i < 399; i++) { w = mk('meta', B, B, [w]); bump(w); } say('Q1 one contact chains 400 changes on one missing parent (cap 64 per person, 256 in all)', `waiting ${v.waiting.size} pool ${v.pool.size} dropped ${v.dropped.length}`);
  v = play(D, base).view; for (const p of [B, C, M, N]) for (let i = 0; i < 64; i++) bump(mk('leave', p, p, [ghost(i)], { card_epoch: i + 1 })); const last = bump(mk('kick', A, B, [ghost(999)]));
  say('Q2 four contacts fill the queue with leaves, then the creator kicks B, parent missing', `queue ${v.waiting.size}`, `the kick: ${last.kind}`);
  v = play(D, base).view; const plain = bump(mk('kick', B, A, [base[1]])); say('Q3 a plain member kicks the creator', `outcome "${plain.kind}" speak ${who(v)}`);
  const good = mk('meta', A, A, [base[1]]), bad0 = { ...good, epoch: 9 } as RingDeltaV1, { issuer_sig: _s, ...u } = bad0; void _s; let dg = ''; ports(D).verify; const signed = buildBad(u as never); dg = ringDeltaDigestHex(signed); void dg; const o = bump(signed); say('Q4 a wrong epoch, all parents held', `outcome "${o.kind}" missing ${'missing' in o ? o.missing.length : '-'} pool ${v.pool.size}`);
});
function buildBad(u: Omit<RingDeltaV1, 'issuer_sig'>): RingDeltaV1 { const t = { ...u, issuer_sig: '' } as RingDeltaV1; return { ...t, issuer_sig: `${u.issuer_fp}:${ringDeltaDigestHex(t)}` }; }
test('C cost', () => {
  for (const n of [250, 500, 1000, 2000]) { const v = emptyRingView(RING); let tip: RingDeltaV1 = g; v.pool.set(ringDeltaDigestHex(g), g); for (let i = 0; i < n; i++) { tip = mk('meta', B, B, [tip]); v.pool.set(ringDeltaDigestHex(tip), tip); }
    const t = performance.now(); reduceRingDelta(v, mk('invite', A, C, [tip]), ports(D)); say(`C ${n} changes held, one more arrives`, `${(performance.now() - t).toFixed(0)} ms`); }
});
