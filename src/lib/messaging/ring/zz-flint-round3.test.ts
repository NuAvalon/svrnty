// Flint's probes against ring core-003 @ 32397259 (round 3). Pure logic, a fake signer, nothing leaves the process. These ASSERT: a red line is a finding.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRingDelta, deriveRingIdLocal, ringDeltaDigestHex, type RingDeltaV1, type RingDeltaOp } from './ring-delta';
import { emptyRingView, promoteEvidence, reduceRingDelta, speakSet, type RingReducerPorts, type RingView } from './ring-reducer';
import { bytesToHex } from '@noble/hashes/utils.js';
const fp = (c: string) => c.repeat(64); const A = fp('a'), B = fp('b'), C = fp('c'), D = fp('d'), M = fp('e'), N = fp('f'), X = fp('1');
const NAME: Record<string, string> = { [A]: 'A', [B]: 'B', [C]: 'C', [D]: 'D', [M]: 'M', [N]: 'N', [X]: 'X' }; const nm = (f: string) => NAME[f] ?? f.slice(0, 4);
const RING_LABEL = 'flint probe ring'; const RING_RANDOM = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'; const RING = deriveRingIdLocal(RING_LABEL, A, RING_RANDOM);
const ports = (self: string, gone: string[] = []): RingReducerPorts => ({ verify: (f, dg, s) => s === `${f}:${bytesToHex(dg)}`, isAdmitted: (f) => !gone.includes(f), selfFp: self });
const mk = (op: RingDeltaOp, issuer: string, subject: string, parents: RingDeltaV1[], w: Record<string, unknown> = {}): RingDeltaV1 =>
  buildRingDelta({ v: 1, ring_id_local: RING, op, subject_fp: subject, issuer_fp: issuer, witness: { card_epoch: 1, edge: 'mutual', ...(op === 'join_ack' && parents.length === 0 ? { ring_label: RING_LABEL, ring_random: RING_RANDOM } : {}), ...w } as never }, parents, (dg) => `${issuer}:${bytesToHex(dg)}`);
const play = (self: string, ds: RingDeltaV1[]) => { let view = emptyRingView(RING); for (const d of ds) view = reduceRingDelta(view, d, ports(self)).view; return view; };
const show = (v: RingView) => `in ${speakSet(v).map(nm).sort().join('')} admins ${[...v.effect.admins].map(nm).sort().join('')}`;
const check = (id: string, ds: RingDeltaV1[], want: string, self = D) => test(id, () => { const f = show(play(self, ds)), r = show(play(self, [...ds].reverse())); console.log(`ROW ${f === want && r === want ? 'as it should be' : 'WRONG          '} | ${id} | ${f}${f === r ? '' : ` | reversed: ${r}`} | wanted ${want}`); assert.equal(f, want); assert.equal(r, want, 'reversed delivery'); });
const g = mk('join_ack', A, A, []), iD = mk('invite', A, D, [g]), aD = mk('join_ack', D, D, [iD], { invite_digest: ringDeltaDigestHex(iD) });
const iM = mk('invite', A, M, [aD]), iC = mk('invite', A, C, [iM]), iX = mk('invite', A, X, [iC]), gM = mk('grant_admin', A, M, [iX]); const base = [g, iD, aD, iM, iC, iX, gM];
const kX = mk('kick', M, X, [gM]), iN = mk('invite', M, N, [gM]);
check('H0 control: admin M removes X', [...base, kX], 'in ACDM admins AM');
check('H1 and later leaves, naming it: X stays out', [...base, kX, mk('leave', M, M, [kX])], 'in ACD admins A');
check('H2 and is later demoted by the creator, naming it: X stays out', [...base, kX, mk('revoke_admin', A, M, [kX])], 'in ACDM admins A');
check('H3 admin M invites N and later leaves, naming it: N stays in', [...base, iN, mk('leave', M, M, [iN])], 'in ACDNX admins A');
check('H4 admin M invites N and is later demoted, naming it: N stays in', [...base, iN, mk('revoke_admin', A, M, [iN])], 'in ACDMNX admins A');
check('H5 the creator leaves, naming everything: the others are still a group', [...base, mk('leave', A, A, [gM])], 'in CDMX admins M');
const cX = mk('kick', C, X, [gM]); check('H6 plain member C signs a kick of X (no effect), then the creator makes X admin, having seen it', [...base, cX, mk('grant_admin', A, X, [cX])], 'in ACDMX admins AMX');
const rv = mk('revoke_admin', A, M, [gM]), again = mk('grant_admin', A, M, [rv]); check('H7 M is demoted, made admin again, and removes X', [...base, rv, again, mk('kick', M, X, [again])], 'in ACDM admins AM');
const bad = mk('kick', M, C, [gM], { card_epoch: 7 }); check('H8 M is demoted, backdates a kick of C, and the creator then removes M having seen it all: C stays in', [...base, rv, bad, mk('kick', A, M, [rv, bad])], 'in ACDX admins A');
const p1 = mk('invite', C, N, [gM]), iN2 = mk('invite', A, N, [gM]), gN = mk('grant_admin', A, N, [p1]); check('H9 the creator (two devices) makes N admin naming only a plain member\'s invite of N, and N removes that member', [...base, p1, iN2, gN, mk('kick', N, C, [gN, iN2].slice(0, 1).concat(iN2))], 'in ADMNX admins AMN');
test('H10 changes without parents that can never be valid are not held', () => {
  let v = play(D, base); const before = v.pool.size;
  for (let i = 0; i < 300; i++) { const d = mk('meta', C, C, [], { card_epoch: i + 1 }); const t = { ...d, epoch: 5, issuer_sig: '' } as RingDeltaV1; v = reduceRingDelta(v, { ...t, issuer_sig: `${C}:${ringDeltaDigestHex(t)}` }, ports(D)).view; }
  console.log(`ROW ${v.pool.size === before ? 'as it should be' : 'WRONG          '} | H10 300 parentless changes with a wrong epoch | held ${v.pool.size - before}, waiting ${v.waiting.size}, dropped ${v.dropped.length} | wanted held 0`); assert.equal(v.pool.size, before);
});
test('H11 dropping a contact never adds anybody: admin M removed X, then I drop M, or the creator', () => {
  const v = play(D, [...base, kX]); const one = promoteEvidence(v, ports(D, [M])), two = promoteEvidence(v, ports(D, [A])); const back = [one, two].some((w) => speakSet(w).includes(X));
  console.log(`ROW ${back ? 'WRONG          ' : 'as it should be'} | H11 before: ${show(v)} | I drop M: ${show(one)} | I drop the creator: ${show(two)} (${two.effect.genesis_state}) | wanted: no X`); assert.equal(back, false);
});
test('H13 an admin I never knew removes X; dropping the inviter subtracts, dropping the invitee does not', () => {
  const see = (gone: string[], ds: RingDeltaV1[]) => { let v = emptyRingView(RING); for (const d of ds) v = reduceRingDelta(v, d, ports(D, gone)).view; return v; };
  const iN0 = mk('invite', A, N, [gM]);
  const a = see([M], [...base, kX]), b = see([A], [...base, iN0]), c = see([N], [...base, iN0]);
  const bad = speakSet(a).includes(X) || speakSet(b).includes(N) || !speakSet(c).includes(N);
  console.log(`ROW ${bad ? 'WRONG          ' : 'as it should be'} | H13 M isn't my contact and removes X: ${show(a)} | I drop inviter A: ${show(b)} | N isn't my contact: ${show(c)}`);
  assert.equal(bad, false);
});
// the cap on valid changes per person: filled directly in the pool (siblings, so nothing is slow), then ONE real arrival is judged
const filled = (by: string, n: number) => { const v = play(D, base); for (let i = 0; i < n; i++) { const d = mk('meta', by, by, [gM], { card_epoch: 1000 + i }); v.pool.set(ringDeltaDigestHex(d), d); } return promoteEvidence(v, ports(D)); };
for (const n of [0, 1024]) test(`H14 admin M has ${n} other changes held, then removes X`, () => {
  const r = reduceRingDelta(filled(M, n), kX, ports(D)); const ok = !speakSet(r.view).includes(X); console.log(`ROW ${ok ? 'as it should be' : 'WRONG          '} | H14 ${n ? '' : 'control: '}M has ${n} changes held, then removes X | outcome ${r.outcome.kind}, ${show(r.view)} | wanted: X out`); assert.ok(ok);
});
for (const n of [0, 1024]) test(`H15 plain member C has ${n} changes held and signs one more; the creator removes C, naming it`, () => {
  const more = mk('meta', C, C, [gM], { card_epoch: 5 }); const v = reduceRingDelta(filled(C, n), more, ports(D)).view; const r = reduceRingDelta(v, mk('kick', A, C, [more]), ports(D)); const ok = !speakSet(r.view).includes(C);
  console.log(`ROW ${ok ? 'as it should be' : 'WRONG          '} | H15 ${n ? '' : 'control: '}C has ${n} changes held and signs one more, the creator removes C naming it | outcome ${r.outcome.kind}, ${show(r.view)} | wanted: C out`); assert.ok(ok);
});
{ const gB = mk('join_ack', B, B, []); let tip = gB; const forged = [gB]; for (let i = 0; i < 6; i++) { tip = mk('meta', B, B, [tip]); forged.push(tip); } forged.push(mk('invite', B, D, [tip]));
  check('H16 I accepted the real ring with my own signature; B sends a forged beginning with the same id and invites me', [...base, ...forged], 'in ACDMX admins AM'); }
test('H12 random sets: any issuer names any held subset as parents. The loop settles, and the order of arrival does not matter', () => {
  let s = 12345; const rnd = (n: number) => { s = (s * 1103515245 + 12345) & 0x7fffffff; return (s >> 8) % n; }; const P = [A, C, M, N, X]; let unsettled = 0, order = 0, first = '', firstO = '';
  const RUNS = 4000; for (let run = 0; run < RUNS; run++) {
    const ds: RingDeltaV1[] = [...base]; const len = 4 + rnd(7);
    for (let i = 0; i < len; i++) { const op = (['invite', 'leave', 'kick', 'grant_admin', 'revoke_admin', 'kick'] as const)[rnd(6)], by = op.includes('admin') ? A : P[rnd(5)], on = op === 'leave' ? by : P[rnd(5)]; if (op !== 'leave' && on === by) continue;
      const ps = [...new Set([ds[rnd(ds.length)], ...(rnd(2) ? [ds[rnd(ds.length)]] : [])])]; ds.push(mk(op, by, on, ps, { card_epoch: 100 + run * 20 + i })); }
    const a = play(D, ds), b = play(D, [...ds.slice(0, 3), ...ds.slice(3).reverse()]); const text = ds.slice(7).map((d) => `${nm(d.issuer_fp)} ${d.op} ${nm(d.subject_fp)}`).join(', ');
    if (a.effect.genesis_state === 'ok' && a.effect.members.size === 0) { unsettled++; first ||= text; } if (show(a) !== show(b)) { order++; firstO ||= text; }
  }
  console.log(`ROW ${unsettled + order ? 'WRONG          ' : 'as it should be'} | H12 ${RUNS} random sets | did not settle ${unsettled}${first ? ` (first: ${first})` : ''} | order mattered ${order}${firstO ? ` (first: ${firstO})` : ''}`); assert.equal(unsettled + order, 0);
});
