// Flint's extra probes against ring core-003 @ 14c388a5 (removal of an admin is refused at one seam). Pure logic, a fake signer, nothing leaves the process. Each attack has an honest control.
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

const im = mk('invite', A, M, [g]), ic = mk('invite', A, C, [im]), gr = mk('grant_admin', A, M, [ic]); const base = [g, im, ic, gr];
test('W the new refusal', () => {
  const plain = mk('kick', A, M, [gr]); say('W1 the creator kicks admin M, naming the grant', both(D, [...base, plain]));
  const rv = mk('revoke_admin', A, M, [gr]), k = mk('kick', A, M, [rv]); say('W2 the creator demotes M, then kicks M', both(D, [...base, rv, k]));
  say('W3 and M then signs a kick of C naming only the old grant', both(D, [...base, rv, k, mk('kick', M, C, [gr])]));
  const x = mk('meta', A, A, [ic]), gr2 = mk('grant_admin', A, M, [x]); say('W4 the creator kicks admin M, naming only what came before the grant', both(D, [g, im, ic, x, gr2, mk('kick', A, M, [ic])]));
});
test('X an admin who left', () => {
  const l = mk('leave', M, M, [gr]), again = mk('invite', A, M, [l]); say('X1 admin M leaves and is invited back as a member', both(D, [...base, l, again]));
  say('X2 and kicks C, with no new grant', both(D, [...base, l, again, mk('kick', M, C, [again])]));
});
