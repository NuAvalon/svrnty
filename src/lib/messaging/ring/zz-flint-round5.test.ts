// Flint's round-5 probes against ring core-003 @ 0c942d4f. Pure logic, a fake signer. They ASSERT: a red line is a finding. Everything is delivered four times over, forwards and
// backwards, so whatever was dropped gets fetched again and no difference is a matter of waiting.
// PREDICTED by reading, before any run: K2 K4 K6 K7 red; K1 K3 K5 K8 K9 green (controls).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildRingDelta, deriveRingIdLocal, ringDeltaDigestHex, type RingDeltaV1, type RingDeltaOp } from './ring-delta';
import { emptyRingView, promoteEvidence, reduceRingDelta, speakSet, type RingReducerPorts, type RingView } from './ring-reducer';
import { bytesToHex } from '@noble/hashes/utils.js';
const fp = (c: string) => c.repeat(64); const A = fp('a'), C = fp('c'), D = fp('d'), M = fp('e'), X = fp('1');
const NAME: Record<string, string> = { [A]: 'A', [C]: 'C', [D]: 'D', [M]: 'M', [X]: 'X' };
const RL = 'flint probe ring', RR = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff', RING = deriveRingIdLocal(RL, A, RR);
type Book = { strangers?: string[]; blocked?: string[] };
const ports = (b: Book): RingReducerPorts => ({ verify: (f, dg, s) => s === `${f}:${bytesToHex(dg)}`, isAdmitted: (f) => !(b.strangers ?? []).includes(f), isBlocked: (f) => (b.blocked ?? []).includes(f), selfFp: D });
const mk = (op: RingDeltaOp, issuer: string, subject: string, parents: RingDeltaV1[], w: Record<string, unknown> = {}): RingDeltaV1 =>
  buildRingDelta({ v: 1, ring_id_local: RING, op, subject_fp: subject, issuer_fp: issuer, witness: { card_epoch: 1, edge: 'mutual', ...(op === 'join_ack' && parents.length === 0 ? { ring_label: RL, ring_random: RR } : {}), ...w } as never }, parents, (dg) => `${issuer}:${bytesToHex(dg)}`);
const feed = (v: RingView, ds: RingDeltaV1[], b: Book) => { for (let i = 0; i < 4; i++) for (const d of ds) v = reduceRingDelta(v, d, ports(b)).view; return v; };
const who = (v: RingView) => speakSet(v).map((f) => NAME[f] ?? f.slice(0, 4)).sort().join('') || '(nobody)';
const check = (id: string, want: string, views: () => RingView[]) => test(id, () => {
  const vs = views(), got = vs.map(who); console.log(`ROW ${got.every((g) => g === want) ? 'as it should be' : 'WRONG          '} | ${id} | ${got.join(' / ')} | wanted ${want} | still waiting ${vs.map((v) => v.waiting.size).join('/')} | held ${vs.map((v) => v.pool.size).join('/')}`);
  for (const g of got) assert.equal(g, want);
});
const two = (ds: RingDeltaV1[], b: Book) => () => [feed(emptyRingView(RING), ds, b), feed(emptyRingView(RING), [...ds].reverse(), b)];
const g = mk('join_ack', A, A, []), iC = mk('invite', A, C, [g]), iM = mk('invite', A, M, [iC]), iX = mk('invite', A, X, [iM]), gM = mk('grant_admin', A, M, [iX]), iD = mk('invite', A, D, [gM]), aD = mk('join_ack', D, D, [iD], { invite_digest: ringDeltaDigestHex(iD) });
const joined = [g, iC, iM, iX, gM, iD, aD];
const kX = mk('kick', M, X, [aD]);            // admin M removes X
const kC = mk('kick', A, C, [kX]);            // later the creator removes C, having seen it

check('K1 control: M is an admin I do not know; M removes X', 'ACDM', two([...joined, kX], { strangers: [M] }));
check('K2 I have BLOCKED admin M (not a contact); M removes X: X must be out for me too', 'ACD', two([...joined, kX], { strangers: [M], blocked: [M] }));
check('K3 control: the same, but I block M only after the removal arrived', 'ACD', () => [promoteEvidence(feed(emptyRingView(RING), [...joined, kX], { strangers: [M] }), ports({ strangers: [M], blocked: [M] }))]);
check('K4 as K2, then the CREATOR removes C in a change that names M\'s removal: C and X must both be out', 'AD', two([...joined, kX, kC], { strangers: [M], blocked: [M] }));
check('K5 control: blocked, but M is still in my address book', 'ACD', two([...joined, kX], { blocked: [M] }));
check('K6 nobody invited me and I signed nothing: there must be nobody to send to', '(nobody)', two([g, iC, iM, iX, gM], {}));
const rM = mk('revoke_admin', A, M, [aD]), lA = mk('leave', A, A, [aD]); // the creator, from two devices: neither change names the other, and neither names kX
check('K7 the creator demotes M and leaves from a second device; the leave does not name the demotion, so the demotion has no effect and M\'s removal of X stands', 'CDM', two([...joined, kX, rM, lA], {}));
check('K8 control: only the demotion: it does not name M\'s removal, so X stays', 'ACDMX', two([...joined, kX, rM], {}));
check('K9 control: only the leave: M\'s removal of X stands', 'CDM', two([...joined, kX, lA], {}));
