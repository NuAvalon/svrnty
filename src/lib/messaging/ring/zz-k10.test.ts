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


// K10: the trial works out who pays from the one founding it sees. What if there are two? PREDICTED by reading: made by the founder = the limit is gone (1,505 of 1,510 held); made by the dismissed admin = refused, the limit holds (1,088).
for (const [who, name] of [[null, 'no second founding'], [M, 'a second founding signed by the dismissed admin'], [A, 'a second founding signed by the founder']] as const) test(`K10 ${name}`, () => {
  const r0 = mk('revoke_admin', A, M, [gM]); const flood: RingDeltaV1[] = []; const minted = new Set<string>();
  for (let k = 0; k < 5; k++) { const s = (0x5000000 + k).toString(16).padStart(64, '8'); minted.add(s); const i = mk('invite', M, s, [gM]), a = ack(s, i); flood.push(i, a, ...metas(s, [a], 300)); }
  const held = (v: RingView) => [...v.pool.values()].filter((d) => minted.has(d.issuer_fp)).length;
  let v = emptyRingView(RING); const out: string[] = []; for (const d of [g, iC, iX, iM, gM, r0, iD]) v = reduceRingDelta(v, d, open).view;
  if (who) { const g2 = mk('join_ack', who, who, [], { card_epoch: 2 }), x2 = mk('invite', who, S, [g2]); for (const d of [g2, x2]) { const r = reduceRingDelta(v, d, open); v = r.view; out.push(`${d.op}: ${r.outcome.kind}, in use ${v.valid_digests.has(hx(d))}`); } }
  for (const d of flood) v = reduceRingDelta(v, d, open).view;
  const before = held(v); v = reduceRingDelta(v, aD, open).view; for (const d of [...flood, aD]) v = reduceRingDelta(v, d, open).view;
  console.log(`ROW K10 | ${name} | ${out.join('; ') || '-'} | held from the made-up people before her answer ${before} of ${flood.length} | after it ${held(v)} | she is in: ${live(v).includes('D')} | state ${v.effect.genesis_state}`);
});
