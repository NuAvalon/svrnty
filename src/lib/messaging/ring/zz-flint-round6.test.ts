// Flint's round-6 probes against ring core-003 @ 9d39432e. Pure logic, a fake signer. They ASSERT: a red line is a finding.
// The address book and the block list are set BEFORE the first change arrives. Everything is delivered again and again until nothing moves, so no difference is a matter of waiting.
// PREDICTED by reading, before any run: K10 K13 K14 K15 R1 red; K11 K12 K16 green (controls). K17 is green on this head and red on the plain fix for K10.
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
// Admin M invites S, S answers, and C (who holds both) says something. At the same moment the creator demotes M without having seen the invitation. Later the creator, who holds it all, removes X.
const iS = mk('invite', M, S, [aD]), aS = ack(S, iS), c1 = mk('meta', C, C, [aS]), rM = mk('revoke_admin', A, M, [aD]), kX = mk('kick', A, X, [c1, rM]);
const race = [...base, iS, aS, c1, rM, kX];
row('K10 S is not my contact; the demotion of M voids the invitation of S; then the CREATOR removes X: X must be out', 'ACDM', live, race, { strangers: [S] });
row('K11 control: the same changes, and S is my contact', 'ACDM', live, race, {});
// Joining late: the history holds an answer from somebody I don't know.
const aC = ack(C, iC), jD = mk('invite', A, D, [aC]), ajD = ack(D, jD);
row('K12 control: I join late, the history holds an answer of C, whom I do not know', 'ACD', live, [g, iC, aC, jD, ajD], { strangers: [C] });
const lD = mk('leave', D, D, [aD]);
row('K13 I have LEFT the ring: there must be nobody to send to', '(nobody)', send, [...base, lD], {});
const iDc = mk('invite', C, D, [gM]), aDc = ack(D, iDc);
row('K14 a plain member (no admin) invites me and I answer: the ring does not count me in, so there must be nobody to send to', '(nobody)', send, [g, iC, iX, iM, gM, iDc, aDc], {});
const iDm = mk('invite', M, D, [gM]), aDm = ack(D, iDm);
row('K15 my contact M is an admin and invites me; the CREATOR is not my contact: I must get in', 'ACDMX', live, [g, iC, iX, iM, gM, iDm, aDm], { strangers: [A] });
row('K16 control: the same, and the creator is my contact', 'ACDMX', live, [g, iC, iX, iM, gM, iDm, aDm], {});

// K17 guards the FIX for K10 and K15. "Hold what a held change names" must be paid for by the one who names it. One contact, 6 changes, each with a chain of 200 made-up strangers behind it.
test('K17 one contact names 1,200 changes of made-up strangers in 6 changes of their own: no more than the contact\'s own share may be held', () => {
  const junk: RingDeltaV1[] = []; let n = 0;
  for (let c = 0; c < 6; c++) { let below: RingDeltaV1 = aD; const chain: RingDeltaV1[] = []; for (let i = 0; i < 200; i++) { const f = (0x1000000 + n++).toString(16).padStart(64, '9'); below = mk('meta', f, f, [below]); chain.push(below); } junk.push(mk('meta', C, C, [below]), ...chain.reverse()); }
  const known = new Set([A, C, D, M, N, X, S, T]); const p = { ...ports({}), isAdmitted: (f: string) => known.has(f) }; let v = emptyRingView(RING); for (const d of [...base, ...junk]) v = reduceRingDelta(v, d, p).view;
  const strangers = [...v.pool.values()].filter((d) => !known.has(d.issuer_fp)).length; console.log(`ROW ${strangers <= 1024 ? 'as it should be' : 'WRONG          '} | K17 ${strangers} changes of strangers held, for 6 changes of one contact (the share is 1,024)`);
  assert.ok(strangers <= 1024);
});

// R1: random rings. Everybody names the newest changes they hold. One set of changes, many address books and block lists, several orders. The ring itself must come out the same every time.
test('R1 whatever my address book and my block list say BEFORE the changes arrive, the ring is the same, and my own list is only ever shorter', () => {
  let seed = 20261218; const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; }; const pick = <Z,>(a: Z[]) => a[Math.floor(rnd() * a.length)];
  const shuffle = <Z,>(a: Z[]) => { const o = [...a]; for (let i = o.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [o[i], o[j]] = [o[j], o[i]]; } return o; };
  const SETS = Number(process.env.SETS ?? 250); const bad: Record<string, number> = { waiting: 0, ring: 0, power: 0, longer: 0, unsettled: 0 }; const split = { 'creator unknown': [0, 0], 'creator known': [0, 0], 'everybody known, some blocked': [0, 0] }; let runs = 0, shown = 0, voids = 0, kicks = 0;
  for (let s = 0; s < SETS; s++) {
    const all: RingDeltaV1[] = []; const hex = new Map<RingDeltaV1, string>(); const know = new Map<string, Set<RingDeltaV1>>([A, C, D, M, N, X, S, T].map((p) => [p, new Set<RingDeltaV1>()]));
    const byHex = new Map<string, RingDeltaV1>(); const learn = (p: string, d: RingDeltaV1) => { const k = know.get(p)!; if (k.has(d)) return; k.add(d); for (const h of d.parents) learn(p, byHex.get(h)!); };
    const heads = (p: string) => { const k = [...know.get(p)!]; const named = new Set(k.flatMap((d) => d.parents)); return k.filter((d) => !named.has(hex.get(d)!)); };
    const say = (op: RingDeltaOp, i: string, sub: string, ps?: RingDeltaV1[], w?: Record<string, unknown>) => { const d = mk(op, i, sub, ps ?? heads(i), w); const h = ringDeltaDigestHex(d); if (byHex.has(h)) return byHex.get(h)!; byHex.set(h, d); hex.set(d, h); all.push(d); learn(i, d); return d; };
    const answer = (p: string, i: RingDeltaV1) => say('join_ack', p, p, [...new Set([i, ...heads(p)])], { invite_digest: hex.get(i)! });
    // Round-7 generator discipline: an honest admin must not knowingly use power it has already
    // lost, because descendants of the resulting powerless invitation cannot validate. Judge only
    // the issuer's own causal knowledge; a revoke it has not seen is not below the invite.
    const below = (a: RingDeltaV1, b: RingDeltaV1): boolean => {
      const seen = new Set<RingDeltaV1>(); const walk = (d: RingDeltaV1): boolean => {
        if (d === a) return true; if (seen.has(d)) return false; seen.add(d);
        return d.parents.some((h) => { const q = byHex.get(h); return !!q && walk(q); });
      }; return walk(b);
    };
    const covers = (r: RingDeltaV1, g: RingDeltaV1) => below(g, r) || (!below(r, g) && !below(g, r));
    const powerKnown = (p: string) => {
      if (p === A) return true;
      const ev = [...know.get(p)!].filter((d) => d.subject_fp === p);
      const grants = ev.filter((d) => d.op === 'grant_admin' && d.issuer_fp === A);
      const ends = ev.filter((d) => (d.op === 'revoke_admin' && d.issuer_fp === A) || (d.op === 'leave' && d.issuer_fp === p));
      return grants.some((g) => !ends.some((r) => covers(r, g)));
    };
    say('join_ack', A, A, []); for (const p of [M, N, C]) { const i = say('invite', A, p); learn(p, i); if (p !== C) { const gr = say('grant_admin', A, p); learn(p, gr); } if (rnd() < 0.5) learn(A, answer(p, i)); }
    const inviter = pick([A, M, N]); for (const d of know.get(A)!) learn(inviter, d); const inv = say('invite', inviter, D); learn(D, inv); const mine = say('join_ack', D, D, [inv], { invite_digest: hex.get(inv)! }); for (const p of [A, M, N, C]) if (rnd() < 0.8) learn(p, mine);
    for (let k = 0; k < 11; k++) {
      const p = pick([A, A, M, M, N, N, C, S, T, X]); if (know.get(p)!.size === 0) continue;
      if (p === A) { const o = pick(['revoke_admin', 'grant_admin', 'kick', 'invite', 'meta'] as RingDeltaOp[]); const sub = o === 'meta' ? A : pick(o === 'invite' ? [S, T, X] : o === 'kick' ? [C, S, T, X] : [M, N]); const d = say(o, A, sub); if (o === 'invite') learn(sub, d); }
      else if (p === M || p === N) { const chosen = pick(['invite', 'invite', 'kick', 'meta', 'leave'] as RingDeltaOp[]); const o = chosen === 'invite' && !powerKnown(p) ? 'meta' : chosen; const sub = o === 'meta' || o === 'leave' ? p : pick(o === 'invite' ? [S, T, X] : [C, S, T, X]); const d = say(o, p, sub); if (o === 'invite') learn(sub, d); }
      else { const invs = [...know.get(p)!].filter((d) => d.op === 'invite' && d.subject_fp === p); if (invs.length && rnd() < 0.6) answer(p, pick(invs)); else say(rnd() < 0.8 ? 'meta' : 'leave', p, p); }
      for (let q = 0; q < 2; q++) { const from = pick([...know.keys()]), to = pick([A, M, N, C, S, T, X]); if (know.get(to)!.size) for (const d of know.get(from)!) learn(to, d); }
    }
    const ref = feed(all, {}); if (!ref.effect.settled) bad.unsettled++; if (ref.effect.voided.length) voids++; if (all.some((d) => d.op === 'kick' && ref.effect.effective.has(hex.get(d)!))) kicks++;
    const refSee = new Set(observeSet(ref)); assert.equal(ref.waiting.size, 0, `set ${s}: the reference itself waits, so the generator is broken`); assert.equal(ref.pool.size, all.length, `set ${s}: the reference lost a change`);
    const refPower = [...ref.effect.effective].filter((h) => ['kick', 'invite', 'grant_admin', 'revoke_admin'].includes(byHex.get(h)!.op)).sort().join();
    for (let b = 0; b < 6; b++) {
      const others = [A, C, M, N, S, T, X]; const strangers = b === 0 ? [] : others.filter((f) => f !== inviter && rnd() < 0.5); const blocked = others.filter((f) => rnd() < (b === 0 ? 0.5 : 0.25)); const kind = strangers.includes(A) ? 'creator unknown' : strangers.length ? 'creator known' : 'everybody known, some blocked';
      const order = b % 3 === 0 ? all : b % 3 === 1 ? [...all].reverse() : shuffle(all); const v = feed(order, { strangers, blocked }); runs++; split[kind][1]++;
      const power = [...v.effect.effective].filter((h) => ['kick', 'invite', 'grant_admin', 'revoke_admin'].includes(byHex.get(h)!.op)).sort().join(); let wrong = '';
      if (v.waiting.size) { bad.waiting++; wrong += ' waits for ever'; } if (live(v) !== live(ref)) { bad.ring++; wrong += ` ring ${live(v)} instead of ${live(ref)}`; } if (power !== refPower) { bad.power++; wrong += ' other changes count'; } if (observeSet(v).some((f) => !refSee.has(f))) { bad.longer++; wrong += ` my list has ${set(observeSet(v).filter((f) => !refSee.has(f)))} too much`; }
      if (wrong) { split[kind][0]++; if (shown++ < 4) console.log(`ROW   e.g. set ${s}, strangers ${set(strangers)}, blocked ${set(blocked)}:${wrong}`); }
    }
  }
  const wrong = Object.values(split).reduce((x, y) => x + y[0], 0);
  console.log(`ROW ${wrong || bad.unsettled ? 'WRONG          ' : 'as it should be'} | R1 ${SETS} sets (${voids} with something void, ${kicks} with a removal that counts), ${runs} runs, wrong ${wrong} | by kind ${Object.entries(split).map(([k, [w, n]]) => `${k} ${w} of ${n}`).join(', ')} | ${Object.entries(bad).map(([k, n]) => `${k} ${n}`).join(', ')}`);
  assert.equal(wrong, 0); assert.equal(bad.unsettled, 0);
});
