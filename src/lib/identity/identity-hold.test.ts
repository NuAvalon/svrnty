// identity-hold: the holder's view of one person's key-change line (rules 1-10).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { equalBytes } from '@noble/curves/utils.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { encodeFirst, encodeChange, readFirst, readChange } from './identity-chain';
import { holdView, compare, OVER_SENTENCE, COPY_SENTENCE, ANSWERED_SENTENCE, type HoldInput } from './identity-hold';
import { hex, kit, value, AUTH, authorityPubs, K0, FIRST, FIRST_KEYS, first, H0, ZERO, change, hashOf, K1, K2, K3, THIEF, OTHER, WRONG, C1, H1, C2, H2, C3, H3, F1, T1, start, arrive, fold, after, record } from './identity-hold-test-kit';

test('T3 a forged BOTH counts for nothing: before a Verify it is dropped; after one, on a state behind the root, it is a claim', () => {
  const before = fold([C1, F1]).view;
  assert.equal(before.current && hex(before.current.hash), hex(H1));
  assert.ok(before.forget.some(b => equalBytes(b, F1)));
  assert.ok(before.missing, 'a refused copy asks for everything after the present state (N2, N3)');
  assert.equal(before.missing && hex(before.missing.after), hex(H1));

  const held = fold([C1]).input;
  const verified = compare(held, C1);
  assert.ok(verified.ok);
  const at1: HoldInput = record(held, verified);
  const F0 = change({ number: 1, before: H0, signer: WRONG, next: OTHER });
  const after = arrive(at1, F0).view;
  assert.equal(after.why, 'claim', '0\'s keys are behind the root and no longer held: it can\'t be checked, so it is a claim');
  assert.equal(after.current && hex(after.current.hash), hex(after.present), 'a claim holds letters but keeps the current keys (the ask is sealed to them)');
});

test('T4 a spoiled copy of 2 never stands in for the real one, in all three orders', () => {
  const spoiled = Uint8Array.from(C2);
  spoiled[spoiled.length - 1] ^= 1; // same body, same state hash, a broken second signature
  assert.equal(hex(hashOf(spoiled)), hex(H2));
  // a: 1 first, then the spoiled copy (checked on arrival, refused), then the real one
  const a = fold([C1, spoiled, C2]).view;
  // b: the spoiled copy waits unchecked, 1 arrives (refused now, asked again), the real one comes
  const b = fold([spoiled, C1, C2]).view;
  // c: the spoiled copy is the one kept unchecked; the real one arrives while 1 is still unknown
  const c1 = fold([spoiled, C2, C1]);
  assert.ok(c1.view.forget.some(x => equalBytes(x, spoiled)), 'the spoiled copy is refused once 1 is held');
  assert.ok(c1.view.missing, 'and everything after the present state is asked for');
  const c = arrive(c1.input, C2).view; // the asked copy comes back
  for (const v of [a, b, c]) {
    assert.equal(v.current && hex(v.current.hash), hex(H2));
    assert.equal(v.wait, false);
  }
});

test('T30 a spoiled copy of a state already held asks for nothing, however often it comes (it is forgotten each time)', () => {
  const spoiled = Uint8Array.from(C2);
  spoiled[spoiled.length - 1] ^= 1;
  const at2 = fold([C1, C2]).input;
  let input = at2;
  for (let i = 0; i < 3; i++) {
    const r = arrive(input, spoiled);
    assert.equal(r.view.missing, null, `copy ${i + 1}: no ask for a state we hold`);
    assert.ok(r.view.forget.some(x => equalBytes(x, spoiled)), `copy ${i + 1}: forgotten`);
    assert.equal(r.view.current && hex(r.view.current.hash), hex(H2));
    assert.equal(r.view.wait, false);
    input = r.input;
  }
  // control: a spoiled copy of a state NOT yet held still asks (T4 c)
  assert.ok(fold([spoiled, C2, C1]).view.missing, 'a spoiled copy of an unheld state still asks');
});

test('T6 two real BOTHs on one state: a dispute that writes nothing; a compare resolves it', () => {
  const at2 = fold([C1, C2]).input;
  const r = arrive(at2, T1);
  assert.equal(r.view.why, 'dispute');
  assert.equal(r.view.current, null);
  assert.equal(hex(r.view.present), hex(H2), 'present unchanged');
  assert.deepEqual(r.view.entries.map(e => hex(e.hash)), at2.entries.map(e => hex(e.hash)), 'entries unchanged');
  const v = compare(r.input, C2);
  assert.ok(v.ok);
  assert.equal(hex(v.root), hex(H2));
  const after = holdView(record(r.input, v));
  assert.equal(after.current && hex(after.current.hash), hex(H2));
  assert.equal(after.wait, false, 'the thief\'s BOTH is settled, not a claim');
});

test('T7 P2: a new X25519 key with the top bit set or from 2^255-19 up is refused as "keys", before any signature', () => {
  const top = Uint8Array.from(OTHER.keys);
  top[63] |= 0x80;
  const r1 = encodeChange({ first, kind: 2, number: 1, before: ZERO, newKeys: top, authorityPubs, handover: first.authorityHash, answers: [], beforeKeys: null, authoritySecret: AUTH.secret, newSecret: OTHER.secret });
  assert.deepEqual(r1, { ok: false, reason: 'keys' });
  const high = Uint8Array.from(OTHER.keys);
  high.set([0xed, ...Array(30).fill(0xff), 0x7f], 32);
  const r2 = encodeChange({ first, kind: 2, number: 1, before: ZERO, newKeys: high, authorityPubs, handover: first.authorityHash, answers: [], beforeKeys: null, authoritySecret: AUTH.secret, newSecret: OTHER.secret });
  assert.deepEqual(r2, { ok: false, reason: 'keys' });
  const edge = Uint8Array.from(OTHER.keys);
  edge.set([0xec, ...Array(30).fill(0xff), 0x7f], 32);
  const r3 = encodeChange({ first, kind: 2, number: 1, before: ZERO, newKeys: edge, authorityPubs, handover: first.authorityHash, answers: [], beforeKeys: null, authoritySecret: AUTH.secret, newSecret: OTHER.secret });
  assert.ok(r3.ok, 'one below 2^255-19 is a real key');
  // a real change with the top bit flipped afterwards: its signatures no longer match, yet the answer is "keys"
  const flipped = Uint8Array.from(C1);
  flipped[2 + 32 + 4 + 32 + 63] |= 0x80;
  assert.deepEqual(readChange(flipped, { first, beforeKeys: K0.keys }), { ok: false, reason: 'keys' });
});

test('T11 comparing an old number is refused with the sentence', () => {
  const at3 = fold([C1, C2, C3]).input;
  for (const old of [C1, C2, FIRST]) assert.deepEqual(compare(at3, old), { ok: false, result: 'over', sentence: OVER_SENTENCE });
  assert.equal(OVER_SENTENCE, "{name} has changed keys since this number. Nothing was marked. Compare {name}'s newest number.");
});

test('T11 a number behind a return by words that names a state is TAKEN: a WORDS\'s before proves nothing (only checked BOTHs make over)', () => {
  const W2 = change({ kind: 2, number: 2, before: H1, next: K2 });
  const held = arrive(fold([C1]).input, W2).input;
  const v = compare(held, W2);
  assert.ok(v.ok);
  const atW: HoldInput = record(held, v);
  assert.ok(compare(atW, C1).ok, 'the words named 1, but a thief with the words could name it too (L9)');
});

test('T11b comparing a number whose document was never held: it is read, taken in and becomes the root', () => {
  const r = compare(start(), C1);
  assert.ok(r.ok);
  assert.equal(hex(r.root), hex(H1));
  const one = r.entries.find(e => equalBytes(e.hash, H1));
  assert.ok(one && one.keys && equalBytes(one.keys, K1.keys), '1 is held with its keys');
  const after = holdView(record(start(), r));
  assert.equal(after.current && hex(after.current.hash), hex(H1));
});

test('T19 earlier: back by words (2 names no state), the friend compares 2, then the old number 1 is taken with earlier true', () => {
  const W2 = change({ kind: 2, number: 2, before: ZERO, next: K2 });
  const HW = hashOf(W2);
  const held = arrive(fold([C1]).input, W2);
  assert.equal(held.view.why, 'claim', 'a return by words alone waits');
  const v2 = compare(held.input, W2);
  assert.ok(v2.ok);
  assert.equal(hex(v2.root), hex(HW));
  assert.equal(v2.earlier, false);
  const at2: HoldInput = record(held.input, v2);
  const v1 = compare(at2, C1);
  assert.ok(v1.ok);
  assert.equal(hex(v1.root), hex(H1));
  assert.equal(v1.earlier, true, 'a number he compared away from comes back: the screen has to ask');
});

test('T17 a fold through a dispute and its compare: 1, the thief on 1, 2, compare 2, then 3 arrives -> 3', () => {
  const { input } = fold([C1, T1, C2]);
  assert.equal(holdView(input).why, 'dispute');
  const at2 = after(input, compare(input, C2));
  const v = arrive(at2, C3).view;
  assert.equal(v.current && hex(v.current.hash), hex(H3()));
  assert.equal(v.wait, false);
});

test('T18 the newest compared while 2 is missing, then the old number 1, then 2 arrives: the newest again', () => {
  const held = fold([C1]).input;
  const at3 = after(held, compare(held, C3)); // 2 never came; 3's document comes with its number
  assert.equal(hex(at3.root), hex(H3()));
  const at1 = after(at3, compare(at3, C1)); // nothing he holds proves 1 lies before 3: taken, earlier
  assert.equal(hex(at1.root), hex(H1));
  const v = arrive(at1, C2).view;
  assert.equal(v.current && hex(v.current.hash), hex(H3()), 'with 2 in, the walk from 1 reaches 3 again');
});

test('10c per state the change on the path and ONE other are kept, also for a state behind the root; more are counted', () => {
  const TA = change({ number: 2, before: H1, beforeKit: K1, next: kit(90) });
  const TB = change({ number: 2, before: H1, beforeKit: K1, next: kit(100) });
  const TC = change({ number: 2, before: H1, beforeKit: K1, next: kit(110) });
  const { input } = fold([C1, C2, TA, TB, TC]);
  assert.equal(holdView(input).why, 'dispute');
  const v = holdView(after(input, compare(input, C2)));
  const onOne = v.entries.filter(e => equalBytes(e.before, H1) && !equalBytes(e.hash, H2));
  assert.equal(onOne.length, 1, '2 is 1\'s change on the path, so one other is kept');
  assert.equal(v.counted, 2, 'the other two are counted, not kept');
});

test('T5 a claim never blocks a BOTH on the present state: the walk goes on, the view waits', () => {
  const W = change({ kind: 2, number: 1, before: H0, next: OTHER }); // words alone, built on 0: a claim
  const v = fold([W, C1]).view;
  assert.equal(hex(v.present), hex(H1), '1 is taken onto the path while the claim waits');
  assert.equal(v.why, 'claim');
  assert.equal(v.current && hex(v.current.hash), hex(H1), 'the claim holds letters; 1\'s keys stay current for the ask');
});

// T8: the cases of the old rotation check (next-authority.test.ts) that still mean something, asked of this function.
test('T8 the old rotation guards on this function: the number is a label, another person, a co-signer who is not the parent, and twice keeps one root', () => {
  // the number is for display and asking only (plan rule 7): the position comes from `before` alone, so 3 straight on 1 is taken
  const skip = change({ number: 3, before: H1, beforeKit: K1, next: K3 });
  const a = fold([C1, skip]).view;
  assert.equal(a.current ? hex(a.current.hash) : null, hex(hashOf(skip)), 'taken on its `before`, whatever its number says');
  // and nothing picks a winner by number: two co-signed changes on 1, numbered 2 and 5, are a dispute
  const five = change({ number: 5, before: H1, beforeKit: K1, next: K3 });
  const tie = fold([C1, C2, five]).view;
  assert.equal(tie.why, 'dispute', 'a higher number never wins');
  assert.equal(tie.current, null);
  // a statement for another person is refused, even when it is well formed and co-signed
  const root2 = kit(110), k02 = kit(120);
  const other = value(encodeFirst({ rootKeys: root2.keys, rootSecret: root2.secret, everydayKeys: k02.keys, everydaySecret: k02.secret, authorityPubs }));
  const first2 = value(readFirst(other.first));
  const theirs = value(encodeChange({
    first: first2, kind: 1, number: 1, before: first2.stateHash, newKeys: K1.keys, authorityPubs, handover: first2.authorityHash,
    answers: [], beforeKeys: k02.keys, authoritySecret: AUTH.secret, newSecret: K1.secret, beforeSecret: k02.secret,
  }));
  const b = fold([theirs]).view;
  assert.equal(b.current ? hex(b.current.hash) : null, hex(H0), "another person's change does not move us");
  // an attacker signing with keys of its own: co-signed by keys that are not the parent's
  const c = fold([C1, F1]).view;
  assert.equal(c.current ? hex(c.current.hash) : null, hex(H1), 'a co-signer who is not the parent state is never taken');
  // twice: the lasting id is still the first document's, and the second change names the first's state
  const d = fold([C1, C2]);
  assert.equal(d.view.current ? hex(d.view.current.hash) : null, hex(H2));
  assert.equal(d.view.current?.number, 2);
  const one = d.view.entries.find(e => e.number === 1);
  assert.ok(one && hex(one.before) === hex(H0), 'the path starts at the first document: one lasting id');
  assert.ok(d.view.entries.some(e => e.number === 2 && hex(e.before) === hex(H1)), 'and the second change names the first');
});

test('T16 entries that do not join from the root to the present are unreadable, never "no changes"', () => {
  const two = { hash: H2, number: 2, before: H1, keys: K2.keys, kind: 'both' as const, answers: [] };
  const v = holdView(start({ present: H2, entries: [two] }));
  assert.equal(v.why, 'unreadable');
  assert.equal(v.wait, true);
  assert.equal(v.current, null);
});

// Round 2 of the reviews: a friend fooled once (rule 10e kept by bytes), a spoiled compared root, 10c and settled claims,
// answers behind a new root, and P2 on the first keys.
const spoil = (b: Uint8Array) => { const x = Uint8Array.from(b); x[x.length - 1] ^= 1; return x; };
// The thief has the words only. X says it is built on the owner's 2, co-signed by keys that are not 2's: forged (N1).
const X = change({ number: 3, before: H2, signer: WRONG, next: THIEF });

test('T20 fooled once: X compared while 2 is missing keeps its bytes and is never a checked BOTH; the owner 1 again, then 2 -> the owner\'s 2', () => {
  const held = fold([C1]).input;
  const looked = arrive(after(held, compare(held, X)), C1).input; // any arrival: the store writes back what the view kept
  const x = looked.entries.find(e => equalBytes(e.hash, hashOf(X)));
  assert.ok(x?.unproven, 'the compared root is kept as unproven, never as a checked BOTH');
  assert.ok(looked.unchecked.some(b => equalBytes(b, X)), 'its bytes stay until the state before it is held');
  const at1 = compare(looked, C1);
  assert.ok(at1.ok, 'the owner\'s 1 can be compared again');
  const v = arrive(after(looked, at1), C2);
  assert.equal(v.view.current && hex(v.view.current.hash), hex(H2), 'the owner\'s 2, never the thief');
  assert.ok(!v.input.unchecked.some(b => equalBytes(b, X)), 'X failed against 2\'s keys and is forgotten');
  // control: without the fooled comparison the same forgery counts for nothing
  assert.equal(holdView(fold([C1, X, C2]).input).current && hex(holdView(fold([C1, X, C2]).input).current!.hash), hex(H2));
});

test('T21 a spoiled copy as the compared root, then the state before it: keys stay (the comparison vouches), never unreadable; the real copy proves it', () => {
  const at = after(start(), compare(start(), spoil(C2)));
  const direct = arrive(at, C1);
  assert.notEqual(direct.view.why, 'unreadable');
  assert.equal(direct.view.current && hex(direct.view.current.hash), hex(H2), 'the compared keys stay current');
  assert.ok(direct.view.missing, 'and the real copy is asked for');
  const real = arrive(direct.input, C2);
  const e = real.input.entries.find(x => equalBytes(x.hash, H2));
  assert.ok(e && !e.unproven && e.kind === 'both', 'the real copy turns it into a checked entry');
});

test('T22 a claim counted out by 10c still holds letters at the next look (unsettled kept before settled)', () => {
  const TA = change({ number: 1, before: H0, beforeKit: K0, next: THIEF });
  const W = change({ kind: 2, number: 2, before: ZERO, next: K2 });
  const held = fold([C1, TA, W]).input;
  const at = after(held, compare(held, W));
  assert.equal(holdView(at).wait, false, 'control: after the Verify nothing waits');
  for (const n of [90, 100, 120, 130, 140, 150]) {
    const r = arrive(at, change({ number: 1, before: H0, beforeKit: K0, next: kit(n) }));
    assert.equal(r.view.wait, true, `kit ${n}: the new change holds letters`);
    assert.equal(holdView(r.input).wait, true, `kit ${n}: and still at the next look`);
  }
});

test('T23 "that was me" on a state put behind the root by a Verify still counts when the return arrives later', () => {
  const W = change({ kind: 2, number: 2, before: H1, next: OTHER });
  const A2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: hashOf(W), verb: 2 }] });
  const A3 = change({ number: 3, before: hashOf(A2), beforeKit: K2, next: K3 });
  const chain = fold([C1, A2, A3]).input;
  assert.equal(arrive(after(chain, compare(chain, A3)), W).view.wait, false);
});


test('T25 fooled once, one look, then the owner\'s real 2: taken (an unchecked change makes nothing over), and the walk ends at 2', () => {
  const held = fold([C1]).input;
  const looked = arrive(after(held, compare(held, X)), C1).input;
  const real = compare(looked, C2);
  assert.ok(real.ok, 'the owner is not locked out');
  const v = holdView(after(looked, real));
  assert.equal(v.current && hex(v.current.hash), hex(H2));
  assert.ok(!real.unchecked.some(b => equalBytes(b, X)), 'X checked against 2 in the same call and forgotten');
});

test('T26 answers on a compared line: "not me" -> refused as answered (never "changed keys"); "that was me" -> against, never over, no mark', () => {
  const W = change({ kind: 2, number: 2, before: ZERO, next: OTHER });
  const said = (verb: 1 | 2) => {
    const A2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: hashOf(W), verb }] });
    const A3 = change({ number: 3, before: hashOf(A2), beforeKit: K2, next: K3 });
    return { A2, A3 };
  };
  const no = said(1);
  const line = fold([C1, no.A2]).input;
  assert.deepEqual(compare(line, W), { ok: false, result: 'answered', sentence: ANSWERED_SENTENCE }, 'on the present line');
  const chain = fold([C1, no.A2, no.A3]).input;
  const at3 = compare(chain, no.A3);
  assert.ok(at3.ok && at3.against.some(b => equalBytes(b, hashOf(W))), 'a Verify carries "not me" over');
  assert.deepEqual(compare(after(chain, at3), W), { ok: false, result: 'answered', sentence: ANSWERED_SENTENCE }, 'one state behind the compared root');
  const yes = said(2);
  const chain2 = fold([C1, yes.A2, yes.A3]).input;
  const at3b = compare(chain2, yes.A3);
  assert.ok(at3b.ok && at3b.against.some(b => equalBytes(b, hashOf(W))) && !at3b.over.some(b => equalBytes(b, hashOf(W))) && !at3b.mark);
  assert.deepEqual(compare(after(chain2, at3b), W), { ok: false, result: 'answered', sentence: ANSWERED_SENTENCE });
});

test('T31 an unproven root\'s "that was me" goes to against, never over, and is carried so; the same answer from a checked step makes over (rule 4)', () => {
  const W = change({ kind: 2, number: 2, before: ZERO, next: OTHER });
  const R = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: hashOf(W), verb: 2 }] });
  const Q = change({ number: 3, before: hashOf(R), beforeKit: K2, next: K3 });
  const atR = compare(start(), R); // R compared while 1 is missing: an unproven root
  assert.ok(atR.ok && !atR.over.some(b => equalBytes(b, hashOf(W))), 'not over: no checked step says it');
  assert.ok(atR.against.some(b => equalBytes(b, hashOf(W))), 'it speaks against W');
  assert.equal(atR.mark, false, 'only "not me" sets the mark');
  const held = arrive(after(start(), atR), Q).input;
  assert.ok(held.entries.find(e => equalBytes(e.hash, hashOf(R)))?.unproven, 'R is still unproven when Q is compared');
  const atQ = compare(held, Q);
  assert.ok(atQ.ok && atQ.against.some(b => equalBytes(b, hashOf(W))) && !atQ.over.some(b => equalBytes(b, hashOf(W))), 'carried as against');
  // the same answer through a checked line makes over
  const atQc = compare(fold([C1, R, Q]).input, Q);
  assert.ok(atQc.ok && atQc.against.some(b => equalBytes(b, hashOf(W))) && !atQc.over.some(b => equalBytes(b, hashOf(W))));
});

test('T33 fooled once by a root whose "that was me" names the first, first keys never received: they are still asked for, and the owner\'s 1 checks once they come (rule 10d)', () => {
  const R = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: [{ hash: H0, verb: 2 }] });
  const none = start({ firstKeys: null });
  const atR = compare(none, R);
  assert.ok(atR.ok && atR.against.some(b => equalBytes(b, H0)) && !atR.over.some(b => equalBytes(b, H0)), 'the answer speaks against the first, nothing makes it over');
  const looked = after(none, atR);
  const v = holdView(looked);
  assert.equal(v.missing?.firstKeys, true, 'the first keys are still asked for');
  const back = arrive({ ...looked, firstKeys: FIRST_KEYS }, C1);
  const one = back.input.entries.find(e => equalBytes(e.hash, H1));
  assert.ok(one && one.kind === 'both' && !one.unproven, 'the owner\'s 1 checks once the first keys come');
});

test('T34 a claim beside two ANSWERED changes on one state is kept by 10c, so the next look still holds (claims sort first, not by settled)', () => {
  const on0 = (n: number) => { const d = change({ number: 1, before: H0, beforeKit: K0, next: kit(n) }); return { d, h: hex(hashOf(d)) }; };
  const all = [90, 100, 110, 120, 130, 140].map(on0).sort((a, b) => (a.h < b.h ? -1 : 1));
  const W = change({ kind: 2, number: 2, before: ZERO, next: K2 });
  const run = (answered: typeof all, claim: (typeof all)[0]) => {
    const C = change({ number: 3, before: hashOf(W), beforeKit: K2, next: K3, answers: answered.map(a => ({ hash: hexToBytes(a.h), verb: 2 as const })) });
    const at = after(start(), compare(start(), W));
    const base = fold([C, ...answered.map(a => a.d)], at);
    assert.equal(base.view.wait, false, 'answered: no wait');
    const r = arrive(base.input, claim.d);
    return { on: r.view, again: holdView(r.input) };
  };
  const low = run([all[4], all[5]], all[0]), high = run([all[0], all[1]], all[5]);
  assert.equal(low.again.wait, true, 'control: the claim with the lowest hash holds');
  assert.equal(high.on.wait, true, 'on arrival');
  assert.equal(high.again.wait, true, 'the next look still holds');
});

test('T27 the mark never depends on the order: arrivals don\'t write it, so both orders of a "not me" off the path agree', () => {
  const T1n = change({ number: 2, before: H1, beforeKit: K1, next: THIEF, answers: [{ hash: H2, verb: 1 }] });
  const a = fold([C1, T1n, C2]), b = fold([C1, C2, T1n]);
  assert.equal(a.view.mark, b.view.mark);
  assert.equal(a.input.mark, false);
  assert.equal(b.input.mark, false);
});

test('T28 a BOTH waiting on the compared state checks with its keys in the same call: if it passes, that number is over', () => {
  const waiting = arrive(start(), C2).input; // 2 waits: 1's keys aren't held
  assert.deepEqual(compare(waiting, C1), { ok: false, result: 'over', sentence: OVER_SENTENCE });
});

test('T29 refusals say what happened: a spoiled copy -> copy (and the good one is then taken); an unreadable record -> record', () => {
  const at = fold([C1]).input;
  assert.deepEqual(compare(at, spoil(C2)), { ok: false, result: 'copy', sentence: COPY_SENTENCE });
  assert.ok(compare(at, C2).ok, 'a fresh scan of the good number passes');
  const broken = { ...start(), first: new Uint8Array(12) };
  const r = compare(broken, C1);
  assert.ok(!r.ok && r.result === 'record');
});

test('T35 a spoiled copy of a state that is over, built on a state still held with keys, asks for nothing (fooled once, then a newer root on top)', () => {
  const held = fold([C1]).input;
  const looked = arrive(after(held, compare(held, X)), C1).input; // fooled once: X kept unproven, 2 missing
  const Y = change({ number: 4, before: hashOf(X), beforeKit: THIEF, next: OTHER });
  const withY = arrive(looked, Y).input;
  const r = compare(withY, Y);
  assert.ok(r.ok, `Y can be compared (got ${r.ok ? 'ok' : r.result})`);
  const afterY = after(withY, r);
  assert.ok(afterY.over.some(b => equalBytes(b, hashOf(X))), 'X is over after Y');
  const at2 = arrive(afterY, C2).input;
  assert.ok(at2.entries.some(e => equalBytes(e.hash, H2) && e.keys), '2 is held with keys');
  const sx = Uint8Array.from(X); sx[sx.length - 1] ^= 1;
  const v = arrive(at2, sx).view;
  assert.equal(v.missing, null, 'a spoiled copy of an over state asks for nothing');
  assert.ok(v.forget.some(b => equalBytes(b, sx)), 'and it is forgotten');
});
