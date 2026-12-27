// Edges of the hold view that the first test files did not reach: bytes that are no document, a Verify across a gap, and many changes on an old state.
// Each fault has a control beside it, so a red says which rule broke.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { holdView, compare } from './identity-hold';
import { hex, kit, K0, K1, K2, K3, THIEF, OTHER, H0, H1, ZERO, change, hashOf, C1, C2, T1, fold, arrive, record } from './identity-hold-test-kit';

// The owner's line with a "not me" in its first change, about a return by words that somebody else made.
const WT = change({ kind: 2, number: 1, before: ZERO, next: THIEF });
const N1 = change({ number: 1, before: H0, beforeKit: K0, next: K1, answers: [{ hash: hashOf(WT), verb: 1 }] });
const HN1 = hashOf(N1);
const N2 = change({ number: 2, before: HN1, beforeKit: K1, next: K2 });
const HN2 = hashOf(N2);
const N3 = change({ number: 3, before: HN2, beforeKit: K2, next: K3 });
const HN3 = hashOf(N3);
const K4 = kit(90);
const N4 = change({ number: 4, before: HN3, beforeKit: K3, next: K4 });

/** 71 bytes shaped like a change with both signatures, carrying no signature at all, that name `hash` as the state before them. */
function junkNaming(hash: Uint8Array) {
  const b = new Uint8Array(71);
  b[0] = 1; b[1] = 1; b.set(hash, 38);
  return b;
}

test('bytes that are no document and name a state NOT held ask for nothing (control)', () => {
  const at1 = fold([C1]).input;
  assert.equal(arrive(at1, junkNaming(new Uint8Array(32).fill(7))).view.missing, null);
});

test('bytes that are no document and name a HELD state are forgotten and ask for nothing', () => {
  const at1 = fold([C1]).input;
  assert.equal(holdView(at1).missing, null, 'quiet before');
  const junk = junkNaming(H1);
  const r = arrive(at1, junk);
  assert.equal(r.view.missing, null, 'anybody could make this phone ask again with 71 bytes');
  assert.ok(r.view.forget.includes(junk), 'and the bytes are not kept');
});

test('the mark stands while the line is whole (control)', () => {
  const held = fold([WT, N1, N2]);
  assert.equal(held.view.mark, true);
  assert.equal(held.view.wait, false);
});

test('a Verify across a gap does not carry the old line\'s mark; the mark counts again when the gap fills', () => {
  const held = fold([WT, N1, N2]);
  const v = compare(held.input, N4); // 3 never came
  assert.ok(v.ok);
  assert.equal(v.mark, false, 'nothing checked ties the old line to the number he compared');
  const gap = arrive(record(held.input, v), change({ kind: 2, number: 9, before: ZERO, next: OTHER }));
  assert.equal(gap.view.why, 'claim', 'the cautious side while the gap is open');
  const filled = arrive(gap.input, N3);
  assert.equal(filled.view.mark, true, 'the line now lies behind the root on checked steps');
  assert.equal(filled.view.why, null);
});

test('a gap root, then the gap fills: the mark counts from behind the root (control)', () => {
  const held = fold([WT, N1]);
  const v = compare(held.input, N3); // 2 missing: the root is not proven yet
  assert.ok(v.ok);
  const filled = arrive(record(held.input, v), N2);
  assert.equal(hex(filled.view.present), hex(HN3));
  assert.equal(filled.view.mark, true);
  assert.equal(filled.view.wait, false);
});

test('two other changes on a state behind the root do not count out the real one, and the mark stays', () => {
  const held = fold([WT, N1]);
  const v = compare(held.input, N3);
  assert.ok(v.ok);
  let at = arrive(record(held.input, v), N2);
  const TA = change({ number: 1, before: H0, beforeKit: K0, next: THIEF });
  const TB = change({ number: 1, before: H0, beforeKit: K0, next: OTHER });
  at = arrive(at.input, TA);
  at = arrive(at.input, TB);
  assert.ok(at.view.entries.some(e => hex(e.hash) === hex(HN1)), 'the real change was counted out');
  assert.equal(at.view.counted, 1, 'the line holds one place on that state, one other is kept, the third is counted');
  const look = holdView(at.input);
  assert.equal(look.mark, true, 'the mark is gone at the next look');
  assert.equal(look.wait, false);
});

test('two other changes arrive WHILE the gap is open, then it fills: the same end as when it fills first', () => {
  const held = fold([WT, N1]);
  const v = compare(held.input, N3); // 2 missing: the root is not proven yet
  assert.ok(v.ok);
  const TA = change({ number: 1, before: H0, beforeKit: K0, next: THIEF });
  const TB = change({ number: 1, before: H0, beforeKit: K0, next: OTHER });
  let at = arrive(record(held.input, v), TA);
  at = arrive(at.input, TB);
  assert.ok(at.view.entries.some(e => hex(e.hash) === hex(HN1)), 'the real change was counted out in the open gap');
  at = arrive(at.input, N2);
  assert.equal(at.view.mark, true, 'the order of arrival changed the end');
  assert.equal(at.view.why, null);
});

/** Bytes shaped like a change, with no signature, naming a state nobody holds. */
function junkOf(i: number) {
  const b = new Uint8Array(5000);
  b[0] = 1; b[1] = 1; b.set(new Uint8Array(32).fill(i), 38);
  return b;
}

test('bytes that are no document do not pile up without a dispute (control)', () => {
  let at = fold([C1]);
  const n = at.input.unchecked.length;
  for (let i = 1; i <= 50; i++) at = arrive(at.input, junkOf(i));
  assert.equal(at.input.unchecked.length, n);
});

test('bytes that are no document do not pile up in a dispute either', () => {
  let at = fold([C1, C2, T1]);
  assert.equal(at.view.why, 'dispute');
  const n = at.input.unchecked.length;
  for (let i = 1; i <= 50; i++) at = arrive(at.input, junkOf(i));
  assert.equal(at.input.unchecked.length, n, 'a dispute kept every one of them');
  assert.equal(at.view.why, 'dispute', 'and the dispute stands');
});
