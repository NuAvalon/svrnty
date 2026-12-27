// The arrival-order tests (T1, T1b): every order of a set of documents, folded, must end in one state.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { equalBytes } from '@noble/curves/utils.js';
import { hex, H0, C1, H1, C2, H2, C3, H3, F1, T1, arrive, fold, pick, orders, end } from './identity-hold-test-kit';

test('T1b 1 on 0, 2 on 1, a FORGED BOTH on 1: every order, as a fold, ends at 2 with the forgery dropped', () => {
  const ends = new Set<string>();
  for (const o of orders([C1, C2, F1])) {
    const { input, view } = fold(o);
    assert.equal(view.current && hex(view.current.hash), hex(H2), 'the current keys are 2\'s');
    assert.equal(view.wait, false);
    assert.equal(hex(input.present), hex(H2));
    assert.ok(!input.unchecked.some(b => equalBytes(b, F1)), 'the forgery is not kept');
    assert.deepEqual(new Set(input.entries.map(e => hex(e.hash))), new Set([hex(H0), hex(H1), hex(H2)]));
    ends.add(JSON.stringify(end(view)));
  }
  assert.equal(ends.size, 1, 'one end state for all six orders');
});

test('T1b 1 on 0, 2 on 1, a thief\'s real BOTH on 1: every order, as a fold, ends in the same dispute at 1', () => {
  const ends = new Set<string>();
  for (const o of orders([C1, C2, T1])) {
    const { view } = fold(o);
    assert.equal(view.current, null, 'a dispute has no current keys');
    assert.equal(view.why, 'dispute');
    assert.equal(view.stoppedAt && hex(view.stoppedAt), hex(H1));
    ends.add(JSON.stringify(end(view)));
  }
  assert.equal(ends.size, 1, 'one end state for all six orders');
});

test('T1b a late BOTH on a state between the root and the present is checked with that state\'s kept keys', () => {
  // 1 and 2 arrive and are folded (signatures gone); the thief's BOTH on 1 comes last and must still be checked.
  const { view } = fold([C1, C2, T1]);
  assert.equal(view.why, 'dispute', 'checked against 1\'s kept keys, so it counts');
  const forged = fold([C1, C2, F1]).view;
  assert.ok(forged.forget.some(b => equalBytes(b, F1)), 'and a forgery on 1 is refused by the same keys');
});

test('T1 five documents in 40 fixed orders of the 120 (and a dispute in all 24 orders of four), as a fold: one end state each', () => {
  const spoiled3 = Uint8Array.from(C3);
  spoiled3[spoiled3.length - 1] ^= 1;
  for (const [docs, want] of [
    [[C1, C2, C3, F1, spoiled3], { current: hex(H3()), wait: false, why: null }],
    [[C1, C2, T1, F1], { current: null, wait: true, why: 'dispute' }], // four documents: 24 orders keep the run short
  ] as const) {
    const ends = new Set<string>();
    for (const o of pick(orders([...docs]), 40)) {
      let r = fold(o);
      // N2 keeps one unchecked copy per state: when it is refused the phone asks, and the owner's phone sends its chain
      if (r.view.missing) for (const d of [C1, C2, C3]) r = arrive(r.input, d);
      const v = r.view;
      assert.deepEqual({ current: v.current ? hex(v.current.hash) : null, wait: v.wait, why: v.why }, want);
      ends.add(JSON.stringify(end(v)));
    }
    assert.equal(ends.size, 1);
  }
});
