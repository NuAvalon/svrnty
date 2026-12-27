// T2: the record model's own histories as real documents, checked at every arrival and at the final comparison.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { equalBytes } from '@noble/curves/utils.js';
import { type Answer } from './identity-chain';
import { holdView, compare } from './identity-hold';
import { kit, K0, FIRST, H0, ZERO, change, hashOf, WRONG, start, arrive, after } from './identity-hold-test-kit';

// T2: the record model's own histories, as real documents. identity-hold.model.json is made by a seeded script from the logic
// model of the record (its hashes are in the file): per history, the documents, one arrival order, the model's state after each
// arrival and its answer to a final comparison with the owner's newest number. Each model document becomes a real one: BOTH =
// co-signed by the keys of the state it names; FORGED = co-signed by keys that are not; WORDS = words only (zeros when it names
// no state); answers carry both verbs ('not me' = 1, 'that was me' = 2), the thief's too. The fold must match the model at every
// step, and the final comparison must refuse for the model's reason (the record model: an answer never makes over; a BOTH waiting on the compared document is checked with its keys, rule 5).
type ModelDoc = { i: number; kind: 'FIRST' | 'BOTH' | 'WORDS' | 'FORGED'; before: number | null; who: 'O' | 'T'; no: number[]; me: number[] };
type ModelStep = { cur: number | null; stop: number; wait: boolean; dispute: boolean; mark: boolean };
type ModelHistory = { seed: number; thief: string; t2?: boolean; own: number; docs: ModelDoc[]; order: number[]; steps: ModelStep[]; verify: { result: 'ok' | 'over' | 'answered' | 'unreadable'; cur: number | null; wait: boolean } };
const MODEL = JSON.parse(readFileSync(new URL('./identity-hold.model.json', import.meta.url), 'utf8')) as { histories: ModelHistory[] };
const kitOf = (i: number) => (i === 0 ? K0 : kit(84 + 4 * i));

function realDocs(h: ModelHistory) {
  const bytes = new Map<number, Uint8Array>(), hash = new Map<number, Uint8Array>([[0, H0]]);
  for (const d of [...h.docs].sort((a, b) => a.i - b.i)) {
    if (d.kind === 'FIRST') continue;
    const before = d.before !== null && d.before >= 0 ? hash.get(d.before)! : ZERO;
    // The format keeps answers in strictly increasing hash order.
    const answers: Answer[] = [...d.no.map(x => ({ hash: hash.get(x)!, verb: 1 as const })), ...d.me.map(x => ({ hash: hash.get(x)!, verb: 2 as const }))]
      .sort((a, b) => Buffer.compare(a.hash, b.hash));
    const b = d.kind === 'WORDS' ? change({ kind: 2, number: d.i, before, next: kitOf(d.i), answers })
      : d.kind === 'FORGED' ? change({ number: d.i, before, signer: WRONG, next: kitOf(d.i), answers })
      : change({ number: d.i, before, beforeKit: kitOf(d.before!), next: kitOf(d.i), answers });
    bytes.set(d.i, b); hash.set(d.i, hashOf(b));
  }
  return { bytes, hash };
}

test('T2 the record model\'s histories as real documents: the fold matches the model at every arrival, and the final comparison', () => {
  assert.ok(MODEL.histories.filter(x => x.t2).length >= 24, 'the fixture marks the subset');
  const wrong: string[] = [];
  // The subset the generator marks (every refused comparison, then the most 'that was me' answers and disputes): every
  // arrival re-checks every held signature, so all 90 would take too long.
  for (const h of MODEL.histories.filter(x => x.t2)) {
    const { bytes, hash } = realDocs(h);
    const name = (x: Uint8Array | null | undefined) => (x ? [...hash].find(([, v]) => equalBytes(v, x))?.[0] ?? '?' : null);
    let input = start();
    h.order.forEach((i, k) => {
      const view = arrive(input, bytes.get(i)!); input = view.input;
      const m = h.steps[k], v = view.view;
      const got = { cur: name(v.current?.hash), wait: v.wait, dispute: v.why === 'dispute', mark: v.mark, stop: v.why === 'dispute' ? name(v.stoppedAt) : m.stop };
      const want = { cur: m.cur, wait: m.wait, dispute: m.dispute, mark: m.mark, stop: m.stop };
      if (JSON.stringify(got) !== JSON.stringify(want)) wrong.push(`seed ${h.seed}/${h.thief} step ${k} (doc ${i}): got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
    });
    const r = compare(input, bytes.get(h.own) ?? FIRST);
    const want = h.verify.result === 'unreadable' ? 'copy' : h.verify.result;
    const gotR = r.ok ? 'ok' : r.result;
    if (gotR !== want) { wrong.push(`seed ${h.seed}/${h.thief} compare ${gotR} want ${want}`); continue; }
    if (r.ok) {
      const v = holdView(after(input, r));
      if (name(v.current?.hash) !== h.verify.cur || v.wait !== h.verify.wait) wrong.push(`seed ${h.seed}/${h.thief} after compare: got ${name(v.current?.hash)}/${v.wait} want ${h.verify.cur}/${h.verify.wait}`);
    }
  }
  assert.deepEqual(wrong.slice(0, 12), [], `${wrong.length} differences from the model`);
});
