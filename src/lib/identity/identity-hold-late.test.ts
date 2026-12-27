import { test } from 'node:test';
import assert from 'node:assert/strict';
import { equalBytes } from '@noble/curves/utils.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { encodeFirst, encodeChange, readFirst, readChange, type Answer } from './identity-chain';
import { holdView, compare, type HoldInput, type HoldView } from './identity-hold';

// Real documents, real signatures: each key set is made once and cached (signing is the cost).
type Kit = { keys: Uint8Array; secret: { sign: Uint8Array; sig: Uint8Array } };
const join = (...parts: Uint8Array[]) => Buffer.concat(parts);
const hex = (b: Uint8Array) => bytesToHex(b);
const kits = new Map<number, Kit>();
function kit(n: number): Kit {
  const had = kits.get(n);
  if (had) return had;
  const sign = ed25519.keygen(Buffer.alloc(32, n));
  const enc = x25519.keygen(Buffer.alloc(32, n + 1));
  const kem = ml_kem1024.keygen(Buffer.alloc(64, n + 2));
  const sig = ml_dsa87.keygen(Buffer.alloc(32, n + 3));
  const made = { keys: join(sign.publicKey, enc.publicKey, kem.publicKey, sig.publicKey), secret: { sign: sign.secretKey, sig: sig.secretKey } };
  kits.set(n, made);
  return made;
}
function value<T>(result: { ok: true; value: T } | { ok: false; reason: string }) {
  assert.ok(result.ok, result.ok ? '' : result.reason);
  return result.value;
}

const AUTH = kit(200);
const authorityPubs = join(AUTH.keys.subarray(0, 32), AUTH.keys.subarray(1632));
const ROOT = kit(10), K0 = kit(20);
const made = value(encodeFirst({ rootKeys: ROOT.keys, rootSecret: ROOT.secret, everydayKeys: K0.keys, everydaySecret: K0.secret, authorityPubs }));
const FIRST = made.first, FIRST_KEYS = made.firstKeys;
const first = value(readFirst(FIRST));
const H0 = first.stateHash;

function change(o: { kind?: 1 | 2; number: number; before: Uint8Array; beforeKit?: Kit; next: Kit; signer?: Kit; answers?: Answer[] }) {
  const kind = o.kind ?? 1;
  const cosigner = o.signer ?? o.beforeKit;
  return value(encodeChange({
    first, kind, number: o.number, before: o.before, newKeys: o.next.keys, authorityPubs, handover: first.authorityHash,
    answers: o.answers ?? [], beforeKeys: kind === 1 ? cosigner!.keys : null,
    authoritySecret: AUTH.secret, newSecret: o.next.secret, beforeSecret: kind === 1 ? cosigner!.secret : undefined,
  }));
}
const hashOf = (bytes: Uint8Array) => value(readChange(bytes, { first, beforeKeys: null })).stateHash;

// The owner's real chain: 0 (first) -> 1 -> 2 -> 3, each a BOTH co-signed by the keys before it.
const K1 = kit(30), K2 = kit(40), K3 = kit(50), THIEF = kit(60), OTHER = kit(70), WRONG = kit(80);
const C1 = change({ number: 1, before: H0, beforeKit: K0, next: K1 });
const H1 = hashOf(C1);
const C2 = change({ number: 2, before: H1, beforeKit: K1, next: K2 });
const H2 = hashOf(C2);
const C3 = change({ number: 3, before: H2, beforeKit: K2, next: K3 });
// A BOTH on 1 whose second signature is not 1's keys: forged (N1).
// A real BOTH on 1 by whoever holds 1's keys (the thief has the phone): two real children = dispute.
const T1 = change({ number: 2, before: H1, beforeKit: K1, next: THIEF });

function start(more: Partial<HoldInput> = {}): HoldInput {
  return { first: FIRST, firstKeys: FIRST_KEYS, present: H0, entries: [], unchecked: [], root: H0, settled: [], over: [], mark: false, against: [], ...more };
}
// The store's fold between arrivals: signatures are gone, only what the view kept is written back.
function arrive(input: HoldInput, doc: Uint8Array): { input: HoldInput; view: HoldView } {
  const next = { ...input, unchecked: [...input.unchecked, doc] };
  const view = holdView(next);
  const kept = view.unchecked.filter(b => !view.forget.some(f => equalBytes(f, b)));
  // The mark is stored only at a Verify (rule 4): an arrival never writes it.
  return { input: { ...next, present: view.present, entries: view.entries, unchecked: kept }, view };
}
function fold(docs: Uint8Array[], from = start()) {
  let input = from, view = holdView(from);
  for (const d of docs) ({ input, view } = arrive(input, d));
  return { input, view };
}

const has = (list: readonly Uint8Array[], d: Uint8Array) => list.some(b => equalBytes(b, d));
/** The store after a Verify of doc. */
function verified(input: HoldInput, doc: Uint8Array): HoldInput {
  const v = compare(input, doc);
  assert.ok(v.ok);
  return { ...input, root: v.root, present: v.present, settled: v.settled, over: v.over, against: v.against, entries: v.entries, unchecked: v.unchecked, mark: v.mark };
}
const say = (name: string, r: { input: HoldInput; view: HoldView }, d: Uint8Array) =>
  console.log('PROBE', name, '| wait', r.view.wait, r.view.why, '| asks', !!r.view.missing, '| copy kept', has(r.input.unchecked, d), '| current', r.view.current && r.view.current.number);

test('L0 control: a late copy of 1 BEFORE any Verify changes nothing (rule 6)', () => {
  const r = arrive(fold([C1, C2]).input, C1); say('L0', r, C1);
  assert.ok(!r.view.missing && !r.view.wait && !has(r.input.unchecked, C1));
});
test('L1 a late copy of 1 AFTER the Verify of 2 (1 is over) changes nothing (rule 6)', () => {
  const at = verified(fold([C1, C2]).input, C2); assert.equal(holdView(at).missing, null, 'quiet before');
  const r = arrive(at, C1); say('L1', r, C1);
  assert.ok(!r.view.wait, 'no hold'); assert.ok(!has(r.input.unchecked, C1), 'not kept'); assert.equal(r.view.missing, null, 'asks for nothing');
});
test('L2 the same after the Verify of 3: late copies of 1 and of 2', () => {
  let r = arrive(verified(fold([C1, C2, C3]).input, C3), C1); say('L2a', r, C1); r = arrive(r.input, C2); say('L2b', r, C2);
  assert.ok(!r.view.wait && !r.view.missing && r.input.unchecked.length === 0);
});
test('L3 a change on a state behind the root, settled by one more comparison: nothing is asked for any more (it can never be checked, rule 10f)', () => {
  const r = arrive(verified(fold([C1, C2]).input, C2), T1); say('L3 arrives', r, T1); assert.equal(r.view.why, 'claim');
  const again = verified(r.input, C2); const v = holdView(again); say('L3 settled', { input: again, view: v }, T1);
  assert.equal(v.wait, false); assert.equal(v.missing, null, 'no ask for ever');
});
test('L4 control: root 1, 3 held without 2: it does ask, and 2 brings him to 3', () => {
  const at = verified(fold([C1]).input, C1); let r = arrive(at, C3); say('L4', r, C3); assert.ok(r.view.missing);
  r = arrive(r.input, C2); say('L4 then 2', r, C3); assert.equal(r.view.current?.number, 3); assert.ok(!r.view.missing && !r.view.wait);
});
test('L5 a root compared unproven (2, without 1), then 1 comes: proven, quiet; a late copy of 1 after that too', () => {
  const at = verified(start(), C2); assert.ok(holdView(at).missing, 'asks for 1');
  let r = arrive(at, C1); say('L5', r, C1); assert.ok(!r.view.wait && !r.view.missing && r.view.current?.number === 2);
  r = arrive(r.input, C1); say('L5 late', r, C1); assert.ok(!r.view.wait && !r.view.missing && r.input.unchecked.length === 0);
});

test('L6 fooled once by a number that says "that was me" to the owner\'s 1 and 2; 2 comes, the first number is compared again, then 1 comes: he still gets to 2', () => {
  const X = change({ number: 9, before: H2, signer: WRONG, next: OTHER, answers: [{ hash: H1, verb: 2 }, { hash: H2, verb: 2 }] as unknown as Answer[] });
  let at = verified(start(), X); 
  let r = arrive(at, C2); at = verified(r.input, FIRST); r = arrive(at, C1); say('L6', r, C2);
  assert.equal(r.view.current?.number, 2, 'the walk reaches 2');
});

test('L7 control: the first keys never came, no Verify: it asks for them; they come and the owner\'s 1 is taken', () => {
  const r = arrive(start({ firstKeys: null }), C1);
  console.log('# PROBE L7 ask', JSON.stringify(r.view.missing && r.view.missing.firstKeys));
  assert.equal(r.view.missing?.firstKeys, true);
  const v = holdView({ ...r.input, firstKeys: FIRST_KEYS });
  assert.equal(v.current?.number, 1);
});
test('L8 fooled once by a root that says "that was me" about the FIRST, first keys never came: still asks for them', () => {
  const X = change({ number: 9, before: H2, signer: WRONG, next: OTHER, answers: [{ hash: H0, verb: 2 }] as unknown as Answer[] });
  const at = verified(start({ firstKeys: null }), X); 
  const v = arrive(at, C1).view;
  console.log('# PROBE L8 ask', JSON.stringify(v.missing && v.missing.firstKeys));
  assert.equal(v.missing?.firstKeys, true);
});
test('L9 the same, then the first keys come: they are taken and the owner\'s 1 is checked with them', () => {
  const X = change({ number: 9, before: H2, signer: WRONG, next: OTHER, answers: [{ hash: H0, verb: 2 }] as unknown as Answer[] });
  let at = verified(start({ firstKeys: null }), X);
  at = arrive(at, C1).input;
  const got = holdView({ ...at, firstKeys: FIRST_KEYS });
  const e0 = got.entries.find(e => e.number === 0 && e.kind === 'first');
  const e1 = got.entries.find(e => hex(e.hash) === hex(H1));
  console.log('# PROBE L9 first keys taken', !!e0?.keys, '| 1 checked', !!e1, '| still unchecked', got.unchecked.length);
  assert.ok(e0?.keys, 'the first keys are taken'); assert.ok(e1, 'the owner\'s 1 is checked with them');
});

const says = (verb: 1 | 2, h: Uint8Array) => [{ hash: h, verb }] as unknown as Answer[];
const why = (i: HoldInput, d: Uint8Array) => { const v = compare(i, d); return v.ok ? 'taken' : v.result; };
test('M1 honest: the owner\'s real 2 is compared before 1 came and says "that was me" to 1; a thief with the old phone shows 1: refused, never taken; no mark', () => {
  const R2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: says(2, H1) });
  let at = verified(start(), R2);
  console.log('PROBE M1 unproven', why(at, C1), 'mark', at.mark);
  assert.notEqual(why(at, C1), 'taken'); assert.equal(at.mark, false);
  at = arrive(at, C1).input;
  console.log('PROBE M1 after 1 came', why(at, C1));
  assert.equal(why(at, C1), 'over', 'now it is proven: the right reason');
  at = verified(at, R2);
  console.log('PROBE M1 after the next Verify over', has(at.over, H1), 'against', has(at.against, H1));
  assert.ok(has(at.over, H1) && !has(at.against, H1), 'one list only, and it is over');
});
test('M2 honest: 2 (compared unproven) says "that was me" to a lost side change S; a thief shows S: refused, before and after another Verify, and S arriving holds nothing', () => {
  const S = change({ number: 2, before: H1, beforeKit: K1, next: THIEF }); const HS = hashOf(S);
  const R2 = change({ number: 2, before: H1, beforeKit: K1, next: K2, answers: says(2, HS) });
  let at = verified(start(), R2); const a = why(at, S);
  let r = arrive(at, S); const w = r.view.wait; at = verified(r.input, R2); const b = why(at, S);
  r = arrive(at, C1); const c = why(r.input, S);
  console.log('PROBE M2', a, b, c, 'hold', w);
  assert.ok(![a, b, c].includes('taken')); assert.equal(w, false);
});
test('M3 thief: a forged root says "that was me" about the owner\'s 2: 2 is refused as answered (with the way out), no mark, and one more key change is taken', () => {
  const X = change({ number: 9, before: H2, signer: WRONG, next: OTHER, answers: says(2, H2) });
  let at = verified(start(), X); assert.equal(at.mark, false);
  at = arrive(arrive(at, C1).input, C2).input;
  console.log('PROBE M3', why(at, C2), 'then 3', why(at, C3));
  assert.equal(why(at, C2), 'answered'); assert.equal(why(at, C3), 'taken');
  const v = holdView(verified(at, C3)); assert.equal(v.current?.number, 3); assert.equal(v.wait, false);
});
test('M4 control: the same with "not me" is answered and DOES set the mark', () => {
  const X = change({ number: 9, before: H2, signer: WRONG, next: OTHER, answers: says(1, H2) });
  const at = verified(start(), X); assert.equal(at.mark, true); assert.equal(why(arrive(at, C1).input, C2), 'answered');
});

// A words-only thief: a return W, and a change C on W's keys, which W's keys co-sign: C is CHECKED.
const thief = (h: Uint8Array[]) => {
  const W = change({ kind: 2, number: 8, before: ZERO0, next: THIEF });
  const C = change({ number: 9, before: hashOf(W), beforeKit: THIEF, next: OTHER, answers: h.map((x) => ({ hash: x, verb: 2 })) as unknown as Answer[] });
  return { W, C };
};
const ZERO0 = new Uint8Array(32);
/** The friend compares W once (fooled once, or the owner's own return); C then follows by itself. */
const onceFooled = (from: HoldInput, w: Uint8Array, c: Uint8Array) => { const r = arrive(verified(arrive(from, w).input, w), c); assert.equal(r.view.current?.number, 9, 'C is checked and current'); return r.input; };
test('N1 words-only thief, friend fooled ONCE by the return W; C on top is checked and says "that was me" about the owner\'s newest 2: refused as answered, before and after another comparison; one more key change is taken', () => {
  const { W, C } = thief([H2]);
  const at = onceFooled(fold([C1, C2]).input, W, C); const a = why(at, C2); const at2 = verified(at, C); const b = why(at2, C2);
  console.log('PROBE N1', a, b, '| 2 in over', has(at2.over, H2), 'mark', at2.mark, '| then 3', why(at, C3), why(at2, C3));
  assert.equal(a, 'answered'); assert.equal(b, 'answered'); assert.equal(why(at2, C3), 'taken');
});
test('N2 F1 with a CHECKED answer: C says "that was me" about the first, first keys never came: still asked for, and taken when they come', () => {
  const { W, C } = thief([H0]);
  const at = verified(onceFooled(start({ firstKeys: null }), W, C), C);
  const m = holdView(at).missing; const got = holdView({ ...at, firstKeys: FIRST_KEYS }).entries.find((e) => e.kind === 'first');
  console.log('PROBE N2 over has the first', has(at.over, H0), 'asks', m && m.firstKeys, 'taken', !!got?.keys);
  assert.equal(m?.firstKeys, true); assert.ok(got?.keys);
});
test('N3 honest: the owner came back by words W and his change C says "that was me" to a lost side change S: S is refused, holds nothing, sets no mark', () => {
  const S = change({ number: 1, before: H0, beforeKit: K0, next: WRONG }); const { W, C } = thief([hashOf(S)]);
  const at = onceFooled(start(), W, C); const at2 = verified(at, C); const r = arrive(at, S); const r2 = arrive(at2, S);
  console.log('PROBE N3', why(at, S), why(at2, S), why(r2.input, S), 'hold', r.view.wait, r2.view.wait);
  for (const x of [at, at2, r.input, r2.input]) assert.notEqual(why(x, S), 'taken');
  assert.equal(r.view.wait, false); assert.equal(r2.view.wait, false); assert.equal(at2.mark, false);
});
