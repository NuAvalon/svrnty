// src/lib/trust/trust-line-matcher.test.ts
// Trust-line matcher: newest wins (W1-W3), the window, the version refusal, presenter < voucher on every check, and
// the break / absence / split / supersede / advance cases, all with real slots from trust-line-slot.ts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  TRUST_LINE_BIND_BYTES,
  TRUST_LINE_PRF_BYTES,
  TRUST_LINE_SLOT_BYTES,
  lineHolds,
  mySlotFor,
  voucherKeyFor,
  type TrustLineRole,
} from './trust-line-slot';
import {
  TRUST_LINE_TABLE_VERSION,
  TrustLineMatcherError,
  acceptTable,
  advanceRoll,
  litLines,
  type HeldTable,
  type MatcherState,
} from './trust-line-matcher';

const bob = '1'.repeat(64);
const dave = '3'.repeat(64);
const sally = '5'.repeat(64);
const carol = '7'.repeat(64);
const alice = '9'.repeat(64); // the viewer
const R = 20061; // the current roll in most tests

/** A stand-in pair secret: both ends of a pair derive the same one, every pair a different one. */
const pairSecret = (a: string, b: string) => sha256(utf8ToBytes(a < b ? a + b : b + a));

/** `sender`'s table for Alice in `roll`: one real slot of `role` per peer it shows, plus random filler to 6 slots. */
function table(sender: string, roll: number, peers: string[], rollSeq = 0, role: TrustLineRole = 'alpha'): HeldTable {
  const slots = peers.map((peer) =>
    mySlotFor({ kBS: pairSecret(sender, peer), myFp: sender, peerFp: peer, viewerFp: alice, roll, role }),
  );
  while (slots.length < 6) slots.push(randomBytes(TRUST_LINE_SLOT_BYTES));
  return { roll, rollSeq, version: TRUST_LINE_TABLE_VERSION, slots };
}

function accept(state: MatcherState, sender: string, t: HeldTable, cur = R): MatcherState {
  const r = acceptTable(state, sender, t, cur);
  assert.equal(r.outcome, 'accepted');
  return r.state;
}

const names: Record<string, string> = { [bob]: 'bob', [dave]: 'dave', [sally]: 'sally', [carol]: 'carol' };
const lit = (s: MatcherState, cur = R) => litLines(s, cur).map((l) => `${names[l.presenter]}-${names[l.voucher]}@${l.roll - R}`);

/** Every slot byte string held anywhere in the state (for the "0 hits" checks). */
const heldHex = (s: MatcherState) => [...s.values()].flatMap((t) => t.slots.map(bytesToHex));

test('honest: both ends show the line in the same roll -> lit once, presenter < voucher; a third sender changes nothing', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R, [sally]));
  s = accept(s, sally, table(sally, R, [bob]));
  s = accept(s, carol, table(carol, R, []));
  assert.deepEqual(lit(s), ['bob-sally@0']);
  // Two lines sharing an end, and one line from the previous roll, all lit.
  s = accept(s, carol, table(carol, R, [bob], 1));
  s = accept(s, bob, table(bob, R, [sally, carol], 1));
  s = accept(s, dave, table(dave, R - 1, [carol]));
  assert.deepEqual(lit(s), ['bob-sally@0', 'bob-carol@0']); // sorted by fingerprint
  s = accept(s, carol, table(carol, R, [bob, dave], 2)); // carol now R, dave R-1: not the same roll
  assert.deepEqual(lit(s), ['bob-sally@0', 'bob-carol@0']); // sorted by fingerprint
});

test('one end alone lights nothing', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R, [sally]));
  s = accept(s, sally, table(sally, R, []));
  assert.deepEqual(lit(s), []);
});

test('roles: a line lights when both ends send the same role (alpha or beta); one alpha and one beta light nothing', () => {
  const both = (rb: TrustLineRole, rs: TrustLineRole) => {
    let s: MatcherState = new Map();
    s = accept(s, bob, table(bob, R, [sally], 0, rb));
    s = accept(s, sally, table(sally, R, [bob], 0, rs));
    return lit(s);
  };
  assert.deepEqual(both('alpha', 'alpha'), ['bob-sally@0']);
  assert.deepEqual(both('beta', 'beta'), ['bob-sally@0']);
  assert.deepEqual(both('alpha', 'beta'), []); // a viewer who Knows both ends and trusts neither
  assert.deepEqual(both('beta', 'alpha'), []);
});

test('relabel: Sally hands her slot for Bob-Sally to Carol (Bob still shows Bob-Sally) -> nothing lights', () => {
  let s: MatcherState = new Map();
  const sallys = table(sally, R, [bob]);
  s = accept(s, bob, table(bob, R, [sally]));
  s = accept(s, sally, table(sally, R, []));
  s = accept(s, carol, { ...table(carol, R, []), slots: [sallys.slots[0]!, ...table(carol, R, []).slots.slice(1)] });
  assert.deepEqual(lit(s), []);
});

test('break: Sally\'s pulled-forward table without Bob darkens the line, whether Bob\'s newest is from r-1 or r', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R - 1, [sally]));
  s = accept(s, sally, table(sally, R - 1, [bob]));
  assert.deepEqual(lit(s), ['bob-sally@-1']);
  const broken = accept(s, sally, table(sally, R, [], 5)); // pulled forward in roll r, Bob dropped
  assert.deepEqual(lit(broken), [], 'Bob still at r-1');
  const bobAtR = accept(broken, bob, table(bob, R, [sally], 0));
  assert.deepEqual(lit(bobAtR), [], 'Bob at r too');
});

test('both absent this roll: both newest tables from r-1 keep the line lit during r', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R - 1, [sally]));
  s = accept(s, sally, table(sally, R - 1, [bob]));
  assert.deepEqual(lit(s, R), ['bob-sally@-1']);
});

test('split with no break: Bob at r, Sally at r-1 -> dark (never a cross-roll match), lit again once Sally sends r', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R, [sally]));
  s = accept(s, sally, table(sally, R - 1, [bob]));
  assert.deepEqual(lit(s), []);
  s = accept(s, sally, table(sally, R, [bob]));
  assert.deepEqual(lit(s), ['bob-sally@0']);
});

test('W2 never across rolls, even when a table carries a slot derived for another roll', () => {
  // Bob's newest table is from roll r but carries his slot derived for r-1; Sally's newest is r-1 with hers for r-1.
  // The two halves match each other, but the tables are from different rolls: dark.
  let s: MatcherState = new Map();
  const bobsOld = table(bob, R - 1, [sally]).slots[0]!;
  s = accept(s, bob, { ...table(bob, R, []), slots: [bobsOld, ...table(bob, R, []).slots.slice(1)] });
  s = accept(s, sally, table(sally, R - 1, [bob]));
  assert.ok(lineHolds(bobsOld, bob, s.get(sally)!.slots[0]!, sally), 'the halves themselves match');
  assert.deepEqual(lit(s), []);
});

test('supersede deletes: after Sally\'s r table is accepted, nothing of her r-1 table is held (0 hits)', () => {
  let s: MatcherState = new Map();
  const old = table(sally, R - 1, [bob]);
  const planted = bytesToHex(old.slots[0]!);
  s = accept(s, sally, old);
  assert.equal(heldHex(s).filter((h) => h === planted).length, 1);
  s = accept(s, sally, table(sally, R, []));
  assert.equal(heldHex(s).filter((h) => h === planted).length, 0);
  assert.equal(heldHex(s).length, 6, 'exactly one table held for Sally');
  // The held table is a copy: changing the caller's array afterwards changes nothing held.
  const t = table(bob, R, [sally]);
  s = accept(s, bob, t);
  const before = heldHex(s).join();
  t.slots[0]!.fill(0);
  assert.equal(heldHex(s).join(), before);
});

test('advance to r+1 with both at r-1 -> dark, and both tables are deleted', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R - 1, [sally]));
  s = accept(s, sally, table(sally, R - 1, [bob]));
  s = accept(s, carol, table(carol, R, []));
  assert.deepEqual(lit(s, R + 1), [], 'out of the window even before advanceRoll runs');
  const adv = advanceRoll(s, R + 1);
  assert.deepEqual(adv.deleted.sort(), [bob, sally].sort());
  assert.deepEqual([...adv.state.keys()], [carol], 'the r table stays (it is current-1 now)');
  assert.deepEqual(lit(adv.state, R + 1), []);
  // At r itself nothing is old enough to delete.
  assert.deepEqual(advanceRoll(s, R).deleted, []);
  assert.equal(advanceRoll(s, R).state.size, 3);
});

test('W1 newest wins: an older or equal (roll, rollSeq) is stale and changes nothing; a higher rollSeq or roll replaces', () => {
  let s: MatcherState = new Map();
  s = accept(s, sally, table(sally, R, [bob], 7));
  for (const [roll, seq] of [[R, 7], [R, 6], [R - 1, 99]] as const) {
    const r = acceptTable(s, sally, table(sally, roll, [], seq), R);
    assert.equal(r.outcome, 'stale', `${roll - R}/${seq}`);
    assert.equal(r.state, s, 'the same state object: nothing changed');
  }
  const higher = acceptTable(s, sally, table(sally, R, [], 8), R);
  assert.equal(higher.outcome, 'accepted');
  assert.equal(higher.state.get(sally)!.rollSeq, 8);
  assert.equal(s.get(sally)!.rollSeq, 7, 'the input state is never changed');
  // A later roll wins even with a lower rollSeq.
  let t: MatcherState = new Map();
  t = accept(t, sally, table(sally, R - 1, [], 500));
  assert.equal(acceptTable(t, sally, table(sally, R, [], 0), R).outcome, 'accepted');
});

test('the window: a table from current-2 or from the future is refused; current and current-1 are accepted', () => {
  const s: MatcherState = new Map();
  assert.equal(acceptTable(s, bob, table(bob, R - 2, []), R).outcome, 'out-of-window');
  assert.equal(acceptTable(s, bob, table(bob, R + 1, []), R).outcome, 'out-of-window');
  assert.equal(acceptTable(s, bob, table(bob, R, []), R).outcome, 'accepted');
  assert.equal(acceptTable(s, bob, table(bob, R - 1, []), R).outcome, 'accepted');
  assert.equal(acceptTable(s, bob, table(bob, 0, []), 0).outcome, 'accepted');
  assert.equal(acceptTable(s, bob, table(bob, 0, []), 1).outcome, 'accepted');
});

test('version: a table of any version but v1 is refused and never matched', () => {
  const s: MatcherState = new Map([[bob, table(bob, R, [sally])]]);
  for (const v of [0, 2, 255, Number.NaN, '1' as unknown as number]) {
    const r = acceptTable(s, sally, { ...table(sally, R, [bob]), version: v }, R);
    assert.equal(r.outcome, 'bad-version', String(v));
    assert.deepEqual(lit(r.state), []);
  }
});

test('every check is made with presenter < voucher; a swapped orientation is never tried', () => {
  let s: MatcherState = new Map();
  s = accept(s, bob, table(bob, R, [sally, carol]));
  s = accept(s, sally, table(sally, R, [bob, carol]));
  s = accept(s, carol, table(carol, R, [bob, sally]));
  const calls: [string, string][] = [];
  const spy: typeof lineHolds = (a, p, b, v) => {
    calls.push([p, v]);
    return lineHolds(a, p, b, v);
  };
  assert.deepEqual(
    litLines(s, R, spy).map((l) => `${names[l.presenter]}-${names[l.voucher]}`),
    ['bob-sally', 'bob-carol', 'sally-carol'], // sorted by fingerprint
  );
  assert.ok(calls.length >= 3);
  for (const [p, v] of calls) assert.ok(p < v, `checked ${names[p]}-${names[v]}`);
  // Adversarial slots that DO hit the lookup in the swapped orientation: Carol (higher fp) sends a, Dave (lower fp)
  // sends b whose first half is a's lookup key under Carol. The P < V rule must skip it before any check.
  const a = randomBytes(TRUST_LINE_SLOT_BYTES);
  const b = new Uint8Array(TRUST_LINE_SLOT_BYTES);
  b.set(voucherKeyFor(a, carol), 0);
  b.set(randomBytes(TRUST_LINE_PRF_BYTES), TRUST_LINE_BIND_BYTES);
  let t: MatcherState = new Map();
  t = accept(t, carol, { ...table(carol, R, []), slots: [a] });
  t = accept(t, dave, { ...table(dave, R, []), slots: [b] });
  const swapped: [string, string][] = [];
  litLines(t, R, (x, p, y, v) => {
    swapped.push([p, v]);
    return lineHolds(x, p, y, v);
  });
  assert.deepEqual(swapped, [], 'no check is made with the higher fingerprint as presenter');
});

test('strict input: bad fingerprint, roll, rollSeq or slots throw; a refusal never throws', () => {
  const s: MatcherState = new Map();
  const code = (fn: () => unknown) => {
    try {
      fn();
    } catch (e) {
      assert.ok(e instanceof TrustLineMatcherError, String(e));
      return e.code;
    }
    return 'no-throw';
  };
  for (const f of ['AA'.repeat(32), '1'.repeat(63), '']) assert.equal(code(() => acceptTable(s, f, table(bob, R, []), R)), 'bad-fingerprint');
  for (const r of [-1, 1.5, 2 ** 32]) {
    assert.equal(code(() => acceptTable(s, bob, { ...table(bob, R, []), roll: r }, R)), 'bad-roll', `roll ${r}`);
    assert.equal(code(() => acceptTable(s, bob, { ...table(bob, R, []), rollSeq: r }, R)), 'bad-roll', `seq ${r}`);
    assert.equal(code(() => acceptTable(s, bob, table(bob, R, []), r)), 'bad-roll', `cur ${r}`);
    assert.equal(code(() => advanceRoll(s, r)), 'bad-roll');
    assert.equal(code(() => litLines(s, r)), 'bad-roll');
  }
  assert.equal(code(() => acceptTable(s, bob, { ...table(bob, R, []), rollSeq: 2 ** 32 - 1 }, R)), 'no-throw');
  const L = TRUST_LINE_SLOT_BYTES;
  // 32 = the slot size before roles (never sent); refused like any other wrong length.
  const bad = [[new Uint8Array(L - 1)], [new Uint8Array(L + 1)], [new Uint8Array(32)], ['x'], 'x'];
  for (const slots of bad as unknown as Uint8Array[][]) {
    assert.equal(code(() => acceptTable(s, bob, { ...table(bob, R, []), slots }, R)), 'bad-table');
  }
});
