import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { KNOW_SLOT_BYTES, knowLookupKey, knowLookupsFor, knowTieHolds, myKnowSlot, knowPresenterLookupKey } from './know-slot';
import { KnowTableError } from './know-table';
import { createKnowTies } from './know-ties';

const fp = (n: number) => n.toString(16).padStart(64, '0');
const viewerFp = fp(0xff);
const K = Uint8Array.from({ length: 32 }, (_, i) => i);
function half(from: number, to: number) {
  return myKnowSlot({ K, myFp: fp(from), peerFp: fp(to), viewerFp });
}

function table(...slots: Uint8Array[]) {
  const bytes = new Uint8Array(randomBytes(240 * KNOW_SLOT_BYTES)); // the other places hold padding
  slots.forEach((s, i) => bytes.set(s, i * KNOW_SLOT_BYTES));
  return bytes;
}

test('only two distinct senders match, in either arrival order, also when a third one copied the binding', () => {
  const p = half(1, 2), v = half(2, 1);
  assert.deepEqual(knowPresenterLookupKey(v, fp(2)), p.slice(16));
  for (const reverse of [false, true]) {
    const index = createKnowTies();
    const [a, b] = reverse ? [2, 1] : [1, 2];
    index.setTable(fp(a), table(half(a, b)));
    assert.deepEqual(index.ties(), []);
    index.setTable(fp(a), table(p, v));
    assert.deepEqual(index.ties(), []);
    const slot = half(a, b);
    const decoy = slot.slice();
    decoy[a === 1 ? 0 : 31] ^= 1; // same indexed binding, different part
    index.setTable(fp(3), table(decoy)); // indexed first under the same binding
    index.setTable(fp(a), table(slot));
    assert.deepEqual(index.ties(), []);
    index.setTable(fp(b), table(half(b, a)));
    assert.deepEqual(index.ties(), [[fp(1), fp(2)]]);
    assert.deepEqual(index.tiesOf(fp(a)), [fp(b)]);
  }
});

test('moved halves and two cooperating recipients cannot relabel a tie', () => {
  const p = half(1, 4), v = half(4, 1);
  for (const [lower, higher] of [[1, 3], [2, 4], [2, 3]]) {
    for (const reverse of [false, true]) {
      const index = createKnowTies();
      const senders: [number, Uint8Array][] = [[lower, p], [higher, v]];
      for (const [sender, slot] of reverse ? senders.reverse() : senders) index.setTable(fp(sender), table(slot));
      assert.deepEqual(index.ties(), []);
    }
  }
  // Each accomplice also supplies the real half to the other. Neither can
  // form a new pair with an original sender by copying the missing half.
  const index = createKnowTies();
  index.setTable(fp(1), table(p));
  index.setTable(fp(2), table(p, v));
  index.setTable(fp(3), table(p, v));
  assert.deepEqual(index.ties(), []);
});

function triangle() {
  const index = createKnowTies();
  for (const id of [3, 1, 2]) {
    index.setTable(fp(id), table(...[1, 2, 3].filter(n => n !== id).map(n => half(id, n))));
  }
  assert.equal(index.ties().length, 3);
  return index;
}

test('replacement drops missing halves immediately and preserves other ties', () => {
  const index = triangle();
  const replacement = new Uint8Array(randomBytes(480 * KNOW_SLOT_BYTES));
  replacement.set(half(1, 3));
  index.setTable(fp(1), replacement);
  assert.deepEqual(index.ties(), [[fp(1), fp(3)], [fp(2), fp(3)]]);
  assert.deepEqual(index.tiesOf(fp(2)), [fp(3)]);
  index.setTable(fp(2), table(half(2, 1), half(2, 3)));
  assert.deepEqual(index.tiesOf(fp(1)), [fp(3)]);
});

test('removing a table clears all its ties and both lookup directions', () => {
  const index = triangle();
  index.removeTable(fp(2));
  index.removeTable(fp(2));
  assert.deepEqual(index.tiesOf(fp(2)), []);
  assert.deepEqual(index.ties(), [[fp(1), fp(3)]]);
  for (const i of [1, 3]) index.setTable(fp(i), table(half(i, 2), half(i, 4 - i)));
  assert.deepEqual(index.ties(), [[fp(1), fp(3)]]);
});

test('a table that repeats a binding is refused and changes nothing', () => {
  const index = triangle();
  const before = index.ties();
  const slot = half(1, 2);
  for (const from of [0, 16]) {
    const near = new Uint8Array(randomBytes(KNOW_SLOT_BYTES));
    near.set(slot.subarray(from, from + 16), from); // the same first or last 16 bytes, the rest differs
    assert.throws(() => index.setTable(fp(1), table(slot, near)), (e: unknown) => e instanceof KnowTableError && e.code === 'bad-table');
    assert.deepEqual(index.ties(), before);
  }
});

test('the lookups laid out once per sender equal the plain ones', () => {
  for (const id of [1, 0xabcdef]) {
    const lookups = knowLookupsFor(fp(id));
    for (let i = 0; i < 20; i++) {
      const slot = new Uint8Array(randomBytes(KNOW_SLOT_BYTES));
      const { asPresenter, asVoucher } = lookups(slot);
      assert.deepEqual(new Uint8Array(asPresenter), knowLookupKey(slot, fp(id)));
      assert.deepEqual(new Uint8Array(asVoucher), knowPresenterLookupKey(slot, fp(id)));
    }
  }
});

// Test fixtures only. The reference compares every half and three places of padding
// per person; the table under test has fresh padding in all other places.
function generator(seed: number) {
  return (limit: number) => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return Math.floor(seed / 2 ** 32 * limit);
  };
}

test('fixed random replacements agree with all sender and slot pairs after each change', () => {
  const index = createKnowTies();
  const random = generator(0x6dd328);
  const people = Array.from({ length: 40 }, (_, i) => fp(i + 1));
  const inputs = new Map<string, Uint8Array[]>();
  const set = (i: number) => {
    const places: Uint8Array[] = Array.from({ length: 240 }, () => new Uint8Array(randomBytes(KNOW_SLOT_BYTES)));
    const seen = new Set(places.slice(0, 3));
    for (const j of [(i + 1) % people.length, (i + people.length - 1) % people.length, random(people.length)]) {
      if (j === i || !random(5)) continue;
      const mine = half(i + 1, j + 1);
      if ([...seen].some(s => knowLookupKey(s, fp(i + 1)).join() === knowLookupKey(mine, fp(i + 1)).join())) continue; // one half per pair
      places[3 + random(places.length - 3)] = mine;
      seen.add(mine);
    }
    const bytes = table(...places);
    inputs.set(people[i], [...seen].filter(s => places.includes(s)));
    index.setTable(people[i], bytes);
  };
  people.forEach((_, i) => set(i));
  // Only memoize results for two unchanged arrays. Every new combination
  // runs the plain Cartesian product, including every distinct padding slot.
  const cache = new WeakMap<Uint8Array[], WeakMap<Uint8Array[], boolean>>();
  function match(a: string, b: string) {
    const x = inputs.get(a)!, y = inputs.get(b)!;
    let row = cache.get(x);
    if (!row) cache.set(x, row = new WeakMap());
    if (!row.has(y)) row.set(y, x.some(s => y.some(t => knowTieHolds(s, a, t, b))));
    return row.get(y);
  }
  for (let step = 0; step <= 32; step++) {
    if (step) set(random(people.length));
    const expected: [string, string][] = [];
    for (const a of people) for (const b of people) if (a < b && match(a, b)) expected.push([a, b]);
    assert.ok(expected.length > 0);
    assert.deepEqual(index.ties(), expected);
    for (const a of people) {
      assert.deepEqual(index.tiesOf(a), expected.filter(edge => edge.includes(a)).map(([x, y]) => x === a ? y : x).sort());
    }
  }
});

test('changesOf moves with every table put in or taken out, also when there was none, and for that person only', () => {
  const index = createKnowTies();
  assert.equal(index.changesOf(fp(1)), 0);
  const seen: number[] = [];
  index.removeTable(fp(1)); seen.push(index.changesOf(fp(1)));
  index.setTable(fp(1), table(half(1, 2))); seen.push(index.changesOf(fp(1)));
  index.setTable(fp(1), table(half(1, 2))); seen.push(index.changesOf(fp(1)));
  index.removeTable(fp(1)); seen.push(index.changesOf(fp(1)));
  assert.equal(new Set([0, ...seen]).size, 5, 'a new answer each time');
  assert.equal(index.changesOf(fp(2)), 0);
});
