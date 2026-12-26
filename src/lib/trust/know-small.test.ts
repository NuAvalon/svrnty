import assert from 'node:assert/strict';
import test from 'node:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { packKnowLetter } from './know-letter';
import { applySmall, buildSmall, type KnowChange } from './know-small';
import { encodeKnowTable, knowPadding, knowPlaceKey, newKnowViewerState, writeKnowPlace } from './know-tables';

const range = (length: number) => Uint8Array.from({ length }, (_, i) => i);
const edition = range(16);
const padding = { edition, padKey: range(32), viewerFp: 'ab'.repeat(32), place: 5, writes: 2 };
const slot = (byte: number) => new Uint8Array(32).fill(byte);

function original(size = 240): Uint8Array {
  const places = new Uint8Array(size * 32);
  for (let i = 0; i < size; i++) places.set(sha256(Uint8Array.of(i >> 8, i)), i * 32);
  return encodeKnowTable({ edition, places });
}

// Independent wire encoder for reader tests, including deliberately invalid messages.
function wire(changes: readonly KnowChange[], after: Uint8Array): Uint8Array {
  const out = new Uint8Array(49 + 34 * changes.length);
  out.set(edition);
  out[16] = changes.length;
  changes.forEach(([place, value], i) => {
    out.set([place >> 8, place & 255], 17 + 34 * i);
    out.set(value, 19 + 34 * i);
  });
  out.set(sha256(after), out.length - 32);
  return out;
}

test('whole wire digests from scripts/known-answers/know_small_ka.py', () => {
  const digest = (bytes: Uint8Array) => bytesToHex(sha256(bytes));
  const add = buildSmall(original(), [[5, slot(0xaa)]]);
  const hide = buildSmall(add.after, [[5, knowPadding(padding)]]);
  const changes = Array.from({ length: 24 }, (_, i): KnowChange => [1919 - 79 * i, slot(i)]);
  const large = buildSmall(original(1920), changes);
  assert.equal(digest(add.bytes), 'cce37d5e3a461252aa8c6179cadd672c0e1d79741b3c0207cfa2faf90b71d20f');
  assert.equal(digest(hide.bytes), 'aa72b145c1a505435afd940a263dcf9bd838b8c11062c1e6f73963ce907bdaa0');
  assert.equal(digest(large.bytes), '5f039d379987933231c2baecd56d034a45b54b22102adaee93b1cb0b99357fc4');
  const field = range(100);
  assert.equal(digest(packKnowLetter({ kind: 1, field, small: large.bytes })), '65faad1ec25d64122d0d42d0c68a921c2e36043022d6bced4b25997ae1e0d0d0');
  assert.equal(digest(packKnowLetter({ kind: 2, field })), 'd82a5d7ec2f1cdd3f2be36521ee0e6f99799e0b06559cad9584f5aee8cbc9a44');
  assert.equal(digest(packKnowLetter({ kind: 3, field })), '146a9eda3622df2fcdf2a368133acb75b6d0d94189f217430954cede289f4305');
});

test('1 seeded tables round trip at each sender size with one and 24 changes', () => {
  let seed = 424242;
  function draw() {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed >>> 24;
  }
  for (const size of [240, 480, 960, 1920]) {
    const before = encodeKnowTable({ edition, places: Uint8Array.from({ length: size * 32 }, draw) });
    for (const length of [1, 24]) {
      const changes = Array.from({ length }, (_, i): KnowChange => [size - 1 - 9 * i, Uint8Array.from({ length: 32 }, draw)]);
      const expected = before.slice();
      for (const [place, bytes] of changes) expected.set(bytes, 18 + 32 * place);
      const { after, bytes } = buildSmall(before, changes);
      assert.deepEqual(after, expected);
      assert.deepEqual(bytes, wire([...changes].reverse(), expected));
      assert.deepEqual(applySmall(before, bytes), { state: 'applied', table: after });
    }
  }
});

test('2 corrupted hash returns no table', () => {
  const held = original();
  const { bytes } = buildSmall(held, [[5, slot(1)]]);
  bytes[bytes.length - 1] ^= 1;
  assert.deepEqual(applySmall(held, bytes), { state: 'hash-differs' });
});

test('3 other edition', () => {
  const held = original();
  const { bytes } = buildSmall(held, [[5, slot(1)]]);
  bytes[15] ^= 1;
  assert.deepEqual(applySmall(held, bytes), { state: 'other-edition' });
});

test('4 falling, repeated and outside places', () => {
  const held = original();
  for (const second of [2, 3, 240, 65535]) {
    const after = held.slice();
    after.set(slot(1), 18 + 3 * 32);
    if (second < 240) after.set(slot(2), 18 + second * 32);
    const bytes = wire([[3, slot(1)], [second, slot(2)]], after);
    assert.deepEqual(applySmall(held, bytes), { state: 'refused' });
  }
});

test('5 count and exact length, including invalid local lengths', () => {
  const held = original();
  const { bytes } = buildSmall(held, [[5, slot(1)]]);
  for (const count of [0, 25, 255]) {
    const changes = Array.from({ length: count }, (_, i): KnowChange => [i, slot(i)]);
    assert.deepEqual(applySmall(held, wire(changes, held)), { state: 'refused' });
  }
  for (const bad of [new Uint8Array(), bytes.slice(0, -1), Uint8Array.of(...bytes, 0), null, '']) {
    assert.deepEqual(applySmall(held, bad), { state: 'refused' });
  }
  assert.throws(() => applySmall(held.slice(1), bytes));
  const broken = held.slice();
  broken[17] = 239;
  assert.throws(() => applySmall(broken, bytes));
});

test('6 duplicate heads or tails refused even with a fitting hash', () => {
  const held = original();
  for (const offset of [0, 16]) {
    const value = slot(9);
    value.set(held.subarray(18 + offset, 34 + offset), offset);
    const after = held.slice();
    after.set(value, 50);
    assert.deepEqual(applySmall(held, wire([[1, value]], after)), { state: 'refused' });
    assert.throws(() => buildSmall(held, [[1, value]]));
  }
});

test('7 inputs unchanged on success, failure and throws', () => {
  for (const held of [original(), Buffer.from(original())]) {
    const saved = new Uint8Array(held);
    const changes: KnowChange[] = [[9, slot(2)], [3, slot(1)]];
    const snapshot = structuredClone(changes);
    const { bytes, after } = buildSmall(held, changes);
    assert.deepEqual(changes, snapshot);
    assert.deepEqual(new Uint8Array(held), saved);
    const invalid: KnowChange[][] = [[], [...changes, changes[0]], Array.from({ length: 25 }, (_, i): KnowChange => [i, slot(i)])];
    for (const p of [-1, 240, 1.5, NaN]) invalid.push([[p, slot(0)]]);
    for (const length of [31, 33]) invalid.push([[1, new Uint8Array(length)]]);
    for (const list of invalid) {
      const copy = structuredClone(list);
      assert.throws(() => buildSmall(held, list));
      assert.deepEqual(list, copy);
      assert.deepEqual(new Uint8Array(held), saved);
    }
    const badHash = bytes.slice();
    badHash[90] ^= 1;
    const other = bytes.slice();
    other[0] ^= 1;
    const badPlace = bytes.slice();
    badPlace[52] = 3;
    const duplicate = wire([[1, held.subarray(18, 50)]], held);
    for (const input of [bytes, badHash, other, badPlace, duplicate, bytes.slice(1)]) {
      const incoming = Buffer.from(input);
      const result = applySmall(held, incoming);
      assert.deepEqual(new Uint8Array(incoming), input);
      assert.deepEqual(new Uint8Array(held), saved);
      if (input === bytes) assert.deepEqual(result, { state: 'applied', table: after });
    }
  }
});

test('8 chain of 200 with hide and show detects a missed disjoint write', () => {
  const sender = original();
  let held: Uint8Array = sender.slice();
  let missed: Uint8Array | undefined;
  const contact = sender.slice(18 + 5 * 32, 18 + 6 * 32);
  for (let i = 1; i <= 200; i++) {
    const place = i <= 2 ? 5 : i + 5;
    const value = i === 1 ? knowPadding({ ...padding, writes: 1 }) : i === 2 ? contact : slot(i);
    const { bytes, after } = buildSmall(sender, [[place, value]]);
    sender.set(value, 18 + place * 32);
    assert.deepEqual(after, sender);
    if (i === 100) missed = held;
    if (i === 101) {
      assert.ok(missed);
      assert.deepEqual(applySmall(missed, bytes), { state: 'hash-differs' });
    }
    const result = applySmall(held, bytes);
    assert.equal(result.state, 'applied');
    held = result.table;
  }
  assert.deepEqual(held, sender);
});

test('9 padding counts every write, including showing the contact', () => {
  const key = knowPlaceKey('know', 'cd'.repeat(32));
  const state = newKnowViewerState(edition, 240, new Map([[key, 5]]));
  const first = writeKnowPlace({ ...padding, state, slot: null });
  const show = writeKnowPlace({ ...padding, state: first.state, slot: slot(0xaa) });
  const last = writeKnowPlace({ ...padding, state: show.state, slot: null });
  assert.notDeepEqual(first.bytes, last.bytes);
  const args = { ...padding, writes: 3 };
  assert.deepEqual(first.bytes, knowPadding({ ...padding, writes: 1 }));
  assert.deepEqual(last.bytes, knowPadding(args));
  assert.deepEqual(knowPadding(args), knowPadding(args));
  for (const change of [{ viewerFp: 'ac'.repeat(32) }, { edition: new Uint8Array(16) }, { place: 6 }, { writes: 4 }]) {
    assert.notDeepEqual(last.bytes, knowPadding({ ...args, ...change }));
  }
});

test('10 reader takes 3840 places, sender refuses them', () => {
  const held = original(3840);
  const after = held.slice();
  after.set(slot(9), after.length - 32);
  const changes: KnowChange[] = [[3839, slot(9)]];
  assert.deepEqual(applySmall(held, wire(changes, after)), { state: 'applied', table: after });
  assert.throws(() => buildSmall(held, changes));
});
