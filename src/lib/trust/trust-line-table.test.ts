// src/lib/trust/trust-line-table.test.ts
// Trust-line slot table codec: round trip, uniform positions and permutations, filler from the source, unbiased
// index sampling, strict refusals, and no shared memory with inputs or outputs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { TRUST_LINE_SLOT_BYTES } from './trust-line-slot';
import {
  TrustLineTableError,
  decodeSlotTable,
  encodeSlotTable,
  uniformIndex,
  type RandomSource,
} from './trust-line-table';

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    assert.ok(e instanceof TrustLineTableError, `expected TrustLineTableError, got ${String(e)}`);
    return e.code;
  }
  assert.fail('expected a throw');
}

/** A deterministic source: SHA-256 of (seed, counter), as many bytes as asked. */
function seeded(seed: number): RandomSource {
  let ctr = 0;
  return (n: number) => {
    const out = new Uint8Array(n);
    for (let at = 0; at < n; at += 32) {
      const block = sha256(new Uint8Array([seed & 255, (seed >> 8) & 255, ctr & 255, (ctr >> 8) & 255, (ctr >> 16) & 255]));
      ctr++;
      out.set(block.subarray(0, Math.min(32, n - at)), at);
    }
    return out;
  };
}

/** A source that replays the given bytes, then fails the test if asked for more. */
function scripted(bytes: number[]): RandomSource & { used: () => number } {
  let at = 0;
  const f = ((n: number) => {
    assert.ok(at + n <= bytes.length, 'the source was asked for more bytes than scripted');
    const out = new Uint8Array(bytes.slice(at, at + n));
    at += n;
    return out;
  }) as RandomSource & { used: () => number };
  f.used = () => at;
  return f;
}

const L = TRUST_LINE_SLOT_BYTES;
const slot = (b: number) => new Uint8Array(L).fill(b);

test('round trip: every real slot comes back exactly once, in a table of capacity x 24 bytes', () => {
  const real = [slot(1), slot(2), slot(3)];
  const table = encodeSlotTable(real, 10);
  assert.equal(table.length, 10 * L);
  const back = decodeSlotTable(table, 10).map(bytesToHex);
  assert.equal(back.length, 10);
  for (const r of real) assert.equal(back.filter((h) => h === bytesToHex(r)).length, 1);
  assert.equal(L, 24); // B1: the slot size is trust-line-slot.ts's (t8||c16 / z16||k8)
});

test('no real slots: the whole table is distinct, non-zero filler; a full table is exactly the real slots', () => {
  const back = decodeSlotTable(encodeSlotTable([], 150), 150).map(bytesToHex);
  assert.equal(new Set(back).size, 150);
  assert.ok(!back.includes('00'.repeat(L)));
  const full = Array.from({ length: 4 }, (_, i) => slot(10 + i));
  assert.deepEqual(decodeSlotTable(encodeSlotTable(full, 4), 4).map(bytesToHex).sort(), full.map(bytesToHex).sort());
});

test('positions are uniform: one real slot lands in each of 5 positions about equally (5,000 encodes)', () => {
  const counts = [0, 0, 0, 0, 0];
  const r = bytesToHex(slot(7));
  const src = seeded(42); // deterministic, so the bound can't flake
  for (let i = 0; i < 5000; i++) {
    const pos = decodeSlotTable(encodeSlotTable([slot(7)], 5, src), 5).findIndex((s) => bytesToHex(s) === r);
    counts[pos]!++;
  }
  // Expected 1,000 each, sd about 28: a 150 margin is over 5 sd, and every biased shuffle tried misses it widely.
  for (const c of counts) assert.ok(c > 850 && c < 1150, `position counts ${counts.join(',')}`);
});

test('permutations are uniform: all 6 orders of a full 3-slot table appear about equally (27,000 encodes)', () => {
  const real = [slot(1), slot(2), slot(3)];
  const counts = new Map<string, number>();
  const src = seeded(43);
  for (let i = 0; i < 27_000; i++) {
    const order = decodeSlotTable(encodeSlotTable(real, 3, src), 3).map((s) => s[0]).join('');
    counts.set(order, (counts.get(order) ?? 0) + 1);
  }
  assert.equal(counts.size, 6, [...counts.keys()].join(' '));
  // Expected 4,500 each, sd about 61. A naive swap-with-any-position shuffle gives exactly 4,000 or 5,000 here.
  for (const [order, c] of counts) assert.ok(c > 4300 && c < 4700, `${order}: ${c}`);
});

test('filler and positions come from the source: the same seed repeats, another seed differs; the default is fresh', () => {
  const real = [slot(1), slot(2)];
  assert.deepEqual(encodeSlotTable(real, 8, seeded(1)), encodeSlotTable(real, 8, seeded(1)));
  assert.notDeepEqual(encodeSlotTable(real, 8, seeded(1)), encodeSlotTable(real, 8, seeded(2)));
  assert.notDeepEqual(encodeSlotTable(real, 8), encodeSlotTable(real, 8));
  // Filler is exactly the bytes the source gave: a source of all 0xee makes every non-real slot 0xee.
  const ee = (n: number) => new Uint8Array(n).fill(0xee);
  const back = decodeSlotTable(encodeSlotTable([slot(1)], 3, ee), 3).map(bytesToHex);
  assert.equal(back.filter((h) => h === 'ee'.repeat(L)).length, 2);
});

test('uniformIndex rejects the biased tail of a 32-bit draw and redraws', () => {
  // n = 3: limit = floor(2^32 / 3) * 3 = 0xffffffff, so a draw of 0xffffffff is rejected; 7 % 3 = 1.
  const src = scripted([0xff, 0xff, 0xff, 0xff, 0, 0, 0, 7]);
  assert.equal(uniformIndex(3, src), 1);
  assert.equal(src.used(), 8);
  // The largest accepted draw for n = 3 is limit - 1 = 0xfffffffe: accepted at once (8 bytes would fail the source).
  const top = scripted([0xff, 0xff, 0xff, 0xfe]);
  assert.equal(uniformIndex(3, top), 0xfffffffe % 3);
  assert.equal(top.used(), 4);
  // Big-endian: the first byte is the most significant.
  assert.equal(uniformIndex(1000, scripted([0, 0, 0x03, 0xe9])), 1);
  assert.equal(uniformIndex(1000, scripted([0x01, 0, 0, 0])), 0x01000000 % 1000);
});

test('strict input: bad capacity, slot, duplicate, over capacity, table length or random source is refused', () => {
  for (const c of [0, -1, 1.5, Number.NaN, 65_536, '3' as unknown as number]) {
    assert.equal(code(() => encodeSlotTable([], c)), 'bad-capacity', String(c));
    assert.equal(code(() => decodeSlotTable(new Uint8Array(L), c)), 'bad-capacity', String(c));
  }
  assert.doesNotThrow(() => decodeSlotTable(new Uint8Array(L), 1));
  assert.equal(decodeSlotTable(new Uint8Array(65_535 * L), 65_535).length, 65_535);
  const wrongLength = [new Uint8Array(L - 1), new Uint8Array(L + 1), new Uint8Array(32), new Uint8Array(0)];
  const badSlots = [...wrongLength, 'x' as unknown as Uint8Array];
  for (const bad of badSlots) {
    assert.equal(code(() => encodeSlotTable([slot(1), bad], 4)), 'bad-slot');
  }
  assert.equal(code(() => encodeSlotTable('x' as unknown as Uint8Array[], 4)), 'bad-slot');
  assert.equal(code(() => encodeSlotTable([slot(1), slot(2), slot(1)], 4)), 'duplicate-slot');
  assert.equal(code(() => encodeSlotTable([slot(1), slot(2), slot(3)], 2)), 'over-capacity');
  assert.doesNotThrow(() => encodeSlotTable([slot(1), slot(2)], 2));
  for (const len of [0, L - 1, L + 1, 4 * L - 1, 4 * L + 1, 5 * L, 4 * 32]) {
    assert.equal(code(() => decodeSlotTable(new Uint8Array(len), 4)), 'bad-table', String(len));
  }
  assert.equal(code(() => decodeSlotTable('x' as unknown as Uint8Array, 4)), 'bad-table');
  const short = (n: number) => new Uint8Array(Math.max(0, n - 1));
  assert.equal(code(() => encodeSlotTable([], 4, short)), 'bad-random');
  assert.equal(code(() => uniformIndex(3, short)), 'bad-random');
  const long = (n: number) => new Uint8Array(n + 1);
  assert.equal(code(() => encodeSlotTable([], 4, long)), 'bad-random');
});

test('no shared memory: changing an input slot, the source\'s buffer, a decoded slot or the table changes nothing else', () => {
  const real = [slot(1), slot(2)];
  const keep = (b: Uint8Array) => bytesToHex(b);
  const table = encodeSlotTable(real, 4);
  const before = keep(table);
  real[0]!.fill(9);
  assert.equal(keep(table), before);
  const decoded = decodeSlotTable(table, 4);
  decoded[0]!.fill(0);
  assert.equal(keep(table), before);
  table.fill(0);
  assert.notEqual(keep(decoded[1]!), '00'.repeat(L));
  // A source that hands back the same buffer every time: the table must hold copies.
  const shared = new Uint8Array(64);
  let k = 0;
  const reuse = (n: number) => {
    shared.fill(++k & 255);
    return shared.subarray(0, n);
  };
  const t2 = decodeSlotTable(encodeSlotTable([], 3, reuse), 3).map(keep);
  assert.equal(new Set(t2).size, 3, 'each filler slot kept its own bytes');
});
