// Run: npx tsx --test src/lib/trust/know-batch.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { dummyPoint } from './psi-section';
import {
  chunkStream,
  decodeKnowCell,
  encodeKnowCell,
  KNOW_CELL_HEADER_BYTES,
  KNOW_CELL_PAYLOAD_MAX,
  KNOW_MAX_STREAM_CELLS,
  KNOW_POINTS_PER_CELL,
  KNOW_SCHEME_V1,
  KNOW_SCHEME_V2,
  type KnowCell,
} from './know-batch';

const sid = () => crypto.getRandomValues(new Uint8Array(16));
const pts = (n: number) => Array.from({ length: n }, () => dummyPoint());
const cell = (o: Partial<KnowCell> = {}): KnowCell => ({ version: KNOW_SCHEME_V2, stream: 'initiate', sessionId: sid(), index: 0, total: 1, points: pts(3), ...o });

test('B1 a cell fills the bulk class: 255 points per cell, header 28 bytes, a full cell within the payload limit', () => {
  assert.equal(KNOW_CELL_HEADER_BYTES, 28);
  assert.equal(KNOW_POINTS_PER_CELL, 255);
  assert.ok(KNOW_CELL_HEADER_BYTES + KNOW_POINTS_PER_CELL * 32 <= KNOW_CELL_PAYLOAD_MAX);
  assert.ok(KNOW_CELL_HEADER_BYTES + (KNOW_POINTS_PER_CELL + 1) * 32 > KNOW_CELL_PAYLOAD_MAX);
  assert.equal(KNOW_MAX_STREAM_CELLS, 9);
});

test('B2 round trip for every stream, and the version is byte 0 (E2)', () => {
  for (const stream of ['initiate', 'reblinded', 'answer', 'nudge'] as const) {
    const c = cell({ stream, index: 2, total: 5, points: pts(KNOW_POINTS_PER_CELL) });
    const bytes = encodeKnowCell(c);
    assert.equal(bytes[0], KNOW_SCHEME_V2);
    const d = decodeKnowCell(bytes);
    assert.equal(d.kind, 'cell');
    if (d.kind !== 'cell') return;
    assert.equal(d.stream, stream);
    assert.deepEqual(d.sessionId, c.sessionId);
    assert.equal(d.index, 2);
    assert.equal(d.total, 5);
    assert.deepEqual(d.points, c.points);
  }
});

test('B3 decode refuses, never throws: unknown version (the retired version 1 among them), unknown stream, a set flag, index past total, total 0 or too big', () => {
  const good = encodeKnowCell(cell());
  const tweak = (at: number, val: number) => { const b = good.slice(); b[at] = val; return b; };
  assert.deepEqual(decodeKnowCell(tweak(0, 3)), { kind: 'refused', reason: 'version' });
  assert.deepEqual(decodeKnowCell(tweak(0, KNOW_SCHEME_V1)), { kind: 'refused', reason: 'version' }, 'version 1 hashed both roles alike: refused, never read as today\'s');
  assert.deepEqual(decodeKnowCell(tweak(0, 0)), { kind: 'refused', reason: 'version' });
  assert.deepEqual(decodeKnowCell(tweak(1, 0)), { kind: 'refused', reason: 'stream' });
  assert.deepEqual(decodeKnowCell(tweak(1, 5)), { kind: 'refused', reason: 'stream' });
  assert.deepEqual(decodeKnowCell(tweak(KNOW_CELL_HEADER_BYTES - 1, 1)), { kind: 'refused', reason: 'flags' });
  assert.deepEqual(decodeKnowCell(tweak(KNOW_CELL_HEADER_BYTES - 4, 0x80)), { kind: 'refused', reason: 'flags' });
  const idx = 2 + 16;
  const b = good.slice(); b[idx + 1] = 1; // index 1 of total 1
  assert.deepEqual(decodeKnowCell(b), { kind: 'refused', reason: 'index' });
  const z = good.slice(); z[idx + 3] = 0; // total 0
  assert.deepEqual(decodeKnowCell(z), { kind: 'refused', reason: 'index' });
  const big = good.slice(); big[idx + 3] = KNOW_MAX_STREAM_CELLS + 1;
  assert.deepEqual(decodeKnowCell(big), { kind: 'refused', reason: 'index' });
});

test('B4 decode refuses a length that disagrees with the count, a truncated cell, an empty one and an oversized one', () => {
  const good = encodeKnowCell(cell());
  assert.deepEqual(decodeKnowCell(good.subarray(0, good.length - 1)), { kind: 'refused', reason: 'count' });
  assert.deepEqual(decodeKnowCell(new Uint8Array([...good, ...dummyPoint()])), { kind: 'refused', reason: 'count' });
  assert.deepEqual(decodeKnowCell(good.subarray(0, KNOW_CELL_HEADER_BYTES)), { kind: 'refused', reason: 'length' });
  assert.deepEqual(decodeKnowCell(new Uint8Array(KNOW_CELL_PAYLOAD_MAX + 1)), { kind: 'refused', reason: 'length' });
  assert.deepEqual(decodeKnowCell('nope'), { kind: 'refused', reason: 'not-bytes' });
});

test('B5 points: the identity (all zero), the other small-order points and a non-canonical u are refused; so is a duplicate (E15, K7)', () => {
  const good = encodeKnowCell(cell({ points: pts(2) }));
  const at = KNOW_CELL_HEADER_BYTES;
  const zero = good.slice(); zero.fill(0, at, at + 32);
  assert.deepEqual(decodeKnowCell(zero), { kind: 'refused', reason: 'point' });
  const one = good.slice(); one.fill(0, at, at + 32); one[at] = 1;
  assert.deepEqual(decodeKnowCell(one), { kind: 'refused', reason: 'point' });
  const top = good.slice(); top[at + 31] |= 0x80;
  assert.deepEqual(decodeKnowCell(top), { kind: 'refused', reason: 'point' });
  const dup = good.slice(); dup.set(good.subarray(at, at + 32), at + 32);
  assert.deepEqual(decodeKnowCell(dup), { kind: 'refused', reason: 'duplicate' });
  assert.throws(() => encodeKnowCell(cell({ points: [new Uint8Array(32)] })), /refused point/);
  const p = dummyPoint();
  assert.throws(() => encodeKnowCell(cell({ points: [p, p] })), /duplicate/);
});

test('B6 encode throws on bad input: unknown version, a short session id, index/total/count out of range', () => {
  assert.throws(() => encodeKnowCell(cell({ version: 9 })), /unknown scheme/);
  assert.throws(() => encodeKnowCell(cell({ version: KNOW_SCHEME_V1 })), /unknown scheme/, 'the retired version is never sent');
  assert.throws(() => encodeKnowCell(cell({ sessionId: new Uint8Array(15) })), /16 bytes/);
  assert.throws(() => encodeKnowCell(cell({ index: 1, total: 1 })), /index/);
  assert.throws(() => encodeKnowCell(cell({ total: KNOW_MAX_STREAM_CELLS + 1 })), /total/);
  assert.throws(() => encodeKnowCell(cell({ points: [] })), /point count/);
  assert.throws(() => encodeKnowCell(cell({ points: pts(KNOW_POINTS_PER_CELL + 1) })), /point count/);
});

test('B7 chunkStream keeps order, fills cells to 255, and refuses an empty stream or one past the largest bucket', () => {
  const p = pts(600);
  const c = chunkStream(p);
  assert.deepEqual(c.map((x) => x.length), [255, 255, 90]);
  assert.deepEqual(c.flat(), p);
  assert.throws(() => chunkStream([]), /empty/);
  assert.equal(chunkStream(pts(2048)).length, KNOW_MAX_STREAM_CELLS);
  assert.throws(() => chunkStream(pts(KNOW_POINTS_PER_CELL * KNOW_MAX_STREAM_CELLS + 1)), /largest bucket/);
});
