// src/lib/carrier/body-frame.test.ts
// Gate for the carrier body framing: one framing for every body, padded to its size class.
// Run: npx tsx --test src/lib/carrier/body-frame.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CLASS_BODY_SIZE, frameBody, maxPayload, unframeBody } from './body-frame';

test('FRAME: every body of a class has the class length, whatever the payload length', () => {
  for (const n of [0, 1, 50, maxPayload('update')]) {
    assert.equal(frameBody(new Uint8Array(n).fill(7), 'update').length, CLASS_BODY_SIZE.update);
  }
  assert.equal(frameBody(new Uint8Array(3000), 'bulk').length, CLASS_BODY_SIZE.bulk);
});

test('FRAME: round trip returns exactly the payload', () => {
  for (const n of [0, 1, 150, maxPayload('update')]) {
    const p = new Uint8Array(n).map((_, i) => (i * 31) & 0xff);
    assert.deepEqual(unframeBody(frameBody(p, 'update')), p);
  }
  const big = new Uint8Array(maxPayload('bulk')).fill(9);
  assert.deepEqual(unframeBody(frameBody(big, 'bulk')), big);
});

test('FRAME: a payload over the class limit is refused, never truncated', () => {
  assert.throws(() => frameBody(new Uint8Array(maxPayload('update') + 1), 'update'), /too large for its size class/);
});

test('UNFRAME: refuses a body that is not a class size, an overlong length, or non-zero padding', () => {
  const good = frameBody(new Uint8Array([1, 2, 3]), 'update');
  assert.equal(unframeBody(good.subarray(0, good.length - 1)), null);
  const long = good.slice();
  long[0] = 0xff;
  assert.equal(unframeBody(long), null);
  const justOver = good.slice();
  justOver[0] = (good.length - 1) >> 8;
  justOver[1] = (good.length - 1) & 0xff;
  assert.equal(unframeBody(justOver), null);
  const dirty = good.slice();
  dirty[good.length - 1] = 1;
  assert.equal(unframeBody(dirty), null);
  const dirtyFirstPad = good.slice();
  dirtyFirstPad[2 + 3] = 1;
  assert.equal(unframeBody(dirtyFirstPad), null);
});

test('UNFRAME: the largest payload that fits leaves no padding and still decodes', () => {
  const full = frameBody(new Uint8Array(maxPayload('update')).fill(0xaa), 'update');
  assert.equal(unframeBody(full)?.length, maxPayload('update'));
});
