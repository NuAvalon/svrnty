import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CLASS_BODY_SIZE, frameBody, unframeBody } from './body-frame';
import { BUDGET_WINDOW_MS, HOURLY_BUDGET_BYTES } from './update-carrier';
import { A, B, C, cellsFrom, world } from './update-carrier-test-kit';
import { SEAL_OVERHEAD_BYTES } from './update-seal';

test('letters pad to 1024 bytes through the full payload limit', () => {
  for (const n of [0, 1, 1021, 1022]) {
    const payload = new Uint8Array(n).fill(0xab);
    const body = frameBody(payload, 'letter');
    assert.equal(body.length, 1024);
    assert.deepEqual(unframeBody(body), payload);
  }
});

test('letters refuse a 1023-byte payload at the size check', () => {
  assert.throws(() => frameBody(new Uint8Array(1023), 'letter'), /too large for its size class/);
});

test('unframing accepts exactly the three class lengths at their boundaries', () => {
  for (const n of [192, 1024, 8192]) assert.deepEqual(unframeBody(new Uint8Array(n)), new Uint8Array());
  for (const n of [0, 191, 193, 1023, 1025, 8191, 8193]) assert.equal(unframeBody(new Uint8Array(n)), null);
});

test('letters reject a single dirty byte at either end of the padding', () => {
  const frame = frameBody(Uint8Array.of(7), 'letter');
  for (const i of [3, frame.length - 1]) {
    const dirty = frame.slice();
    dirty[i] = 1;
    assert.equal(unframeBody(dirty), null);
  }
});

test('unframing follows the class table when a size changes', () => {
  const original = CLASS_BODY_SIZE.letter;
  try {
    CLASS_BODY_SIZE.letter = original + 17;
    assert.deepEqual(unframeBody(new Uint8Array(CLASS_BODY_SIZE.letter)), new Uint8Array());
    assert.equal(unframeBody(new Uint8Array(original)), null);
  } finally {
    CLASS_BODY_SIZE.letter = original;
  }
});

test('two carriers deliver the original payload in a 1180-byte sealed letter', async () => {
  const w = world();
  const sender = w.phone(A, () => 0);
  w.phone(B, () => 0);
  const text = 'x'.repeat(1022);
  await sender.send({ peer: B, kind: 'letter', feature: 'line', body: new TextEncoder().encode(text) });
  assert.deepEqual(cellsFrom(w, A, B).map(b => b.length), [1180]);
  await w.fetch(B, A);
  assert.deepEqual(w.delivered.get(B)!.map(m => m.body), [text]);
});

test('update and bulk frames match their original bytes', () => {
  const payload = Uint8Array.of(0, 255, 128, 42);
  for (const [kind, size] of [['update', 192], ['bulk', 8192]] as const) {
    const expected = new Uint8Array(size);
    expected.set([0, 4, 0, 255, 128, 42]);
    assert.deepEqual(frameBody(payload, kind), expected);
  }
});

test('an exhausted budget lets a letter leave and holds bulk until the next window', async () => {
  const w = world();
  let now = 1_000_000_000;
  const sender = w.phone(A, () => now);
  await w.stores.get(A)!.putSent!([{ at: now, bytes: HOURLY_BUDGET_BYTES }]);
  await sender.send({ peer: B, kind: 'bulk', feature: 'line', body: new Uint8Array(2000) });
  await sender.send({ peer: C, kind: 'letter', feature: 'line', body: Uint8Array.of(1) });
  assert.equal(cellsFrom(w, A, C).length, 1);
  assert.equal(cellsFrom(w, A, B).length, 0);
  now += BUDGET_WINDOW_MS - 1;
  await sender.tick(now);
  assert.equal(cellsFrom(w, A, B).length, 0);
  await sender.tick(++now);
  assert.deepEqual(cellsFrom(w, A, B).map(b => b.length), [8348]);
});

test('a letter still leaves while the phone cannot write its record of what it sent, and bulk waits for that record', async () => {
  const w = world();
  let now = 1_000_000_000;
  const sender = w.phone(A, () => now);
  const store = w.stores.get(A)!;
  const write = store.putSent!.bind(store);
  let refused = 0;
  store.putSent = async () => {
    refused++;
    throw new Error('disk full');
  };
  await sender.send({ peer: C, kind: 'letter', feature: 'line', body: Uint8Array.of(1) });
  assert.ok(refused > 0);
  assert.deepEqual(cellsFrom(w, A, C).map(b => b.length), [1180]);
  await sender.send({ peer: B, kind: 'bulk', feature: 'line', body: new Uint8Array(2000) });
  assert.equal(cellsFrom(w, A, B).length, 0);
  store.putSent = write;
  now += BUDGET_WINDOW_MS;
  await sender.tick(now);
  assert.deepEqual(cellsFrom(w, A, B).map(b => b.length), [8348]);
});

test('seal overhead equals the measured extra bytes in every class', async () => {
  for (const kind of ['update', 'letter', 'bulk'] as const) {
    const w = world();
    const sender = w.phone(A, () => 0);
    await sender.send({ peer: B, kind, feature: 'line', body: Uint8Array.of(1) });
    const [cell] = cellsFrom(w, A, B);
    assert.equal(cell.length - CLASS_BODY_SIZE[kind], SEAL_OVERHEAD_BYTES, kind);
  }
});
