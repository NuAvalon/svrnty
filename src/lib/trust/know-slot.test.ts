import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils.js';
import { classSlotFor, deriveBondLineKey } from './line-visibility/slot-v2';
import { classPairSlots, lineHolds, mySlotFor, pairSlots, trustLineKey } from './trust-line-slot';
import {
  KNOW_SLOT_BYTES, KnowSlotError, type KnowSlotErrorCode,
  knowSlotKey, myKnowSlot, knowLookupKey, knowTieHolds,
} from './know-slot';

// Published test inputs and answers from python3 scripts/know-slot-kat.py.
const K = hexToBytes('1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100');
const P = '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f';
const V = '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f';
const A = '9f9e9d9c9b9a999897969594939291908f8e8d8c8b8a89888786858483828180';

function halves(viewerFp = A, key: Uint8Array = K) {
  return {
    p: myKnowSlot({ K: key, myFp: P, peerFp: V, viewerFp }),
    v: myKnowSlot({ K: key, myFp: V, peerFp: P, viewerFp }),
  };
}

function refuses(code: KnowSlotErrorCode, call: () => unknown) {
  assert.throws(call, (err: unknown) => {
    assert.ok(err instanceof KnowSlotError);
    assert.equal(err.code, code);
    // Exact allowlist: no input value, including stringified byte arrays, can appear.
    assert.ok(err.message === `know-slot: ${code}`, 'error included unexpected details');
    return true;
  });
}

test('know slot: independent known answers for key, both slots and lookup', () => {
  const { p, v } = halves();
  assert.equal(KNOW_SLOT_BYTES, 32);
  assert.equal(bytesToHex(knowSlotKey(K, P, V)), '3141dab73d1f20926374cadd98235b71875a2248996e7308657e48758456dd49');
  assert.equal(bytesToHex(p), '80ce77ae46a0aaa6bbdaf997b386f42db5b2ee1a3ca86b24a12245b0347dc89b');
  assert.equal(bytesToHex(v), '2421559eadedf593cf4cbd4c9013820037000ca70244dd9785145058b5e2f6b0');
  assert.equal(bytesToHex(knowLookupKey(p, P)), '2421559eadedf593cf4cbd4c90138200');
});

test('know slot: the right senders match in either order', () => {
  const { p, v } = halves();
  assert.deepEqual(knowSlotKey(K, V, P), knowSlotKey(K, P, V));
  assert.deepEqual(knowLookupKey(p, P), v.slice(0, 16));
  assert.ok(knowTieHolds(p, P, v, V));
  assert.ok(knowTieHolds(v, V, p, P));
  assert.equal(knowTieHolds(p, V, v, P), false);
});

test('know slot: a single half repeated or paired with filler never suffices', () => {
  const { p, v } = halves();
  for (const filler of [randomBytes(KNOW_SLOT_BYTES), new Uint8Array(KNOW_SLOT_BYTES)]) {
    assert.equal(knowTieHolds(p, P, filler, V), false);
    assert.equal(knowTieHolds(filler, P, v, V), false);
  }
  assert.equal(knowTieHolds(p, P, p.slice(), V), false);
  assert.equal(knowTieHolds(v.slice(), P, v, V), false);
});

test('know slot: relabeling either sender fails even when the other binding matches', () => {
  const { p, v } = halves();
  const M = '45'.repeat(32); // P < M < V, so replacing either sender preserves its role.
  assert.equal(knowTieHolds(p, P, v, M), false);
  assert.equal(knowTieHolds(p, M, v, V), false);
  for (let i = 0; i < KNOW_SLOT_BYTES; i++) {
    const x = p.slice();
    const y = v.slice();
    x[i] ^= 1;
    y[i] ^= 1;
    assert.equal(knowTieHolds(x, P, v, V), false);
    assert.equal(knowTieHolds(p, P, y, V), false);
  }
});

test('know slot: halves addressed to different viewers do not combine', () => {
  const { p, v } = halves();
  const other = halves(A.slice(0, -1) + '1');
  assert.equal(knowTieHolds(p, P, other.v, V), false);
  assert.equal(knowTieHolds(other.p, P, v, V), false);
});

test('know slot: Know and trust-line slots stay separate in both directions, v1 and class', () => {
  const { p, v } = halves();
  // A trust-line slot has another size today, so each side refuses the other's. The keys differ too, so equal sizes later would not make them fit.
  function check({ presenterSlot: x, voucherSlot: y }: ReturnType<typeof pairSlots>) {
    for (const line of [x, y]) {
      refuses('bad-slot', () => knowTieHolds(line, P, v, V));
      refuses('bad-slot', () => knowTieHolds(p, P, line, V));
      refuses('bad-slot', () => knowLookupKey(line, P));
    }
    for (const [left, right] of [[p, y], [x, v], [p, v]]) {
      assert.throws(() => lineHolds(left, P, right, V));
      assert.throws(() => lineHolds(right, V, left, P));
    }
  }
  // Exercise both raw primitives and the actual senders with the same input key.
  check(pairSlots(K, P, V, A, 7));
  check(classPairSlots(K, P, V));
  assert.notDeepEqual(knowSlotKey(K, P, V), deriveBondLineKey(K, P, V, 1, 2));
  for (const role of ['alpha', 'beta'] as const) {
    assert.notDeepEqual(knowSlotKey(K, P, V), trustLineKey(K, P, V, role));
    const v1 = { kBS: K, viewerFp: A, roll: 7, role };
    const v2 = { kAB: K, g: 1, e: 2, role };
    check({
      presenterSlot: mySlotFor({ ...v1, myFp: P, peerFp: V }),
      voucherSlot: mySlotFor({ ...v1, myFp: V, peerFp: P }),
    });
    check({
      presenterSlot: classSlotFor({ ...v2, myFp: P, peerFp: V }),
      voucherSlot: classSlotFor({ ...v2, myFp: V, peerFp: P }),
    });
  }
});

test('know slot: changing the connection key breaks the match for the same pair', () => {
  const { p, v } = halves();
  const changed = K.slice();
  changed[changed.length - 1] ^= 1;
  const other = halves(A, changed);
  assert.equal(knowTieHolds(p, P, other.v, V), false);
  assert.equal(knowTieHolds(other.p, P, v, V), false);
});

test('know slot: typed refusals do not disclose key, fingerprint or slot data', () => {
  const { p, v } = halves();
  const args = { K, myFp: P, peerFp: V, viewerFp: A };
  for (const bad of [K.slice(1), randomBytes(33), new Uint8Array(), P as unknown as Uint8Array]) {
    refuses('bad-key', () => knowSlotKey(bad, P, V));
    refuses('bad-key', () => myKnowSlot({ ...args, K: bad }));
  }
  for (const bad of [p.slice(1), randomBytes(24), randomBytes(33), new Uint8Array(), undefined as unknown as Uint8Array]) {
    refuses('bad-slot', () => knowLookupKey(bad, P));
    refuses('bad-slot', () => knowTieHolds(bad, P, v, V));
    refuses('bad-slot', () => knowTieHolds(p, P, bad, V));
  }
  refuses('bad-fingerprint', () => knowLookupKey(p, 'g'.repeat(64)));
  refuses('bad-fingerprint', () => knowSlotKey(K, null as unknown as string, V));
  refuses('self-pair', () => knowSlotKey(K, P, P));
  refuses('viewer-in-pair', () => myKnowSlot({ ...args, viewerFp: P }));
});

test('know slot: refuse self-pairs and viewers at either end', () => {
  const { p, v } = halves();
  refuses('self-pair', () => knowSlotKey(K, V, V));
  refuses('self-pair', () => knowTieHolds(p, V, v, V));
  refuses('self-pair', () => myKnowSlot({ K, myFp: P, peerFp: P, viewerFp: A }));
  for (const viewerFp of [P, V]) {
    refuses('viewer-in-pair', () => myKnowSlot({ K, myFp: P, peerFp: V, viewerFp }));
    refuses('viewer-in-pair', () => myKnowSlot({ K, myFp: V, peerFp: P, viewerFp }));
  }
});

test('know slot: the primitive has no store or identity key agreement dependency', () => {
  const source = readFileSync(new URL('./know-slot.ts', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /client-store|mutual-trust|deriveSharedSecret/);
});

test('know slot: every fingerprint argument requires exactly 64 lowercase hex characters', () => {
  const { p, v } = halves();
  for (const bad of [A.toUpperCase(), '0x' + A, A.slice(1), A + '0', A + '\n', ' ' + A, 'g' + A.slice(1)]) {
    refuses('bad-fingerprint', () => knowSlotKey(K, bad, V));
    refuses('bad-fingerprint', () => knowSlotKey(K, P, bad));
    refuses('bad-fingerprint', () => myKnowSlot({ K, myFp: bad, peerFp: V, viewerFp: A }));
    refuses('bad-fingerprint', () => myKnowSlot({ K, myFp: P, peerFp: bad, viewerFp: A }));
    refuses('bad-fingerprint', () => myKnowSlot({ K, myFp: P, peerFp: V, viewerFp: bad }));
    refuses('bad-fingerprint', () => knowLookupKey(p, bad));
    refuses('bad-fingerprint', () => knowTieHolds(p, bad, v, V));
    refuses('bad-fingerprint', () => knowTieHolds(p, P, v, bad));
  }
});
