// src/lib/carrier/update-seal.test.ts
// Gate for the update carrier's seal: per-direction keys bound to a restore epoch, a random nonce per blob,
// a persisted per-key seal count checked before every seal, and the inner payload layout (flags and the
// fixed slot every cell carries included).
// Run: npx tsx --test src/lib/carrier/update-seal.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { aesGcmEncrypt } from '../crypto/kdf';
import {
  BLOB_NONCE_LEN,
  MAX_SEALS_PER_KEY,
  RekeyRequiredError,
  SLOT_BYTES,
  createSealCounter,
  decodeInner,
  deriveRestoreKey,
  deriveUpdateKey,
  encodeInner,
  newRestoreEpoch,
  openBlob,
  sealKeyId,
  sealCounted,
  type InnerPayload,
  type InnerType,
  type SealCountStore,
} from './update-seal';

const PAIR = new Uint8Array(32).fill(7);
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const EPOCH = new Uint8Array(16).fill(1);
/** Every byte different, so a shifted or shortened slot can never compare equal. */
const SLOT = new Uint8Array(SLOT_BYTES).map((_, i) => (i * 7 + 11) & 0xff);
const TYPES: InnerType[] = ['update', 'ack', 'restore'];

// The inner layout, written out here independently of the module:
// version 1 | type 1 | flags 1 | g 4 | seq 8 | feature length 1 | feature 32 (zero-padded) | slot 80 | body.
const FLAGS_AT = 2;
const FEATURE_LEN_AT = 15;
const FEATURE_AT = 16;
const SLOT_AT = 48;
const BODY_AT = 128;
const GCM_TAG_LEN = 16;

const inner = (over: Partial<InnerPayload> = {}): InnerPayload => ({
  type: 'update',
  g: 3,
  seq: BigInt(1),
  feature: 'line',
  cut: false,
  slot: SLOT,
  body: new Uint8Array([1, 2, 3]),
  ...over,
});

/** Seals through the counter, as every caller must. */
const sealBlob = (key: Uint8Array, pt: Uint8Array) => sealCounted(createSealCounter(memStore()), key, pt);

function memStore(start: bigint = BigInt(0)): SealCountStore & { map: Map<string, bigint>; writes: bigint[] } {
  const map = new Map<string, bigint>();
  const writes: bigint[] = [];
  return {
    map,
    writes,
    async get(id) {
      return map.get(id) ?? start;
    },
    async set(id, n) {
      writes.push(n);
      map.set(id, n);
    },
  };
}

test('KEYS: each direction has its own key; a blob sealed A->B does not open under B->A', async () => {
  const ab = deriveUpdateKey(PAIR, A, B, EPOCH);
  const ba = deriveUpdateKey(PAIR, B, A, EPOCH);
  assert.notEqual(bytesToHex(ab), bytesToHex(ba));
  const blob = await sealBlob(ab, encodeInner(inner()));
  assert.equal(await openBlob(ba, blob), null);
  assert.ok(await openBlob(ab, blob));
});

test('KEYS: the restore epoch is bound in, and two restores draw different epochs', () => {
  const e1 = newRestoreEpoch();
  const e2 = newRestoreEpoch();
  assert.equal(e1.length, 16);
  assert.notEqual(bytesToHex(e1), bytesToHex(e2));
  assert.notEqual(bytesToHex(deriveUpdateKey(PAIR, A, B, e1)), bytesToHex(deriveUpdateKey(PAIR, A, B, e2)));
});

test('KEYS: one backup restored on two devices never shares a (key, nonce) pair', async () => {
  const dev1 = deriveUpdateKey(PAIR, A, B, newRestoreEpoch());
  const dev2 = deriveUpdateKey(PAIR, A, B, newRestoreEpoch());
  const seen = new Set<string>();
  for (const k of [dev1, dev2]) {
    for (let seq = BigInt(1); seq <= BigInt(50); seq++) {
      const blob = await sealBlob(k, encodeInner(inner({ seq })));
      const id = bytesToHex(k) + bytesToHex(blob.subarray(0, BLOB_NONCE_LEN));
      assert.ok(!seen.has(id));
      seen.add(id);
    }
  }
});

test('KEYS: the restore key differs from every update key and seals a restore marker', async () => {
  const rk = deriveRestoreKey(PAIR, A, B);
  assert.notEqual(bytesToHex(rk), bytesToHex(deriveUpdateKey(PAIR, A, B, EPOCH)));
  assert.notEqual(bytesToHex(rk), bytesToHex(deriveRestoreKey(PAIR, B, A)));
  const marker = await sealBlob(rk, encodeInner(inner({ type: 'restore', feature: 'carrier', body: EPOCH })));
  const opened = await openBlob(rk, marker);
  assert.ok(opened);
  assert.equal(decodeInner(opened)?.type, 'restore');
});

test('SEAL: round trip; any changed byte, a short blob or a wrong key opens to null', async () => {
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  const blob = await sealBlob(k, encodeInner(inner()));
  const back = decodeInner((await openBlob(k, blob))!);
  assert.deepEqual(back, inner());
  for (const i of [0, BLOB_NONCE_LEN, blob.length - 1]) {
    const bad = blob.slice();
    bad[i] ^= 1;
    assert.equal(await openBlob(k, bad), null);
  }
  assert.equal(await openBlob(k, blob.subarray(0, BLOB_NONCE_LEN + 15)), null);
  assert.equal(await openBlob(deriveUpdateKey(PAIR, A, B, newRestoreEpoch()), blob), null);
});

test('NONCE: random per blob, never repeated over 100,000 seals, and the same plaintext seals to different bytes', async () => {
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  const pt = encodeInner(inner());
  const seen = new Set<string>();
  for (let i = 0; i < 100_000; i++) {
    const blob = await sealBlob(k, pt);
    const n = bytesToHex(blob.subarray(0, BLOB_NONCE_LEN));
    assert.ok(!seen.has(n), `nonce repeated at ${i}`);
    seen.add(n);
  }
});

test('NONCE: drawn from the platform CSPRNG (crypto.getRandomValues), never Math.random', () => {
  const src = readFileSync(new URL('./update-seal.ts', import.meta.url), 'utf8');
  assert.match(src, /crypto\.getRandomValues/);
  assert.doesNotMatch(src, /Math\.random/);
});

test('COUNT: checked BEFORE each seal; at the cap the seal is refused and nothing is sealed', async () => {
  const store = memStore(MAX_SEALS_PER_KEY);
  const counter = createSealCounter(store);
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  await assert.rejects(sealCounted(counter, k, encodeInner(inner())), RekeyRequiredError);
  assert.deepEqual(store.writes, []);
});

test('COUNT: the last allowed seal succeeds, the next one asks for a re-key', async () => {
  const store = memStore(MAX_SEALS_PER_KEY - BigInt(1));
  const counter = createSealCounter(store);
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  assert.ok(await sealCounted(counter, k, encodeInner(inner())));
  await assert.rejects(sealCounted(counter, k, encodeInner(inner())), RekeyRequiredError);
});

test('COUNT: persisted before the blob is returned, and survives an app restart', async () => {
  const store = memStore();
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  const first = createSealCounter(store);
  await sealCounted(first, k, encodeInner(inner()));
  await sealCounted(first, k, encodeInner(inner()));
  assert.deepEqual(store.writes, [BigInt(1), BigInt(2)]);
  const afterRestart = createSealCounter(store);
  await sealCounted(afterRestart, k, encodeInner(inner()));
  assert.equal(store.map.get(sealKeyId(k)), BigInt(3));
});

test('COUNT: a failed persist means no blob leaves', async () => {
  const store = memStore();
  store.set = async () => {
    throw new Error('disk full');
  };
  const counter = createSealCounter(store);
  await assert.rejects(sealCounted(counter, deriveUpdateKey(PAIR, A, B, EPOCH), encodeInner(inner())));
});

test('INNER: version, type, g, seq and feature live inside the seal and round-trip exactly', () => {
  const p = inner({ type: 'ack', g: 0xffffffff, seq: BigInt('0xffffffffffffffff'), feature: 'know', body: new Uint8Array(0) });
  assert.deepEqual(decodeInner(encodeInner(p)), p);
});

test('INNER: refuses an unknown version, an unknown type, a truncated payload and a bad feature tag', () => {
  const good = encodeInner(inner());
  const v3 = good.slice();
  v3[0] = 3;
  assert.equal(decodeInner(v3), null);
  for (const code of [0, 4, 9, 255]) {
    const unknownType = good.slice();
    unknownType[1] = code;
    assert.equal(decodeInner(unknownType), null, `type code ${code}`);
  }
  for (let n = 0; n < FEATURE_AT; n++) assert.equal(decodeInner(good.subarray(0, n)), null);
  const longFeature = good.slice();
  longFeature[FEATURE_LEN_AT] = 200; // over the 32-byte cap
  assert.equal(decodeInner(longFeature), null);
  const pastEnd = good.slice(0, FEATURE_AT + 2); // header + 2 bytes, but it declares a 10-byte feature (within the cap)
  pastEnd[FEATURE_LEN_AT] = 10;
  assert.equal(decodeInner(pastEnd), null);
  assert.throws(() => encodeInner(inner({ feature: '' })));
  assert.throws(() => encodeInner(inner({ feature: 'x'.repeat(33) })));
  assert.throws(() => encodeInner(inner({ seq: -BigInt(1) })));
  assert.throws(() => encodeInner(inner({ g: 2 ** 32 })));
});

test('LABELS: the module uses the "carrier" labels, not a build-step name', () => {
  const src = readFileSync(new URL('./update-seal.ts', import.meta.url), 'utf8');
  assert.match(src, /svrnty:carrier:update:v1/);
  assert.match(src, /svrnty:carrier:restore:v1/);
  const labels = src.match(/'svrnty:[a-z]+:[a-z]+:v\d+'/g) ?? [];
  assert.ok(labels.length >= 4);
  for (const l of labels) assert.match(l, /^'svrnty:carrier:/);
});

const lp = (fp: string) => {
  const b = utf8ToBytes(fp);
  return concatBytes(new Uint8Array([b.length >> 8, b.length & 0xff]), b);
};

test('KEYS: known-answer derivations, computed independently, pin each label and field order', () => {
  const upd = hkdf(sha256, PAIR, undefined, concatBytes(utf8ToBytes('svrnty:carrier:update:v1'), lp(A), lp(B), EPOCH), 32);
  const rst = hkdf(sha256, PAIR, undefined, concatBytes(utf8ToBytes('svrnty:carrier:restore:v1'), lp(A), lp(B)), 32);
  assert.equal(bytesToHex(deriveUpdateKey(PAIR, A, B, EPOCH)), bytesToHex(upd));
  assert.equal(bytesToHex(deriveRestoreKey(PAIR, A, B)), bytesToHex(rst));
});

test('COUNT: the count is persisted BEFORE the cipher runs (order, not just the result)', async () => {
  const order: string[] = [];
  const store = memStore();
  const realSet = store.set;
  store.set = async (id, n) => {
    order.push('persist');
    return realSet(id, n);
  };
  const subtle = crypto.subtle as unknown as { encrypt: (...a: unknown[]) => Promise<ArrayBuffer> };
  const realEncrypt = subtle.encrypt.bind(crypto.subtle);
  subtle.encrypt = async (...a: unknown[]) => {
    order.push('encrypt');
    return realEncrypt(...a);
  };
  try {
    await sealCounted(createSealCounter(store), deriveUpdateKey(PAIR, A, B, EPOCH), encodeInner(inner()));
  } finally {
    subtle.encrypt = realEncrypt;
  }
  assert.deepEqual(order, ['persist', 'encrypt']);
});

test('INNER: a feature tag that is not valid UTF-8 decodes to null', () => {
  const good = encodeInner(inner({ feature: 'ab' }));
  const bad = good.slice();
  bad[FEATURE_AT] = 0xff; // invalid UTF-8 lead byte inside the feature tag
  assert.equal(decodeInner(bad), null);
});

test('COUNT: no uncounted seal is exported (every blob passes the count)', async () => {
  const mod = await import('./update-seal');
  assert.equal('sealBlob' in mod, false);
});

test('COUNT: concurrent seals under one key are serialized: 100 at once record exactly 100', async () => {
  const store = memStore();
  const counter = createSealCounter(store);
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  await Promise.all(Array.from({ length: 100 }, () => sealCounted(counter, k, encodeInner(inner()))));
  assert.equal(store.map.get(sealKeyId(k)), BigInt(100));
});

test('COUNT: the count id comes from the key, so a fresh epoch starts a fresh count', () => {
  const k1 = deriveUpdateKey(PAIR, A, B, newRestoreEpoch());
  const k2 = deriveUpdateKey(PAIR, A, B, newRestoreEpoch());
  assert.notEqual(sealKeyId(k1), sealKeyId(k2));
  assert.equal(sealKeyId(k1), sealKeyId(k1.slice()));
});

test('SEAL: the blob AAD is pinned: no AAD or another AAD is refused; the carrier AAD opens', async () => {
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  const pt = encodeInner(inner());
  const nonce = new Uint8Array(BLOB_NONCE_LEN).fill(5);
  const make = async (aad?: Uint8Array) => concatBytes(nonce, await aesGcmEncrypt(k, nonce, pt, aad));
  assert.equal(await openBlob(k, await make()), null);
  assert.equal(await openBlob(k, await make(utf8ToBytes('svrnty:other:v1'))), null);
  assert.ok(await openBlob(k, await make(utf8ToBytes('svrnty:carrier:blob:v1'))));
});

test('INNER: a fully present feature tag longer than 32 bytes decodes to null (the cap itself)', () => {
  // Each payload is long enough to hold the declared tag, the slot and a body, so only the cap can refuse it.
  const withFeatureLen = (len: number) => {
    const head = encodeInner(inner({ feature: 'x' }));
    const bytes = new Uint8Array(FEATURE_AT + len + SLOT_BYTES + 3);
    bytes.set(head.subarray(0, FEATURE_LEN_AT));
    bytes[FEATURE_LEN_AT] = len;
    bytes.fill(0x61, FEATURE_AT, FEATURE_AT + len);
    return bytes;
  };
  for (const len of [33, 64, 255]) assert.equal(decodeInner(withFeatureLen(len)), null, `feature length ${len}`);
  assert.equal(decodeInner(withFeatureLen(32))?.feature, 'a'.repeat(32));
});

test('INNER: the feature field is fixed-length: two tags of different lengths give equal-length payloads', () => {
  const body = new Uint8Array(10);
  assert.equal(encodeInner(inner({ feature: 'line', body })).length, encodeInner(inner({ feature: 'carrier', body })).length);
});

test('INNER: non-zero bytes in the feature padding are refused', () => {
  const bytes = encodeInner(inner({ feature: 'ab' }));
  bytes[FEATURE_AT + 2] = 1;
  assert.equal(decodeInner(bytes), null);
  // Every padding byte, from the first after the tag to the last before the slot, for a short and a nearly full tag.
  for (const feature of ['a', 'ab', 'f'.repeat(31)]) {
    for (let at = FEATURE_AT + feature.length; at < SLOT_AT; at++) {
      for (const value of [1, 0x80]) {
        const dirty = encodeInner(inner({ feature }));
        dirty[at] = value;
        assert.equal(decodeInner(dirty), null, `feature length ${feature.length}, padding byte ${at} = ${value}`);
      }
    }
  }
});

test('INNER: a payload cut off inside a full 32-byte feature tag decodes to null', () => {
  const full = encodeInner(inner({ feature: 'f'.repeat(32), body: new Uint8Array(0) }));
  for (const n of [FEATURE_AT + 1, 36, SLOT_AT - 1]) assert.equal(decodeInner(full.subarray(0, n)), null, `cut at ${n}`);
  assert.ok(decodeInner(full));
});

test('INNER: the layout is pinned byte for byte: version 2, type, flags, g, seq, feature length, 32-byte feature field, 80-byte slot, body', () => {
  assert.equal(SLOT_BYTES, 80);
  const p = inner({ type: 'restore', g: 0x01020304, seq: BigInt('0x1112131415161718'), feature: 'know', cut: true, body: new Uint8Array([0xaa, 0xbb]) });
  const want = new Uint8Array(130);
  want.set([2, 3, 1, 0x01, 0x02, 0x03, 0x04, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 4]);
  want.set(utf8ToBytes('know'), 16);
  want.set(SLOT, 48);
  want.set([0xaa, 0xbb], 128);
  assert.equal(bytesToHex(encodeInner(p)), bytesToHex(want));
  assert.deepEqual(decodeInner(want), p);
  assert.equal(encodeInner(inner({ type: 'update' }))[1], 1);
  assert.equal(encodeInner(inner({ type: 'ack' }))[1], 2);
});

test('SLOT: every cell kind (update, ack, restore) carries the slot and gives it back byte-equal', () => {
  const insideALargerBuffer = new Uint8Array(200).map((_, i) => 255 - i).subarray(60, 60 + SLOT_BYTES);
  const slots = [SLOT, new Uint8Array(SLOT_BYTES), new Uint8Array(SLOT_BYTES).fill(0xff), insideALargerBuffer];
  for (const type of TYPES) {
    for (const slot of slots) {
      const bytes = encodeInner(inner({ type, slot }));
      assert.equal(bytesToHex(bytes.subarray(SLOT_AT, BODY_AT)), bytesToHex(slot), `${type}: the slot sits after the feature field`);
      const back = decodeInner(bytes);
      assert.ok(back, type);
      assert.equal(back.slot.length, SLOT_BYTES);
      assert.equal(bytesToHex(back.slot), bytesToHex(slot), type);
      assert.deepEqual(back, inner({ type, slot: slot.slice() }));
    }
  }
});

test('SLOT: payloads with one body length have one total length, whatever the type, feature length, cut flag or slot content', () => {
  const slots = [SLOT, new Uint8Array(SLOT_BYTES), new Uint8Array(SLOT_BYTES).fill(0xff)];
  for (const bodyLen of [0, 1, 3, 200]) {
    const lengths = new Set<number>();
    for (const type of TYPES) {
      for (const feature of ['a', 'line', 'carrier', 'f'.repeat(32)]) {
        for (const cut of [false, true, undefined]) {
          for (const slot of slots) lengths.add(encodeInner(inner({ type, feature, cut, slot, body: new Uint8Array(bodyLen).fill(5) })).length);
        }
      }
    }
    assert.deepEqual(Array.from(lengths), [BODY_AT + bodyLen], `body length ${bodyLen}`);
  }
});

test('SLOT: sits inside the seal: the blob is nonce + inner length + tag, the slot is not readable in it, and flipping any one byte (each slot byte included) fails the open', async () => {
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  for (const type of TYPES) {
    const pt = encodeInner(inner({ type }));
    const blob = await sealBlob(k, pt);
    assert.equal(blob.length, BLOB_NONCE_LEN + pt.length + GCM_TAG_LEN, `${type}: nothing travels outside the seal`);
    assert.equal(bytesToHex(blob).includes(bytesToHex(SLOT)), false, `${type}: the slot is sealed, not copied`);
    const opened = await openBlob(k, blob);
    assert.ok(opened, type);
    assert.equal(bytesToHex(decodeInner(opened)?.slot ?? new Uint8Array(0)), bytesToHex(SLOT), type);
    for (let i = 0; i < blob.length; i++) {
      const bad = blob.slice();
      bad[i] ^= 1;
      const inSlot = i >= BLOB_NONCE_LEN + SLOT_AT && i < BLOB_NONCE_LEN + BODY_AT;
      assert.equal(await openBlob(k, bad), null, `${type}: blob byte ${i}${inSlot ? ' (a slot byte)' : ''}`);
    }
  }
});

test('SLOT: a slot of 79 or 81 bytes, an empty slot, or anything that is not a Uint8Array is refused at encode', () => {
  const body = new Uint8Array(8); // room behind the slot, so an overlong slot is refused by the check and by nothing else
  for (const n of [0, 1, 79, 81, 160]) {
    assert.throws(() => encodeInner(inner({ slot: new Uint8Array(n), body })), /bad slot/, `${n} bytes`);
  }
  const notBytes: Array<[string, unknown]> = [
    ['undefined', undefined],
    ['null', null],
    ['an array of 80 numbers', Array.from(SLOT)],
    ['an ArrayBuffer', SLOT.slice().buffer],
    ['a string', 'x'.repeat(SLOT_BYTES)],
    ['a Uint16Array of length 80', new Uint16Array(SLOT_BYTES)],
    ['a DataView', new DataView(new ArrayBuffer(SLOT_BYTES))],
    ['an object with a length', { length: SLOT_BYTES }],
  ];
  for (const [what, slot] of notBytes) {
    assert.throws(() => encodeInner(inner({ slot: slot as Uint8Array, body })), /bad slot/, what);
  }
  assert.equal(encodeInner(inner({ slot: new Uint8Array(SLOT_BYTES), body })).length, BODY_AT + body.length);
});

test('FLAGS: cut round-trips as true and as false for every cell kind, also through the seal, and a payload encoded without it reads back as not cut', async () => {
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  for (const type of TYPES) {
    const on = encodeInner(inner({ type, cut: true }));
    const off = encodeInner(inner({ type, cut: false }));
    assert.equal(on[FLAGS_AT], 1, `${type}: cut is bit 0`);
    assert.equal(off[FLAGS_AT], 0, type);
    assert.equal(decodeInner(on)?.cut, true, type);
    assert.equal(decodeInner(off)?.cut, false, type);
    for (let i = 0; i < on.length; i++) if (i !== FLAGS_AT) assert.equal(on[i], off[i], `${type}: byte ${i} does not depend on cut`);
    const opened = await openBlob(k, await sealBlob(k, on));
    assert.ok(opened);
    assert.deepEqual(decodeInner(opened), inner({ type, cut: true }));
  }
  const unset = encodeInner(inner({ cut: undefined }));
  assert.equal(unset[FLAGS_AT], 0);
  assert.equal(decodeInner(unset)?.cut, false);
});

test('FLAGS: an unknown flag bit (each of bits 1-7, alone or beside cut) is refused at decode, never skipped', () => {
  for (const cut of [false, true]) {
    const good = encodeInner(inner({ cut }));
    assert.ok(decodeInner(good));
    for (let bit = 1; bit <= 7; bit++) {
      const bad = good.slice();
      bad[FLAGS_AT] |= 1 << bit;
      assert.equal(decodeInner(bad), null, `cut ${cut}, flag bit ${bit}`);
    }
  }
  const any = encodeInner(inner());
  for (let flags = 2; flags <= 255; flags++) {
    any[FLAGS_AT] = flags;
    assert.equal(decodeInner(any), null, `flags byte ${flags}`);
  }
});

test('INNER: a payload of the old version (first byte 1) is refused, both relabelled and in the old layout', () => {
  const good = encodeInner(inner());
  assert.ok(decodeInner(good));
  for (const version of [0, 1, 3, 255]) {
    const other = good.slice();
    other[0] = version;
    assert.equal(decodeInner(other), null, `version ${version}`);
  }
  // The old layout itself: version 1 | type 1 | g 4 | seq 8 | feature length 1 | feature 32 | body (long enough to pass any length check).
  const old = new Uint8Array(47 + 100);
  old.set([1, 1, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 4]);
  old.set(utf8ToBytes('line'), 15);
  old.fill(7, 47);
  assert.equal(decodeInner(old), null);
});

test('INNER: a payload one byte short of the fixed part, or cut anywhere inside the slot, is refused; the fixed part alone is an empty body', () => {
  for (const feature of ['line', 'f'.repeat(32)]) {
    const fixed = encodeInner(inner({ feature, body: new Uint8Array(0) }));
    assert.equal(fixed.length, BODY_AT);
    assert.equal(decodeInner(fixed.subarray(0, BODY_AT - 1)), null, `${feature.length}-byte tag, one byte short`);
    for (let n = SLOT_AT; n < BODY_AT; n++) assert.equal(decodeInner(fixed.subarray(0, n)), null, `${feature.length}-byte tag, cut at ${n}`);
    assert.deepEqual(decodeInner(fixed), inner({ feature, body: new Uint8Array(0) }));
  }
});

test('INNER: decoding a view that starts part-way into a larger buffer reads its own bytes', () => {
  const p = inner({ type: 'ack', g: 0x01020304, seq: BigInt(77), cut: true });
  const bytes = encodeInner(p);
  const big = new Uint8Array(bytes.length + 40).fill(0xee);
  big.set(bytes, 23);
  assert.deepEqual(decodeInner(big.subarray(23, 23 + bytes.length)), p);
});

/** decodeInner, with a throw turned into a failure that names the input. */
function decodeWithoutThrowing(bytes: Uint8Array, what: string): InnerPayload | null {
  try {
    return decodeInner(bytes);
  } catch (e) {
    throw new Error(`decodeInner threw on ${what}: ${String(e)}`);
  }
}

/** What any decoded payload must look like, whatever bytes it came from. */
function assertWellFormed(p: InnerPayload, from: Uint8Array, what: string): void {
  assert.ok(TYPES.includes(p.type), what);
  assert.ok(Number.isInteger(p.g) && p.g >= 0 && p.g <= 0xffffffff, what);
  assert.equal(typeof p.seq, 'bigint', what);
  assert.equal(typeof p.cut, 'boolean', what);
  assert.equal(typeof p.feature, 'string', what);
  assert.ok(utf8ToBytes(p.feature).length <= 32, what);
  assert.equal(bytesToHex(p.slot), bytesToHex(from.subarray(SLOT_AT, BODY_AT)), what);
  assert.equal(p.slot.length, SLOT_BYTES, what);
  assert.equal(bytesToHex(p.body), bytesToHex(from.subarray(BODY_AT)), what);
}

/** A small seeded generator, so a failing run can be repeated exactly. */
function seeded(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test('HOSTILE: decodeInner over every prefix of a valid payload never throws: null until the fixed part is whole, the payload with a shorter body after', () => {
  const payloads = [inner(), inner({ type: 'ack', feature: 'f'.repeat(32), cut: true, body: new Uint8Array(40).fill(5) })];
  for (const p of payloads) {
    const good = encodeInner(p);
    for (let n = 0; n <= good.length; n++) {
      const what = `the first ${n} of ${good.length} bytes (${p.feature.length}-byte tag)`;
      const got = decodeWithoutThrowing(good.subarray(0, n), what);
      if (n < BODY_AT) {
        assert.equal(got, null, what);
      } else {
        assert.ok(got, what);
        assert.deepEqual(got, { ...p, body: p.body.slice(0, n - BODY_AT) }, what);
      }
    }
  }
});

test('HOSTILE: decodeInner over 2,000 random byte strings of length 0-400, and 2,000 more that start like a real payload, never throws: null or a well-formed payload', () => {
  const rnd = seeded(0x5ea1);
  const below = (n: number) => Math.floor(rnd() * n);
  let decoded = 0;
  for (let i = 0; i < 4000; i++) {
    const bytes = new Uint8Array(below(401)).map(() => below(256));
    if (i >= 2000) {
      // Past the first checks: the real version, a real type, a known flags byte and a feature length within the cap.
      // (A write past the end of a short string is dropped, so short ones stay short.)
      bytes[0] = 2;
      bytes[1] = 1 + below(3);
      bytes[FLAGS_AT] = below(2);
      const featureLen = 1 + below(32);
      bytes[FEATURE_LEN_AT] = featureLen;
      if (i % 2 === 1) {
        // Every other one also has a printable tag and clean padding, so it reaches the end of the decoder.
        for (let at = FEATURE_AT; at < SLOT_AT; at++) bytes[at] = at < FEATURE_AT + featureLen ? 0x20 + below(95) : 0;
      }
    }
    const what = `random string ${i}: ${bytesToHex(bytes)}`;
    const got = decodeWithoutThrowing(bytes, what);
    if (bytes.length < BODY_AT) assert.equal(got, null, what);
    if (got) {
      decoded++;
      assertWellFormed(got, bytes, what);
    }
  }
  assert.ok(decoded >= 300, `only ${decoded} of the shaped strings decoded: the run must reach the end of the decoder`);
});

test('HOSTILE: a valid payload with each single byte XOR 0xff in turn never throws: a spoiled version, type, flags, feature length, tag or padding byte is refused, any other byte reads back exactly as changed', () => {
  const payloads = [inner({ body: new Uint8Array(20).fill(9) }), inner({ type: 'restore', feature: 'f'.repeat(32), cut: true, g: 0xfffffffe })];
  for (const p of payloads) {
    const good = encodeInner(p);
    for (let at = 0; at < good.length; at++) {
      const bad = good.slice();
      bad[at] ^= 0xff;
      const what = `byte ${at} of a payload with a ${p.feature.length}-byte tag`;
      const got = decodeWithoutThrowing(bad, what);
      const mustRefuse = at <= FLAGS_AT || (at >= FEATURE_LEN_AT && at < SLOT_AT);
      if (mustRefuse) {
        assert.equal(got, null, what);
      } else {
        // A break counter, sequence, slot or body byte: still a payload, and it re-encodes to exactly the changed bytes.
        assert.ok(got, what);
        assertWellFormed(got, bad, what);
        assert.equal(bytesToHex(encodeInner(got)), bytesToHex(bad), what);
      }
    }
  }
});

test('KEYS: a blob opens only under the key that sealed it: not the other direction, another epoch, another contact, another pair key or any restore key, and a restore blob the same way round', async () => {
  const C = 'c'.repeat(64);
  const EPOCH_2 = new Uint8Array(16).fill(2);
  const OTHER_PAIR = new Uint8Array(32).fill(8);
  const keys: Array<[string, Uint8Array]> = [
    ['update A->B epoch 1', deriveUpdateKey(PAIR, A, B, EPOCH)],
    ['update B->A epoch 1', deriveUpdateKey(PAIR, B, A, EPOCH)],
    ['update A->B epoch 2', deriveUpdateKey(PAIR, A, B, EPOCH_2)],
    ['update B->A epoch 2', deriveUpdateKey(PAIR, B, A, EPOCH_2)],
    ['update A->C epoch 1', deriveUpdateKey(PAIR, A, C, EPOCH)],
    ['update C->B epoch 1', deriveUpdateKey(PAIR, C, B, EPOCH)],
    ['update A->B epoch 1, another pair key', deriveUpdateKey(OTHER_PAIR, A, B, EPOCH)],
    ['restore A->B', deriveRestoreKey(PAIR, A, B)],
    ['restore B->A', deriveRestoreKey(PAIR, B, A)],
    ['restore A->C', deriveRestoreKey(PAIR, A, C)],
    ['restore C->B', deriveRestoreKey(PAIR, C, B)],
    ['restore A->B, another pair key', deriveRestoreKey(OTHER_PAIR, A, B)],
  ];
  assert.equal(new Set(keys.map(([, k]) => bytesToHex(k))).size, keys.length, 'every key is its own');
  for (const [sealedAs, sealKey] of keys) {
    const type: InnerType = sealedAs.startsWith('restore') ? 'restore' : 'update';
    const blob = await sealBlob(sealKey, encodeInner(inner({ type })));
    for (const [openedAs, openKey] of keys) {
      const opened = await openBlob(openKey, blob);
      if (openedAs === sealedAs) assert.ok(opened, `sealed and opened as ${sealedAs}`);
      else assert.equal(opened, null, `sealed as ${sealedAs}, opened as ${openedAs}`);
    }
  }
});

test('COUNT: a stored count above the cap is refused too, and nothing is written or sealed', async () => {
  const k = deriveUpdateKey(PAIR, A, B, EPOCH);
  for (const stored of [MAX_SEALS_PER_KEY + BigInt(1), MAX_SEALS_PER_KEY * BigInt(2)]) {
    const store = memStore(stored);
    await assert.rejects(sealCounted(createSealCounter(store), k, encodeInner(inner())), RekeyRequiredError);
    assert.deepEqual(store.writes, []);
  }
});

/** The three bytes EF BB BF: U+FEFF in UTF-8. */
const FEFF_BYTES = new Uint8Array([0xef, 0xbb, 0xbf]);

/** A payload whose feature field holds exactly these bytes (zero-padded after), written without the encoder. */
function withFeatureField(field: Uint8Array): Uint8Array {
  const bytes = encodeInner(inner({ feature: 'x' }));
  bytes.fill(0, FEATURE_AT, SLOT_AT);
  bytes.set(field, FEATURE_AT);
  bytes[FEATURE_LEN_AT] = field.length;
  return bytes;
}

test('INNER: a feature field that starts with EF BB BF keeps U+FEFF in the tag, so it never reads as the tag without it', () => {
  const plain = decodeInner(withFeatureField(utf8ToBytes('line')));
  const marked = decodeInner(withFeatureField(concatBytes(FEFF_BYTES, utf8ToBytes('line'))));
  const twice = decodeInner(withFeatureField(concatBytes(FEFF_BYTES, FEFF_BYTES, utf8ToBytes('line'))));
  assert.ok(plain && marked && twice);
  assert.equal(plain.feature, 'line');
  assert.equal(marked.feature, '﻿line');
  assert.equal(marked.feature.length, 5);
  assert.notEqual(marked.feature, plain.feature);
  assert.equal(twice.feature, '﻿﻿line');
  // Different feature fields are different tags: nothing is dropped at the front, in the middle or at the end.
  const fields = ['6c696e65', 'efbbbf6c696e65', 'efbbbfefbbbf6c696e65', '6c69efbbbf6e65', '6c696e65efbbbf', 'efbbbf', 'efbbbfefbbbf'];
  const tags = fields.map((hex) => decodeInner(withFeatureField(hexToBytes(hex)))?.feature);
  for (const [i, tag] of tags.entries()) assert.equal(typeof tag, 'string', `field ${fields[i]} decodes`);
  assert.equal(new Set(tags).size, fields.length, 'every field decodes to its own tag');
});

test('INNER: a feature field of only EF BB BF decodes to the one-character tag U+FEFF, never to the empty tag', () => {
  const bytes = withFeatureField(FEFF_BYTES);
  const back = decodeInner(bytes);
  assert.ok(back);
  assert.notEqual(back.feature, '');
  assert.equal(back.feature, '﻿');
  assert.equal(back.feature.length, 1);
  // What decodes also encodes: the empty tag is refused at encode, this one gives back the same bytes.
  assert.throws(() => encodeInner(inner({ feature: '' })), /bad feature tag/);
  assert.equal(bytesToHex(encodeInner(back)), bytesToHex(bytes));
});

test('INNER: a tag that starts with U+FEFF round-trips byte for byte through encode and decode', () => {
  const first = encodeInner(inner({ feature: '﻿line' }));
  assert.equal(first[FEATURE_LEN_AT], 7);
  assert.equal(bytesToHex(first.subarray(FEATURE_AT, FEATURE_AT + 8)), 'efbbbf6c696e6500');
  for (const feature of ['﻿line', '﻿', '﻿﻿know', 'li﻿ne', 'line﻿', '﻿'.repeat(10)]) {
    const p = inner({ feature });
    const bytes = encodeInner(p);
    const field = utf8ToBytes(feature);
    assert.equal(bytes[FEATURE_LEN_AT], field.length, `tag of ${field.length} bytes`);
    assert.equal(bytesToHex(bytes.subarray(FEATURE_AT, FEATURE_AT + field.length)), bytesToHex(field));
    const back = decodeInner(bytes);
    assert.ok(back, `tag of ${field.length} bytes`);
    assert.equal(back.feature, feature);
    assert.deepEqual(back, p);
    assert.equal(bytesToHex(encodeInner(back)), bytesToHex(bytes), `tag of ${field.length} bytes re-encodes to the same bytes`);
  }
});

test('INNER: a feature length of zero is refused at decode, as the empty tag is at encode', () => {
  // The whole feature field is zero, so the padding is clean and only the length itself can refuse the payload.
  const empty = withFeatureField(new Uint8Array(0));
  assert.equal(empty[FEATURE_LEN_AT], 0);
  assert.equal(empty.length, BODY_AT + 3);
  assert.equal(decodeInner(empty), null);
  assert.equal(decodeInner(withFeatureField(utf8ToBytes('x')))?.feature, 'x', 'the same payload with a one-byte tag decodes');
  assert.throws(() => encodeInner(inner({ feature: '' })), /bad feature tag/);
});

test('INNER: a feature tag that would not come back as it went in (an unpaired surrogate) is refused at encode', () => {
  const p = { type: 'update' as const, g: 0, seq: BigInt(1), slot: SLOT, body: new Uint8Array(4) };
  for (const tag of ['a\ud800', '\udc00b', 'x\ud83d']) assert.throws(() => encodeInner({ ...p, feature: tag }), /bad feature tag/);
  const paired = 'k\ud83d\ude00';
  assert.equal(decodeInner(encodeInner({ ...p, feature: paired }))!.feature, paired, 'a paired surrogate is an ordinary character');
});
