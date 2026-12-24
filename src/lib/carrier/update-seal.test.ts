// src/lib/carrier/update-seal.test.ts
// Gate for the update carrier's seal: per-direction keys bound to a restore epoch, a random nonce per blob,
// a persisted per-key seal count checked before every seal, and the inner payload layout.
// Run: npx tsx --test src/lib/carrier/update-seal.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { aesGcmEncrypt } from '../crypto/kdf';
import {
  BLOB_NONCE_LEN,
  MAX_SEALS_PER_KEY,
  RekeyRequiredError,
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
  type SealCountStore,
} from './update-seal';

const PAIR = new Uint8Array(32).fill(7);
const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const EPOCH = new Uint8Array(16).fill(1);

const inner = (over: Partial<InnerPayload> = {}): InnerPayload => ({
  type: 'update',
  g: 3,
  seq: BigInt(1),
  feature: 'line',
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
  const v2 = good.slice();
  v2[0] = 2;
  assert.equal(decodeInner(v2), null);
  const t9 = good.slice();
  t9[1] = 9;
  assert.equal(decodeInner(t9), null);
  for (let n = 0; n < 15; n++) assert.equal(decodeInner(good.subarray(0, n)), null);
  const longFeature = good.slice();
  longFeature[14] = 200; // over the 32-byte cap
  assert.equal(decodeInner(longFeature), null);
  const pastEnd = good.slice(0, 17); // header + 2 bytes, but it declares a 10-byte feature (within the cap)
  pastEnd[14] = 10;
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
  bad[15] = 0xff; // invalid UTF-8 lead byte inside the feature tag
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
  for (const len of [33, 64, 255]) {
    const head = encodeInner(inner({ feature: 'x' }));
    const bytes = new Uint8Array(15 + len + 3);
    bytes.set(head.subarray(0, 14));
    bytes[14] = len;
    bytes.fill(0x61, 15, 15 + len);
    assert.equal(decodeInner(bytes), null, `feature length ${len}`);
  }
});

test('INNER: the feature field is fixed-length: two tags of different lengths give equal-length payloads', () => {
  const body = new Uint8Array(10);
  assert.equal(encodeInner(inner({ feature: 'line', body })).length, encodeInner(inner({ feature: 'carrier', body })).length);
});

test('INNER: non-zero bytes in the feature padding are refused', () => {
  const bytes = encodeInner(inner({ feature: 'ab' }));
  bytes[15 + 2] = 1;
  assert.equal(decodeInner(bytes), null);
});

test('INNER: a payload cut off inside a full 32-byte feature tag decodes to null', () => {
  const full = encodeInner(inner({ feature: 'f'.repeat(32), body: new Uint8Array(0) }));
  for (const n of [16, 35, 46]) assert.equal(decodeInner(full.subarray(0, n)), null, `cut at ${n}`);
  assert.ok(decodeInner(full));
});
