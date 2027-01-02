// src/lib/sync/vault-v5.test.ts
// The backup file without keys: its three seals, the LOCK over the whole file, and what the reader refuses.
// Run: npx tsx --test src/lib/sync/vault-v5.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { aesGcmDecrypt, aesGcmEncrypt, fromBase64, randomBytes, toBase64 } from '../crypto/kdf';
import { deriveKeyArgon2idOffThread } from '../crypto/kdf-offthread';
import { FILE_KEY_DOMAIN_V1, fileKeyFromMasterSecret } from '../crypto/file-key';
import type { KeyVault } from '../crypto/recovery';
import { envelopeOfV5, FILE_LOCK_DOMAIN, FILE_PASSWORD_DOMAIN, FileLockRefused, isV5File, LOCK_LEN, MAGIC_V5, openV5, packV5 } from './vault-v5';
import { VaultCouldNotOpen } from './vault';

const PASSWORD = 'a long enough password';
const seq = (from: number) => Uint8Array.from({ length: 32 }, (_, i) => from + i);
const W = fileKeyFromMasterSecret(seq(0), seq(32));
const ENVELOPE = { encrypted_keys: 'ZW52', iv: 'aXY=', auth_tag: 'dGFn', master_secret_hash: 'ab', shamir: { threshold: 0, total_shares: 0 } } as unknown as KeyVault;
const BODY = { identity: { name: 'Ada' }, members: {} };
const make = (body: unknown = BODY, w = W) => packV5(body, ENVELOPE, PASSWORD, w);
const refused = (e: unknown) => e instanceof FileLockRefused;
const code = (c: string) => (e: unknown) => (e as { code?: string }).code === c;

/** Where each part starts, read from the file's own lengths. */
function map(file: ArrayBuffer) {
  const v = new DataView(file);
  const header = 12, headerLen = v.getUint32(8), body = header + headerLen + 4, bodyLen = v.getUint32(body - 4);
  const envelope = body + bodyLen + 4, envelopeLen = v.getUint32(envelope - 4);
  return { header, headerLen, body, bodyLen, envelope, envelopeLen, lock: envelope + envelopeLen };
}
const headerOf = (file: ArrayBuffer) => { const m = map(file); return JSON.parse(new TextDecoder().decode(new Uint8Array(file, m.header, m.headerLen))); };
/** The file with another header in it, lengths right. */
function withHeader(file: ArrayBuffer, change: (h: ReturnType<typeof headerOf>) => void): ArrayBuffer {
  const m = map(file), h = headerOf(file), all = new Uint8Array(file);
  change(h);
  const bytes = utf8ToBytes(JSON.stringify(h)), length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, bytes.length);
  return concatBytes(all.slice(0, 8), length, bytes, all.slice(m.header + m.headerLen)).buffer as ArrayBuffer;
}

/** What the password gives its owner, or a thief: the key it makes, the seal of the file's own body key under it, and that body key. */
async function byPassword(file: ArrayBuffer) {
  const { kdf, pw } = headerOf(file);
  const aad = concatBytes(utf8ToBytes(FILE_PASSWORD_DOMAIN), MAGIC_V5, utf8ToBytes(JSON.stringify([kdf.algorithm, kdf.time_cost, kdf.memory_cost, kdf.parallelism, kdf.salt])));
  const key = await deriveKeyArgon2idOffThread(PASSWORD, fromBase64(kdf.salt), kdf);
  return { k: await aesGcmDecrypt(key, fromBase64(pw.iv), fromBase64(pw.key), aad), seal: async (k: Uint8Array) => toBase64(await aesGcmEncrypt(key, fromBase64(pw.iv), k, aad)) };
}
/** The same file with a genuine LOCK over what it says now: only somebody with W can make it. */
async function relocked(file: ArrayBuffer, was: ArrayBuffer): Promise<ArrayBuffer> {
  const aad = (f: ArrayBuffer) => concatBytes(utf8ToBytes(FILE_LOCK_DOMAIN), sha256(new Uint8Array(f).slice(0, -LOCK_LEN)));
  const old = new Uint8Array(was).slice(-LOCK_LEN), iv = randomBytes(12);
  const k = await aesGcmDecrypt(W, old.slice(0, 12), old.slice(12), aad(was));
  return concatBytes(new Uint8Array(file).slice(0, -LOCK_LEN), iv, await aesGcmEncrypt(W, iv, k, aad(file))).buffer as ArrayBuffer;
}

test('U3 W: fixed values that a second program made too; another second secret gives another W; a broken one throws', () => {
  assert.equal(bytesToHex(W), 'acf4b0544f566df0cdae456a076702f0947c5bd551a390a895bb55331fbaa4a7');
  assert.equal(bytesToHex(fileKeyFromMasterSecret(seq(0), new Uint8Array(32).fill(1))), '7f73c6ab5fed1c86195ee5cfd8e9795481461b2bb9b691e7071302749c048bd6');
  for (const s of [new Uint8Array(0), new Uint8Array(31).fill(1), new Uint8Array(33).fill(1), new Uint8Array(32), undefined]) assert.throws(() => fileKeyFromMasterSecret(seq(0), s as Uint8Array), TypeError);
  for (const m of [new Uint8Array(31), new Uint8Array(33)]) assert.throws(() => fileKeyFromMasterSecret(m, seq(32)), TypeError);
});

test('U3 no label of the file is used anywhere else, or twice', () => {
  const mine = [FILE_KEY_DOMAIN_V1, FILE_PASSWORD_DOMAIN, FILE_LOCK_DOMAIN];
  assert.equal(new Set(mine).size, 3);
  const text = readdirSync('src', { recursive: true }).map(String).filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f)).map((f) => readFileSync(`src/${f}`, 'utf8')).join('\n');
  for (const label of mine) assert.equal(text.split(`'${label}'`).length - 1, 1, label);
  assert.equal((text.match(/svrnty:file-/g) ?? []).length, 3);
});

test('a file opens with W, with and without the password; the envelope comes out as it went in', async () => {
  const file = await make();
  assert.ok(isV5File(file));
  assert.deepEqual(await openV5(file, W), BODY);
  assert.deepEqual(await openV5(file, W, PASSWORD), BODY);
  assert.deepEqual(envelopeOfV5(file), ENVELOPE);
  await assert.rejects(openV5(file, W, 'another long password'), (e) => e instanceof VaultCouldNotOpen);
  await assert.rejects(openV5(file, fileKeyFromMasterSecret(seq(0), seq(33))), refused);
});

test('U4 one bit changed in any part, or a byte added or taken at the end: refused', async () => {
  const file = await make();
  const m = map(file);
  const spots = {
    'the magic': 7, 'the header length': 11, 'the header': m.header + m.headerLen - 3, 'the body length': m.body - 1, 'the body': m.body + 5, 'the last of the body': m.body + m.bodyLen - 1,
    'the envelope length': m.envelope - 1, 'the envelope': m.envelope + 20, 'the lock\'s iv': m.lock, 'the lock': m.lock + 20, 'the last byte': file.byteLength - 1,
  };
  for (const [what, at] of Object.entries(spots)) {
    const bad = file.slice(0);
    new Uint8Array(bad)[at] ^= 1;
    await assert.rejects(openV5(bad, W), what);
  }
  // Changed so that every length and the JSON still read: only the LOCK can notice.
  const envelope = file.slice(0);
  new Uint8Array(envelope)[m.envelope + m.envelopeLen - 20] ^= 1;
  await assert.rejects(openV5(envelope, W), refused);
  await assert.rejects(openV5(withHeader(file, (h) => { h.pw.iv = toBase64(randomBytes(12)); }), W), refused, 'the password lock');
  // A header that doesn't read, or asks for too much: the LOCK speaks first, so nothing of it is used.
  const broken = file.slice(0);
  new Uint8Array(broken)[m.header] ^= 1;
  await assert.rejects(openV5(broken, W), refused, 'a header that is no JSON');
  await assert.rejects(openV5(withHeader(file, (h) => { h.kdf.memory_cost = 2 ** 30; }), W, PASSWORD), refused, 'settings over the limits');
  await assert.rejects(openV5(concatBytes(new Uint8Array(file), new Uint8Array(1)).buffer as ArrayBuffer, W), 'a byte more');
  await assert.rejects(openV5(file.slice(0, -1), W), 'a byte less');
});

test('U5 who has the file and its password has its body key: another body under it, with everything else genuine, is refused', async () => {
  const file = await make(), m = map(file), h = headerOf(file), all = new Uint8Array(file);
  const { k } = await byPassword(file);
  const text = utf8ToBytes(JSON.stringify({ ...BODY, identity: { name: 'Bob' } }));
  const body = await aesGcmEncrypt(k, fromBase64(h.iv), text, concatBytes(all.slice(0, 8), all.slice(m.header, m.header + m.headerLen)));
  assert.equal(body.length, m.bodyLen, 'the same length, so only the seal and the lock can tell');
  all.set(body, m.body);
  assert.deepEqual(await aesGcmDecrypt(k, fromBase64(h.iv), all.slice(m.body, m.body + m.bodyLen), concatBytes(all.slice(0, 8), all.slice(m.header, m.header + m.headerLen))), text, 'control: the body itself opens');
  await assert.rejects(openV5(file, W), refused);
  await assert.rejects(openV5(file, W, PASSWORD), refused);
});

test('U6b a password lock that holds another key than the LOCK: refused with the password, though the LOCK itself is right', async () => {
  const file = await make(), m = map(file), all = new Uint8Array(file);
  const { k, seal } = await byPassword(file);
  const other = await seal(randomBytes(32));
  const changed = withHeader(file, (h) => { h.pw.key = other; }), at = map(changed), now = new Uint8Array(changed);
  // The body is sealed with the header beside it, so it's sealed again under the same key.
  const header = (f: Uint8Array, x: typeof m) => concatBytes(f.slice(0, 8), f.slice(x.header, x.header + x.headerLen));
  const iv = fromBase64(headerOf(file).iv);
  now.set(await aesGcmEncrypt(k, iv, await aesGcmDecrypt(k, iv, all.slice(m.body, m.body + m.bodyLen), header(all, m)), header(now, at)), at.body);
  const bad = await relocked(changed, file);
  assert.deepEqual(await openV5(bad, W), BODY, 'control: the LOCK is right');
  await assert.rejects(openV5(bad, W, PASSWORD), refused);
});

test('U6 two files: nothing repeats, and the lock of one opens nothing in the other', async () => {
  const [a, b] = [await make(), await make()];
  const ivs = [a, b].flatMap((f) => [headerOf(f).iv, headerOf(f).pw.iv, toBase64(new Uint8Array(f, map(f).lock, 12).slice())]);
  assert.equal(new Set(ivs).size, 6, 'three seals each, six different ivs');
  assert.notEqual(headerOf(a).kdf.salt, headerOf(b).kdf.salt);
  assert.equal(a.byteLength, b.byteLength);
  const mixed = b.slice(0);
  new Uint8Array(mixed).set(new Uint8Array(a, map(a).lock), map(b).lock);
  await assert.rejects(openV5(mixed, W), refused);
});

test('U6a the two seals of the body key can\'t stand in for each other', async () => {
  const file = await make(), h = headerOf(file), all = new Uint8Array(file);
  const swapped = all.slice();
  swapped.set(concatBytes(fromBase64(h.pw.iv), fromBase64(h.pw.key)), map(file).lock);
  await assert.rejects(openV5(swapped.buffer, W), refused);
  const lock = all.slice(map(file).lock);
  await assert.rejects(openV5(withHeader(file, (x) => { x.pw = { iv: toBase64(lock.slice(0, 12)), key: toBase64(lock.slice(12)) }; }), W, PASSWORD));
});

test('U6c a length past the end, or Argon2 settings over the limits: refused before anything is spent on them', async () => {
  const file = await make(), m = map(file);
  for (const at of [8, m.body - 4, m.envelope - 4]) for (const n of [0xffffffff, file.byteLength, file.byteLength - at - 4 - LOCK_LEN + 1]) {
    const bad = file.slice(0);
    new DataView(bad).setUint32(at, n);
    await assert.rejects(openV5(bad, W), code('vault-truncated'), `${n} at ${at}`);
    assert.throws(() => envelopeOfV5(bad), code('vault-truncated'));
  }
  for (const n of [0, 8, 11, 12, LOCK_LEN, 80]) await assert.rejects(openV5(file.slice(0, n), W), `${n} bytes`);
  for (const [name, value] of [['memory_cost', 2 ** 30], ['time_cost', 1000], ['parallelism', 99]] as const) {
    await assert.rejects(openV5(await relocked(withHeader(file, (h) => { h.kdf[name] = value; }), file), W, PASSWORD), /exceeds limit/, name);
  }
  assert.deepEqual(await openV5(await relocked(file, file), W, PASSWORD), BODY, 'control: a file locked again opens');
});

test('U7 no file key or no envelope: no file', async () => {
  for (const w of [undefined, new Uint8Array(31), new Uint8Array(0)]) await assert.rejects(packV5(BODY, ENVELOPE, PASSWORD, w as Uint8Array), TypeError);
  for (const e of [null, {}, undefined]) await assert.rejects(packV5(BODY, e as never, PASSWORD, W), TypeError);
  await assert.rejects(packV5(BODY, ENVELOPE, 'short', W));
});
