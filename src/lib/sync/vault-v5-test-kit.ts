// src/lib/sync/vault-v5-test-kit.ts
// Many backup files without keys, for tests, with ONE slow password seal. The first file is made by packV5 itself; every further one keeps that file's header (its
// password slot and its body key) and gets its own body, envelope and a genuine LOCK. What opens by the words is then exactly as from packV5; only the body key is shared.
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { aesGcmDecrypt, aesGcmEncrypt, fromBase64, randomBytes } from '../crypto/kdf';
import type { KeyVault } from '../crypto/recovery';
import { FILE_LOCK_DOMAIN, LOCK_LEN, packV5 } from './vault-v5';

const u32 = (n: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b; };
const lockAad = (beforeLock: Uint8Array) => concatBytes(utf8ToBytes(FILE_LOCK_DOMAIN), sha256(beforeLock));

/** Like packV5, with the password fixed by the first call. */
export function v5FileMaker(password: string): (body: unknown, envelope: KeyVault, fileKey: Uint8Array) => Promise<ArrayBuffer> {
  let first: Promise<{ header: Uint8Array; iv: Uint8Array; k: Uint8Array }> | undefined;
  return async (body, envelope, fileKey) => {
    first ??= (async () => {
      const key = new Uint8Array(32).fill(1);
      const all = new Uint8Array(await packV5({}, envelope, password, key));
      const header = all.slice(0, 12 + new DataView(all.buffer).getUint32(8));
      const lock = all.slice(-LOCK_LEN);
      return { header, iv: fromBase64(JSON.parse(new TextDecoder().decode(header.slice(12))).iv), k: await aesGcmDecrypt(key, lock.slice(0, 12), lock.slice(12), lockAad(all.slice(0, -LOCK_LEN))) };
    })();
    const { header, iv, k } = await first;
    const sealed = await aesGcmEncrypt(k, iv, utf8ToBytes(JSON.stringify(body)), concatBytes(header.slice(0, 8), header.slice(12)));
    const env = utf8ToBytes(JSON.stringify(envelope));
    const beforeLock = concatBytes(header, u32(sealed.length), sealed, u32(env.length), env);
    const lockIv = randomBytes(12);
    return concatBytes(beforeLock, lockIv, await aesGcmEncrypt(fileKey, lockIv, k, lockAad(beforeLock))).buffer as ArrayBuffer;
  };
}
