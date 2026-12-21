// mesh-alias-web.ts — WebView-safe pure-Uint8Array implementation of the
// mesh rotating-alias construction, spec r5. This is byte-for-byte parity
// with mesh-alias.ts, but uses only @noble/hashes primitives so the Next.js
// static export and Android WebView bundle stay free of node:crypto/Buffer.

import { sha256 } from '@noble/hashes/sha2.js';
import { hmac as nobleHmac } from '@noble/hashes/hmac.js';
import { hkdf as nobleHkdf } from '@noble/hashes/hkdf.js';
import {
  bytesToHex as nobleBytesToHex,
  hexToBytes as nobleHexToBytes,
  concatBytes,
  utf8ToBytes,
} from '@noble/hashes/utils.js';

const INFO_BOOT = 'svrnty:mesh:alias-key:v2';
const INFO_NEXT = 'svrnty:mesh:alias-key:next';
const INFO_HDRMAC = 'svrnty:mesh:hdr-mac:v2';
export const COMMIT_LABEL = 'svrnty:mesh:alias-root-commit:v2';

function hkdfWeb(ikm: Uint8Array, info: string, len = 32, salt?: Uint8Array): Uint8Array {
  return nobleHkdf(sha256, ikm, salt ?? new Uint8Array(32), utf8ToBytes(info), len);
}

function hmacWeb(key: Uint8Array, data: Uint8Array): Uint8Array {
  return nobleHmac(sha256, key, data);
}

export interface MeshAliasChainWeb {
  /** current chain position key — what a device actually holds */
  key: Uint8Array;
  /** the window number the key corresponds to */
  window: number;
}

/** epoch bootstrap — returns chain position at w0. Caller MUST erase the root
 *  after this call (spec §2: erased after the first chain step). */
export function chainBoot(meshAliasRoot: Uint8Array, w0: number): MeshAliasChainWeb {
  if (meshAliasRoot.length !== 32) throw new Error('root must be 32 bytes');
  return { key: hkdfWeb(meshAliasRoot, INFO_BOOT), window: w0 };
}

/** forward ratchet one window. Caller erases positions older than the accept
 *  span {w-1, w, w+1} (spec §2/§3). */
export function chainStep(prev: MeshAliasChainWeb): MeshAliasChainWeb {
  return { key: hkdfWeb(prev.key, INFO_NEXT), window: prev.window + 1 };
}

/** advance chain to target window (offline catch-up — spec §2: trivial cost) */
export function chainTo(chain: MeshAliasChainWeb, targetWindow: number): MeshAliasChainWeb {
  if (targetWindow < chain.window) throw new Error('cannot step backward — one-way chain');
  let c = chain;
  while (c.window < targetWindow) c = chainStep(c);
  return c;
}

/** the alias itself. memberFp32 MUST be the raw 32 fingerprint bytes (spec §2 —
 * never a typed/encoded string). */
export function deriveMeshAlias(chainKey: Uint8Array, memberFp32: Uint8Array, window: number): Uint8Array {
  if (memberFp32.length !== 32) throw new Error('member_fp must be raw 32 bytes');
  const msg = new Uint8Array(40);
  msg.set(memberFp32, 0);
  new DataView(msg.buffer).setBigUint64(32, BigInt(window), false);
  return hmacWeb(chainKey, msg).slice(0, 8);
}

/** header/frame MAC key for a chain position (spec §3 finding D). */
export function hdrMacKey(chainKey: Uint8Array): Uint8Array {
  return hkdfWeb(chainKey, INFO_HDRMAC);
}

/** 8-byte frame MAC over all transit-invariant bytes (spec §3 finding J —
 * body included; TTL excluded and capped at protocol maximum by relays). */
export function frameMac(chainKey: Uint8Array, invariantBytes: Uint8Array): Uint8Array {
  return hmacWeb(hdrMacKey(chainKey), invariantBytes).slice(0, 8);
}

/** root commitment carried in the signed ring change (spec §2 finding K) —
 * the root itself NEVER appears in the signed change. */
export function rootCommitment(meshAliasRoot: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8ToBytes(COMMIT_LABEL), meshAliasRoot));
}

/** window number for a unix-time-in-seconds (spec §2). WINDOW_S open at 900
 * pending the post-hardware decision (spec §8.1). */
export function windowOf(unixSeconds: number, windowS = 900): number {
  return Math.floor(unixSeconds / windowS);
}

export function bytesToHex(bytes: Uint8Array): string {
  return nobleBytesToHex(bytes);
}

export function hexToBytes(hex: string): Uint8Array {
  return nobleHexToBytes(hex);
}
