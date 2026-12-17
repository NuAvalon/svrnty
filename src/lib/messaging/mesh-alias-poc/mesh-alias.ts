// mesh-alias.ts — reference implementation of the mesh rotating-alias
// construction, spec r5 (docs/local-mesh-transport-v2-rotating-alias-2026-12-15.md
// @16c1df2, Flint review-complete "nothing open"). Implements EXACTLY the spec —
// no invention here: every constant and derivation is pinned by the spec text.
//
//   mesh_alias_root = random(32)                    # per ring epoch, independent
//   alias_key[w0]   = HKDF-SHA256(root, info="svrnty:mesh:alias-key:v2")
//   alias_key[w]    = HKDF-SHA256(alias_key[w-1], info="svrnty:mesh:alias-key:next")
//   alias(w)        = HMAC-SHA256(alias_key[w], fp32 || u64be(window))[0:8]
//   hdr_mac_key(w)  = HKDF-SHA256(alias_key[w], info="svrnty:mesh:hdr-mac:v2")
//   frame MAC       = HMAC-SHA256(hdr_mac_key[w], frame-invariant-bytes)[0:8]
//
// Boundary note: this is spec implementation, not crypto design — the design
// is the reviewed spec. Anything the spec leaves open is marked SPEC-GAP, never
// guessed at.

import { createHmac, createHash, randomBytes, hkdfSync } from 'crypto';

const INFO_BOOT = 'svrnty:mesh:alias-key:v2';
const INFO_NEXT = 'svrnty:mesh:alias-key:next';
const INFO_HDRMAC = 'svrnty:mesh:hdr-mac:v2';
export const COMMIT_LABEL = 'svrnty:mesh:alias-root-commit:v2';

function hkdf(ikm: Buffer, info: string, len = 32, salt?: Buffer): Buffer {
  // hkdfSync returns ArrayBuffer in node >=15; normalize
  const out = hkdfSync('sha256', ikm, salt ?? Buffer.alloc(32), info, len);
  return Buffer.from(out as ArrayBuffer);
}

function hmac(key: Buffer, data: Buffer): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

export interface MeshAliasChain {
  /** current chain position key — what a device actually holds */
  key: Buffer;
  /** the window number the key corresponds to */
  window: number;
}

/** epoch bootstrap — returns chain position at w0. Caller MUST erase the root
 *  after this call (spec §2: erased after the first chain step). */
export function chainBoot(meshAliasRoot: Buffer, w0: number): MeshAliasChain {
  if (meshAliasRoot.length !== 32) throw new Error('root must be 32 bytes');
  return { key: hkdf(meshAliasRoot, INFO_BOOT), window: w0 };
}

/** forward ratchet one window. Caller erases positions older than the accept
 *  span {w-1, w, w+1} (spec §2/§3). */
export function chainStep(prev: MeshAliasChain): MeshAliasChain {
  return { key: hkdf(prev.key, INFO_NEXT), window: prev.window + 1 };
}

/** advance chain to target window (offline catch-up — spec §2: trivial cost) */
export function chainTo(chain: MeshAliasChain, targetWindow: number): MeshAliasChain {
  if (targetWindow < chain.window) throw new Error('cannot step backward — one-way chain');
  let c = chain;
  while (c.window < targetWindow) c = chainStep(c);
  return c;
}

/** the alias itself. memberFp32 MUST be the raw 32 fingerprint bytes (spec §2 —
 * never a typed/encoded string). */
export function deriveMeshAlias(chainKey: Buffer, memberFp32: Buffer, window: number): Buffer {
  if (memberFp32.length !== 32) throw new Error('member_fp must be raw 32 bytes');
  const msg = Buffer.alloc(40);
  memberFp32.copy(msg, 0);
  msg.writeBigUInt64BE(BigInt(window), 32);
  return hmac(chainKey, msg).subarray(0, 8);
}

/** header/frame MAC key for a chain position (spec §3 finding D). */
export function hdrMacKey(chainKey: Buffer): Buffer {
  return hkdf(chainKey, INFO_HDRMAC);
}

/** 8-byte frame MAC over all transit-invariant bytes (spec §3 finding J —
 * body included; TTL excluded and capped at protocol maximum by relays). */
export function frameMac(chainKey: Buffer, invariantBytes: Buffer): Buffer {
  return hmac(hdrMacKey(chainKey), invariantBytes).subarray(0, 8);
}

/** root commitment carried in the signed ring change (spec §2 finding K) —
 * the root itself NEVER appears in the signed change. */
export function rootCommitment(meshAliasRoot: Buffer): Buffer {
  return createHash('sha256').update(Buffer.concat([Buffer.from(COMMIT_LABEL), meshAliasRoot])).digest();
}

/** fresh epoch root — distributed per-member over the forward-secret channel,
 * verified against the commitment (spec §2). */
export function newEpochRoot(): Buffer {
  return randomBytes(32);
}

/** window number for a unix-time-in-seconds (spec §2). WINDOW_S open at 900
 * pending the post-hardware decision (spec §8.1). */
export function windowOf(unixSeconds: number, windowS = 900): number {
  return Math.floor(unixSeconds / windowS);
}
