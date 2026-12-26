/**
 * Each sealed letter carries a 100-byte Trust field. The caller decides who
 * has said yes and whose keys are checked. Only a checked yes sends a real
 * half. Otherwise the half is random, and without a yes the share is random too.
 *
 * Anyone holding K can check a half. We accept that. Even without K, someone
 * reading several fields could see the share and real half repeat while a yes
 * stands and the key and counter stay the same. The share repeats on purpose
 * because both phones use it for the bond key. Only send this field inside the
 * letter sealed to that one peer. The seal provides the privacy.
 *
 * lo and hi are the two lowercase hex fingerprints in string order. LP prefixes
 * bytes or UTF-8 text with their byte length. Lengths and g are big-endian u32.
 * halfKey = HKDF-SHA256(K, no salt, LP("svrnty:trust-half:v1") | LP(lo) | LP(hi), 32)
 * half(X) = HMAC-SHA256(halfKey, LP(raw fp_X) | LP(u32 g) | LP(share_X))
 * bond key = HKDF-SHA256(K, no salt, LP("svrnty:trust-half-bond:v1") | LP(lo) | LP(hi)
 *            | LP(u32 g) | LP(share_lo) | LP(share_hi), 32)
 * field = u32 g | share 32 | half 32 | own 16 | echo 16
 * own is the sender's restore number, echo the last one received from the peer.
 * All zeros mean no number.
 */
import { hkdf } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes, randomBytes } from '@noble/hashes/utils.js';
import { ctEqual } from '../crypto/ct-equal';
import { lpBin, lpStr } from '../crypto/lp-tlv';

export const TRUST_FIELD_BYTES = 100;
const NONE = new Uint8Array(16);

export type TrustHalfErrorCode = 'bad-key' | 'bad-fingerprint' | 'self-pair' | 'bad-g'
  | 'bad-share' | 'bad-half' | 'bad-own' | 'bad-echo' | 'bad-fits' | 'missing-share' | 'bad-field';

export class TrustHalfError extends Error {
  constructor(readonly code: TrustHalfErrorCode) {
    super(`trust-half: ${code}`);
    this.name = 'TrustHalfError';
  }
}

type Pair = { K: Uint8Array; myFp: string; peerFp: string; g: number };
type Restore = { own: Uint8Array | null; echo: Uint8Array | null };
type Field = Restore & { g: number; share: Uint8Array; half: Uint8Array };

function checkBytes(value: Uint8Array, size: number, code: TrustHalfErrorCode): void {
  if (!(value instanceof Uint8Array) || value.length !== size) throw new TrustHalfError(code);
}

function checkG(g: number): void {
  if (!Number.isInteger(g) || g < 0 || g > 0xffffffff) throw new TrustHalfError('bad-g');
}

function checkPair(pair: Pair): [string, string] {
  checkBytes(pair?.K, 32, 'bad-key');
  const { myFp, peerFp, g } = pair;
  for (const fp of [myFp, peerFp]) {
    if (typeof fp !== 'string' || !/^[0-9a-f]{64}$/.test(fp)) throw new TrustHalfError('bad-fingerprint');
  }
  if (myFp === peerFp) throw new TrustHalfError('self-pair');
  checkG(g);
  return myFp < peerFp ? [myFp, peerFp] : [peerFp, myFp];
}

function checkRestore({ own, echo }: Restore): void {
  if (own !== null) checkBytes(own, 16, 'bad-own');
  if (echo !== null) checkBytes(echo, 16, 'bad-echo');
}

function u32(g: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, g, false);
  return bytes;
}

function half(K: Uint8Array, [lo, hi]: [string, string], sender: string, g: number, share: Uint8Array): Uint8Array {
  const info = concatBytes(lpStr('svrnty:trust-half:v1'), lpStr(lo), lpStr(hi));
  const halfKey = hkdf(sha256, K, undefined, info, 32);
  try {
    return hmac(sha256, halfKey, concatBytes(lpBin(hexToBytes(sender)), lpBin(u32(g)), lpBin(share)));
  } finally {
    halfKey.fill(0);
  }
}

export function newTrustShare(): Uint8Array {
  return randomBytes(32);
}

export function newRestoreNumber(): Uint8Array {
  let number = randomBytes(16);
  while (ctEqual(number, NONE)) number = randomBytes(16);
  return number;
}

export function makeTrustField(args: Pair & Restore & { share: Uint8Array | null; fits: boolean }): Uint8Array {
  const pair = checkPair(args);
  const { K, myFp, g, share, fits, own, echo } = args;
  checkRestore(args);
  if (typeof fits !== 'boolean') throw new TrustHalfError('bad-fits');
  if (share !== null) checkBytes(share, 32, 'bad-share');
  if (share === null && fits) throw new TrustHalfError('missing-share');
  const sent = share ?? newTrustShare();
  const tag = fits ? half(K, pair, myFp, g, sent) : randomBytes(32);
  return concatBytes(u32(g), sent, tag, own ?? NONE, echo ?? NONE);
}

export function readTrustField(bytes: Uint8Array): Field {
  checkBytes(bytes, TRUST_FIELD_BYTES, 'bad-field');
  const g = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, false);
  // Buffer.slice can return a view, so explicitly copy each part.
  const copy = (start: number, end: number) => new Uint8Array(bytes.subarray(start, end));
  const own = copy(68, 84);
  const echo = copy(84, 100);
  return {
    g, share: copy(4, 36), half: copy(36, 68),
    own: ctEqual(own, NONE) ? null : own,
    echo: ctEqual(echo, NONE) ? null : echo,
  };
}

export function trustHalfFits(args: Pair & { field: Field }): boolean {
  const pair = checkPair(args);
  const { K, peerFp, g, field } = args;
  if (!field || typeof field !== 'object') throw new TrustHalfError('bad-field');
  checkG(field.g);
  checkBytes(field.share, 32, 'bad-share');
  checkBytes(field.half, 32, 'bad-half');
  checkRestore(field);
  return field.g === g && ctEqual(field.half, half(K, pair, peerFp, field.g, field.share));
}

export function trustBondKey(args: Pair & { myShare: Uint8Array; peerShare: Uint8Array }): Uint8Array {
  const [lo, hi] = checkPair(args);
  const { K, myFp, g, myShare, peerShare } = args;
  checkBytes(myShare, 32, 'bad-share');
  checkBytes(peerShare, 32, 'bad-share');
  const [first, second] = myFp === lo ? [myShare, peerShare] : [peerShare, myShare];
  const info = concatBytes(lpStr('svrnty:trust-half-bond:v1'), lpStr(lo), lpStr(hi),
    lpBin(u32(g)), lpBin(first), lpBin(second));
  return hkdf(sha256, K, undefined, info, 32);
}
