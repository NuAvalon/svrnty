import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { lpStr } from '../../crypto/lp-tlv';
import { classPairSlots, type TrustLineRole } from '../trust-line-slot';
import type { VisibilityLevel } from './types';

const CANONICAL_FP = /^[0-9a-f]{64}$/;
const U32_MAX = 2 ** 32 - 1;

function fp(name: string, value: string): string {
  if (!CANONICAL_FP.test(value)) throw new Error(`${name} must be 64 lowercase hex`);
  return value;
}

function u32(name: string, value: number): number {
  if (!Number.isInteger(value) || value < 0 || value > U32_MAX) throw new Error(`${name} must be a non-negative u32 integer`);
  return value;
}

function u32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

function pair(fpA: string, fpB: string): { fpLo: string; fpHi: string } {
  const a = fp('fpA', fpA);
  const b = fp('fpB', fpB);
  if (a === b) throw new Error('fpA and fpB must differ');
  return a < b ? { fpLo: a, fpHi: b } : { fpLo: b, fpHi: a };
}

export function deriveBondLineKey(kAB: Uint8Array, fpA: string, fpB: string, g: number, e: number): Uint8Array {
  if (!(kAB instanceof Uint8Array) || kAB.length !== 32) throw new Error('kAB must be 32 bytes');
  const { fpLo, fpHi } = pair(fpA, fpB);
  u32('g', g);
  u32('e', e);
  const info = concatBytes(
    utf8ToBytes('svrnty:trustline:v2'),
    lpStr(fpLo),
    lpStr(fpHi),
    u32be(g),
    u32be(e),
  );
  return hkdf(sha256, kAB, undefined, info, 32);
}

export function bondRoles(kLine: Uint8Array, fpLo: string, fpHi: string): { presenter: string; voucher: string } {
  if (!(kLine instanceof Uint8Array) || kLine.length !== 32) throw new Error('kLine must be 32 bytes');
  const lo = fp('fpLo', fpLo);
  const hi = fp('fpHi', fpHi);
  if (lo === hi) throw new Error('fpLo and fpHi must differ');
  const bit = hkdf(sha256, kLine, undefined, utf8ToBytes('svrnty:trustline:v2:role'), 1)[0] & 1;
  return bit === 0 ? { presenter: lo, voucher: hi } : { presenter: hi, voucher: lo };
}

export function classSlotFor(p: {
  kAB: Uint8Array;
  myFp: string;
  peerFp: string;
  g: number;
  e: number;
  role: TrustLineRole;
}): Uint8Array {
  if (p.role !== 'alpha' && p.role !== 'beta') throw new Error("role must be 'alpha' or 'beta'");
  const { fpLo, fpHi } = pair(p.myFp, p.peerFp);
  const kLine = deriveBondLineKey(p.kAB, fpLo, fpHi, p.g, p.e);
  const { presenter, voucher } = bondRoles(kLine, fpLo, fpHi);
  const kRole = hkdf(
    sha256,
    kLine,
    undefined,
    concatBytes(lpStr('svrnty:trustline:v2:role-key'), lpStr(p.role)),
    32,
  );
  const slots = classPairSlots(kRole, presenter, voucher);
  return p.myFp === presenter ? slots.presenterSlot : slots.voucherSlot;
}

export function rolesForClass(isPresenter: boolean, level: VisibilityLevel, targetClass: 'T' | 'K'): TrustLineRole[] {
  if (level === 'private') return [];
  if (level === 'trust-trust') return targetClass === 'T' ? ['alpha'] : [];
  if (isPresenter) return targetClass === 'T' ? ['alpha', 'beta'] : ['beta'];
  return targetClass === 'T' ? ['beta'] : ['alpha'];
}
