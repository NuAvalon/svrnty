// src/lib/messaging/lw2-experimental/lw2-frame.ts
// LW2 frame taxonomy + codec — docs/light-wire-v2-framing-spec-2026-12-08.md §2-§3.
// PoC on exp/12-22-perf-lw2 only; nothing in prod paths imports this module.

import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import { encode as cborEncode, decode as cborDecode, type CborValue } from './cbor';

export const LW2_VERSION = 2;

export enum Lw2Type {
  CTRL_CARD = 0x01,
  CTRL_EPOCH = 0x02,
  DATA = 0x03,
  CTRL_ACK = 0x04,
  CTRL_NACK = 0x05,
  CHUNK = 0x06,
}

export type Lw2Frame = { v: number; t: Lw2Type; fields: { [k: string]: CborValue } };

export function encodeFrame(f: Lw2Frame): Uint8Array {
  return cborEncode({ 0: f.v, 1: f.t, ...f.fields });
}

// Fail closed: throws on malformed or non-v2 frames. Callers gate v handling.
export function decodeFrame(buf: Uint8Array): Lw2Frame {
  const m = cborDecode(buf);
  if (typeof m !== 'object' || m === null || Array.isArray(m) || m instanceof Uint8Array)
    throw new Error('lw2: frame not a map');
  const v = m[0];
  const t = m[1];
  if (typeof v !== 'number' || typeof t !== 'number') throw new Error('lw2: missing v/t');
  const fields = { ...(m as { [k: string]: CborValue }) };
  delete fields[0];
  delete fields[1];
  return { v, t: t as Lw2Type, fields };
}

// §4: epoch_id = SHA-256("svrnty:lw2:epoch" ‖ kem_ct ‖ kem_pk)[0:8]
const EPOCH_DOMAIN = new TextEncoder().encode('svrnty:lw2:epoch');
export function epochId(kemCt: Uint8Array, kemPk: Uint8Array): Uint8Array {
  return sha256(concatBytes(EPOCH_DOMAIN, kemCt, kemPk)).slice(0, 8);
}

// §3.4 reassembly bounds
export const CHUNK_MAX_PARTS = 64;
export const CHUNK_BUF_MAX = 64 * 1024;

// Split an encoded frame into LW2-CHUNK parts. msg_id = 8B of SHA-256(frame).
export function chunkFrame(frameBytes: Uint8Array, mtu: number): Uint8Array[] {
  const msgId = sha256(frameBytes).slice(0, 8);
  // worst-case chunk header ≈ 18B; payload target mtu-18, floor at 1
  const payloadCap = Math.max(1, mtu - 18);
  const nParts = Math.ceil(frameBytes.length / payloadCap);
  if (nParts > CHUNK_MAX_PARTS) throw new Error('lw2: frame exceeds chunk bound');
  const out: Uint8Array[] = [];
  for (let i = 0; i < nParts; i++) {
    out.push(
      encodeFrame({
        v: LW2_VERSION,
        t: Lw2Type.CHUNK,
        fields: {
          10: msgId,
          11: i,
          12: nParts,
          13: frameBytes.slice(i * payloadCap, (i + 1) * payloadCap),
        },
      }),
    );
  }
  return out;
}

// Reassembles one msg_id group. Returns the assembled frame bytes when the set
// completes, null while incomplete. Bounds: n_parts ≤ 64, BUF ≤ 64KB.
export class ChunkReassembler {
  private sets = new Map<string, { n: number; parts: (Uint8Array | null)[]; got: number }>();

  feed(chunkBytes: Uint8Array): Uint8Array | null {
    const f = decodeFrame(chunkBytes);
    if (f.t !== Lw2Type.CHUNK) throw new Error('lw2: not a chunk');
    const msgId = f.fields[10] as Uint8Array;
    const i = f.fields[11] as number;
    const n = f.fields[12] as number;
    const part = f.fields[13] as Uint8Array;
    if (!(msgId instanceof Uint8Array) || typeof i !== 'number' || typeof n !== 'number' || !(part instanceof Uint8Array))
      throw new Error('lw2: malformed chunk fields');
    if (n < 1 || n > CHUNK_MAX_PARTS || i < 0 || i >= n) throw new Error('lw2: chunk bounds');
    const key = Array.from(msgId).join(',');
    let s = this.sets.get(key);
    if (!s) {
      s = { n, parts: new Array(n).fill(null), got: 0 };
      this.sets.set(key, s);
    }
    if (s.n !== n) throw new Error('lw2: n_parts mismatch');
    if (s.parts[i] === null) {
      s.parts[i] = part;
      s.got++;
    }
    // idempotent re-receipt: same slot re-fed is a no-op
    if (s.got < s.n) return null;
    const total = s.parts.reduce((a, p) => a + (p ? p.length : 0), 0);
    if (total > CHUNK_BUF_MAX) {
      this.sets.delete(key);
      throw new Error('lw2: reassembly buffer exceeded');
    }
    const whole = new Uint8Array(total);
    let off = 0;
    for (const p of s.parts) {
      whole.set(p!, off);
      off += p!.length;
    }
    this.sets.delete(key);
    return whole;
  }

  get inflight(): number {
    return this.sets.size;
  }
}
