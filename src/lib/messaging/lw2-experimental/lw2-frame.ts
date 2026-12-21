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
  // v1 R7-durable: AEAD-secured control envelope. The inner plaintext frame
  // (CTRL_ACK / CTRL_NACK) rides sealed under the current epoch's 'ctrl' key;
  // outer fields 10=epoch_id, 20=nonce, 21=ct mirror CTRL-EPOCH's shape.
  CTRL_SEC = 0x07,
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


// ---- C5/C7 amendment (Athena review 2026-12-12): flat-DATA hot path + on-air tag ----
// DATA frames are NOT CBOR: fixed flat layout, no parser on the hot path.
// Control frames (CARD/EPOCH/ACK/NACK/CHUNK) remain CBOR definite-length.
//
// Flat layout (26B fixed overhead + ciphertext):
//   [v:1B=0x02][t:1B=0x03][airtag:8B][n:u32BE][nonce:12B][ct:rest]
//
// C7: airtag replaces the raw epoch_id on the air. It is derived per
// epoch+direction — constant within one epoch-direction, independent random
// across epochs — so a passive observer cannot correlate DATA frames with the
// CTRL-EPOCH exchange nor across epoch boundaries. Within-epoch linkability
// remains (inherent to radio timing; honest residual, see README).
//   airtag = SHA-256("svrnty:lw2:airtag:v1" ║ epoch_id ║ dir ║ 0x00)[0:8]
// n travels in cleartext (receiver needs it for key derivation without
// trial-scanning; it reveals ordering only — already observable at radio level).

export const FLAT_V = 0x02;
export const FLAT_T_DATA = 0x03;
export const FLAT_DATA_HEADER_LEN = 2 + 8 + 4 + 12; // 26B before ciphertext

const AIRTAG_DOMAIN = new TextEncoder().encode('svrnty:lw2:airtag:v1');
export function airTag(epoch_id: Uint8Array, dir: 'init' | 'resp'): Uint8Array {
  return sha256(concatBytes(AIRTAG_DOMAIN, epoch_id, new TextEncoder().encode(dir), new Uint8Array([0]))).slice(0, 8);
}

export function encodeDataFrameFlat(tag: Uint8Array, n: number, nonce: Uint8Array, ct: Uint8Array): Uint8Array {
  if (tag.length !== 8 || nonce.length !== 12) throw new Error('lw2: flat frame field lengths');
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error('lw2: n out of u32 range');
  const out = new Uint8Array(FLAT_DATA_HEADER_LEN + ct.length);
  out[0] = FLAT_V;
  out[1] = FLAT_T_DATA;
  out.set(tag, 2);
  new DataView(out.buffer).setUint32(10, n, false); // big-endian
  out.set(nonce, 14);
  out.set(ct, 26);
  return out;
}

// Fail closed: throws on malformed. Returns null when the buffer is not a flat
// DATA frame at all (caller uses this to dispatch vs the CBOR control path —
// CBOR frames open with a major-type-5 map header 0xa0..0xbf, never 0x02).
export function decodeDataFrameFlat(buf: Uint8Array): { tag: Uint8Array; n: number; nonce: Uint8Array; ct: Uint8Array } | null {
  if (buf.length < FLAT_DATA_HEADER_LEN + 1) return null; // ct must be non-empty (AEAD tag)
  if (buf[0] !== FLAT_V || buf[1] !== FLAT_T_DATA) return null;
  const tag = buf.slice(2, 10);
  const n = new DataView(buf.buffer, buf.byteOffset).getUint32(10, false);
  const nonce = buf.slice(14, 26);
  const ct = buf.slice(26);
  return { tag, n, nonce, ct };
}

// §3.4 reassembly bounds
export const CHUNK_MAX_PARTS = 64;
export const CHUNK_BUF_MAX = 64 * 1024;

// Split an encoded frame into LW2-CHUNK parts. msg_id = 8B of SHA-256(frame).
export function chunkFrame(frameBytes: Uint8Array, mtu: number): Uint8Array[] {
  const msgId = sha256(frameBytes).slice(0, 8);
  // Worst-case definite-length CBOR CHUNK header: 24B while part lengths stay
  // below 256B, 25B once a part needs a two-byte length and i/nParts need
  // two-byte uints. At mtu >= 280 the 25B budget is reachable; below it the
  // payload cap keeps part lengths inside the shorter byte-string length forms.
  const overhead = mtu >= 280 ? 25 : 24;
  if (mtu <= overhead) throw new Error('lw2: mtu too small');
  const payloadCap = mtu - overhead;
  const nParts = Math.ceil(frameBytes.length / payloadCap);
  if (nParts > CHUNK_MAX_PARTS) throw new Error('lw2: frame exceeds chunk bound');
  const out: Uint8Array[] = [];
  for (let i = 0; i < nParts; i++) {
    const encoded = encodeFrame({
      v: LW2_VERSION,
      t: Lw2Type.CHUNK,
      fields: {
        10: msgId,
        11: i,
        12: nParts,
        13: frameBytes.slice(i * payloadCap, (i + 1) * payloadCap),
      },
    });
    if (encoded.length > mtu) throw new Error(`lw2: chunk ${encoded.length}B exceeds mtu ${mtu}B`);
    out.push(encoded);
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
