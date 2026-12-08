// src/lib/messaging/lw2-experimental/cbor.ts
// Minimal definite-length CBOR subset for LW2 framing (spec §2).
// PoC scope: unsigned ints, negative ints, byte/text strings, arrays, maps.
// Indefinite-length items, tags, floats, and simple values are REJECTED — the
// wire profile is definite-length only, canonical-int-keyed maps.

export type CborValue =
  | number
  | Uint8Array
  | string
  | CborValue[]
  | { [k: string]: CborValue };

function putUint(buf: number[], major: number, n: number): void {
  const m = major << 5;
  if (n < 24) buf.push(m | n);
  else if (n < 0x100) buf.push(m | 24, n);
  else if (n < 0x10000) buf.push(m | 25, n >>> 8, n & 0xff);
  else if (n < 0x100000000)
    buf.push(m | 26, n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
  else throw new Error('cbor: uint64 not supported in PoC subset');
}

export function encode(v: CborValue): Uint8Array {
  const out: number[] = [];
  enc(v, out);
  return new Uint8Array(out);
}

function enc(v: CborValue, out: number[]): void {
  if (typeof v === 'number') {
    if (!Number.isInteger(v)) throw new Error('cbor: non-integer');
    if (v >= 0) putUint(out, 0, v);
    else putUint(out, 1, -1 - v);
  } else if (v instanceof Uint8Array) {
    putUint(out, 2, v.length);
    for (const b of v) out.push(b);
  } else if (typeof v === 'string') {
    const b = new TextEncoder().encode(v);
    putUint(out, 3, b.length);
    for (const x of b) out.push(x);
  } else if (Array.isArray(v)) {
    putUint(out, 4, v.length);
    for (const x of v) enc(x, out);
  } else {
    // int keys first (numeric order), then text keys — deterministic order
    const intKeys = Object.keys(v).filter((k) => /^-?\d+$/.test(k)).map(Number).sort((a, b) => a - b);
    const tstrKeys = Object.keys(v).filter((k) => !/^-?\d+$/.test(k)).sort();
    putUint(out, 5, intKeys.length + tstrKeys.length);
    for (const k of intKeys) {
      enc(k, out);
      enc((v as { [k: string]: CborValue })[k], out);
    }
    for (const k of tstrKeys) {
      enc(k, out);
      enc((v as { [k: string]: CborValue })[k], out);
    }
  }
}

export function decode(buf: Uint8Array): CborValue {
  const [v, off] = dec(buf, 0);
  if (off !== buf.length) throw new Error('cbor: trailing bytes');
  return v;
}

// Decode one item; returns [value, nextOffset]. Throws on anything outside
// the definite-length subset — fail closed, never partial.
function dec(buf: Uint8Array, off: number): [CborValue, number] {
  if (off >= buf.length) throw new Error('cbor: truncated');
  const ib = buf[off++];
  const major = ib >> 5;
  const ai = ib & 0x1f;
  let n: number;
  if (ai < 24) n = ai;
  else if (ai === 24) n = buf[off++];
  else if (ai === 25) {
    n = (buf[off] << 8) | buf[off + 1];
    off += 2;
  } else if (ai === 26) {
    n = (buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3];
    off += 4;
  } else if (ai === 27) throw new Error('cbor: uint64 not supported');
  else throw new Error('cbor: indefinite/simple not allowed');
  if (off > buf.length) throw new Error('cbor: truncated head');

  switch (major) {
    case 0:
      return [n, off];
    case 1:
      return [-1 - n, off];
    case 2: {
      if (off + n > buf.length) throw new Error('cbor: truncated bstr');
      return [buf.slice(off, off + n), off + n];
    }
    case 3: {
      if (off + n > buf.length) throw new Error('cbor: truncated tstr');
      return [new TextDecoder().decode(buf.slice(off, off + n)), off + n];
    }
    case 4: {
      const arr: CborValue[] = [];
      for (let i = 0; i < n; i++) {
        const [x, o] = dec(buf, off);
        arr.push(x);
        off = o;
      }
      return [arr, off];
    }
    case 5: {
      const m: { [k: string]: CborValue } = {};
      for (let i = 0; i < n; i++) {
        const [k, o] = dec(buf, off);
        if (typeof k !== 'number' && typeof k !== 'string') throw new Error('cbor: bad map key');
        const [x, o2] = dec(buf, o);
        m[k as number | string] = x;
        off = o2;
      }
      return [m, off];
    }
    default:
      throw new Error('cbor: major not in subset');
  }
}
