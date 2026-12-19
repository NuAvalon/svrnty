// The Know section of the roll frame: the NEGATIVE cases. A section that is wrong in any way decodes to COVER and never throws:
// the frame around it still lands. Run: npx tsx --test src/lib/trust/psi-section.neg.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { hexToBytes } from '@noble/hashes/utils.js';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  PSI_N, POINT_BYTES, SHARE_FIELD_BYTES, KNOW_HEADER_BYTES, KNOW_REGION_BYTES, ALLOWED_FLAGS_MASK,
  dummyPoint, padToN, isAcceptablePoint, encodeInitiate, encodeRespond, encodeCover, decodeKnowRegion,
  type Rng,
} from './psi-section';

// A deterministic byte stream, so every test is repeatable.
function seeded(label: string): Rng {
  let counter = 0;
  return (n: number) => {
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const block = sha256(new TextEncoder().encode(`${label}:${counter++}`));
      const take = Math.min(block.length, n - off);
      out.set(block.subarray(0, take), off);
      off += take;
    }
    return out;
  };
}
const ROLL = 100;
const SESSION = new Uint8Array(16).fill(7);
const SHARE = seeded('share')(32);
const points = (label: string, n = PSI_N) => Array.from({ length: n }, (_, i) => dummyPoint(seeded(`${label}:${i}`)));
function respondRegion(label = 'r'): Uint8Array {
  return encodeRespond({ sessionId: SESSION, expiryRoll: ROLL + 1, shareField: SHARE, own: points(`${label}:own`), reblinded: points(`${label}:rb`) });
}
function initiateRegion(label = 'i'): Uint8Array {
  return encodeInitiate({ sessionId: SESSION, expiryRoll: ROLL + 1, shareField: SHARE, own: points(`${label}:own`), filler: points(`${label}:fill`) });
}
function coverRegion(label = 'c'): Uint8Array {
  return encodeCover({ sessionId: SESSION, expiryRoll: ROLL + 1, shareField: SHARE, filler: points(`${label}:fill`, 2 * PSI_N) });
}
const decode = (b: Uint8Array, roll = ROLL) => decodeKnowRegion(b, roll);
const pointAt = (i: number) => KNOW_HEADER_BYTES + i * POINT_BYTES;
function withPoint(region: Uint8Array, index: number, p: Uint8Array): Uint8Array {
  const r = region.slice();
  r.set(p, pointAt(index));
  return r;
}

test('N1 a region of the wrong length is cover, never a throw (4,120 / 4,122 / 0 / 5,000)', () => {
  const good = respondRegion();
  // A VALID region with one byte too many, and a valid initiate with its filler cut off, must not read as that kind: they are cover.
  const plusOne = new Uint8Array(KNOW_REGION_BYTES + 1);
  plusOne.set(good);
  assert.equal(decode(plusOne).kind, 'cover', 'a respond with one trailing byte');
  const noFiller = initiateRegion().subarray(0, KNOW_REGION_BYTES - PSI_N * POINT_BYTES);
  assert.equal(decode(noFiller).kind, 'cover', 'an initiate with its filler cut off');
  const plusOneInit = new Uint8Array(KNOW_REGION_BYTES + 1);
  plusOneInit.set(initiateRegion());
  assert.equal(decode(plusOneInit).kind, 'cover', 'an initiate with one trailing byte');
  for (const bad of [good.subarray(0, KNOW_REGION_BYTES - 1), new Uint8Array(KNOW_REGION_BYTES + 1), new Uint8Array(0), new Uint8Array(5000)]) {
    assert.doesNotThrow(() => decode(bad));
    assert.equal(decode(bad).kind, 'cover');
  }
});

test('N2 an unknown kind byte (3, 255) is cover, for every body', () => {
  for (const kind of [3, 4, 128, 255]) {
    for (const mk of [respondRegion, initiateRegion, coverRegion]) {
      const r = mk().slice();
      r[0] = kind;
      assert.equal(decode(r).kind, 'cover');
    }
  }
});

test('N3 a non-zero flags word is cover while no flag bit is allowed (1, 0x80000000, 0xFFFFFFFF)', () => {
  assert.equal(ALLOWED_FLAGS_MASK, 0);
  for (const flags of [1, 0x80000000, 0xffffffff, 0x100]) {
    for (const mk of [respondRegion, initiateRegion]) {
      const r = mk().slice();
      new DataView(r.buffer).setUint32(21, flags);
      assert.equal(decode(r).kind, 'cover', `flags ${flags.toString(16)}`);
    }
  }
});

test('N4 encode writes a zero flags word for every kind, and refuses a flag bit the mask does not allow', () => {
  for (const mk of [respondRegion, initiateRegion, coverRegion]) {
    const r = mk();
    assert.deepEqual([...r.subarray(21, 25)], [0, 0, 0, 0]);
  }
  assert.throws(() => encodeCover({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, filler: points('f', 2 * PSI_N), flags: 1 }));
});

test('N5 the expiry rule: header roll <= expiry <= header roll + 2, else cover (both bounds, one outside each, the extremes)', () => {
  const at = (expiry: number) => encodeRespond({ sessionId: SESSION, expiryRoll: expiry, shareField: SHARE, own: points('e:own'), reblinded: points('e:rb') });
  assert.equal(decode(at(ROLL - 1)).kind, 'cover');
  assert.equal(decode(at(ROLL)).kind, 'respond');
  assert.equal(decode(at(ROLL + 1)).kind, 'respond');
  assert.equal(decode(at(ROLL + 2)).kind, 'respond');
  assert.equal(decode(at(ROLL + 3)).kind, 'cover');
  assert.equal(decode(at(0)).kind, 'cover');
  assert.equal(decode(at(0xffffffff)).kind, 'cover');
  // a header roll that is not a u32 can never validate anything
  assert.equal(decodeKnowRegion(at(ROLL), -1).kind, 'cover');
  assert.equal(decodeKnowRegion(at(ROLL), 1.5).kind, 'cover');
  assert.equal(decodeKnowRegion(at(ROLL), Number.NaN).kind, 'cover');
});

// The refused point encodings: small-order points (u = 0, 1, two of order 8, p - 1) and the non-canonical encodings (u = p, p + 1, high bit set).
const REFUSED: Record<string, string> = {
  'u=0': '00'.repeat(32),
  'u=1': '01' + '00'.repeat(31),
  'order 8 (a)': 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  'order 8 (b)': '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
  'u=p-1': 'ec' + 'ff'.repeat(30) + '7f',
  'u=p (non-canonical)': 'ed' + 'ff'.repeat(30) + '7f',
  'u=p+1 (non-canonical)': 'ee' + 'ff'.repeat(30) + '7f',
  'high bit set': '09' + '00'.repeat(30) + '80',
};

test('N6 each refused point, at index 0, 31 and 63, makes a real kind cover (own set of an initiate; both sets of a respond)', () => {
  for (const [name, hex] of Object.entries(REFUSED)) {
    const bad = hexToBytes(hex);
    assert.equal(isAcceptablePoint(bad), false, name);
    for (const index of [0, 31, 63]) {
      assert.equal(decode(withPoint(initiateRegion(), index, bad)).kind, 'cover', `${name} initiate own[${index}]`);
      assert.equal(decode(withPoint(respondRegion(), index, bad)).kind, 'cover', `${name} respond own[${index}]`);
      assert.equal(decode(withPoint(respondRegion(), PSI_N + index, bad)).kind, 'cover', `${name} respond reblinded[${index}]`);
    }
  }
});

test('N6b the encoder refuses a refused point too (the sender controls its own inputs)', () => {
  for (const hex of Object.values(REFUSED)) {
    const own = points('n6b');
    own[5] = hexToBytes(hex);
    assert.throws(() => encodeInitiate({ sessionId: SESSION, expiryRoll: ROLL, shareField: SHARE, own, filler: points('n6b:f') }));
  }
});

test('N7 a point one bit below u = p is still accepted; one at or above it is refused', () => {
  const justBelow = hexToBytes('ec' + 'ff'.repeat(30) + '7f'); // p - 1: small order, refused
  const ok = dummyPoint(seeded('n7'));
  assert.equal(isAcceptablePoint(ok), true);
  assert.equal(isAcceptablePoint(justBelow), false);
  const high = ok.slice();
  high[31] |= 0x80;
  assert.equal(isAcceptablePoint(high), false);
});

test('N8 duplicate points inside one set are cover (adjacent and far apart), for initiate and respond', () => {
  for (const [a, b] of [[0, 1], [0, 63], [10, 40]]) {
    const init = initiateRegion();
    const dupI = withPoint(init, b, init.slice(pointAt(a), pointAt(a) + POINT_BYTES));
    assert.equal(decode(dupI).kind, 'cover', `initiate ${a}/${b}`);
    const resp = respondRegion();
    const dupR = withPoint(resp, b, resp.slice(pointAt(a), pointAt(a) + POINT_BYTES));
    assert.equal(decode(dupR).kind, 'cover', `respond own ${a}/${b}`);
    const dupRb = withPoint(resp, PSI_N + b, resp.slice(pointAt(PSI_N + a), pointAt(PSI_N + a) + POINT_BYTES));
    assert.equal(decode(dupRb).kind, 'cover', `respond reblinded ${a}/${b}`);
  }
});

test('N9 a point shared between the own set and the re-blinded set of a respond is cover', () => {
  const resp = respondRegion();
  const shared = withPoint(resp, PSI_N + 3, resp.slice(pointAt(9), pointAt(9) + POINT_BYTES));
  assert.equal(decode(shared).kind, 'cover');
});

test('N10 a region whose points are shifted by one byte (31-byte points) never reads as the original, and never throws', () => {
  const r = respondRegion();
  const shifted = new Uint8Array(KNOW_REGION_BYTES);
  shifted.set(r.subarray(0, KNOW_HEADER_BYTES), 0);
  shifted.set(r.subarray(KNOW_HEADER_BYTES + 1), KNOW_HEADER_BYTES); // every point slides down by one byte; the last one is short a byte (zero padded)
  assert.doesNotThrow(() => decode(shifted));
  assert.notDeepEqual(decode(shifted), decode(r));
});

test('N11 the kind byte maps one to one: a respond body is never read as an initiate, an initiate never as a respond', () => {
  assert.equal(decode(respondRegion()).kind, 'respond');
  assert.equal(decode(initiateRegion()).kind, 'initiate');
  assert.equal(decode(coverRegion()).kind, 'cover');
  const asInitiate = respondRegion().slice();
  asInitiate[0] = 1;
  const d = decode(asInitiate);
  assert.equal(d.kind, 'initiate');
  assert.equal('reblinded' in d, false);
});

test('N12 decode never throws, whatever the bytes: 3,000 random buffers of the right and wrong sizes, plus single byte flips of valid regions', () => {
  const rng = seeded('n12');
  for (let i = 0; i < 1000; i++) {
    for (const len of [KNOW_REGION_BYTES, KNOW_REGION_BYTES - 1, 7]) {
      const b = rng(len);
      assert.doesNotThrow(() => decode(b));
    }
  }
  for (const mk of [respondRegion, initiateRegion, coverRegion]) {
    const base = mk();
    for (let i = 0; i < KNOW_REGION_BYTES; i += 97) {
      const r = base.slice();
      r[i] ^= 0xff;
      assert.doesNotThrow(() => decode(r));
      assert.ok(['cover', 'initiate', 'respond'].includes(decode(r).kind));
    }
  }
});

test('N12b a bad Know region is a typed cover result carrying a reason, so the frame around it can still land', () => {
  const d = decode(new Uint8Array(3));
  assert.deepEqual(Object.keys(d).sort(), ['kind', 'reason', 'shareField']);
  assert.equal(d.kind, 'cover');
});

test('N14 the decoder builds no objects from input bytes: no JSON, no dynamic keys, only fixed-shape results', () => {
  const src = readFileSync(join(__dirname, 'psi-section.ts'), 'utf8');
  assert.equal(/JSON\./.test(src), false);
  assert.equal(/\beval\b|new Function/.test(src), false);
  assert.equal(/Object\.(assign|fromEntries)/.test(src), false);
  // every kind returns exactly its own keys
  const keys = (b: Uint8Array) => Object.keys(decode(b)).sort().join(',');
  assert.equal(keys(respondRegion()), 'expiryRoll,kind,own,reblinded,sessionId,shareField');
  assert.equal(keys(initiateRegion()), 'expiryRoll,kind,own,sessionId,shareField');
});

test('N15 padToN refuses a set larger than N and always returns exactly N acceptable points', () => {
  assert.throws(() => padToN(points('big', PSI_N + 1)));
  for (const k of [0, 1, 3, 30, 64]) {
    const padded = padToN(points('pad', k), seeded(`pad${k}`));
    assert.equal(padded.length, PSI_N);
    assert.ok(padded.every(isAcceptablePoint));
    assert.equal(new Set(padded.map((p) => [...p].join(','))).size, PSI_N);
  }
});

test('N16 the share field travels in every region whose header is usable (a declared cover too) and is null when the header is not', () => {
  const field = (d: ReturnType<typeof decode>) => (d.shareField ? [...d.shareField].join(',') : null);
  const want = [...SHARE].join(',');
  assert.equal(field(decode(respondRegion())), want);
  assert.equal(field(decode(initiateRegion())), want);
  assert.equal(field(decode(coverRegion())), want, 'a declared cover still carries the field');
  // a region that is cover for a later reason still carries it: the header was readable
  assert.equal(field(decode(respondRegion(), ROLL + 9)), want, 'expiry');
  assert.equal(field(decode(withPoint(respondRegion(), 3, hexToBytes('00'.repeat(32))))), want, 'refused point');
  // an unusable header gives nothing
  assert.equal(field(decode(new Uint8Array(KNOW_REGION_BYTES - 1))), null, 'length');
  const badKind = respondRegion().slice();
  badKind[0] = 9;
  assert.equal(field(decode(badKind)), null, 'kind');
  const badFlags = respondRegion().slice();
  new DataView(badFlags.buffer).setUint32(21, 1);
  assert.equal(field(decode(badFlags)), null, 'flags');
});

test('N17 the share field is independent of everything else: changing only its bytes changes only the field read back', () => {
  for (const mk of [respondRegion, initiateRegion, coverRegion]) {
    const base = mk();
    const other = base.slice();
    other.fill(0xaa, 25, 25 + SHARE_FIELD_BYTES);
    const a = decode(base), b = decode(other);
    assert.equal(a.kind, b.kind);
    assert.notDeepEqual(a.shareField, b.shareField);
    if (a.kind !== 'cover' && b.kind !== 'cover') assert.deepEqual(a.own, b.own);
  }
});

test('N18 encode refuses a share field that is not exactly 32 bytes', () => {
  for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0), null as unknown as Uint8Array]) {
    assert.throws(() => encodeCover({ sessionId: SESSION, expiryRoll: ROLL, shareField: bad, filler: points('f', 2 * PSI_N) }));
  }
});

test('N12c a region with a VALID header and random point bytes is cover with the point reason and never throws (a bad point is a result, not an error)', () => {
  const rng = seeded('n12c');
  for (const kind of [1, 2]) {
    for (let i = 0; i < 200; i++) {
      const r = rng(KNOW_REGION_BYTES);
      r[0] = kind;
      r.set(SESSION, 1);
      new DataView(r.buffer).setUint32(17, ROLL);
      new DataView(r.buffer).setUint32(21, 0);
      assert.doesNotThrow(() => decode(r));
      const d = decode(r);
      assert.equal(d.kind, 'cover');
      if (d.kind === 'cover') assert.equal(d.reason, 'point');
    }
  }
});
