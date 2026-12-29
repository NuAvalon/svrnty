import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { CLASS_BODY_SIZE } from './body-frame';
import {
  CARRIER_LETTER_V1_TYPE,
  CARRIER_SEALED_SIZES,
  CarrierLetterBuildError,
  carrierLetter,
  encodeCarrierLetter,
  parseCarrierLetter,
  parseCarrierLetterWire,
} from './carrier-letter';
import { SEAL_OVERHEAD_BYTES } from './update-seal';

const enc = new TextEncoder();
const dec = new TextDecoder();
const SRC = 'src/lib/carrier/carrier-letter.ts';
const TRANSPORT = 'src/lib/sync/mailbox-v2-transport.ts';

/** A seeded generator, so a red run can be run again with the same bytes. */
function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}
const cellOf = (len: number, fill = 7): Uint8Array => Uint8Array.from({ length: len }, (_, i) => (i * 31 + fill) & 0xff);
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
/** The reference spelling, from node's own encoder (not the file under test): RFC 4648 section 4, standard alphabet, padded. */
const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const b64Len = (n: number): number => 4 * Math.ceil(n / 3);
const bodyText = (cellB64: string): string => `{"type":"${CARRIER_LETTER_V1_TYPE}","cell":"${cellB64}"}`;
const body = (s: string): Uint8Array => enc.encode(s);

// The gate's own test for a letter's type, copied (it is not exported). L7 pins that this copy and the transport's say the same.
function typeOfBody(b: Uint8Array): string | null {
  try {
    const wire = JSON.parse(new TextDecoder().decode(b)) as { type?: unknown } | null;
    return wire && typeof wire === 'object' && typeof wire.type === 'string' ? wire.type : null;
  } catch {
    return null;
  }
}

test('L0 the three sealed sizes are each class body plus the seal overhead, and nothing else', () => {
  assert.deepEqual([...CARRIER_SEALED_SIZES], Object.values(CLASS_BODY_SIZE).map((c) => c + SEAL_OVERHEAD_BYTES));
  assert.deepEqual([...CARRIER_SEALED_SIZES], [348, 1180, 8348]);
  assert.equal(carrierLetter.type, CARRIER_LETTER_V1_TYPE);
  assert.equal(carrierLetter.parse, parseCarrierLetterWire, 'the seam reads text, as the opener hands it over');
  const good = encodeCarrierLetter(cellOf(348));
  assert.deepEqual(parseCarrierLetterWire(dec.decode(good)), parseCarrierLetter(good), 'text and bytes readers agree');
  assert.equal(parseCarrierLetterWire(good as unknown as string), null);
});

test('L1 round trip at each size gives the same bytes, as a copy', () => {
  for (const n of CARRIER_SEALED_SIZES) {
    const cell = cellOf(n);
    const out = encodeCarrierLetter(cell);
    assert.equal(dec.decode(out), bodyText(b64(cell)));
    assert.equal(out.length, 45 + b64Len(n));
    const got = parseCarrierLetter(out);
    assert.ok(got && got.cell, `size ${n} parses`);
    assert.equal(got.cell.length, n);
    assert.equal(hex(got.cell), hex(cell));
    got.cell[0] ^= 0xff;
    assert.equal(hex(parseCarrierLetter(out)!.cell!), hex(cell), 'the answer is a copy: changing it changes neither the body nor the next answer');
    assert.equal(dec.decode(out), bodyText(b64(cell)));
  }
  assert.deepEqual(CARRIER_SEALED_SIZES.map((n) => encodeCarrierLetter(cellOf(n)).length), [509, 1621, 11177], 'the three letter lengths');
});

test('L2 encode refuses every other length, and its message names no byte', () => {
  for (const n of [0, 1, 347, 349, 1179, 1181, 8347, 8349]) {
    const cell = cellOf(n, 0xab);
    assert.throws(() => encodeCarrierLetter(cell), (e: unknown) => {
      assert.ok(e instanceof CarrierLetterBuildError, `length ${n}`);
      assert.equal(e.message, 'size');
      assert.ok(!/ab|171/i.test(e.message));
      return true;
    });
  }
  assert.throws(() => encodeCarrierLetter('00' as unknown as Uint8Array), CarrierLetterBuildError);
});

test('L3 not ours is null: another type, no type, a non-string type, an array, not JSON, broken UTF-8 (decoded as the opener does, then not JSON), empty', () => {
  const cellHex = b64(cellOf(348));
  const cases: Uint8Array[] = [
    body(`{"type":"svrnty-giver-set-v1","cell":"${cellHex}"}`),
    body(`{"type":"svrnty-receipt-v1"}`),
    body(`{"type":"svrnty-carrier-letter-v2","cell":"${cellHex}"}`),
    body(`{"type":"SVRNTY-CARRIER-LETTER-V1","cell":"${cellHex}"}`),
    body(`{"cell":"${cellHex}"}`),
    body(`{"type":1,"cell":"${cellHex}"}`),
    body(`["${CARRIER_LETTER_V1_TYPE}"]`),
    body('null'),
    body('"svrnty-carrier-letter-v1"'),
    body('{'),
    new Uint8Array([0xff, 0xfe, 0xfd]),
    new Uint8Array(0),
  ];
  for (const c of cases) assert.equal(parseCarrierLetter(c), null, dec.decode(c).slice(0, 60));
  assert.equal(parseCarrierLetter('x' as unknown as Uint8Array), null);
  assert.equal(parseCarrierLetter(undefined as unknown as Uint8Array), null);
});

test('L4 ours but not byte for byte what encode writes is { cell: null }', () => {
  const cell = cellOf(348);
  const h = b64(cell);
  const t = CARRIER_LETTER_V1_TYPE;
  const cases = [
    `{"type":"${t}","cell":"${h}","x":1}`,
    `{"type":"${t}"}`,
    `{"cell":"${h}","type":"${t}"}`,
    `{"type": "${t}","cell":"${h}"}`,
    `{"type":"${t}","cell":"${h.slice(0, -1)}"}`,
    `{"type":"${t}","cell":"${h.slice(0, -2)}!!"}`,
    `{"type":"${t}","cell":"${h}"}\n`,
    `{"type":"${t}","cell":"${h}"} `,
    `{"type":"${t}","cell":null}`,
    `{"type":"${t}","cell":"${h}","type":"${t}"}`,
    `{"type":"${t}","cell":"${hex(cell)}"}`,
  ];
  for (const s of cases) assert.deepEqual(parseCarrierLetter(body(s)), { cell: null }, s.slice(0, 50) + '…' + s.slice(-12));
});

test('L4b one spelling of the cell: padding, alphabet, trailing bits and whitespace each refused, per class', () => {
  const t = CARRIER_LETTER_V1_TYPE;
  const letter = (c: string) => body(`{"type":"${t}","cell":"${c}"}`);
  for (const n of CARRIER_SEALED_SIZES) {
    const cell = cellOf(n, 0xd3);
    const good = b64(cell);
    const pad = good.length - good.replace(/=+$/, '').length;
    assert.equal(pad, [0, 2, 1][CARRIER_SEALED_SIZES.indexOf(n)], `class ${n}: ${pad} padding characters`);
    assert.equal(hex(parseCarrierLetter(letter(good))!.cell!), hex(cell), `class ${n}: the one spelling reads`);
    const bare = good.replace(/=+$/, '');
    const wrong: Array<[string, string]> = [
      ['padding missing', bare],
      ['padding added', good + '='],
      ['padding doubled', bare + '='.repeat(pad + 1)],
      ['url-safe alphabet', good.replace(/\+/g, '-').replace(/\//g, '_')],
      ['a space inside', good.slice(0, 8) + ' ' + good.slice(8)],
      ['a newline inside', good.slice(0, 76) + '\\n' + good.slice(76)],
    ];
    if (pad > 0) {
      // The last data character carries bits the decoder throws away: any other value of them is a second spelling of the same cell.
      const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const last = bare.length - 1;
      const v = A.indexOf(bare[last]);
      const spare = pad === 2 ? 0b1111 : 0b11;
      assert.equal(v & spare, 0, `class ${n}: canonical has its spare bits zero`);
      for (let x = 1; x <= spare; x++) wrong.push([`spare bits ${x}`, bare.slice(0, last) + A[v | x] + '='.repeat(pad)]);
      assert.equal(hex(Buffer.from(wrong[wrong.length - 1][1], 'base64')), hex(cell), `class ${n}: the lenient decoder gives the same cell for a spare-bit spelling`);
    }
    if (good.includes('+') || good.includes('/')) assert.notEqual(wrong[3][1], good);
    for (const [why, c] of wrong) {
      if (c === good) continue;
      assert.deepEqual(parseCarrierLetter(letter(c)), { cell: null }, `class ${n}: ${why}`);
    }
  }
});

test('L5 ours, canonical, but a length no seal has is { cell: null }', () => {
  for (const n of [0, 1, 347, 349, 1179, 1181, 8347, 8349]) {
    assert.deepEqual(parseCarrierLetter(body(bodyText(b64(cellOf(n))))), { cell: null }, `length ${n}`);
  }
  const huge = body(bodyText('AAAA'.repeat(3000)));
  assert.deepEqual(parseCarrierLetter(huge), { cell: null }, 'over the largest letter, our prefix');
  const hugeSpaced = body(' ' + bodyText('AAAA'.repeat(3000)));
  assert.deepEqual(parseCarrierLetter(hugeSpaced), { cell: null }, 'over the largest letter, our type after a space: still ours (the gate says ours)');
  const hugeOther = body(`{"type":"other","cell":"${'AAAA'.repeat(3000)}"}`);
  assert.equal(parseCarrierLetter(hugeOther), null, 'over the largest letter, another prefix');
});

test('L6 never throws: random bytes and random mutations of good bodies', () => {
  const r = rng(1340);
  for (let i = 0; i < 2000; i++) {
    const b = Uint8Array.from({ length: Math.floor(r() * 120) }, () => Math.floor(r() * 256));
    assert.doesNotThrow(() => parseCarrierLetter(b));
  }
  const goods = CARRIER_SEALED_SIZES.map((n) => encodeCarrierLetter(cellOf(n)));
  for (let i = 0; i < 2000; i++) {
    const b = Uint8Array.from(goods[i % goods.length]);
    const k = 1 + Math.floor(r() * 3);
    for (let j = 0; j < k; j++) b[Math.floor(r() * b.length)] = Math.floor(r() * 256);
    let got: ReturnType<typeof parseCarrierLetter> | undefined;
    assert.doesNotThrow(() => { got = parseCarrierLetter(b); });
    if (got && got.cell) assert.ok(CARRIER_SEALED_SIZES.includes(got.cell.length));
  }
});

test('L7 parse and the gate agree on whose letter it is', () => {
  const t = readFileSync(TRANSPORT, 'utf8');
  const at = t.indexOf('function typeOfBody(body: Uint8Array): string | null {');
  assert.ok(at > 0, 'the transport still has typeOfBody');
  const theirs = t.slice(at, t.indexOf('\n}\n', at) + 2).replace(/\bbody\b/g, 'b');
  const me = readFileSync('src/lib/carrier/carrier-letter.test.ts', 'utf8');
  const mAt = me.indexOf('function typeOfBody(b: Uint8Array): string | null {');
  const mine = me.slice(mAt, me.indexOf('\n}\n', mAt) + 2);
  const norm = (s: string) => s.replace(/\s+/g, '');
  assert.ok(mAt > 0);
  assert.equal(norm(mine), norm(theirs), 'the copy above is the transport\'s typeOfBody, word for word');
  const cellHex = b64(cellOf(1180));
  const inputs = [
    bodyText(cellHex), `{"type":"${CARRIER_LETTER_V1_TYPE}"}`, `{"cell":"${cellHex}","type":"${CARRIER_LETTER_V1_TYPE}"}`,
    `{"type":"${CARRIER_LETTER_V1_TYPE}","cell":"${cellHex.toUpperCase()}"}`, bodyText('AA=='), ' ' + bodyText('AAAA'.repeat(3000)), `{"type":"svrnty-giver-set-v1"}`, '[]', '{', '',
  ].map(body);
  for (const b of inputs) {
    assert.equal(typeOfBody(b) === CARRIER_LETTER_V1_TYPE, parseCarrierLetter(b) !== null, dec.decode(b).slice(0, 50));
  }
});

test('L8 static: the name has no _WIRE_TYPE and the file imports nothing of identity, trust, sync or relay', () => {
  const s = readFileSync(SRC, 'utf8');
  assert.ok(!/_WIRE_TYPE/.test(s));
  const froms = [...s.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
  assert.deepEqual(froms.sort(), ['./body-frame', './update-seal']);
  assert.ok(!/\b(fetch|indexedDB|localStorage|crypto\.subtle)\b/.test(s), 'pure: no I/O');
});

test('L9 the one second spelling over bytes: a byte order mark in front is dropped by the decoder, for the gate and for this reader alike', () => {
  const good = encodeCarrierLetter(cellOf(1180));
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...good]);
  assert.equal(typeOfBody(bom), CARRIER_LETTER_V1_TYPE, 'the gate reads it as ours');
  assert.equal(hex(parseCarrierLetter(bom)!.cell!), hex(cellOf(1180)), 'and so does the bytes reader, with the same cell');
  assert.equal(parseCarrierLetterWire('\uFEFF' + dec.decode(good)), null, 'as text, a mark the decoder left in is not JSON: not ours');
  const two = new Uint8Array([0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf, ...good]);
  assert.equal(parseCarrierLetter(two), null, 'only one mark is dropped');
  assert.equal(typeOfBody(two), null);
});
