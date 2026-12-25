// src/lib/trust/trust-fill.test.ts
// Gate for the body of a Trust cell that carries no message, and for the one length prefix both Trust phases use.
// Run: npx tsx --test src/lib/trust/trust-fill.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as lpTlv from '../crypto/lp-tlv';
import { FILL_BODY_LEN, FILL_TYPE, fillBody, lpBin, lpStr } from './trust-fill';

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

test('FILL: a body is 81 bytes and its first byte is 0x00, every time', () => {
  assert.equal(FILL_BODY_LEN, 81);
  assert.equal(FILL_TYPE, 0);
  for (let i = 0; i < 2000; i++) {
    const b = fillBody();
    assert.ok(b instanceof Uint8Array);
    assert.equal(b.length, 81);
    assert.equal(b[0], 0x00);
  }
});

test('FILL: 10,000 bodies all differ', () => {
  const seen = new Set<string>();
  for (let i = 0; i < 10000; i++) seen.add(hex(fillBody()));
  assert.equal(seen.size, 10000);
});

test('FILL: each of the 80 bytes after the first is random (none is fixed, none is left zero)', () => {
  const samples = Array.from({ length: 64 }, () => fillBody());
  for (let i = 1; i < 81; i++) {
    const values = new Set(samples.map((s) => s[i]));
    assert.ok(values.size > 1, `byte ${i} never changes`);
  }
  // 64 bodies hold 5120 random bytes: every value 0..255 turning up is what a uniform source gives (a 7-bit or text source would not).
  const all = new Set(samples.flatMap((s) => Array.from(s.subarray(1))));
  assert.ok(all.size > 250, `only ${all.size} distinct byte values in 5120 random bytes`);
});

test('FILL: every call returns its own array', () => {
  const a = fillBody();
  const b = fillBody();
  assert.notEqual(a, b);
  assert.notEqual(a.buffer, b.buffer);
  const before = hex(b);
  a.fill(0xff);
  assert.equal(hex(b), before);
  assert.equal(fillBody()[0], 0x00);
});

test('LP: the length prefix is the shared helper itself, not a copy', () => {
  assert.equal(lpBin, lpTlv.lpBin);
  assert.equal(lpStr, lpTlv.lpStr);
});

test('LP: known answers (u32 big-endian length, then the bytes)', () => {
  assert.equal(hex(lpBin(new Uint8Array(0))), '00000000');
  assert.equal(hex(lpBin(Uint8Array.from([0xab]))), '00000001ab');
  assert.equal(hex(lpBin(new Uint8Array(256))).slice(0, 8), '00000100');
  assert.equal(lpBin(new Uint8Array(256)).length, 260);
  assert.equal(hex(lpStr('')), '00000000');
  assert.equal(hex(lpStr('ab')), '000000026162');
  assert.equal(hex(lpStr('\u00e9')), '00000002c3a9', 'a string is counted in UTF-8 bytes, not characters');
});

test('GUARD: the module re-exports the shared length prefix, keeps no second one, and draws only from the platform CSPRNG', () => {
  const src = readFileSync(new URL('./trust-fill.ts', import.meta.url), 'utf8');
  assert.match(src, /export \{ lpBin, lpStr \} from '\.\.\/crypto\/lp-tlv';/);
  assert.doesNotMatch(src, /setUint32|DataView|function lp/, 'no private length prefix');
  assert.match(src, /crypto\.getRandomValues\(new Uint8Array\(FILL_BODY_LEN\)\)/);
  assert.doesNotMatch(src, /Math\.random/);
});
