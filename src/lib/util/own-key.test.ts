// src/lib/util/own-key.test.ts
// A map keyed by text from outside (a fingerprint, a code) is read by OWN keys only and written so that "__proto__" is an ordinary key. The CLI giver keeps its Gate map as a plain JSON object (in its script); every read and write of it goes through these two helpers.
// Run: npx tsx --test src/lib/util/own-key.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { ownValue, setOwn } from './own-key';

const KEYS = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'];

test('K1 ownValue finds only OWN keys: a name every object has is not found, a real key is, null and undefined maps give undefined', () => {
  const m: Record<string, number> = JSON.parse('{"real":1}');
  for (const k of KEYS) assert.equal(ownValue(m, k), undefined, k);
  assert.equal(ownValue(m, 'real'), 1);
  assert.equal(ownValue(undefined, 'real'), undefined);
  assert.equal(ownValue(null, 'real'), undefined);
});

test('K2 setOwn makes an OWN key even for "__proto__": it stringifies, parses back as itself, and changes no prototype', () => {
  const protoBefore = Object.getOwnPropertyNames(Object.prototype).sort().join(',');
  for (const k of KEYS) {
    const m: Record<string, { n: number }> = {};
    setOwn(m, 'real', { n: 1 });
    setOwn(m, k, { n: 2 });
    const round = JSON.parse(JSON.stringify(m)) as Record<string, { n: number }>;
    assert.deepEqual(ownValue(round, k), { n: 2 }, `${k}: comes back as itself`);
    assert.deepEqual(ownValue(round, 'real'), { n: 1 }, `${k}: the real key is untouched`);
    assert.deepEqual(Object.keys(round).sort(), ['real', k].sort(), `${k}: two own keys`);
  }
  assert.equal(Object.getOwnPropertyNames(Object.prototype).sort().join(','), protoBefore);
});

test('K3 the CLI giver reads and writes its Gate map ONLY through the helpers: none of the direct-index forms it used is left in its script', () => {
  const scripts = readdirSync(join(process.cwd(), 'scripts')).filter((n) => /^[a-z]+-comm\.ts$/.test(n)); // the one command-line comms script, found by the shape of its name
  assert.equal(scripts.length, 1, 'exactly one command-line comms script');
  const src = readFileSync(join(process.cwd(), 'scripts', scripts[0]), 'utf8');
  assert.ok(src.includes('ownValue(') && src.includes('setOwn('), 'the helpers are used');
  for (const form of ['loadGate()[', 'g[o][arrival.fingerprint] =', 'if (!g[o])', 'g[owner.fingerprint]?.[fp]']) assert.equal(src.includes(form), false, `direct form still present: ${form}`);
  const direct = src.match(/\b(bag|g)\[[^\]]+\]\s*=(?!=)/g) ?? [];
  assert.deepEqual(direct, [], 'no assignment INTO a gate map by index is left: every write goes through setOwn');
});
