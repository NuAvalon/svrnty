// src/lib/trust-pilot-flag.test.ts: the build-time value of the trust pilot opt-in, and that next.config.ts inlines it.
// Run: npx tsx --test src/lib/trust-pilot-flag.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { trustPilotOptInFlag } from './trust-pilot-flag';

// PLANT: let any non-empty value count; this goes red.
test('only the exact opt-in "true" gives "true"; unset and every other value give an EMPTY string, never undefined', () => {
  assert.equal(trustPilotOptInFlag({ NEXT_PUBLIC_TRUST_PILOT: 'true' }), 'true');
  assert.equal(trustPilotOptInFlag({}), '');
  for (const v of [undefined, '', 'TRUE', '1', ' true', 'false']) assert.equal(trustPilotOptInFlag({ NEXT_PUBLIC_TRUST_PILOT: v }), '', JSON.stringify(v));
});

// PLANT: add the dev-build check to the function; this goes red.
test('the build domain changes nothing: the value is the opt-in alone, and the gates ask for a dev build themselves', () => {
  for (const domain of [undefined, '', 'svrnty.is', 'dev.svrnty.is', 'example.com']) {
    assert.equal(trustPilotOptInFlag({ NEXT_PUBLIC_SVRNTY_DOMAIN: domain, NEXT_PUBLIC_TRUST_PILOT: 'true' }), 'true', JSON.stringify(domain));
    assert.equal(trustPilotOptInFlag({ NEXT_PUBLIC_SVRNTY_DOMAIN: domain }), '', JSON.stringify(domain));
  }
});

// PLANT: remove the entry from next.config.ts; this goes red.
test('[static] next.config.ts inlines the opt-in through env, ALWAYS defined, computed by the same helper', () => {
  const src = readFileSync(new URL('../../next.config.ts', import.meta.url), 'utf8');
  assert.match(src, /^import \{ trustPilotOptInFlag \} from '\.\/src\/lib\/trust-pilot-flag';$/m);
  assert.match(src, /^ {2}env: \{\n(?: {4}\w+: \w+\(process\.env\),\n)* {4}NEXT_PUBLIC_TRUST_PILOT: trustPilotOptInFlag\(process\.env\),\n(?: {4}\w+: \w+\(process\.env\),\n)* {2}\},$/m);
});
