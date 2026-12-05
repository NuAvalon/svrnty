// src/lib/format/retired-domains.test.ts
//
// The remote mutual-vouch envelope and its signing function are removed. Its domain tag stays as a RETIRED string: the separation tests keep proving that a signature made
// under it is refused everywhere else, and the string is never reused for another meaning.
// Run: npx tsx --test src/lib/format/retired-domains.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import * as envelope from './envelope';

const REPO = join(__dirname, '..', '..', '..');
const RETIRED_TAG = 'svrnty:mutual-vouch:v1';

function files(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) files(p, out);
    else if (/\.(ts|tsx|mjs)$/.test(name)) out.push(relative(REPO, p));
  }
  return out;
}
const all = [...files(join(REPO, 'src')), ...files(join(REPO, 'app'))].filter((f) => f !== 'src/lib/format/retired-domains.test.ts');
const isTest = (f: string): boolean => /\.(test|selftest)\.(ts|tsx|mjs)$/.test(f);
const text = (f: string): string => readFileSync(join(REPO, f), 'utf8');

test('RD1 the mutual-vouch envelope, its signing function and its domain constant are gone: no file in src or app names them', () => {
  const hits = all.filter((f) => /MutualVouchEnvelope|mutualVouchSigningInput|DOMAIN_MUTUAL_VOUCH/.test(text(f)));
  assert.deepEqual(hits, []);
  assert.equal((envelope as Record<string, unknown>).DOMAIN_MUTUAL_VOUCH, undefined);
  assert.equal((envelope as Record<string, unknown>).mutualVouchSigningInput, undefined);
});

test('RD2 the retired string is kept in RETIRED_DOMAINS and appears in NO other non-test file: nothing signs or verifies under it', () => {
  assert.deepEqual([...envelope.RETIRED_DOMAINS], [RETIRED_TAG]);
  const users = all.filter((f) => !isTest(f) && text(f).includes(RETIRED_TAG));
  assert.deepEqual(users, ['src/lib/format/envelope.ts']);
});

test('RD3 a retired tag is never a live one: every live DOMAIN_ constant is distinct and none equals a retired tag', () => {
  const live = Object.entries(envelope).filter(([k, v]) => k.startsWith('DOMAIN_') && typeof v === 'string').map(([, v]) => v as string);
  assert.ok(live.length >= 8, 'the live domain tags are found');
  assert.equal(new Set(live).size, live.length, 'live tags are distinct');
  for (const r of envelope.RETIRED_DOMAINS) assert.equal(live.includes(r), false, `${r} is not a live tag`);
});

test('RD4 the four separation tests still include the retired tags (the coverage did not shrink)', () => {
  for (const f of ['src/lib/trust/agent-cert.test.ts', 'src/lib/trust/agent-cert.verify.test.ts', 'src/lib/trust/org-list.test.ts', 'src/lib/trust/org-list.verify.test.ts']) {
    assert.match(text(f), /\.\.\.RETIRED_DOMAINS/, `${f} spreads RETIRED_DOMAINS into its list of other domains`);
  }
});
