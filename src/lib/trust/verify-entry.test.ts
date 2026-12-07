// src/lib/trust/verify-entry.test.ts
// Verify is its own entry on a contact card, beside the Trust button, always reachable for a SVRNTY contact that is not pending. The Trust item still opens the sheet first
// when the owner has not verified, and only then the sheet carries one line saying why. The copy is the reviewed wording: "Verify" / "Verified", and the one-line prompt.
// Run: npx tsx --test src/lib/trust/verify-entry.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { VERIFY_ENTRY_COPY } from '@/components/verify/verify-copy';

const read = (p: string): string => readFileSync(join(process.cwd(), p), 'utf8');
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
const CM = 'src/components/ContactManagement.tsx';
const TM = 'src/components/TrustMap.tsx';
const SHEET = 'src/components/verify/VerifySheet.tsx';

test('V1 the entry copy is exactly the three reviewed strings and nothing else is in the table', () => {
  assert.deepEqual({ ...VERIFY_ENTRY_COPY }, {
    verify: 'Verify',
    verified: 'Verified',
    beforeTrust: 'Before you Trust them, make sure this key is theirs.',
  });
});

test('V2 WIRING (ContactManagement): a Verify entry of its own, for a SVRNTY contact that is not pending, whatever the trust or block state; label flips on the owner\'s stamp; opens the sheet WITHOUT the trust follow-up', () => {
  const src = strip(read(CM));
  assert.match(src, /import \{ VERIFY_ENTRY_COPY \} from '@\/components\/verify\/verify-copy';/);
  assert.match(src, /\{svrn && !pending \? \(\s*<CardMenuItem\s+testId="galaxy-verify"\s+label=\{verified \? VERIFY_ENTRY_COPY\.verified : VERIFY_ENTRY_COPY\.verify\}/);
  const entry = src.slice(src.indexOf('testId="galaxy-verify"'));
  const body = entry.slice(0, entry.indexOf('/>'));
  assert.match(body, /verifiedForTrust\.current = false;/, 'a stale "verified this round" flag is cleared');
  assert.match(body, /setTrustAfterVerify\(false\);/, 'no trust confirm after a plain Verify');
  assert.match(body, /setVerifyOpen\(true\);/);
  assert.match(body, /closeMenu\(\);/);
  assert.doesNotMatch(body, /setTrustAfterVerify\(true\)/);
  assert.doesNotMatch(body, /trustItemShown|isContactBlocked/, 'Verify is not gated by the Trust offer rule or the block flag');
});

test('V3 WIRING (TrustMap): the same entry, for an edge that is not pending and has an owner-verify writer', () => {
  const src = strip(read(TM));
  assert.match(src, /import \{ VERIFY_ENTRY_COPY \} from '@\/components\/verify\/verify-copy';/);
  assert.match(src, /\{!isPending\(focusEdge\) && onOwnerVerify && \(\s*<CardMenuItem\s+testId="galaxy-verify"\s+label=\{ownerHasVerified\(focusEdge\) \? VERIFY_ENTRY_COPY\.verified : VERIFY_ENTRY_COPY\.verify\}/);
  const entry = src.slice(src.indexOf('testId="galaxy-verify"'));
  const body = entry.slice(0, entry.indexOf('/>'));
  assert.match(body, /verifiedForTrust\.current = false;/);
  assert.match(body, /setTrustAfterVerify\(false\);/);
  assert.match(body, /setVerifyOpen\(true\);/);
  assert.match(body, /closeMenu\(\);/);
  assert.doesNotMatch(body, /setTrustAfterVerify\(true\)/);
  assert.doesNotMatch(body, /trustItemShown|blocked/, 'Verify is not gated by the Trust offer rule or the block flag');
});

test('V4 WIRING (sheet): beforeTrust is an optional prop; the one line renders ONLY when it is true, from the copy table, under its own test id', () => {
  const src = strip(read(SHEET));
  assert.match(src, /beforeTrust\?: boolean;/);
  assert.match(src, /\{beforeTrust \? \(\s*<p[^>]*data-testid="verify-before-trust"[^>]*>\{VERIFY_ENTRY_COPY\.beforeTrust\}<\/p>\s*\) : null\}/);
  assert.equal([...src.matchAll(/VERIFY_ENTRY_COPY\.beforeTrust/g)].length, 1, 'the sentence is used once');
});

test('V5 WIRING (both mounts): the sheet is told it was opened from Trust exactly by trustAfterVerify, and nothing else', () => {
  for (const f of [CM, TM]) {
    const src = strip(read(f));
    const mount = src.slice(src.indexOf('<VerifySheet'));
    const props = mount.slice(0, mount.indexOf('onConfirm='));
    assert.match(props, /beforeTrust=\{trustAfterVerify\}/, f);
    assert.equal([...src.matchAll(/<VerifySheet/g)].length, 1, `${f}: one mount`);
  }
});

test('V6 the Trust item itself is unchanged by the Verify entry: still opens the sheet with the trust follow-up when the owner has not verified (CM and TM)', () => {
  const cm = strip(read(CM));
  const tm = strip(read(TM));
  assert.match(cm, /else if \(!verified\) \{\s*verifiedForTrust\.current = false;\s*setTrustAfterVerify\(true\);\s*setVerifyOpen\(true\);\s*\} else setConfirmKind\('trust'\);/);
  assert.match(tm, /else if \(!ownerHasVerified\(focusEdge\)\) \{\s*verifiedForTrust\.current = false;\s*setTrustAfterVerify\(true\);\s*setVerifyOpen\(true\);\s*\} else \{\s*setConfirmKind\('trust'\);\s*\}/);
});
