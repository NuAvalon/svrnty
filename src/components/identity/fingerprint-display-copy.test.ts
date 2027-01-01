// Piece 1 (jan1 brief): a whole fingerprint — shown with spaces, copied in one action.
//   - The copy is exactly the full lowercase hex, nothing else (also past 64 chars).
//   - No middle dot (U+00B7) in any shown form.
//   - formatFingerprintForVerify is byte-for-byte unchanged for a fixed input set.
// Run: npx tsx --test src/components/identity/fingerprint-display-copy.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { formatKeyGroups, fingerprintCopyText } from './SovereignIdentityCard';
import { formatFingerprintGroups } from '../encrypt-decrypt/encrypt-decrypt-text';
import { formatFingerprintForVerify } from '@/lib/trust/trust-recipe';

const FP64 = 'a1b2c3d4'.repeat(8); // exactly 64 hex chars — a real sha256 fingerprint length
const FP80 = FP64 + '0123456789abcdef'; // longer than 64 characters

test('the copy action gives exactly the full lowercase hex, nothing else', () => {
  assert.equal(fingerprintCopyText(FP64), FP64);
  assert.equal(fingerprintCopyText(FP64.toUpperCase()), FP64);
  assert.equal(fingerprintCopyText(FP80), FP80, 'whole for a fingerprint longer than 64 characters');
  assert.equal(fingerprintCopyText(''), '');
  // separators somebody pasted never make it onto the clipboard
  assert.equal(fingerprintCopyText(FP64.slice(0, 8) + ' ' + FP64.slice(8)), FP64);
});

test('the owner card shows every character in groups of four with a space, never a middle dot', () => {
  const shown = formatKeyGroups(FP64);
  assert.ok(!shown.includes('·'), 'no U+00B7 in the shown form');
  assert.equal(shown.replace(/ /g, ''), FP64, 'every character, not the first 32');
  assert.equal(shown, FP64.match(/.{1,4}/g)!.join(' '), 'groups of four joined by a single space');
  const shownLong = formatKeyGroups(FP80);
  assert.equal(shownLong.replace(/ /g, ''), FP80, 'every character past 64 too');
});

test('the encrypt/decrypt shown form has no middle dot and keeps every shown character', () => {
  const shown = formatFingerprintGroups(FP64);
  assert.ok(!shown.includes('·'), 'no U+00B7');
  assert.equal(shown.replace(/ /g, ''), FP64);
  assert.equal(shown, FP64.match(/.{1,4}/g)!.join(' '));
});

test('formatFingerprintForVerify is byte-for-byte unchanged for a fixed input set', () => {
  // Snapshot of the frozen KEEP surface: uppercase hex, groups of four, single spaces.
  const cases: Array<[string, string]> = [
    [FP64, FP64.toUpperCase().match(/.{1,4}/g)!.join(' ')],
    ['', ''],
    ['abc', 'abc'],
    ['a1b2c3d4', 'A1B2 C3D4'],
    ['zz' + FP64, FP64.toUpperCase().match(/.{1,4}/g)!.join(' ')],
  ];
  for (const [input, want] of cases) assert.equal(formatFingerprintForVerify(input), want);
});

test('no middle-dot joiner survives in the three display sites', () => {
  for (const file of [
    'src/components/identity/SovereignIdentityCard.tsx',
    'src/components/encrypt-decrypt/encrypt-decrypt-text.ts',
    'app/dev/seals/page.tsx',
  ]) {
    const s = readFileSync(file, 'utf8');
    assert.ok(!s.includes("join('·')") && !s.includes('join("·")'), `${file}: no middle-dot joiner`);
  }
});
