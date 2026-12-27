// src/lib/trust/owner-confirmed.test.ts
// Verify by a checkbox, the owner's own tick (a proof, the scan, stays optional). The other-channel path of the sheet drops its paste box: it shows the key, one unchecked box in the owner's own words, and Confirm.
// What it writes is a THIRD stamp method, 'owner_confirmed', because a stored claim says what happened: the owner confirmed, by their own tick, under the code the sheet showed; it names no channel and claims no
// comparison by the app. The scan stays the optional proof and still writes 'in_person'. The store's grant gate reads "a stamp for THIS key, whatever the method" and must keep doing so.
// Run: npx tsx --test src/lib/trust/owner-confirmed.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  buildOwnerVerifyMeta,
  canGrantTrust,
  ownerHasVerified,
  ownerVerifyPersistPatch,
  trustGrantRefused,
} from '@/lib/trust/trust-recipe';
import { VERIFY_SHEET_COPY } from '@/components/verify/verify-copy';
import { codeIsShown, tickBoxEnabled, confirmByTickEnabled } from '@/components/verify/verify-gate';
import { formatFingerprintForVerify } from '@/lib/trust/trust-recipe';

const FP_A = 'a'.repeat(64);
const FP_B = 'b'.repeat(64);
const read = (p: string): string => readFileSync(join(process.cwd(), p), 'utf8');
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
const SHEET = 'src/components/verify/VerifySheet.tsx';

test('O1 the stamp builder writes the third value as given, with the key it is for (lowercase) and a time; nothing else about the method is added', () => {
  const meta = buildOwnerVerifyMeta({ notes: 'stay' }, 'owner_confirmed', FP_A.toUpperCase());
  const stamp = meta.owner_verify as { method: string; fingerprint: string; owner_verified_at: string };
  assert.equal(stamp.method, 'owner_confirmed');
  assert.equal(stamp.fingerprint, FP_A);
  assert.ok(!Number.isNaN(Date.parse(stamp.owner_verified_at)));
  assert.deepEqual(Object.keys(stamp).sort(), ['fingerprint', 'method', 'owner_verified_at']);
  assert.equal(meta.notes, 'stay');
  const patch = ownerVerifyPersistPatch({}, 'owner_confirmed', FP_A);
  assert.equal(patch.owner_verify.method, 'owner_confirmed');
});

test('O2 the stamp is bound to the key it was made for: it counts for that key and not for another (a changed key is unverified again)', () => {
  const stamp = ownerVerifyPersistPatch({}, 'owner_confirmed', FP_A).owner_verify;
  assert.equal(ownerHasVerified({ fingerprint: FP_A, owner_verify: stamp }), true);
  assert.equal(ownerHasVerified({ fingerprint: FP_B, owner_verify: stamp }), false);
  assert.equal(trustGrantRefused(false, true, { fingerprint: FP_B, owner_verify: stamp }), true, 'a Trust grant for the OTHER key is refused');
});

test('O3 the grant gate reads "a stamp for this key" whatever the method: every known value passes, and so does a value no build has heard of', () => {
  for (const method of ['in_person', 'other_channel', 'owner_confirmed', 'a_value_from_a_newer_build']) {
    const stamp = { owner_verified_at: '2026-12-07T00:00:00.000Z', method: method as never, fingerprint: FP_A };
    assert.equal(ownerHasVerified({ fingerprint: FP_A, owner_verify: stamp }), true, method);
    assert.equal(trustGrantRefused(false, true, { fingerprint: FP_A, owner_verify: stamp }), false, `${method}: Trust is allowed after this stamp`);
    assert.deepEqual(canGrantTrust({ fingerprint: FP_A, owner_verify: stamp, trusted: false }), { ok: true }, method);
  }
});

test('O4 the gate source never looks at the method (a gate that branched on it would drop a stamp from a newer or older build)', () => {
  const src = strip(read('src/lib/trust/trust-recipe.ts'));
  const start = src.indexOf('function stampMatchesKey');
  const end = src.indexOf('export function canGrantTrust');
  assert.ok(start > 0 && end > start, 'the gate functions were found');
  assert.doesNotMatch(src.slice(start, end), /\.method\b/, 'stampMatchesKey, ownerHasVerified and trustGrantRefused do not read .method');
});

test('O5 the copy table: the checkbox label is the owner\'s own statement, the paste prompt and the old label are gone', () => {
  assert.equal((VERIFY_SHEET_COPY as Record<string, unknown>).checkedWithThem, "I've checked this code with them, and it's them.");
  assert.equal('pasteCompare' in VERIFY_SHEET_COPY, false);
  assert.equal('codeMatches' in VERIFY_SHEET_COPY, false);
  assert.equal(VERIFY_SHEET_COPY.confirmOther, 'Confirm');
});

test('O6 WIRING (sheet): the other-channel path has NO paste box and writes owner_confirmed; the scan path still writes in_person only after a matching scan', () => {
  const src = strip(read(SHEET));
  assert.doesNotMatch(src, /verify-paste|<textarea|pasteMatch|setPaste|useState\(''\)|extractFingerprintFromScan\(paste|pasteCompare/, 'no paste box, no paste state');
  assert.equal([...src.matchAll(/confirm\('owner_confirmed'\)/g)].length, 1, 'one confirm call for the box');
  assert.doesNotMatch(src, /confirm\('other_channel'\)|method === 'other_channel'/, 'the sheet no longer writes the old value');
  assert.match(src, /if \(method === 'in_person' && !scanMatched\) return;/);
  assert.match(src, /confirm\('in_person'\)/);
  assert.match(src, /type Method = 'in_person' \| 'owner_confirmed';/);
});

test('O7 WIRING (sheet): Confirm and the box go through the one gate (a code shown, the tick, not busy); the box shows the owner\'s sentence', () => {
  const src = strip(read(SHEET));
  assert.match(src, /import \{ confirmByTickEnabled, tickBoxEnabled \} from '\.\/verify-gate';/);
  assert.match(src, /if \(method === 'owner_confirmed'\) \{\s*if \(!confirmByTickEnabled\(grouped, codeMatches, false\)\) return;\s*\}/, 'the confirm function itself refuses without a code shown and the tick');
  assert.match(src, /disabled: !confirmByTickEnabled\(grouped, codeMatches, busy\),\s*onClick: \(\) => void confirm\('owner_confirmed'\),/, 'the button is disabled without a code shown and the tick');
  assert.match(src, /disabled=\{!tickBoxEnabled\(grouped, busy\)\}/, 'the box is disabled with no code shown');
  assert.equal([...src.matchAll(/confirmByTickEnabled\(/g)].length, 2, 'two uses: the guard and the button');
  assert.match(src, /\{VERIFY_SHEET_COPY\.checkedWithThem\}/);
  assert.match(src, /data-testid="verify-code-matches"/);
});

test('O8 WIRING (sheet): the box starts unchecked and only the owner\'s own tap or a reset to false ever sets it (nothing, including the Trust tap that opens the sheet, ticks it)', () => {
  const src = strip(read(SHEET));
  assert.match(src, /const \[codeMatches, setCodeMatches\] = useState\(false\);/);
  const calls = [...src.matchAll(/setCodeMatches\(([^)]*(?:\([^)]*\))?[^)]*)\)/g)].map((m) => m[1].trim());
  assert.ok(calls.length >= 3, `found the calls: ${JSON.stringify(calls)}`);
  for (const arg of calls) assert.ok(arg === 'false' || arg === 'e.target.checked', `setCodeMatches(${arg}) is a reset or the owner's own tick`);
  assert.match(src, /checked=\{codeMatches\}/);
  assert.doesNotMatch(src, /defaultChecked|checked=\{true\}/);
  // the reset on open (and on a changed key) is in the one effect that also clears the path
  assert.match(src, /useEffect\(\(\) => \{\s*if \(!open\) return;[\s\S]*?setCodeMatches\(false\);[\s\S]*?\}, \[open, fingerprint\]\);/);
});

test('O9 WIRING (sheet): the key the box is about is on the sheet before any path is chosen, and the saved line is shown only after a save', () => {
  const src = strip(read(SHEET));
  const fpAt = src.indexOf('data-testid="verify-fingerprint"');
  const firstPath = src.indexOf('{!saved && !path ?');
  assert.ok(fpAt > 0 && firstPath > fpAt, 'the fingerprint element comes before the path buttons and is not inside a path block');
  assert.match(src, /\{saved \? \(\s*<p\s+data-testid="verify-saved"/);
});

test('O10 WIRING (types): every place that carries the method follows the stamp type, so the new value reaches the store', () => {
  for (const [f, re] of [
    ['src/components/ContactManagement.tsx', /handleOwnerVerify = async \(contact: Contact, method: OwnerLocalVerify\['method'\], compared: string\)/],
    ['src/components/TrustMap.tsx', /onOwnerVerify\?: \(edge: TrustEdge, method: OwnerLocalVerify\['method'\], compared: string\) => Promise<void>;/],
    ['src/lib/identity/client-store.ts', /export async function ownerVerifyContact\(id: string, method: OwnerLocalVerify\['method'\], compared: string\)/],
  ] as const) assert.match(strip(read(f)), re, f);
  assert.match(strip(read('src/lib/trust/trust-recipe.ts')), /method: 'in_person' \| 'other_channel' \| 'owner_confirmed';/);
});

test('O11 "a code is shown" means non-blank text: empty, undefined, null and white space are not; the formatter\'s own output for them is not either', () => {
  for (const v of ['', '   ', '\n\t ', formatFingerprintForVerify(''), formatFingerprintForVerify('   '), formatFingerprintForVerify(undefined as never), formatFingerprintForVerify(null as never)]) assert.equal(codeIsShown(v), false, JSON.stringify(v));
  for (const v of [formatFingerprintForVerify(FP_A), 'zz', 'AB:CD']) assert.equal(codeIsShown(v), true, JSON.stringify(v));
});

test('O12 the gate: with no code shown the box AND Confirm are off whatever the tick says; with one, Confirm needs the tick and waits while busy', () => {
  const shown = formatFingerprintForVerify(FP_A);
  for (const grouped of ['', '   ']) {
    for (const ticked of [false, true]) for (const busy of [false, true]) {
      assert.equal(tickBoxEnabled(grouped, busy), false, `box, empty ${JSON.stringify(grouped)} ticked=${ticked} busy=${busy}`);
      assert.equal(confirmByTickEnabled(grouped, ticked, busy), false, `confirm, empty ${JSON.stringify(grouped)} ticked=${ticked} busy=${busy}`);
    }
  }
  assert.equal(tickBoxEnabled(shown, false), true, 'a code is shown: the owner can tick');
  assert.equal(tickBoxEnabled(shown, true), false, 'busy: the box waits');
  assert.equal(confirmByTickEnabled(shown, false, false), false, 'not ticked: Confirm is off');
  assert.equal(confirmByTickEnabled(shown, true, false), true, 'a code shown and ticked: Confirm is on');
  assert.equal(confirmByTickEnabled(shown, true, true), false, 'busy: Confirm waits');
});

test('O13 the gate file is pure: it imports nothing and its code names no store, no fetch, no await', () => {
  const code = strip(read('src/components/verify/verify-gate.ts'));
  assert.doesNotMatch(code, /\bimport\b|\bfetch\b|\bawait\b|\basync\b|indexedDB|localStorage|client-store/);
});
