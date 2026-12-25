// beacon-key-replace-screens: who may show a key replacement, and what each screen hands it. Static guards over the source, each with a control that proves it can fire.
// Run: npx tsx --test src/lib/trust/beacon-key-replace-screens.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

function walk(dir: string, out: Array<{ path: string; text: string }> = []): Array<{ path: string; text: string }> {
  for (const n of readdirSync(dir)) {
    if (n === 'node_modules' || n.startsWith('.')) continue;
    const p = join(dir, n); const st = statSync(p);
    if (st.isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) out.push({ path: p, text: readFileSync(p, 'utf8') });
  }
  return out;
}
const SRC = walk(join(process.cwd(), 'src'));
const codeOnly = (t: string) => t.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).map((l) => l.replace(/\/\/.*$/, '')).join('\n');
const rel = (p: string) => p.replace(/\\/g, '/').split('/src/').pop()!;
const namersOf = (files: Array<{ path: string; text: string }>, re: RegExp) => files.filter((f) => re.test(codeOnly(f.text))).map((f) => rel(f.path)).sort();
const text = (r: string) => codeOnly(SRC.find((f) => rel(f.path) === r)!.text);

const SCREENS = ['components/ContactManagement.tsx', 'components/JoinerCeremony.tsx'];
// the views an in-person exchange renders, some of them to the OTHER person: none may show a key replacement
const EXCHANGE_VIEWS = ['components/Ceremony.tsx', 'components/GrowSheet.tsx', 'components/GrowSurface.tsx', 'components/GrowGatePanel.tsx', 'components/verify/VerifySheet.tsx'];

test('KS1 only the two intake screens import the key replacement and its words: a new importer fails here until it is reviewed (the guard FIRES on a synthetic one)', () => {
  const RE = /beacon-key-intake-real|beacon-key-replace-copy/;
  assert.deepEqual(namersOf([{ path: '/x/src/components/NewView.tsx', text: "import { replaceNotice } from '@/lib/trust/beacon-key-replace-copy';" }], RE), ['components/NewView.tsx']);
  assert.deepEqual(namersOf(SRC, RE), SCREENS);
});

test('KS2 NO LINE in an in-person exchange view: none of the views an exchange renders (some to the OTHER person) imports the key replacement or its words (CONTROL: the files exist, so the check is not vacuous)', () => {
  for (const v of EXCHANGE_VIEWS) {
    assert.ok(existsSync(join(process.cwd(), 'src', v)), `${v} exists`);
    assert.doesNotMatch(text(v), /beacon-key-intake|beacon-key-replace|replaceNotice|replaceContactBeaconKey/, `${v} must not show a key replacement`);
  }
});

test('KS3 the Contacts import replaces only the contact looked up by the card\'s VERIFIED fingerprint, and names the BOOK\'s contact, never the card\'s display name', () => {
  const t = text('components/ContactManagement.tsx');
  assert.match(t, /const existing = await getContactByFingerprint\(fingerprint, contactIdentity\.fingerprint\);/, 'existing is looked up by the card\'s fingerprint, after the binding check refused a mismatch');
  const start = t.indexOf("beaconIntake.verdict === 'replace' && beaconIntake.replace");
  assert.ok(start > 0, 'the replace branch was found');
  const end = Math.min(...['} else if (updateLineAfterBackfill', '} else {'].map((x) => t.indexOf(x, start)).filter((i) => i > 0));
  const branch = t.slice(start, end);                 // the replace clause only: its sibling message (the back-fill result) legitimately names the card
  assert.match(branch, /replaceContactBeaconKey\(fingerprint, \{ contact: existing, next: \{ \.\.\.beaconIntake\.replace, rowKeys \} \}\)/, 'the replace targets `existing`, nothing else, bound to the keys its id was derived from');
  assert.match(branch, /replaceNotice\(replaced, existing\.name\)/, 'the words name the book\'s contact');
  assert.doesNotMatch(branch, /displayName|contactIdentity\.(name|display_name)|card\./, 'never the name the card carries');
  assert.doesNotMatch(branch, /beacon_public_key|beacon_key_generation/, 'and the replace branch itself never names the key fields');
  // ONE back-fill write, and it comes BEFORE the replace (fields are empty for a replace, so it cannot carry the key)
  const whole = t.slice(t.indexOf('backfillsKeyMaterial ||'), t.indexOf('You already have'));
  assert.equal((whole.match(/await updateContact\(/g) ?? []).length, 1, 'one object-form back-fill write');
  assert.ok(whole.indexOf('await updateContact(') < whole.indexOf('replaceContactBeaconKey('), 'the back-fill runs before the replace');
});

test('KS4 the Grow ceremony replaces only the contact looked up by the peer\'s verified fingerprint, names the book\'s contact, and shows the line only on this device\'s own done screen', () => {
  const t = text('components/JoinerCeremony.tsx');
  assert.match(t, /const existing = peer\.fingerprint\s*\?\s*await getContactByFingerprint\(ownerFp, peer\.fingerprint\)/);
  assert.match(t, /replaceNotice\(await replaceContactBeaconKey\(ownerFp, \{ contact: existing, next: \{ \.\.\.beaconIntake\.replace, rowKeys \} \}\), existing\.name\)/);
  assert.match(t, /\{keyNotice && <p style=\{subStyle\}>\{keyNotice\}<\/p>\}/, 'the line is a paragraph of the done screen');
  // Rendered on both done views of a contact already in the book: the sheet's lines (answer sent or not) and the known-giver tail's own lines (blocked or unreadable).
  assert.equal((t.match(/keyNotice/g) ?? []).length, 5, 'the value: declared once and rendered on the two done views (a guard and the text each), nowhere else');
  assert.equal((t.match(/setKeyNotice/g) ?? []).length, 2, 'the setter: declared once and called once, in the replace branch');
  const done = t.slice(t.indexOf("phase === 'done'"));
  assert.ok(done.includes('keyNotice'), 'it renders inside the done phase only');
});

test('KS10 both intake screens hand the decision the id the ROW\'s own keys derive to, and send a signer-only backfill through its own compare-and-set (never the generic update)', () => {
  for (const scr of SCREENS) {
    const t = text(scr);
    assert.match(t, /rowDerivedId\([^;]*\);[\s\S]{0,600}decideBeaconIntake\([^;]*,\s*rowId\)/, `${scr} derives the row id and HANDS it to the decision`);
    assert.equal((t.match(/rowDerivedId\(/g) ?? []).length, 1, `${scr} derives it once`);
    assert.match(t, /beaconIntake\.verdict === 'backfill-signer'[\s\S]{0,300}backfillContactBeaconSigner\(/, `${scr} writes a signer backfill through its own function`);
    assert.match(t, /beaconIntake\.verdict === 'backfill'[\s\S]{0,300}backfillContactBeaconKey\(/, `${scr} writes the key onto an existing row through its own compare-and-set`);
    assert.equal((t.match(/beaconIntake\.fields/g) ?? []).length, scr.includes('Contact') ? 1 : 0, `${scr}: the decision's fields reach only the add of a new contact (a generic update never carries a beacon field)`);
    assert.match(t, /rowKeysOf\(/, `${scr} binds the writes to the keys the id was derived from`);
    assert.ok((t.match(/backfillContactBeaconSigner\(/g) ?? []).length >= 1 && (t.match(/rowKeys/g) ?? []).length >= 4, `${scr} hands the bound keys to BOTH writers`);
    assert.doesNotMatch(t, /beacon_key_signer/, `${scr} never names the signer field itself (K13)`);
  }
});

test('KS14 the Contacts import shows "You already have" when the key backfill was refused and nothing else was written: it captures the compare-and-set\'s answer and picks the line with the one pure rule; the Grow ceremony is unchanged (it only says "already known", true either way)', () => {
  const t = text('components/ContactManagement.tsx');
  assert.match(t, /keyBackfillRefused = !\(await backfillContactBeaconKey\(/, 'the answer of the key backfill is captured');
  assert.match(t, /updateLineAfterBackfill\(keyBackfillRefused, needsGenericWrite\)/, 'the line is chosen by the pure rule, from the refusal and from whether a generic write ran');
  assert.match(t, /=== 'already-have'[\s\S]{0,160}You already have "\$\{displayName\}"\./, 'and the "already have" line is dev\'s own sentence');
  assert.match(t, /Updated "\$\{displayName\}" — their key material is now stored\./, 'CONTROL: the update line still exists for the other case');
  assert.doesNotMatch(text('components/JoinerCeremony.tsx'), /updateLineAfterBackfill/);
});

test('KS12 the Contacts import runs the signer backfill on BOTH of its non-refusing branches (the update branch and the already-have branch): a key held without a signer is fixed by a plain re-share', () => {
  const t = text('components/ContactManagement.tsx');
  assert.equal((t.match(/await backfillSigner\(\)/g) ?? []).length, 2);
});

test('KS11 a signer mismatch (the LOUD verdict) is handled BEFORE any write from the card in both screens, and the loud branch itself writes nothing: no key, no pq, no device mailbox, no pin from such a card', () => {
  for (const scr of SCREENS) {
    // only the intake that calls the decision: skip the helper's own definition line and any write earlier in the file (other import paths)
    const t = text(scr).split('\n').filter((l) => !/const backfillSigner/.test(l)).join('\n');
    const from = t.indexOf('decideBeaconIntake(');
    assert.ok(from > 0, `${scr} calls the decision`);
    const body = t.slice(from);
    const loud = body.indexOf("beaconIntake.verdict === 'loud'");
    assert.ok(loud > 0, `${scr} has the loud branch`);
    const firstWrite = Math.min(...['await updateContact(existing.id', 'await replaceContactBeaconKey(', 'await backfillContactBeaconSigner(', 'await backfillContactBeaconKey(', 'await backfillSigner()', 'await addContact('].map((w) => body.indexOf(w)).filter((i) => i >= 0));
    assert.ok(Number.isFinite(firstWrite), `${scr}: CONTROL: the intake has writes after the decision`);
    assert.ok(loud < firstWrite, `${scr}: the loud branch comes before the first write`);
    const branch = body.slice(loud, loud + 400).split(/\n\s*\} else|\n\s*if \(/)[0];
    assert.doesNotMatch(branch, /updateContact|addContact|replaceContactBeaconKey|backfillContactBeaconSigner|backfillContactBeaconKey|backfillSigner/, `${scr}: the loud branch writes nothing`);
  }
});
