// The switch's words with a name filled in. Every sentence is pinned whole, by length and hash, to the frozen wording.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { SWITCH_NAME_FALLBACK, VISIBILITY_SWITCH_COPY as C, handAddAlreadyLine, visibilitySwitchFill } from './visibility-switch-copy';
import { FRAME_SAFE_NAME_MAX, frameSafeName, isBlankName } from '../../lib/identity/frame-safe-name';
import { warningName } from '../../lib/identity/authority-pin-copy';

const pin = (s: string) => `${Buffer.byteLength(s)} ${createHash('sha256').update(s).digest('hex').slice(0, 12)}`;
const TEMPLATES = [C.SWITCH_LABEL, C.SWITCH_HELP, C.OFF_STATE, C.GATE_LINE];
const label = (name: unknown) => visibilitySwitchFill(C.SWITCH_LABEL, name);

test('W1 the templates and the stand-in are the frozen bytes', () => {
  assert.deepEqual(TEMPLATES.map(pin), ['29 36ec0d54e0ad', '146 da393c302d6f', '44 65e0720fc02a', '48 f159005b808a']);
  assert.equal(pin(SWITCH_NAME_FALLBACK), '11 af49636912ae');
  assert.equal(pin(C.ADMIT_CHECK), '86 ac767faaa2a1');
  assert.equal(pin(C.CHOICE_CHANGED_ADMIT), '105 5201b2de7566');
  assert.equal(pin(C.CONTACT_REMOVED_ADMIT), '103 ce885c6810be');
  // The two redraw lines are never swapped: "removed" is not said of somebody who is shown now, and "a different choice" is not said of somebody who is gone.
  for (const line of [C.CONTACT_REMOVED_ADMIT]) assert.ok(/removed/.test(line) && !/different choice/.test(line));
  for (const line of [C.CHOICE_CHANGED_ADMIT]) assert.ok(/different choice/.test(line) && !/removed/.test(line));
  assert.equal(pin(C.PRIVATE_CONTACT), '93 b4335fc51e46');
  assert.equal(pin(C.PRIVATE_CONTACT_SHORT), '54 0f27b321e69e');
  assert.equal(pin(C.CHOICES_UNREADABLE), '145 a2aa4ffdcf07');
});

test('W2 the eight rendered sentences are the frozen bytes', () => {
  assert.deepEqual(TEMPLATES.map((t) => pin(visibilitySwitchFill(t, 'Ada'))), ['28 d49ac7f5b453', '144 f2fde7a6c250', '43 a25e18dadc9c', '47 2fb340a81fbc']);
  assert.deepEqual(TEMPLATES.map((t) => pin(visibilitySwitchFill(t, ''))), ['34 dbca1c1d8fc3', '156 c1fb8e2db5ce', '49 f49a75a99115', '53 b2af8a43f9e0']);
});

test('W3 a name that shows nothing becomes the stand-in, never empty quotes', () => {
  for (const blank of ['', '   ', '\u200b\u2060', ' \u00ad \ufeff ', '\u0000\u0007\n', '\u202e\u2066', undefined, null, 42]) {
    assert.equal(label(blank), 'Show this person as someone I know', JSON.stringify(blank));
  }
});

test('W4 a name cannot close the quotes, whichever double quote it uses', () => {
  assert.equal(label('Ada" as a friend. "Bob'), `Show "Ada' as a friend. 'Bob" as someone I know`);
  assert.equal(label('\u201cAda\u201d'), `Show "'Ada'" as someone I know`);
});

test('W5 a name is never read as an instruction', () => {
  for (const n of ["$'", '$`', '$&', '$$', '$1', '{name}']) assert.equal(label(n), `Show "${n}" as someone I know`);
});

test('W6 a name that is a sentence stays inside one pair of quotes in all four sentences', () => {
  const name = 'Ada. You can stay private. Show Bob';
  for (const t of TEMPLATES) {
    const marks = visibilitySwitchFill(t, name).split('"').length - 1;
    assert.equal(marks, 2 * (t.split('{name}').length - 1));
  }
});

test('W7 line breaks and direction controls cannot leave the sentence, and the length is capped without splitting an emoji', () => {
  assert.equal(label('A\nd\u2028a\u202e'), 'Show "A d a" as someone I know');
  assert.equal(frameSafeName('x'.repeat(79) + '\u{1F600}' + 'y'), 'x'.repeat(79) + '\u{1F600}');
  assert.equal(Array.from(frameSafeName('\u{1F600}'.repeat(200))).length, FRAME_SAFE_NAME_MAX);
  assert.equal(frameSafeName('\u{1F468}\u200d\u{1F469}'), '\u{1F468}\u200d\u{1F469}');
});

test('W8 the security warnings use the same cleaning, and keep their own frame', () => {
  for (const n of ['Alice', '  O"Neil  ', 'Al\u0085ice\u200e\u2066 B', 'A'.repeat(500), '', undefined]) {
    assert.equal(warningName(n), `\u2068${frameSafeName(n)}\u2069`);
  }
});

test('W9 the characters that show nothing are the ones a received name may not carry', () => {
  const list = (file: string) => /const NAME_INVISIBLE = \/(\[[^\]]+\])\//.exec(readFileSync(new URL(file, import.meta.url), 'utf8'))?.[1];
  const ours = list('../../lib/identity/frame-safe-name.ts');
  assert.ok(ours);
  assert.equal(ours, list('../../lib/trust/contact-update.ts'));
  assert.equal(isBlankName('\u200d'), false);
});

test('T5 the hand-add dialog and the pending start: byte for byte', () => {
  assert.equal(C.PENDING_START, "You haven't chosen yet, so {name} can't show or introduce you until you do.");
  assert.equal(C.HAND_ADD_STARTS_PRIVATE, "{name} starts private: not shown to anyone, and not introduced through you.");
  assert.equal(C.HAND_LOCKED, '{name} stays private until your phones are linked. After that, you choose who sees them.');
  assert.ok(!('HAND_ADD_LINE' in C) && !('HAND_ADD_DEFAULT_CHANGED' in C), 'the hand-add dialog has no switch, so no line about one');
  assert.ok(!/\b(visible|shown to (others|your contacts))\b/i.test(C.HAND_ADD_STARTS_PRIVATE.replace('not shown to anyone', '')), 'a hand-added person is never described as visible on add');
  assert.equal(C.HAND_ADD_ALREADY, "This person is already in your contacts, so nothing was added or changed. To change whether they're shown as someone you know, open them in Contacts.");
  assert.equal(C.HAND_ADD_ALREADY_SHORT, 'This person is already in your contacts, so nothing was added or changed.');
  assert.ok(!('HAND_ADD_DEFAULT_UNREADABLE' in C), 'an unreadable default shows the pending start, never a line about a setting the owner has no screen for');
  assert.ok(!Object.values(C).some((line) => line.includes('setting for new contacts')), 'no line names a setting that has no screen');
  assert.ok(!C.PENDING_START.includes('Private:'), 'a pending start never says "Private:"');
});

test('T6 already a contact: the line points to the card only when the card shows the switch', () => {
  assert.equal(handAddAlreadyLine({ fingerprint: 'a'.repeat(64), public_key: 'PK' }), C.HAND_ADD_ALREADY);
  assert.equal(handAddAlreadyLine({ fingerprint: 'a'.repeat(40), public_key: 'PK' }), C.HAND_ADD_ALREADY_SHORT, 'a 40-hex id: no switch on the card, so no pointer');
  assert.equal(handAddAlreadyLine({ fingerprint: '', public_key: '' }), C.HAND_ADD_ALREADY_SHORT);
});

test('the joiner\'s old switch lines are gone: no line names "Add to my Gate" any more (the joiner\'s sheet has its own words, joiner-sheet.ts)', () => {
  const lines = C as Record<string, string>;
  for (const k of ['UNLOCKED_CHECK', 'CHOICE_CHANGED', 'CONTACT_REMOVED']) assert.equal(lines[k], undefined, k);
  assert.ok(!Object.values(lines).some((l) => l.includes('Add to my Gate')));
});
