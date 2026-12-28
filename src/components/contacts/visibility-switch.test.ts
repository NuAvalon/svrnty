// The visibility switch: what a check of the source text can hold. The exact strings, which calls each screen may make and in which order, that the old
// label is gone, and that the stored flag isn't read upside down. What the screens SHOW is tested by rendering them, not here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

import { SWITCH_NAME_FALLBACK, VISIBILITY_SWITCH_COPY, visibilitySwitchFill } from './visibility-switch-copy';
import { readVisibility } from '@/lib/contacts/contact-visibility';

const SRC = join(__dirname, '..', '..');

const read = (rel: string): string => readFileSync(join(SRC, rel), 'utf8');

// ---- T5: the exact strings, byte for byte -----------------------------------------------

test('T5: SWITCH_LABEL is byte-exact', () => {
  assert.equal(VISIBILITY_SWITCH_COPY.SWITCH_LABEL, 'Show {name} as someone I know');
});

test('T5: SWITCH_HELP is byte-exact', () => {
  assert.equal(
    VISIBILITY_SWITCH_COPY.SWITCH_HELP,
    'People you both know can see that you know each other, and {name} can introduce you. ' +
      'Only if {name} allows it too. You still choose who to accept.',
  );
});

test('T5: OFF_STATE is byte-exact', () => {
  assert.equal(VISIBILITY_SWITCH_COPY.OFF_STATE, "Private: {name} can't show or introduce you.");
});

test('T5: GATE_LINE is byte-exact', () => {
  assert.equal(VISIBILITY_SWITCH_COPY.GATE_LINE, 'Before you connect: you can keep {name} private.');
});

test('T5: SAVE_ERROR is byte-exact', () => {
  assert.equal(VISIBILITY_SWITCH_COPY.SAVE_ERROR, "Couldn't save. Try again.");
});

test('T5: the strings live in ONE source file — the screens never restate them', () => {
  for (const rel of ['components/contacts/ContactVisibilityControl.tsx', 'components/ContactManagement.tsx', 'components/GrowGatePanel.tsx', 'components/JoinerCeremony.tsx']) {
    const body = read(rel);
    for (const line of Object.values(VISIBILITY_SWITCH_COPY)) {
      // A screen that restates a string verbatim (instead of filling it through the copy file) is a second source.
      assert.ok(
        !body.includes(`'${line}'`) && !body.includes(`"${line}"`),
        `${rel} restates a switch string — the copy file is the one source`,
      );
    }
  }
});

// ---- T4: no identifiers — the fill never falls back to a fingerprint, id or email --------

test('T4: the fill fallback is never a fingerprint, hex id or email', () => {
  for (const template of Object.values(VISIBILITY_SWITCH_COPY)) {
    for (const blank of ['', '   ']) {
      const filled = visibilitySwitchFill(template, blank);
      // A blank name becomes a word, never a hex string, an id or an email shape.
      assert.ok(!/[0-9a-f]{16,}/i.test(filled), 'the fallback reads as a hex id');
      assert.ok(!filled.includes('@'), 'the fallback reads as an email');
      assert.ok(!filled.includes('{name}'), 'an unfilled template leaks through');
      const count = (text: string, part: string) => text.split(part).length - 1;
      assert.equal(count(filled, SWITCH_NAME_FALLBACK), count(template, SWITCH_NAME_FALLBACK) + count(template, '{name}'));
    }
    const bounded = visibilitySwitchFill(template, 'x'.repeat(500));
    // {name} can appear twice in a template; each insertion is at most 80 characters and its two quotes.
    assert.ok(bounded.length - template.length <= 2 * 82, 'the fill is unbounded');
  }
});

test('T4: the fill strips control characters and bounds length', () => {
  const nastyName = ('a\u0007b' + 'c'.repeat(200)).repeat(2);
  const filled = visibilitySwitchFill(VISIBILITY_SWITCH_COPY.SWITCH_LABEL, nastyName);
  // eslint-disable-next-line no-control-regex
  assert.ok(!/[\u0000-\u001f\u007f]/.test(filled), 'control characters survive the fill');
  assert.ok(filled.length <= VISIBILITY_SWITCH_COPY.SWITCH_LABEL.length + 82, 'the fill is unbounded');
});

// ---- T13: the old label is gone, and the migration mapping is not inverted ---------------

const sourcesUnder = (dir: string): string[] => {
  const out: string[] = [];
  for (const ent of readdirSync(join(SRC, dir), { withFileTypes: true })) {
    const rel = `${dir}/${ent.name}`;
    if (ent.isDirectory()) out.push(...sourcesUnder(rel));
    else if (/\.(ts|tsx)$/.test(ent.name) && !/\.test\.tsx?$/.test(ent.name)) out.push(rel);
  }
  return out;
};

// The one file that still holds the old label is a dialog nothing draws. Both halves are checked: if somebody draws it again, there would be two controls for one setting.
const UNUSED_DIALOG = 'components/contacts/ContactDetailDialog.tsx';

test('T13: no screen carries the old label "Keep this contact out of your network"', () => {
  for (const rel of sourcesUnder('components')) {
    if (rel !== UNUSED_DIALOG) assert.ok(!read(rel).includes('Keep this contact out of your network'), `${rel} still carries the old toggle label`);
  }
});

test('T13: nothing draws the old contact dialog', () => {
  const files = [...sourcesUnder('components'), ...sourcesUnder('lib'), ...sourcesUnder('../app')];
  assert.ok(files.length > 300, `only ${files.length} files were searched`);
  const using = (name: string) => files.filter((rel) => !rel.endsWith(`/${name}.tsx`) && new RegExp(`/${name}['"]|<${name}\\b`).test(read(rel)));
  assert.ok(using('ContactVisibilityControl').length > 0, 'this search cannot find a component that IS used');
  assert.deepEqual(using('ContactDetailDialog'), []);
});

test('T13 migration: a contact already "kept out" renders OFF; one nobody asked renders OFF too; only an answered "shown" renders ON', () => {
  // The mapping at the storage layer: the owner's answer is what shows a person. An inverted mapping must fail.
  assert.equal(readVisibility({ share_settings: { per_contact_private: true } }), 'hidden');
  assert.equal(readVisibility({ share_settings: { per_contact_private: false } }), 'hidden', 'a stored false means nothing');
  assert.equal(readVisibility({ share_settings: { know_choice: 'shown', per_contact_private: false } }), 'visible');
  assert.equal(readVisibility({ share_settings: { know_choice: 'shown', per_contact_private: true } }), 'hidden', 'the flag always wins');
  assert.equal(readVisibility({ share_settings: {} }), 'hidden');
  assert.equal(readVisibility(undefined), 'hidden');
  assert.equal(readVisibility(null), 'hidden');
});

// ---- T8: the boundary --------------------------------------------------------------------

test('T8: the switch and its words import nothing from grow-gate / trust modules and never name AdmitOptions', () => {
  for (const rel of [
    'components/contacts/VisibilitySwitch.tsx',
    'components/contacts/visibility-switch-copy.ts',
  ]) {
    // Comments may NAME the forbidden module (the rule text lives in the header); imports may not.
    const body = read(rel)
      .replace(/\/\*\*[\s\S]*?\*\//g, ' ')
      .replace(/\/\/[^\n]*/g, ' ');
    assert.ok(!body.includes('grow-gate'), `${rel} reaches for grow-gate`);
    assert.ok(!body.includes('AdmitOptions'), `${rel} names AdmitOptions`);
    assert.ok(!body.includes("@/lib/trust/"), `${rel} imports a trust module`);
  }
});

const SCREENS = {
  'components/contacts/ContactVisibilityControl.tsx': ['setContactVisibility(', 'storedContactVisibility('],
  'components/GrowGatePanel.tsx': ['visibilityStart(', 'settleVisibility(', 'admitWithVisibility('],
  // The joiner's sheet is its Admit: it reads its start without the saved switch entry, and its one commit is admitWithVisibility (through acceptSheet).
  'components/JoinerCeremony.tsx': ['joinerVisibilityStart(', 'acceptSheet(', 'admitWithVisibility'],
};

test('T8: each screen makes its own calls, and none writes the switch directly', () => {
  for (const [rel, calls] of Object.entries(SCREENS)) {
    const body = read(rel);
    for (const call of calls) assert.ok(body.includes(call), `${rel} never calls ${call}`);
    // A direct write would skip the lock and leave somebody on the server's allowed list.
    assert.ok(!body.includes('.setVisible('), `${rel} writes the switch directly`);
    // getVisible answers "hidden" for a contact it couldn't read: right for a gate, false on a screen.
    assert.ok(!body.includes('contactVisibilityFor('), `${rel} shows an answer that can't tell hidden from unreadable`);
    assert.ok(!body.includes('AdmitOptions'), `${rel} names AdmitOptions`);
  }
  // Nothing on the joiner's sheet saves a switch entry for later, and its start never reads one.
  const joiner = read('components/JoinerCeremony.tsx');
  for (const gone of ['recordPendingVisibility', 'settleVisibility(', 'enqueueGateArrival']) assert.ok(!joiner.includes(gone), `the joiner's sheet still uses ${gone}`);
  assert.doesNotMatch(joiner, /\bvisibilityStart\(/, 'the joiner reads the start that includes a saved entry');
});

test('T8/T9: screen 2 never sequences Admit and setVisible — the one call is admitWithVisibility', () => {
  const body = read('components/GrowGatePanel.tsx');
  assert.ok(body.includes('admitWithVisibility('), 'screen 2 does not call admitWithVisibility');
  assert.ok(!body.includes('admitGateArrival('), 'screen 2 still calls Admit directly');
  assert.ok(body.includes("if (!focus || busy !== 'no' || !visAnswered || confirmBlock) return;"), 'Admit can run before the switch is on the screen, or while a Block question is open');
  assert.ok(body.includes("disabled={busy !== 'no' || !visAnswered || confirmBlock}"), 'the Admit button works before the switch is on the screen, or while a Block question is open');
});

test('screen 2: the decision names the value that is admitted, and a tab that has to start again locks first and stays busy', () => {
  const whole = read('components/GrowGatePanel.tsx');
  const from = whole.indexOf('const onAdmit = async');
  assert.ok(from !== -1, 'the Admit function moved: look at this test again');
  const body = whole.slice(from, whole.indexOf('const onDismiss = async', from));
  const at = (text: string) => { const i = body.indexOf(text); assert.ok(i !== -1, `missing: ${text}`); return i; };
  // A lock that emptied this sheet leaves no value to trust: unless the owner answered since, the decision starts from "not read" and shows the switch again.
  const shownAtTap = 'const shownAtTap = !vis.touched && lockInvalidatedSheet.current ? VISIBILITY_UNKNOWN : vis;';
  const order = [at(shownAtTap), at('await settleVisibility(shownAtTap, {'), at('visibleAtOnce: true'), at('(await getActiveFingerprint()) === ownerFp'), at('write: ({ on, expected, answered, defaultState, kind, savedNo }) =>'), at('return admitWithGiverSet(ownerFp, person, async (more) => {'), at('identityOutcome = await admitWithVisibility(person, on, { name, tags: parseTagList(tags), notes }, expected, { answered, defaultState, kind, savedNo }, more, {});')];
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  assert.ok(!body.includes('vis.on'), 'the value on the screen is admitted instead of the one the decision named');
  assert.ok(!body.replace(shownAtTap, '').includes('vis.touched'), 'whether the owner answered comes from the decision (the one place that knows), never from the screen\'s own flag');
  // Lock first; then busy again, because the lock itself frees the sheet; then the reload.
  const leaving = [at('lockSession();'), at("setBusy('writing'); // after the lock"), at('window.location.reload();')];
  assert.deepEqual(leaving, [...leaving].sort((a, b) => a - b));
});

test('screen 2: only a real lock invalidates the sheet — effect cleanup cannot make a first Admit tap a no-op', () => {
  const body = read('components/GrowGatePanel.tsx');
  const from = body.indexOf('const stop = subscribeSessionLock(clearDecrypted);');
  assert.ok(from !== -1, 'the lock subscription moved: look at this test again');
  const tail = body.slice(from, body.indexOf('}, []);', from));
  const r = tail.indexOf('return () => {');
  assert.ok(r !== -1, 'the lock effect cleanup moved: look at this test again');
  const cleanup = tail.slice(r);
  assert.ok(cleanup.includes('invalidateContinuations();'), 'cleanup still invalidates sheet and decrypted-queue continuations');
  assert.ok(!cleanup.includes('clearDecrypted();'), 'cleanup is not a lock: it must not run the lock wipe');
  assert.ok(!cleanup.includes('lockInvalidatedSheet.current = true'), "React StrictMode's mount cleanup is not a lock; only the lock listener may invalidate the shown value");
});

test('screen 2: the sentence under the switch is the one for this sheet, between the switch and the button', () => {
  const body = read('components/GrowGatePanel.tsx');
  assert.ok(body.includes('{LINES[checkSwitch]}</p>}'));
  const lines = body.slice(body.indexOf('const LINES'), body.indexOf('};', body.indexOf('const LINES')));
  for (const k of ['UNLOCKED_CHECK: VISIBILITY_SWITCH_COPY.ADMIT_CHECK', 'CHOICE_CHANGED: VISIBILITY_SWITCH_COPY.CHOICE_CHANGED_ADMIT', 'CONTACT_REMOVED: VISIBILITY_SWITCH_COPY.CONTACT_REMOVED_ADMIT']) assert.ok(lines.includes(k), `the Admit sheet says its own words for ${k}`);
  const at = (s: string) => { const i = body.indexOf(s); assert.ok(i > 0, `missing: ${s}`); return i; };
  assert.ok(at('<VisibilitySwitch') < at('{checkSwitch && ') && at('{checkSwitch && ') < at('data-testid="grow-gate-admit-confirm"'), 'the line says "the switch above"');
  for (const wrong of [/SWITCH_COPY\.UNLOCKED_CHECK\b/, /SWITCH_COPY\.CHOICE_CHANGED\b/, /SWITCH_COPY\.CONTACT_REMOVED\b/]) assert.doesNotMatch(body, wrong, `it names the other screen's button: ${wrong}`);
});

const acceptBody = (): string => {
  const whole = read('components/JoinerCeremony.tsx');
  const from = whole.indexOf('const acceptPick = useCallback');
  const to = whole.indexOf('const finishBlocked = useCallback');
  assert.ok(from !== -1 && to > from, 'the Accept function moved: look at this test again');
  return whole.slice(from, to);
};

test('screen 3: the sheet is drawn only from an open book; Accept asks the key gates, then the ONE decision-and-commit, then the same owner, and only "done" sends', () => {
  const whole = read('components/JoinerCeremony.tsx');
  const draw = whole.slice(whole.indexOf('const drawSheet = useCallback'), whole.indexOf('const knownChecks = useCallback'));
  const d = (t: string) => { const i = draw.indexOf(t); assert.ok(i !== -1, `drawSheet, missing: ${t}`); return i; };
  assert.ok(d("if (!isSessionUnlocked()) { setRow('unknown'); return; }") < d('await getContactByFingerprint(') && d('await getContactByFingerprint(') < d('await joinerVisibilityStart(ownerFp, peer)'), 'drawn before the unlock');
  // A lock during the reads: the last read is followed by the same question, before anything is put on the screen.
  assert.ok(d('await loadLensGrants(ownerFp)') < d("if (!isSessionUnlocked()) { setRow('unknown'); setDrawn(null); return; }") && d("if (!isSessionUnlocked()) { setRow('unknown'); setDrawn(null); return; }") < d('setRow(sheetRow('), 'a late answer draws the sheet on a locked book');
  const body = acceptBody();
  const at = (text: string) => { const i = body.indexOf(text); assert.ok(i !== -1, `missing: ${text}`); return i; };
  const order = [at('await keyGateAtWrite('), at('await assertKeysUnchanged();'), at('await acceptSheet(pick, row, drawn, {'), at('(await getActiveFingerprint()) === ownerFp'), at("if (end.step === 'stopped') return;"), at("if (end.step !== 'done') {"), at('const carried = end.result.carried;'), at('depositJoinerResponse(')];
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
  const leaving = [at('lockSession();'), at('onStartOver();')];
  assert.ok(leaving[0] < leaving[1], 'it starts over with the old key still open');
});

test('screen 3: until the sheet is drawn there is no switch; drawn, it shows the start and moves only after "Change what they see", with no sentence about what is set', () => {
  const body = read('components/JoinerCeremony.tsx');
  assert.match(body, /\) : row !== 'unknown' \? \(\s*renderSheet\(\)/);
  assert.ok(body.includes('setSwitchOn(start.visible);'));
  assert.ok(body.includes('checked={switchOn}'));
  assert.ok(body.includes("disabled={!(stage === 'confirm' && pickKind === 'change') || adding}"));
  assert.ok(!body.includes('showOffState'));
});

test('screen 3: every end but "done" returns before anything is sent, and a tap counts as the owner\'s choice', () => {
  const body = acceptBody();
  assert.match(body, /if \(end\.step === 'redraw'\) \{\s*\/\/[^\n]*\n\s*await drawSheet\(\);\s*setSheetNote\(JOINER_SHEET_COPY\.sheetChanged\);\s*return;\s*\}/);
  assert.match(body, /if \(end\.step !== 'done'\) \{\s*if \(isStaleTab\(end\.error\)\) return startAgain\(\);/);
  assert.match(body, /setError\(visibilityStopMessage\(end\.error\) \?\? joinerFailureMessage\(end\.error, 'accept'\)\);\s*return;\s*\}\s*\/\/ Committed\./);
  assert.ok(body.includes("{ kind: 'switch', on: switchOn }"), 'the switch as tapped is the answer');
  const sheet = read('components/JoinerCeremony.tsx');
  const at = (s: string) => { const i = sheet.indexOf(s); assert.ok(i > 0, `missing: ${s}`); return i; };
  assert.ok(at('<VisibilitySwitch') < at('{note}') && at('{note}') < at('data-testid="join-sheet-accept"'), 'the line says "check what they\'ll see, then tap Accept"');
  assert.ok(sheet.includes('<OneJoin key={JSON.stringify([round, code, keyFragment])} '), 'a changed link can keep the person before it on the screen');
});

test('screen 3: the sentence under the sheet is the one the decision named', () => {
  const body = read('components/JoinerCeremony.tsx');
  assert.ok(body.includes('data-testid="join-sheet-note">{sheetNote}</p>'));
  assert.equal((body.match(/setSheetNote\(/g) ?? []).length, 3); // cleared by a tap, set by a redraw, set by a lens that moved
});

test('screen 1: the live contact card holds the switch, for the open owner and the contact on the card, with the name as it is', () => {
  const body = read('components/ContactManagement.tsx');
  assert.ok(body.includes('<ContactVisibilityControl ownerFp={fingerprint} contactFp={focused.fingerprint} name={focused.name} />'));
});

test('screen 1: the switch is a block of its own, above the share boxes', () => {
  const body = read('components/ContactManagement.tsx');
  const at = (text: string) => { const i = body.indexOf(text); assert.ok(i !== -1, `missing: ${text}`); assert.equal(body.indexOf(text, i + 1), -1, `twice: ${text}`); return i; };
  const block = at('data-testid="contact-visibility-block"');
  const control = at('<ContactVisibilityControl ');
  const boxes = at('data-testid="contact-share-settings"');
  assert.ok(block < control && control < boxes);
  assert.ok(body.slice(control, boxes).includes('</div>'), 'the block is closed before the boxes begin');
});

test('screen 1: "Open visibility" cannot be changed while the contact is private (it does nothing then), and its stored tick stays visible', () => {
  const body = read('components/ContactManagement.tsx');
  assert.ok(body.includes("disabled={key === 'open_visibility' && (!edgeTrusted(focused) || !!share.per_contact_private)}"));
  assert.ok(body.includes('checked={!!share[key]}'));
});

test('screen 1: one mount belongs to one person', () => {
  assert.ok(read('components/contacts/ContactVisibilityControl.tsx').includes('<OnePerson key={`${props.ownerFp}:${props.contactFp}`} {...props} />'));
});

test('screen 1: the tapped value goes into the save and nowhere else, and a late answer is dropped', () => {
  const whole = read('components/contacts/ContactVisibilityControl.tsx');
  const from = whole.indexOf('const onToggle');
  assert.ok(from !== -1, 'the toggle moved: look at this test again');
  const body = whole.slice(from, whole.indexOf('\n  };\n', from));
  assert.equal((body.match(/\bnext\b/g) ?? []).length, 2); // the parameter, and the one call that saves it
  assert.ok(body.includes('setContactVisibility(ownerFp, contactFp, next)'));
  assert.ok(body.includes('if (turn.current === mine) setVis(after);'));
});

test('screen 1: the "Private" sentence needs a successful read', () => {
  assert.match(read('components/contacts/ContactVisibilityControl.tsx'), /showOffState=\{vis\.read === 'ready'\}/);
});

test('screens 2 and 3: a private contact cannot be moved there, and the sentence about the value stands between the switch and the button', () => {
  for (const [rel, button] of [['components/GrowGatePanel.tsx', 'data-testid="grow-gate-admit-confirm"']]) {
    const body = read(rel);
    const at = (s: string) => { const i = body.indexOf(s); assert.ok(i > 0, `${rel}, missing: ${s}`); return i; };
    assert.ok(body.includes('disabled={!canMove(vis) || '), `${rel} lets it move`);
    assert.ok(at('<VisibilitySwitch') < at('{VISIBILITY_SWITCH_COPY[standing]}') && at('{VISIBILITY_SWITCH_COPY[standing]}') < at(button), rel);
  }
  // The joiner's sheet draws no switch at all for somebody already in the book ("Change" there moves the lens only).
  assert.match(read('components/JoinerCeremony.tsx'), /\{!known && \(\s*\/\/[^\n]*\n\s*<VisibilitySwitch/);
});

test('screens 2 and 3: a stop shows its own sentence or "couldn\'t save", never both, and only a failed read takes the value off the screen', () => {
  for (const rel of ['components/GrowGatePanel.tsx']) {
    const body = read(rel);
    assert.match(body, /if \(end\.step === 'unread'\) setVis\(VISIBILITY_UNKNOWN\);\s*const own = admitBlockedMessage\(end\.error\) \?\? describeAtRestError\(end\.error\) \?\? visibilityStopMessage\(end\.error\);\s*setError\(own\);\s*setVisSaveError\(own === null\);/, rel);
    assert.equal((body.match(/setVisSaveError\(true\)/g) ?? []).length, 0, rel);
  }
  // The joiner's sheet: one sentence per stop, its own or the joiner's failure line; the start shown stays, because every Accept reads again and redraws when it differs.
  const joiner = read('components/JoinerCeremony.tsx');
  assert.ok(!joiner.includes('setVisSaveError'), 'the joiner screen has no separate "couldn\'t save" line any more');
});
