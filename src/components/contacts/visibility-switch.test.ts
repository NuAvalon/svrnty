// Run: npx tsx --test src/components/contacts/visibility-switch.test.ts
// The per-contact visibility switch slice (Autobots spec v8.2a). Source scans over app/ and src/ —
// the strings are byte-pinned, the boundary is an import grep, and the behavioural anchors pin the
// control flow the screens must have: screen 1 reads/writes through contactVisibilityFor only;
// screen 2 takes its start value from pendingVisibilityFor and writes once via admitWithVisibility;
// screen 3 saves recordPendingVisibility FIRST, on or off, before Confirm runs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { VISIBILITY_SWITCH_COPY, visibilitySwitchFill } from './visibility-switch-copy';

const CWD = process.cwd();
const read = (rel: string): string => readFileSync(join(CWD, rel), 'utf8');
const codeOnly = (t: string): string => t.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== 'node_modules' && name !== '.next') sourceFiles(p, out); continue; }
    if (/\.(ts|tsx)$/.test(name) && !/\.test\.(ts|tsx)$/.test(name) && !/\.d\.ts$/.test(name)) out.push(p);
  }
  return out;
}
const filesWith = (needle: RegExp): string[] =>
  ['app', 'src'].flatMap((r) => (existsSync(join(CWD, r)) ? sourceFiles(join(CWD, r)) : [])).filter((f) => needle.test(codeOnly(readFileSync(f, 'utf8')))).map((f) => f.slice(CWD.length + 1)).sort();

const COPY = 'src/components/contacts/visibility-switch-copy.ts';
const SWITCH = 'src/components/contacts/VisibilitySwitch.tsx';
const DIALOG = 'src/components/contacts/ContactDetailDialog.tsx';
const GATE = 'src/components/GrowGatePanel.tsx';
const JOINER = 'src/components/JoinerCeremony.tsx';
const SCREENS = [DIALOG, GATE, JOINER];

test('T5 exact strings — one owner, byte for byte', () => {
  assert.equal(VISIBILITY_SWITCH_COPY.SWITCH_LABEL, 'Show {name} as someone I know');
  assert.equal(
    VISIBILITY_SWITCH_COPY.SWITCH_HELP,
    'People you both know can see that you know each other, and {name} can introduce you. Only if {name} allows it too. You still choose who to accept.',
  );
  assert.equal(VISIBILITY_SWITCH_COPY.OFF_STATE, "Private: {name} can't show or introduce you.");
  assert.equal(VISIBILITY_SWITCH_COPY.GATE_LINE, 'Before you connect: you can keep {name} private.');
  assert.equal(VISIBILITY_SWITCH_COPY.SAVE_ERROR, "Couldn't save. Try again.");
});

test('T5 strings live in exactly one source file', () => {
  const carriers = filesWith(/Show \{name\} as someone I know|People you both know can see that you know each other|can\'t show or introduce you|can keep \{name\} private|Couldn\'t save\. Try again/);
  assert.deepEqual(carriers, [COPY]);
});

test('T4 no identifiers — no rendered string interpolates a fingerprint, id or email', () => {
  const copy = codeOnly(read(COPY));
  assert.equal(/fingerprint|email|peer_fingerprint/.test(copy), false, 'copy module must never name an identifier');
  const sw = codeOnly(read(SWITCH));
  assert.equal(/fingerprint|\.id\b|email/.test(sw), false, 'the control never sees identifiers');
  // the fill fallback is words, never an identifier
  assert.equal(visibilitySwitchFill('x {name} y', ''), 'x them y');
  assert.equal(visibilitySwitchFill('n={name}', '  Alice  '), 'n=Alice');
  assert.equal(visibilitySwitchFill('{name}', 'a'.repeat(200)).length, 80, 'bound the injected name');
  assert.equal(visibilitySwitchFill('{name}', 'Al\nice'), 'Alice', 'control chars strip');
});

test('T13 old label gone — "Keep this contact out of your network" appears nowhere', () => {
  assert.deepEqual(filesWith(/Keep this contact out of your network/), []);
});

test('T13 migration — old stored bit maps through the module, not a second control', () => {
  const d = codeOnly(read(DIALOG));
  assert.equal(d.includes('per_contact_private'), false, 'dialog must not re-implement the stored bit');
  // inside the slice's screens the bit is reachable only through the module — no second control
  for (const f of SCREENS) {
    const src = codeOnly(read(f));
    assert.equal(src.includes('per_contact_private'), false, `${f} must not touch the stored bit directly`);
  }
});

test('T7 accessibility — role, state, name, description, gate order', () => {
  const sw = read(SWITCH);
  assert.match(sw, /role="switch"/);
  assert.match(sw, /aria-checked=\{checked\}/);
  assert.match(sw, /aria-label=\{label\}/, 'accessible name is the filled SWITCH_LABEL');
  assert.match(sw, /aria-describedby=\{helpId\}/);
  // GATE_LINE renders before the switch button in DOM order
  const gateIdx = sw.indexOf('GATE_LINE');
  const btnIdx = sw.indexOf('role="switch"');
  assert.ok(gateIdx !== -1 && btnIdx !== -1 && gateIdx < btnIdx, 'GATE_LINE reads before the button');
});

test('T1 default-on — with no pending choice, the switch starts on in all three screens', () => {
  // screen 1 renders the stored getVisible value (module default is visible)
  assert.match(read(DIALOG), /on: stored/);
  // screen 2 maps 'none' to ON
  assert.match(read(GATE), /v === 'on' \|\| v === 'none'\) setVis\(\{ read: 'ready', on: true \}\)/, 'gate: no pending choice starts ON');
  // screen 3 is a local pre-Confirm choice initialised ON
  assert.match(read(JOINER), /useState\(true\)/, 'joiner switch defaults ON');
});

test('T2 gate order — GATE_LINE + switch sit above the Admit/Confirm control', () => {
  for (const [f, action] of [[GATE, 'grow-gate-admit-confirm'], [JOINER, 'join-add-to-gate']] as const) {
    const src = read(f);
    const swIdx = src.indexOf('<VisibilitySwitch');
    const actIdx = src.indexOf(action);
    assert.ok(swIdx !== -1 && actIdx !== -1 && swIdx < actIdx, `${f}: switch must render before ${action}`);
  }
});

test('T9 gate atomicity — one write, never admit followed by setVisible', () => {
  const g = codeOnly(read(GATE));
  assert.match(g, /await admitWithVisibility\(focus, vis\.on, \{/, 'the gate screen calls the one provided write');
  assert.equal(g.includes('admitGateArrival'), false, 'screen 2 never calls admitGateArrival itself');
  assert.equal(g.includes('setVisible'), false, 'screen 2 never sequences a second write');
  const j = codeOnly(read(JOINER));
  assert.equal(j.includes('setVisible'), false, 'screen 3 never writes the contact bit');
});

test('T14 failed save — SAVE_ERROR and the stored/recorded value stands', () => {
  const d = read(DIALOG);
  assert.match(d, /catch \{[\s\S]*?setVis\(\(v\) => \(\{ \.\.\.v, saving: false, saveError: true \}\)\)/, 'a failed write keeps the stored value + raises SAVE_ERROR');
  assert.equal(/vis\.on = |on: next|on: !|setVisOn\(next\)/.test(d), false, 'the tapped value is never rendered');
  // screen 2: an admitWithVisibility reject surfaces SAVE_ERROR and the sheet stays open
  assert.match(read(GATE), /catch \(e: any\) \{\s*setVisSaveError\(true\)/, 'screen 2 reject -> SAVE_ERROR');
});

test('T17 failed read — OFF and unavailable until a read succeeds', () => {
  const d = read(DIALOG);
  assert.match(d, /read: 'error'[\s\S]*?on: false/, 'read failure renders OFF');
  assert.match(d, /disabled=\{vis\.read === 'error'/, 'a failed read leaves the control unchangeable');
  assert.match(d, /vis\.read === 'pending' \? null/, 'the switch is absent until getVisible resolves');
  // screen 2: same contract on the pendingVisibilityFor read
  const g = read(GATE);
  assert.match(g, /vis\.read === 'pending' \? null/, 'gate switch absent until the read resolves');
  assert.match(g, /disabled=\{vis\.read === 'error' \|\| busy\}/, 'a failed read leaves the switch unchangeable');
  assert.match(g, /disabled=\{busy \|\| vis\.read === 'pending'\}/, 'Admit waits for the start-value read');
});

test('T8 boundary — screens import only the provided calls', () => {
  // the bound factory is the ONE permitted contact-visibility import, in every screen it appears;
  // on its result only .getVisible / .setVisible are ever called (a mutant other member must fail)
  for (const f of SCREENS) {
    const src = read(f);
    for (const m of src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'([^']*contact-visibility[^']*)'/g)) {
      assert.equal(m[2], '@/lib/contacts/contact-visibility-bound', `${f}: only the bound module is imported`);
      assert.deepEqual(m[1].split(',').map((x) => x.trim()), ['contactVisibilityFor'], `${f}: only the bound factory enters the component`);
    }
    const methods = [...src.matchAll(/contactVisibilityFor\([^)]*\)\.(\w+)/g)].map((m) => m[1]);
    assert.ok(methods.every((m) => m === 'getVisible' || m === 'setVisible'), `${f}: only getVisible/setVisible called, saw ${methods}`);
  }
  // screens 2 and 3 never WRITE the stored bit — only .getVisible for the existing-contact display
  for (const f of [GATE, JOINER]) {
    const methods = [...read(f).matchAll(/contactVisibilityFor\([^)]*\)\.(\w+)/g)].map((m) => m[1]);
    assert.ok(methods.every((m) => m === 'getVisible'), `${f}: gate screens call only getVisible, saw ${methods}`);
  }
  // screens 2 and 3: the provided calls come only from the pending-visibility module
  const g = read(GATE);
  assert.match(g, /import\s*\{\s*admitWithVisibility,\s*pendingVisibilityFor\s*\}\s*from\s*'@\/lib\/contacts\/pending-visibility'/);
  const j = read(JOINER);
  assert.match(j, /import\s*\{\s*recordPendingVisibility\s*\}\s*from\s*'@\/lib\/contacts\/pending-visibility'/);
  for (const f of SCREENS) {
    const src = codeOnly(read(f));
    assert.equal(/updateContactIf|applyVisibility|readVisibility|share_settings\s*[:=]|per_contact_private/.test(src), false, `${f}: no store/metadata access for this feature`);
  }
  // mutant check: no component reaches the raw contact-visibility module; pending-visibility
  // imports live only in the two gate screens
  assert.equal(filesWith(/from '[^']*contact-visibility'/).filter((f) => /components\//.test(f)).length, 0);
  assert.equal(filesWith(/from '[^']*pending-visibility'/).filter((f) => /components\//.test(f)).join(','), [GATE, JOINER].sort().join(','));
});

test('T18 screen 3 saves ALWAYS — the recordPendingVisibility call takes the live switch value', () => {
  const j = codeOnly(read(JOINER));
  // the same await runs whether the switch is on or off: one call site, argument is visOn
  const calls = [...j.matchAll(/await recordPendingVisibility\((\w+),\s*visOn\)/g)];
  assert.equal(calls.length, 1, 'exactly one recordPendingVisibility call site, always with the live value');
  assert.equal(calls[0][1], 'peer', 'the ceremony object is passed, never a name or id built here');
  // it runs before the rest of Confirm (the unlock prompt and the gate write)
  const recordIdx = j.indexOf('await recordPendingVisibility');
  const unlockIdx = j.indexOf('if (!isSessionUnlocked())');
  const gateIdx = j.indexOf('await enqueueGateArrival');
  assert.ok(recordIdx !== -1 && recordIdx < unlockIdx && recordIdx < gateIdx, 'the record is FIRST inside Confirm');
});

test('T19 screen 3 reject — a failed record never reaches Confirm', () => {
  const j = read(JOINER);
  assert.match(
    j,
    /await recordPendingVisibility\(peer, visOn\);\s*\} catch \{\s*setVisSaveError\(true\);\s*return;/,
    'a recordPendingVisibility reject raises SAVE_ERROR and returns before the Confirm body',
  );
});

test('T20 screen 2 start-value matrix — existing contact shows stored; else pendingVisibilityFor maps', () => {
  const g = read(GATE);
  assert.match(g, /await getContactByFingerprint\(ownerFp, a\.fingerprint\)/, 'screen 2 learns contact-ness first');
  assert.ok(g.indexOf('getContactByFingerprint') < g.indexOf('pendingVisibilityFor(a)'), 'the stored-value read precedes the pending read');
  assert.match(g, /await contactVisibilityFor\(ownerFp\)\.getVisible\(existing\.fingerprint\)/, 'an existing contact shows its STORED value, keyed by fingerprint');
  assert.match(g, /if \(v === 'off'\) setVis\(\{ read: 'ready', on: false \}\)/, "'off' starts OFF");
  assert.match(g, /v === 'on' \|\| v === 'none'[^O]*on: true/, "'on' and 'none' start ON");
  assert.match(g, /else setVis\(\{ read: 'error', on: false \}\)/, 'an unknown value starts OFF and unchangeable');
  assert.match(g, /\} catch \{[\s\S]*?setVis\(\{ read: 'error', on: false \}\)/, 'a reject starts OFF and unchangeable');
  // the read is keyed to the arrival itself
  assert.match(g, /await pendingVisibilityFor\(a\)/);
});

test('T21 Admit fields kept — the sheet fields ride the one write', () => {
  const g = read(GATE);
  assert.match(g, /await admitWithVisibility\(focus, vis\.on, \{\s*name,[\s\S]*?tags: parseTagList\(tags\),[\s\S]*?notes,[\s\S]*?\}\)/, 'the Admit sheet fields (name/tags/notes) are passed to the one write');
});

test('T22 existing contact, never reopened — gate screens never write the stored bit', () => {
  for (const f of [GATE, JOINER]) {
    const src = codeOnly(read(f));
    assert.equal(src.includes('setVisible'), false, `${f}: no direct bit write — 'on' can never reopen a private contact`);
  }
  // screen 2 renders the stored value for an existing contact, not the default
  assert.match(read(GATE), /setVis\(\{ read: 'ready', on: stored \}\)/);
});

test('T23 existing contact, made private — screen 3 records off through the provided call', () => {
  const j = codeOnly(read(JOINER));
  // screen 3's only write for the feature is recordPendingVisibility — off is applied at once by
  // the call itself (only-more-private); a screen that wrote the bit directly would fail T8/T22
  assert.match(j, /await recordPendingVisibility\(peer, visOn\)/);
  assert.equal(j.includes('setVisible'), false, 'off must not be written by the screen');
});
