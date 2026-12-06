// Run: npx tsx --test src/components/contacts/visibility-switch.test.ts
// The per-contact visibility switch slice (Autobots spec). Source scans over app/ and src/ — the
// strings are byte-pinned, the boundary is an import grep, and the behavioural anchors pin the
// control flow the screens must have (awaited read, stored-value render, atomic gate write).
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

test('T1 default-on — a contact with no stored setting renders ON (module default)', () => {
  // the module's DEFAULT_VISIBLE=true makes an absent setting read 'visible' — the screen must render
  // the getVisible result directly, no inversion, and the gate screens initialise ON.
  assert.match(read(DIALOG), /on: stored/);
  for (const f of [GATE, JOINER]) assert.match(read(f), /useState\(true\)/, `${f} gate switch defaults ON`);
});

test('T2 gate order — GATE_LINE + switch sit above the Admit/Confirm control', () => {
  for (const [f, action] of [[GATE, 'grow-gate-admit-confirm'], [JOINER, 'join-add-to-gate']] as const) {
    const src = read(f);
    const swIdx = src.indexOf('<VisibilitySwitch');
    const actIdx = src.indexOf(action);
    assert.ok(swIdx !== -1 && actIdx !== -1 && swIdx < actIdx, `${f}: switch must render before ${action}`);
  }
});

test('T9 gate atomicity — the write runs only after Admit/Confirm resolves', () => {
  const g = read(GATE);
  const admitIdx = g.indexOf('await admitGateArrival');
  const setIdx = g.indexOf('await contactVisibilityFor');
  assert.ok(admitIdx !== -1 && setIdx > admitIdx, 'setVisible must follow admitGateArrival — an Admit failure writes nothing');
  const j = read(JOINER);
  const jSet = j.indexOf('await contactVisibilityFor');
  const jDone = j.indexOf("setPhase('done')");
  assert.ok(jSet !== -1 && jSet < jDone, 'joiner setVisible precedes done only inside the action');
});

test('T14 failed save — the switch returns to the stored value and shows SAVE_ERROR', () => {
  const d = read(DIALOG);
  assert.match(d, /catch \{[\s\S]*?setVis\(\(v\) => \(\{ \.\.\.v, saving: false, saveError: true \}\)\)/, 'a failed write keeps the stored value + raises SAVE_ERROR');
  assert.equal(/vis\.on = |on: next|on: !|setVisOn\(next\)/.test(d), false, 'the tapped value is never rendered');
});

test('T17 failed read — OFF and unavailable until a read succeeds', () => {
  const d = read(DIALOG);
  assert.match(d, /read: 'error'[\s\S]*?on: false/, 'read failure renders OFF');
  assert.match(d, /disabled=\{vis\.read === 'error'/, 'a failed read leaves the control unchangeable');
  assert.match(d, /vis\.read === 'pending' \? null/, 'the switch is absent until getVisible resolves');
});

test('T8 boundary — screens import only the bound feature calls', () => {
  for (const f of SCREENS) {
    const src = read(f);
    for (const m of src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'([^']*contact-visibility[^']*)'/g)) {
      assert.equal(m[2], '@/lib/contacts/contact-visibility-bound', `${f}: only the bound module is imported`);
      const names = m[1].split(',').map((x) => x.trim());
      assert.deepEqual(names, ['contactVisibilityFor'], `${f}: only the bound factory enters the component`);
    }
    assert.equal(/updateContactIf|applyVisibility|readVisibility|share_settings\s*[:=]|per_contact_private/.test(codeOnly(src)), false, `${f}: no store/metadata access for this feature`);
  }
  // mutant check: a component reaching for the raw module or the store must fail this test
  assert.equal(filesWith(/from '[^']*contact-visibility'/).filter((f) => /components\//.test(f)).length, 0);
});
