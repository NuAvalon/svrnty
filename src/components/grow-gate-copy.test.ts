// Run: npx tsx --test src/components/grow-gate-copy.test.ts
// The Gate panel shows a sentence chosen by the SITE, never an error's own text (copy ledger row 232b). The sentences are pinned byte for byte here, apart from the module that holds
// them; the component is checked as source (the repo has no component renderer).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { errorTag } from '@/lib/error-tag';
import { ContactRefused } from '@/lib/identity/client-store';
import { DB_UPGRADE_BLOCKED_MESSAGE, DbUpgradeBlocked } from '@/lib/db-upgrade-blocked';
import { GROW_GATE_FAILURE_MESSAGES, growGateFailureMessage, type GrowGateFailureSite } from './grow-gate-copy';

const HERE = dirname(fileURLToPath(import.meta.url));
const code = (rel: string): string => readFileSync(join(HERE, rel), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');
const HOSTILE = 'x"\n‮<b>Failed to fetch';
const SITES: ReadonlyArray<readonly [GrowGateFailureSite, string]> = [
  ['dismiss', "Dismissing didn't finish. Check your Gate before you try again."],
];
const quiet = <T,>(fn: () => T): { out: T; logged: unknown[][] } => {
  const logged: unknown[][] = [];
  const real = console.error; console.error = (...a: unknown[]) => { logged.push(a); };
  try { return { out: fn(), logged }; } finally { console.error = real; }
};

test('GG1 the one sentence is the copy owner\'s words, byte for byte (ledger row 232b), plain ASCII, and is all there is', () => {
  for (const [site, s] of SITES) { assert.equal(GROW_GATE_FAILURE_MESSAGES[site], s, site); assert.ok(/^[\x20-\x7e]+$/.test(s), `${site} is pure ASCII`); }
  assert.deepEqual(Object.keys(GROW_GATE_FAILURE_MESSAGES).sort(), SITES.map(([s]) => s).sort());
  assert.ok(Object.isFrozen(GROW_GATE_FAILURE_MESSAGES));
});

test('GG2 any other error shows the site\'s fixed sentence and none of the thrower\'s text; it is logged ONCE, by class name and code only (the exact arguments)', () => {
  for (const [site, s] of SITES) {
    const { out, logged } = quiet(() => growGateFailureMessage(new TypeError(HOSTILE), site));
    assert.equal(out, s);
    assert.ok(!out.includes('‮') && !out.includes('<b>') && !out.includes('Failed to fetch'));
    assert.deepEqual(logged, [[`Grow gate ${site} failed:`, 'TypeError']]);
  }
  const named = Object.assign(new Error(HOSTILE), { name: 'Evil‮\n"name', code: 'c\nx' });
  const r = quiet(() => growGateFailureMessage(named, 'dismiss'));
  assert.deepEqual(r.logged, [['Grow gate dismiss failed:', errorTag(named)]]);
  for (const v of [HOSTILE, undefined, null, { message: 'x' }]) for (const [site, s] of SITES) assert.equal(quiet(() => growGateFailureMessage(v, site)).out, s);
});

test('GG3 THE COMPONENT: no error text is read, dismissing uses the site map, letting somebody in has none, and the old fallbacks are gone', () => {
  const gp = code('GrowGatePanel.tsx');
  assert.ok(!/\.message\b/.test(gp), 'no .message left in the Gate panel');
  assert.equal(gp.split("import { growGateFailureMessage } from './grow-gate-copy';").length - 1, 1);
  assert.equal(gp.split("setError(describeAtRestError(e) ?? growGateFailureMessage(e, 'dismiss'));").length - 1, 1);
  assert.equal((gp.match(/describeAtRestError\(/g) ?? []).length, 2, 'admit and dismiss use the fixed line: a failed dismiss may already have released the invite place');
  assert.equal((gp.match(/describeAtRestUnchangedError\(/g) ?? []).length, 1, 'only the read-only list uses the no-change form');
  assert.equal((gp.match(/growGateFailureMessage\(/g) ?? []).length, 1);
  assert.ok(!gp.includes('Could not admit them.') && !gp.includes('Could not dismiss.'), 'the old fallbacks are gone');
  assert.ok(!gp.includes("didn't finish"), 'the sentences live only in the copy module');
});

test('GG5 dismissing writes no contact, so a refusal is not mapped there (if one can ever reach it, this fails and the site must map it)', () => {
  assert.equal(quiet(() => growGateFailureMessage(new ContactRefused('binding', 'x'), 'dismiss')).out, GROW_GATE_FAILURE_MESSAGES.dismiss);
});

test('GG6 a blocked database upgrade shows THE one sentence, is not logged as an unknown failure, and is recognised by code only', () => {
  for (const [site] of SITES) {
    const a = quiet(() => growGateFailureMessage(new DbUpgradeBlocked(), site));
    assert.equal(a.out, DB_UPGRADE_BLOCKED_MESSAGE, site);
    assert.deepEqual(a.logged, []);
    assert.equal(quiet(() => growGateFailureMessage({ code: 'db-upgrade-blocked' }, site)).out, DB_UPGRADE_BLOCKED_MESSAGE, `${site} by code`);
    assert.equal(quiet(() => growGateFailureMessage(new Error(DB_UPGRADE_BLOCKED_MESSAGE), site)).out, GROW_GATE_FAILURE_MESSAGES[site], `${site}: the sentence as plain text is not a code`);
  }
});

test('GG7 the copy module imports only the two leaf modules (error-tag, db-upgrade-blocked), so the Gate panel pulls in no store code through it', () => {
  const src = code('grow-gate-copy.ts');
  const specs = [...src.matchAll(/(?:^|[\s;])import\s+(?:[^'"()]*?\s+from\s+)?['"]([^'"]+)['"]/g), ...src.matchAll(/\b(?:import|require)\s*\(\s*['"]([^'"]+)['"]/g)].map((m) => m[1]).sort();
  assert.deepEqual(specs, ['@/lib/db-upgrade-blocked', '@/lib/error-tag']);
});
