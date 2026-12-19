// src/lib/trust/beacon-gate-wiring.test.ts: G4. Who may build the pair gate, who may build the confirmed port, who may read the stamp for the gate. Static guards over the source, each with a
// control that proves it can fire. The point: a port is never BUILT without a gate, and the gate is never built with another owner's readers.
// Run: npx tsx --test src/lib/trust/beacon-gate-wiring.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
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

test('GW1 only the real-binding file builds the pair gate (createPairGate is named by its definition and by beacon-pair-gate-real.ts, nowhere else); the guard FIRES on a synthetic namer', () => {
  const RE = /\bcreatePairGate\b/;
  assert.deepEqual(namersOf([{ path: '/x/src/lib/new.ts', text: 'const g = createPairGate(deps);' }, { path: '/x/src/lib/c.ts', text: '// createPairGate is the pure gate' }], RE), ['lib/new.ts']);
  assert.deepEqual(namersOf(SRC, RE), ['lib/trust/beacon-pair-gate-real.ts', 'lib/trust/beacon-pair-gate.ts']);
});

test('GW2 only the real-binding file builds the confirmed port the client asks (createBeaconConfirmedPort: its definition in the store and beacon-pair-gate-real.ts); the guard FIRES on a synthetic namer', () => {
  const RE = /\bcreateBeaconConfirmedPort\b/;
  assert.deepEqual(namersOf([{ path: '/x/src/lib/new.ts', text: 'const p = createBeaconConfirmedPort(owner, gate);' }], RE), ['lib/new.ts']);
  assert.deepEqual(namersOf(SRC, RE), ['lib/identity/client-store.ts', 'lib/trust/beacon-pair-gate-real.ts']);
});

test('GW3 only the real-binding file reads a stamp FOR THE GATE (ownerStampNames: its definition in trust-recipe.ts and beacon-pair-gate-real.ts)', () => {
  const RE = /\bownerStampNames\b/;
  assert.deepEqual(namersOf([{ path: '/x/src/lib/new.ts', text: 'ownerStampNames(c, id)' }], RE), ['lib/new.ts']);
  assert.deepEqual(namersOf(SRC, RE), ['lib/trust/beacon-pair-gate-real.ts', 'lib/trust/trust-recipe.ts']);
});

test('GW4 the one builder is the only place the two are paired: the replace asks for it with ONE owner variable, and the real file builds the gate and the base port from the SAME owner argument', () => {
  const intake = text('lib/trust/beacon-key-intake-real.ts');
  assert.match(intake, /confirmed:\s*createGatedBeaconConfirmedPort\(ownerFingerprint[,)]/);
  assert.equal((intake.match(/createGatedBeaconConfirmedPort\(/g) ?? []).length, 1);
  const real = text('lib/trust/beacon-pair-gate-real.ts');
  assert.match(real, /export function createGatedBeaconConfirmedPort\(owner: string/);
  assert.match(real, /createRealPairGate\(owner,/);
  assert.match(real, /basePort\(owner,\s*gate/);
});

test('GW5 the port builder takes the gate as a REQUIRED parameter and refuses a missing one at build (the type and the runtime both)', () => {
  const t = text('lib/trust/beacon-confirmed.ts');
  assert.match(t, /export function createConfirmedPort\(read: \(\) => Promise<unknown>, heldGenerationOf: HeldGenerationOf, gate: PairGateFn/);
  assert.match(t, /typeof gate !== 'function'\) throw/);
  assert.match(text('lib/identity/client-store.ts'), /export function createBeaconConfirmedPort\(ownerFingerprint: string, gate: /);
});

/** the number of top-level arguments of every call of `name(` in a text: brackets are balanced and the contents of '...', "..." and `...` strings (with backslash escapes) are skipped, so a bracket or a comma inside a string cannot end the call or split an argument. Template-literal `${...}` is treated as part of the string (enough for these call sites). */
function callArgCounts(src: string, name: string): number[] {
  const out: number[] = [];
  let i = 0;
  while ((i = src.indexOf(name + '(', i)) >= 0) {
    let k = i + name.length + 1, depth = 1, args = 0, seen = false;
    for (; k < src.length && depth > 0; k++) {
      const c = src[k];
      if (c === "'" || c === '"' || c === '`') {
        seen = true;
        for (k++; k < src.length && src[k] !== c; k++) if (src[k] === '\\') k++;
        continue;
      }
      if (c === '(' || c === '[' || c === '{') depth++;
      else if (c === ')' || c === ']' || c === '}') { depth--; if (depth === 0) break; }
      else if (c === ',' && depth === 1) { args++; seen = false; continue; }
      if (!/\s/.test(c)) seen = true;
    }
    out.push(seen ? args + 1 : args);
    i = k;
  }
  return out;
}

test('GW6 no non-test caller reaches the test seam: every createGatedBeaconConfirmedPort call has at most two arguments (the owner and the reporter), so the readers and the base port cannot be swapped in production; the guard FIRES on a planted three-argument call', () => {
  assert.deepEqual(callArgCounts("x = createGatedBeaconConfirmedPort(owner, (w, e) => log(w, e), { basePort });", 'createGatedBeaconConfirmedPort'), [3]);
  assert.deepEqual(callArgCounts("x = createGatedBeaconConfirmedPort(owner);", 'createGatedBeaconConfirmedPort'), [1]);
  // a closing bracket or a quote INSIDE a string argument must not end the call early (it would under-count and let a third argument through)
  assert.deepEqual(callArgCounts("x = createGatedBeaconConfirmedPort(owner, ')', { basePort });", 'createGatedBeaconConfirmedPort'), [3]);
  assert.deepEqual(callArgCounts('x = createGatedBeaconConfirmedPort(owner, "a\\"),b", `t)${1}`);', 'createGatedBeaconConfirmedPort'), [3]);
  const calls = SRC.filter((f) => rel(f.path) !== 'lib/trust/beacon-pair-gate-real.ts').flatMap((f) => callArgCounts(codeOnly(f.text), 'createGatedBeaconConfirmedPort').map((n) => [rel(f.path), n] as const));
  assert.ok(calls.length >= 1, 'CONTROL: the real caller was found, so the check is not vacuous');
  assert.deepEqual(calls.filter(([, n]) => n > 2), [], 'no production call passes a third argument');
});

test('GW7 the store\'s beaconPairIdFor takes (owner, contact) but the gate\'s reader takes the contact alone: the real file hands it over ONLY through ownerBoundPairIdOf(owner, beaconPairIdFor), never bare; the guard FIRES on a synthetic unbound hand-over', () => {
  const unbound = (t: string) => /pairIdOf\s*:\s*beaconPairIdFor\b/.test(t) || (t.match(/\bbeaconPairIdFor\b/g) ?? []).length !== (t.match(/ownerBoundPairIdOf\(\s*owner\s*,\s*beaconPairIdFor\s*\)/g) ?? []).length + (/import[^;]*\bbeaconPairIdFor\b/.test(t) ? 1 : 0);   // +1 only when the file imports it (the real file no longer does)
  assert.equal(unbound('import { beaconPairIdFor } from "x"; const REAL = { pairIdOf: beaconPairIdFor };'), true);
  assert.equal(unbound('import { beaconPairIdFor } from "x"; const r = ownerBoundPairIdOf(owner, beaconPairIdFor);'), false);
  assert.equal(unbound(text('lib/trust/beacon-pair-gate-real.ts')), false);
});

test('GW8 the gate\'s default pair ids come from ONE index view of the OWNER per check: the real file builds it from `(deps.indexView ?? indexViewFor)(owner)` inside the returned check, and NO other production file passes an `indexView` dep; the guards FIRE on synthetic shapes', () => {
  const realText = text('lib/trust/beacon-pair-gate-real.ts');
  assert.match(realText, /\(deps\.indexView \?\? indexViewFor\)\(owner\)/, 'the default view is the REAL indexViewFor, bound to the gate\'s owner');
  // the view is built INSIDE the per-check function, never at gate creation (a view built once per gate would outlive its check)
  const insideCheck = (t: string) => { const i = t.indexOf('return async (pairId) =>'); const k = t.search(/\(deps\.indexView \?\? indexViewFor\)\(owner\)/); return i >= 0 && k > i; };
  assert.equal(insideCheck(realText), true);
  assert.equal(insideCheck('export function f(owner, deps) { const v = (deps.indexView ?? indexViewFor)(owner); return async (pairId) => v.pairIdFor(pairId); }'), false, 'CONTROL: a view built at gate creation is caught');
  const passesView = (t: string) => /\bindexView\s*:/.test(t) || /\bindexView\s*=/.test(t.replace(/^\s*import .*$/gm, ''));
  assert.equal(passesView('createGatedBeaconConfirmedPort(owner, report, { indexView: fake })'), true, 'CONTROL: a production caller passing a view is caught');
  const callers = SRC.filter((f) => rel(f.path) !== 'lib/trust/beacon-pair-gate-real.ts').filter((f) => passesView(codeOnly(f.text))).map((f) => rel(f.path));
  assert.deepEqual(callers, [], 'no other production file passes an indexView dep');
});
