// src/lib/trust/m1j-dark-pins.test.ts : M1j-a lands DARK.
// The joiner's new flow had NO shipped caller until the screen piece: now exactly ONE screen drives it, the joiner's sheet (JoinerCeremony.tsx, with its pure helpers
// joiner-sheet-commit.ts and joiner-sheet-accept.ts). Any other importer turns this file red and forces that review. The pass exchange itself stays dark: the gate is
// a literal false in the source (DK2), so the sheet's Accept makes the contact and the lens rows, and no set.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { isPassExchangeLive } from '@/lib/claim-gates';

const SRC = join(__dirname, '..', '..');
function files(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== 'node_modules') files(p, out); }
    else if (/\.(ts|tsx)$/.test(name) && !/\.test\.tsx?$/.test(name) && !/\.spec\.tsx?$/.test(name)) out.push(p);
  }
  return out;
}
const MODULES = ['trust/joiner-accept', 'trust/joiner-accept-real', 'components/joiner-sheet', 'trust/pass-exchange-state', 'lenses/lens-grant-rows'];
// The only shipped importer allowed: joiner-accept-real.ts may import joiner-accept (its own types). Nothing else.
// joiner-sheet.ts may take the state's TYPE (import type, checked below): the sheet itself has no importer (pinned here), so nothing runs through it.
const SCREEN = 'components/JoinerCeremony.tsx';
const ALLOWED: Record<string, string[]> = {
  'trust/joiner-accept': ['lib/trust/joiner-accept-real.ts', SCREEN, 'components/joiner-sheet-commit.ts'],
  'trust/joiner-accept-real': [SCREEN],
  'components/joiner-sheet': [SCREEN, 'components/joiner-sheet-accept.ts'],
  'trust/pass-exchange-state': ['components/joiner-sheet.ts', SCREEN],
  'lenses/lens-grant-rows': [SCREEN],
};

test('DK1 only the joiner\'s sheet imports the joiner\'s new flow (one screen, its two pure helpers; nothing else)', () => {
  const all = files(SRC);
  for (const m of MODULES) {
    const base = m.split('/').pop() as string;
    const re = new RegExp(`from\\s+['"][^'"]*/${base}['"]|import\\(\\s*['"][^'"]*/${base}['"]\\s*\\)`);
    const importers = all.filter((f) => re.test(readFileSync(f, 'utf8'))).map((f) => relative(SRC, f)).sort();
    assert.deepEqual(importers, (ALLOWED[m] ?? []).slice().sort(), `${m}: shipped importers`);
  }
});

test('DK2 the gate is Know\'s one switch in the source, and false when called', () => {
  assert.equal(isPassExchangeLive(), false);
  const src = readFileSync(join(SRC, 'lib', 'claim-gates.ts'), 'utf8');
  const body = src.slice(src.indexOf('export function isPassExchangeLive(): boolean {'));
  assert.match(body, /^export function isPassExchangeLive\(\): boolean \{\s*return isKnowLive\(\);\s*\}/, 'the body is exactly Know\'s one switch (know-live.test.ts holds what turns it on)');
});

test('DK3 control: the pin sees a real importer (an existing shipped module is found)', () => {
  const re = /from\s+['"][^'"]*\/claim-gates['"]/;
  assert.ok(files(SRC).some((f) => re.test(readFileSync(f, 'utf8'))), 'the scan finds importers when there are some');
});

test('DK4 the sheet takes only the TYPE of the pass-exchange reading, never the function', () => {
  const sheet = readFileSync(join(SRC, 'components', 'joiner-sheet.ts'), 'utf8');
  const lines = sheet.split('\n').filter((l) => /pass-exchange-state['"]/.test(l));
  assert.equal(lines.length, 1);
  assert.match(lines[0], /^import type \{/, 'import type only');
});

test('DK5 recording a lens grant sends nothing: no shipped file calls the lens sender or its deposit builders', () => {
  const all = files(SRC).filter((f) => !f.endsWith(join('lib', 'lenses', 'lens-send.ts')));
  for (const fn of ['buildLensDeposits', 'sendLensDeposits', 'buildLensHelloDeposits']) {
    const re = new RegExp(`\\b${fn}\\b`);
    assert.deepEqual(all.filter((f) => re.test(readFileSync(f, 'utf8'))).map((f) => relative(SRC, f)), [], `${fn}: no shipped caller`);
  }
  // control: the scan does find a lens-send function that IS used
  assert.ok(all.some((f) => /\blensForSend\b/.test(readFileSync(f, 'utf8'))), 'control: lensForSend has shipped callers');
});
