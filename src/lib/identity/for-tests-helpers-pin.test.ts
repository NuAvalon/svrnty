// The pass exchange's static pin for test-only helpers, asked for in the security review of the joiner's side.
// A `_...ForTests` helper reaches past a store's guards (it writes a sealed list directly, picks the clock or the id source, or
// hands out secret buffers). Shipped code must never call one: only tests may. So, over every non-test source file under src/,
// app/ and the repo root (the same walk as trust-reader-ratchet.test.ts):
//   P1 no file IMPORTS a `_...ForTests` name;
//   P2 a `_...ForTests` name that appears in a file is DEFINED in that same file (its own definition, or a call to itself there);
//   P3 the pin is not empty: the walk sees the files that define today's helpers, and the pattern finds a known helper in one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const REPO = join(__dirname, '..', '..', '..');
const SOURCE_EXT = /\.(ts|tsx|mjs|js)$/;
const TEST_NAME = /\.(test|selftest)\.(ts|tsx|mjs|js)$/;
const HELPER = /\b_[A-Za-z0-9]+ForTests\b/g;

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) sourceFiles(p, out);
    else if (SOURCE_EXT.test(name) && !TEST_NAME.test(name)) out.push(relative(REPO, p));
  }
  return out;
}

const rootFiles = readdirSync(REPO).filter((n) => !n.startsWith('.') && !statSync(join(REPO, n)).isDirectory() && SOURCE_EXT.test(n) && !TEST_NAME.test(n));
const files = [...sourceFiles(join(REPO, 'src')), ...sourceFiles(join(REPO, 'app')), ...rootFiles];
const text = (f: string): string => readFileSync(join(REPO, f), 'utf8');

/** Is `name` defined in `src` (a function, an async function, a const/let binding, or a method of an object literal or a
 *  class, exported or not)? A method counts only with its body (`name(...) {` or `name(...): T {`), so a bare call doesn't. */
function definesHere(src: string, name: string): boolean {
  return new RegExp(`\\b(?:async\\s+)?function\\s+${name}\\b|\\b(?:const|let)\\s+${name}\\b`).test(src)
    || new RegExp(`^\\s*(?:async\\s+)?${name}\\s*\\([^)]*\\)[ \\t]*(?::[^{;]*)?\\{`, 'm').test(src);
}

test('P1 no non-test file imports a _...ForTests helper', () => {
  const importers = files.filter((f) => /\bimport\b[^;]*\b_[A-Za-z0-9]+ForTests\b/.test(text(f)));
  assert.deepEqual(importers, [], `shipped code imports a test-only helper: ${importers.join(', ')}`);
});

test('P2 every _...ForTests name in a non-test file is defined in that same file', () => {
  const strays: string[] = [];
  for (const f of files) {
    const src = text(f);
    for (const name of new Set(src.match(HELPER) ?? [])) if (!definesHere(src, name)) strays.push(`${f}: ${name}`);
  }
  assert.deepEqual(strays, [], `a test-only helper is referenced outside the file that defines it: ${strays.join('; ')}`);
});

test('P3 the pin is not empty: the walk sees the defining files and the pattern finds a known helper', () => {
  for (const f of ['src/lib/identity/client-store.ts', 'src/lib/sync/mailbox-v2-transport.ts']) assert.ok(files.includes(f), `${f} is scanned`);
  assert.ok(!files.some((f) => TEST_NAME.test(f) || f.includes('node_modules')), 'no test file and no installed package is scanned');
  const found: readonly string[] = text('src/lib/identity/client-store.ts').match(HELPER) ?? [];
  assert.ok(found.includes('_writeSecondSetsForTests'), 'the pattern finds _writeSecondSetsForTests where it is defined');
  assert.ok(definesHere(text('src/lib/identity/client-store.ts'), '_writeSecondSetsForTests'), 'and sees its definition');
  assert.ok(definesHere(text('src/lib/trust/know-session-store.ts'), '_readRowForTests'), 'and sees a method definition');
});

test('P4 a method with its body counts as a definition; a bare call or a type member alone does not', () => {
  assert.ok(definesHere('const s = {\n  async _aForTests(peer) {\n    return 1;\n  },\n};', '_aForTests'));
  assert.ok(definesHere('class C {\n  _bForTests(x: number): number {\n    return x;\n  }\n}', '_bForTests'));
  assert.ok(!definesHere('function run() {\n  _cForTests(1);\n}', '_cForTests'), 'a bare call is not a definition');
  assert.ok(!definesHere('interface P {\n  _dForTests: (peer: string) => Promise<void>;\n}', '_dForTests'), 'a type member is not');
  // ")" and "{" (or ":") on ONE line: a call with no semicolon and a block on the next line is a call (ASI), not a
  // definition; a multi-line parameter list still counts.
  assert.ok(!definesHere('function run() {\n  _eForTests(peer)\n  {\n    return 1;\n  }\n}', '_eForTests'),
    'a call without its semicolon, its block on the next line, is not a definition');
  assert.ok(definesHere('class C {\n  _fForTests(\n    a: string,\n    b: number,\n  ): void {\n  }\n}', '_fForTests'));
});
