// src/lib/identity/fake-indexeddb-pin.test.ts
// Mailbox-auth slice 2A-2b: the test double for IndexedDB is a SUPPLY-CHAIN decision, so it is pinned and guarded.
// fake-indexeddb has ONE maintainer and a recent burst of releases. The pin is the year-old release that was read in full (hashes equal to the registry's, no install hooks,
// no network or process imports). It is a devDependency ONLY, never imported by shipped code, and any future BUMP needs the same read first: release age of at least two
// weeks, install hooks, dependencies, and a scan of the code. Do not "fix" a failure of this test by editing the pin or the integrity string without that read.
// Run: npx tsx --test src/lib/identity/fake-indexeddb-pin.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const REPO = join(__dirname, '..', '..', '..');
const PIN = '6.2.5';
const INTEGRITY = 'sha512-CGnyrvbhPlWYMngksqrSSUT1BAVP49dZocrHuK0SvtR0D5TMs5wP0o3j7jexDJW01KSadjBp1M/71o/KR3nD1w==';
const BUMP_RULE = 'Any change to this dependency needs the supply-chain read first (single maintainer): release age of at least 2 weeks, install hooks, dependencies, a scan of the code.';

const json = (rel: string) => JSON.parse(readFileSync(join(REPO, rel), 'utf8'));

test('S12a package.json declares fake-indexeddb EXACTLY, in devDependencies ONLY', () => {
  const pkg = json('package.json');
  assert.equal(pkg.devDependencies?.['fake-indexeddb'], PIN, `devDependencies must hold exactly "${PIN}" (no caret, no tilde, no range). ${BUMP_RULE}`);
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    assert.equal(pkg[field]?.['fake-indexeddb'], undefined, `fake-indexeddb must not be in ${field}`);
  }
});

test('S12b package-lock.json pins fake-indexeddb to the same version, as a dev package, with the integrity string that was read', () => {
  const lock = json('package-lock.json');
  const entry = lock.packages?.['node_modules/fake-indexeddb'];
  assert.ok(entry, 'the lockfile has an entry for fake-indexeddb');
  assert.equal(entry.version, PIN, 'locked version');
  assert.equal(entry.integrity, INTEGRITY, `locked integrity must equal the string that was checked against the registry. ${BUMP_RULE}`);
  assert.equal(entry.dev, true, 'locked as a dev dependency');
  assert.equal(lock.packages?.['']?.devDependencies?.['fake-indexeddb'], PIN, 'the lockfile root entry agrees with package.json');
});

const SHIPPED_ROOTS = ['src', 'app'];
const SOURCE_FILE = /\.(ts|tsx|js|jsx|mjs|cjs)$/;
const TEST_FILE = /\.test\.(ts|tsx|js|jsx|mjs|cjs)$/;
const IMPORTS_FAKE = /(?:from\s*|import\s*\(?\s*|require\s*\(\s*)['"]fake-indexeddb(?:\/[^'"]*)?['"]/;

function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
}

test('S12c no shipped file under src/ or app/ imports fake-indexeddb (only *.test.* files may)', () => {
  const files: string[] = [];
  for (const root of SHIPPED_ROOTS) if (existsSync(join(REPO, root))) walk(join(REPO, root), files);
  const shipped = files.filter((f) => SOURCE_FILE.test(f) && !TEST_FILE.test(f));
  assert.ok(shipped.length > 100, `the scan covers the shipped source (saw ${shipped.length} files; a rename must not turn this into a pass over nothing)`);
  const offenders = shipped.filter((f) => IMPORTS_FAKE.test(readFileSync(f, 'utf8'))).map((f) => f.slice(REPO.length + 1));
  assert.deepEqual(offenders, [], 'shipped code must never import the test double');
  // the detector itself: it must see each import shape it is meant to forbid
  for (const shape of [`import 'fake-indexeddb/auto';`, `import x from "fake-indexeddb";`, `const x = require('fake-indexeddb/auto');`, `await import('fake-indexeddb')`]) {
    assert.match(shape, IMPORTS_FAKE, `the detector sees: ${shape}`);
  }
  assert.doesNotMatch(`import x from 'fake-indexeddb-other';`, IMPORTS_FAKE, 'and it does not fire on a different package name');
});
