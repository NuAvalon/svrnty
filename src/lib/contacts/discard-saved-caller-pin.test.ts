// Who may pass AdmitAnswer.discardSaved: only the joiner's sheet. The Gate's own Admit must never pass it, or a Gate admit would drop a person's saved choice unread.
// Same walk as trust-reader-ratchet.test.ts: every non-test source file under src/, app/ and the repo root.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const REPO = join(__dirname, '..', '..', '..');
const SOURCE_EXT = /\.(ts|tsx|mjs|js)$/;
const TEST_NAME = /\.(test|selftest)\.(ts|tsx|mjs|js)$/;
const ALLOWED = ['src/components/joiner-sheet-accept.ts', 'src/lib/contacts/pending-visibility.ts'];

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

test('C1 only the joiner sheet passes discardSaved (and the store defines it)', () => {
  const users = files.filter((f) => /\bdiscardSaved\b/.test(text(f))).sort();
  assert.deepEqual(users, ALLOWED, `discardSaved named outside the joiner sheet: ${users.join(', ')}`);
});

test('C2 the Gate admit and the old joiner screen never name it (positive control: the walk sees them)', () => {
  for (const f of ['src/components/GrowGatePanel.tsx', 'src/components/JoinerCeremony.tsx']) {
    assert.ok(files.includes(f), `${f} is scanned`);
    assert.ok(!/\bdiscardSaved\b/.test(text(f)), `${f} must not pass discardSaved`);
  }
  assert.ok(/\bdiscardSaved\b/.test(text('src/lib/contacts/pending-visibility.ts')), 'the pattern finds the definition');
});
