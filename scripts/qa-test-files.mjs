// qa-test-files.mjs — the ONE definition of "a tracked test file" for QA.
//
// A tracked test file is any file git tracks, outside e2e/ (Playwright owns e2e/), named
// *.test.<ext> or *.spec.<ext> for a JS/TS extension. Every root counts: src/, app/, scripts/,
// infra/... The gate runs the *.test.* files minus qa/quarantine.json. A *.spec.* file outside
// e2e/ is tracked but never gated, so qa-quarantine.mjs fails on it (rename it *.test.*): a test
// can't sit outside both the gate and the quarantine just by its name.
//
// git, not `find`: an untracked scratch file must not join the gate, and a tracked file must not
// fall out of it because a directory moved.
import { execFileSync } from 'node:child_process';

const EXT = '(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)';
export const TEST_RE = new RegExp(`\\.test\\.${EXT}$`);
export const SPEC_RE = new RegExp(`\\.spec\\.${EXT}$`);

// An `expires` value must be a real calendar date written YYYY-MM-DD. Anything else is refused,
// never treated as "not expired": letters sort after digits, so a string compare would let
// "never" or "TBD" stand forever, and 2026-02-31 is not a day that ever comes.
export function isIsoDate(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

export function trackedTestFiles() {
  const out = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const files = out.split('\0').filter((f) => f && !f.startsWith('e2e/'));
  return {
    tests: files.filter((f) => TEST_RE.test(f)).sort(),
    specs: files.filter((f) => SPEC_RE.test(f)).sort(),
  };
}
