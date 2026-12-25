// src/lib/trust-pilot-static-read.test.ts
// The trust pilot opt-in must be read as the plain expression `process.env.NEXT_PUBLIC_TRUST_PILOT`, written out. The framework replaces only that literal
// form at build time. A computed lookup (`process.env[name]`), a destructured read or a copy of process.env would follow the running container's value instead,
// and then the browser bundle and the server could disagree about whether this is a pilot build. (An UNSET variable is not replaced even in the literal form;
// next.config.ts always defines it, see trust-pilot-flag.ts.)
//
// Every shipped source file under src/ and app/, and the framework's own files at the root, is parsed (comments do not count), and anything that names the
// opt-in in another form is reported. The scan denies by default: a new form is a finding until it is added to PASSED_IN with its reason.
// WHAT IT CANNOT SEE: a name put together at run time in a file that never mentions the opt-in, e.g. process.env[prefix + rest] with both halves variables.
// Run: npx tsx --test src/lib/trust-pilot-static-read.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import ts from 'typescript';

const ROOT = fileURLToPath(new URL('../../', import.meta.url));
const NAME = 'NEXT_PUBLIC_TRUST_PILOT';
const LITERAL = `process.env.${NAME}`;

/** Files the framework loads from the root of the repo. */
const ROOT_FILES = ['next.config.ts', 'middleware.ts', 'instrumentation.ts'];

/** The one place that hands over the build's environment, and the functions that take the values as an `env` argument (their reads are of that argument). */
const PASSED_IN = [
  // next.config.ts runs while the build runs: its env block is where the value is fixed, so it has to read the environment itself (three findings, one block)
  'next.config.ts: process.env as a whole: beaconDevArtifactsFlag(process.env)',
  `next.config.ts: not the literal form: ${NAME}: trustPilotOptInFlag(process.env)`,
  'next.config.ts: process.env as a whole: trustPilotOptInFlag(process.env)',
  // called by next.config.ts only, while the build runs; no bundle contains the call, so there is nothing to replace
  `src/lib/beacon-dev-flag.ts: not the literal form: env.${NAME}`,
  // the default of `env` fills this field with the literal form (asserted below), and the proxy routes never pass their own
  `src/lib/satellite/satellite-base-url.ts: not the literal form: env.${NAME}`,
  // the helper behind next.config.ts's entry, called there only
  `src/lib/trust-pilot-flag.ts: not the literal form: env.${NAME}`,
];

/** The text of a string made only of literals ('a' + 'b', `ab`), or null when any part is not known from the source. */
function fold(n: ts.Node): string | null {
  if (ts.isStringLiteralLike(n)) return n.text;
  if (ts.isParenthesizedExpression(n)) return fold(n.expression);
  if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = fold(n.left), right = fold(n.right);
    return left === null || right === null ? null : left + right;
  }
  return null;
}

/** Reads one file: how many times the literal form occurs, and every other way the opt-in is, or could be, read. */
function check(path: string, text: string): { literal: number; findings: string[] } {
  const sf = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  const mentions = text.includes(NAME);
  const findings: string[] = [];
  let literal = 0;
  const report = (why: string, n: ts.Node) => { findings.push(`${path}: ${why}: ${n.getText(sf).replace(/\s+/g, ' ')}`); };
  const isEnv = (n: ts.Node) => /^process\??\.env$/.test(n.getText(sf).replace(/\s+/g, ''));

  const visit = (n: ts.Node): void => {
    if (ts.isPropertyAccessExpression(n) && n.name.text === NAME) {
      if (n.getText(sf) === LITERAL) { literal++; return; }
      report('not the literal form', n);
      return;
    }
    if (ts.isElementAccessExpression(n) && isEnv(n.expression)) {
      const key = fold(n.argumentExpression);
      // in a file that mentions the opt-in, a key we cannot read may be the opt-in
      if (key === NAME || (key === null && mentions)) { report('computed lookup', n); return; }
    }
    // a type names the field and reads nothing; an object may carry it on, if what it carries is the literal form
    if (ts.isPropertySignature(n) && n.name.getText(sf) === NAME) return;
    if (ts.isPropertyAssignment(n) && n.name.getText(sf) === NAME && n.initializer.getText(sf) === LITERAL) { visit(n.initializer); return; }
    if (ts.isIdentifier(n) && n.text === NAME) { report('not the literal form', n.parent); return; }
    // the name as text: an argument for a helper, a key kept in a constant
    const s = fold(n);
    if (s !== null) { if (s.includes(NAME)) report('the name as a string', n); return; }
    // process.env as a whole (destructured, copied, passed on) in a file that mentions the opt-in
    if (mentions && ts.isPropertyAccessExpression(n) && isEnv(n)) {
      const p = n.parent;
      const oneField = (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) && p.expression === n;
      if (!oneField) report('process.env as a whole', p);
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return { literal, findings };
}

function shippedSources(): string[] {
  return ['src', 'app'].flatMap((dir) => readdirSync(join(ROOT, dir), { recursive: true }).map((p) => `${dir}/${String(p)}`))
    .concat(ROOT_FILES.filter((p) => existsSync(join(ROOT, p))))
    .filter((p) => /\.[cm]?[jt]sx?$/.test(p) && !/\.(test|selftest)\.[cm]?[jt]sx?$/.test(p))
    .sort();
}

test('CONTROL: the checker reports a computed lookup, a destructured read, a copy of process.env and a helper that takes the name', () => {
  const bad: Record<string, string> = {
    'a key joined from pieces': "const on = process.env['NEXT_PUBLIC_' + 'TRUST_PILOT'] === 'true';",
    'a key in brackets': `const on = process.env['${NAME}'] === 'true';`,
    'a variable key': `const name = '${NAME}'; const on = process.env[name];`,
    'a variable key, the name only in a comment': `// ${NAME}\nconst on = process.env[name];`,
    'a destructured read': `const { ${NAME} } = process.env;`,
    'a destructured read, renamed': `const { ${NAME}: on } = process.env;`,
    'a copy of process.env': `const env = process.env; const on = env.${NAME};`,
    'process.env as a default argument': `function f(env = process.env) { return env.${NAME}; }`,
    'an optional chain': `const on = process.env?.${NAME};`,
    'a helper that takes the name': `const on = readEnv('${NAME}');`,
    'an object that carries something else': `const o = { ${NAME}: read() };`,
  };
  for (const [what, text] of Object.entries(bad)) assert.notDeepEqual(check('x.ts', text).findings, [], `${what} must be reported`);
});

test('CONTROL: the literal form, a type, an object that carries it on, a comment and another variable are not reported', () => {
  assert.deepEqual(check('x.ts', `const on = ${LITERAL} === 'true';`), { literal: 1, findings: [] });
  assert.deepEqual(check('x.ts', `type E = { ${NAME}?: string }; const e: E = { ${NAME}: ${LITERAL} };`), { literal: 1, findings: [] });
  assert.deepEqual(check('x.ts', `// ${NAME}\nconst other = process.env.SOMETHING_ELSE;`), { literal: 0, findings: [] });
  assert.deepEqual(check('x.ts', 'const v = process.env[name];'), { literal: 0, findings: [] }, 'a file that never mentions the opt-in may look up its own settings');
});

// PLANT: read it as process.env['NEXT_PUBLIC_' + 'TRUST_PILOT'] in satelliteBaseUrl, or destructure it from process.env in claim-gates.ts; this goes red.
test('every shipped file reads the trust pilot opt-in as the plain static reference; satelliteBaseUrl and isTrustPilotBuild each do so once', () => {
  const files = shippedSources();
  assert.ok(files.includes('src/lib/claim-gates.ts') && files.includes('src/lib/satellite/satellite-base-url.ts') && files.some((f) => f.startsWith('app/')) && files.includes('next.config.ts'), 'both folders and the root are read');
  const findings: string[] = [];
  const literal = new Map<string, number>();
  for (const f of files) {
    const text = readFileSync(join(ROOT, f), 'utf8');
    if (!/TRUST_PILOT|\benv\b/.test(text)) continue; // neither the name nor any environment read
    const r = check(f, text);
    findings.push(...r.findings);
    if (r.literal > 0) literal.set(f, r.literal);
  }
  assert.deepEqual(findings, PASSED_IN);
  assert.equal(literal.get('src/lib/claim-gates.ts'), 1, 'isTrustPilotBuild');
  assert.equal(literal.get('src/lib/satellite/satellite-base-url.ts'), 1, "the default of satelliteBaseUrl's env argument");
});
