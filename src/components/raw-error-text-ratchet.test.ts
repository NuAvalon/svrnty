// src/components/raw-error-text-ratchet.test.ts
// A ratchet on the code-only copy rule: a screen sentence is chosen by a code, and an error's own text is never shown. This test counts the lines under
// src/components and app/ that read an error's own text — its `.message`, or any of the other ways the text can reach the screen: String(x), `${x}`, a string literal joined to x with +,
// x.toString(), x.stack, x.cause, or the bare error handed to a state setter like setError(err) — per file, and holds that count against a baseline.
//   - The count can only go down. A NEW such line, in an old file or a new one, fails. A removed line fails too until the baseline is lowered in the same change,
//     so the baseline is always exact and a stale number never leaves room for a new site to hide.
//   - The baseline holds COUNTS PER PATH and nothing else, never the text of a line.
//   - It counts MATCHES, not proven sinks: a line that only logs or branches on the text is counted too. Draining the baseline means moving each site to a
//     code-chosen sentence (see contact-io-errors.ts) or, for a log or a branch, to a typed code.
// Run: npx tsx --test src/components/raw-error-text-ratchet.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const BASELINE_FILE = join(HERE, 'raw-error-text-baseline.json');
const COMMON = ['err', 'e', 'error', 'ex', 'exception', 'cause'];

/** Source with comments blanked (line numbers kept). String contents are left alone: this is a line scanner, not a parser. */
export function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' ')).replace(/(^|[^:'"`\\])\/\/.*$/gm, '$1');
}

/** The 1-based lines that read an error's own text:
 *  - `<caught variable>.message` (also `?.` and `!.`), a cast `(x as Error|any|unknown).message`, `const { message } = <caught variable>`, or `x instanceof Error ? x.message : ...`.
 *    Here a caught variable is a common name or any name bound by a catch clause or a .catch callback in the same file.
 *  - the other ways the text can reach the screen: `String(x)`, a bare `` `${x}` `` interpolation, a string literal joined to x with `+` (either order — "Failed: " + err as much as err + ""), `x.toString()`, `x.stack`, `x.cause`,
 *    or the bare error handed to a state setter (`setX(err)`). These wider forms count only for a name PROVEN to be an error — bound by a catch clause or a .catch
 *    callback in the same file — never for a common name alone: a non-error value can wear one of those names (a typed sentence returned as `error`, say), and the
 *    wider forms are ordinary operations on ordinary values, so a name-only rule would count lines that show no error's text at all. */
export function rawErrorTextLines(source: string): number[] {
  const code = stripComments(source);
  const proven = new Set<string>();
  for (const m of code.matchAll(/\bcatch\s*\(\s*([A-Za-z_$][\w$]*)/g)) proven.add(m[1]);
  for (const m of code.matchAll(/\.catch\(\s*\(?\s*([A-Za-z_$][\w$]*)/g)) proven.add(m[1]);
  const names = new Set([...COMMON, ...proven]);
  const alt = [...names].map((n) => n.replace(/\$/g, '\\$')).join('|');
  const named = new RegExp(`(^|[^\\w$.])(${alt})[?!]?\\.message\\b`);
  const cast = /\(\s*[\w$.]+\s+as\s+(Error|any|unknown)\s*\)[?!]?\.message\b/;
  const destructured = new RegExp(`\\{[^}]*\\bmessage\\b[^}]*\\}\\s*=\\s*(${alt})\\b`);
  const tern = /\binstanceof Error \? [A-Za-z_$][\w$.]*\.message\b/;
  const wide: RegExp[] = [];
  if (proven.size > 0) {
    const palt = [...proven].map((n) => n.replace(/\$/g, '\\$')).join('|');
    wide.push(
      new RegExp(`\\bString\\(\\s*(${palt})\\b`),
      new RegExp(`\\$\\{\\s*(${palt})\\s*\\}`),
      new RegExp(`(^|[^\\w$.])(${palt})\\s*\\+\\s*("([^"\\\\]|\\\\.)*"|'([^'\\\\]|\\\\.)*')`),
      new RegExp(`("([^"\\\\]|\\\\.)*"|'([^'\\\\]|\\\\.)*')\\s*\\+\\s*(${palt})(?![\\w$.?])`),
      new RegExp(`(^|[^\\w$.])(${palt})[?!]?\\.toString\\(\\s*\\)`),
      new RegExp(`(^|[^\\w$.])(${palt})[?!]?\\.stack\\b`),
      new RegExp(`(^|[^\\w$.])(${palt})[?!]?\\.cause\\b`),
      new RegExp(`\\bset[A-Z][\\w$]*\\(\\s*(${palt})\\s*\\)`),
    );
  }
  const out: number[] = [];
  code.split('\n').forEach((line, i) => {
    if (tern.test(line) || named.test(line) || cast.test(line) || destructured.test(line) || wide.some((p) => p.test(line))) out.push(i + 1);
  });
  return out;
}

function walk(dir: string, acc: string[] = []): string[] {
  for (const f of readdirSync(dir).sort()) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) walk(p, acc);
    else if (/\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f)) acc.push(p);
  }
  return acc;
}

export function countsByPath(root: string = ROOT): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const scope of [join(root, 'src', 'components'), join(root, 'app')]) {
    if (!existsSync(scope)) continue;
    for (const p of walk(scope)) {
      const n = rawErrorTextLines(readFileSync(p, 'utf8')).length;
      if (n > 0) counts[relative(root, p).split(sep).join('/')] = n;
    }
  }
  return counts;
}

test('RT1 the scanner flags the lines that show an error\'s own text, and only those (controls)', () => {
  const flagged = (s: string) => rawErrorTextLines(s).length;
  assert.equal(flagged("setError(err instanceof Error ? err.message : 'x');"), 1);
  assert.equal(flagged("setError(e instanceof Error ? e.message : 'x');"), 1);
  assert.equal(flagged("setNote(error.message);"), 1);
  assert.equal(flagged("setError(thing instanceof Error ? thing.message : 'x');"), 1, 'the instanceof form alone, for a name that is not a caught variable');
  assert.equal(flagged("const msg = ex.message;"), 1);
  assert.equal(flagged("try { f(); } catch (caught) {\n  setError(caught.message);\n}"), 1, 'a caught variable with an uncommon name');
  assert.equal(flagged("p.catch((reason) => setError(reason.message));"), 1, 'a .catch callback variable');
  assert.equal(flagged("if (err instanceof Foo) { setE(err.message); } else { setE(err.message); }"), 1, 'a line counts once');
  assert.equal(flagged("setError(e?.message || 'Could not admit them.');"), 1, 'optional chaining');
  assert.equal(flagged("setError(err!.message);"), 1, 'a non-null assertion');
  assert.equal(flagged("setResult({ message: (err as Error).message });"), 1, 'a cast to Error');
  assert.equal(flagged("setResult({ message: (err as any)?.message });"), 1, 'a cast to any, optional');
  assert.equal(flagged("const { message } = err;"), 1, 'destructuring the message out of a caught error');
  assert.equal(flagged("try { f(); } catch (caught) {\n  const { name, message } = caught;\n}"), 1, 'destructuring from an uncommonly named caught variable');
  assert.equal(flagged("setError(view.message);"), 0, 'a typed sentence is not an error');
  assert.equal(flagged("setX((result as Foo).message);"), 0, 'a cast to a type that is not an error');
  assert.equal(flagged("const { message } = props;"), 0, 'destructuring from something that is not a caught error');
  assert.equal(flagged("setX(result.message);"), 0);
  assert.equal(flagged("const m = failure.message;"), 0, 'a name that is not a caught variable');
  assert.equal(flagged("// setError(err.message);"), 0, 'a line comment');
  assert.equal(flagged("/* setError(err.message); */ const a = 1;"), 0, 'a block comment');
  assert.equal(flagged("const s = 'prefix_err.message';"), 0, 'part of a longer name');
  assert.equal(flagged("setError(something.err.message);"), 0, 'a member of another object');
});

test('RT2 the baseline is shaped as counts per path and nothing else', () => {
  const b = JSON.parse(readFileSync(BASELINE_FILE, 'utf8')) as { rule: string; counts: Record<string, number> };
  assert.equal(typeof b.rule, 'string');
  assert.deepEqual(Object.keys(b).sort(), ['counts', 'rule']);
  const keys = Object.keys(b.counts);
  assert.deepEqual(keys, [...keys].sort(), 'paths are sorted');
  for (const [k, v] of Object.entries(b.counts)) {
    assert.ok(/^(src\/components|app)\/.+\.tsx?$/.test(k) && !/\.test\./.test(k), `a component path: ${k}`);
    assert.ok(Number.isInteger(v) && v > 0, `a positive count, not a zero or text: ${k}`);
  }
});

/** The ratchet itself: what grew past the baseline, and what shrank below it (a stale baseline). */
export function ratchet(now: Record<string, number>, allowed: Record<string, number>): { grew: string[]; shrank: string[] } {
  const grew: string[] = [], shrank: string[] = [];
  for (const p of [...new Set([...Object.keys(now), ...Object.keys(allowed)])].sort()) {
    const have = now[p] ?? 0, base = allowed[p] ?? 0;
    if (have > base) grew.push(`${p}: ${have} > baseline ${base}`);
    if (have < base) shrank.push(`${p}: ${have} < baseline ${base}`);
  }
  return { grew, shrank };
}

/** The whole check: walk a root, scan, and compare with a baseline file. */
export function checkTree(root: string, baselineFile: string): { grew: string[]; shrank: string[] } {
  const b = JSON.parse(readFileSync(baselineFile, 'utf8')) as { counts: Record<string, number> };
  return ratchet(countsByPath(root), b.counts);
}

test('RT3 the ratchet logic (controls): growth, a new path, a stale baseline, and an exact match', () => {
  assert.deepEqual(ratchet({ a: 2 }, { a: 2 }), { grew: [], shrank: [] });
  assert.deepEqual(ratchet({ a: 3 }, { a: 2 }), { grew: ['a: 3 > baseline 2'], shrank: [] }, 'one more in an old file');
  assert.deepEqual(ratchet({ a: 2, b: 1 }, { a: 2 }), { grew: ['b: 1 > baseline 0'], shrank: [] }, 'a new file may not show any');
  assert.deepEqual(ratchet({ a: 1 }, { a: 2 }), { grew: [], shrank: ['a: 1 < baseline 2'] }, 'a removed line must lower the baseline');
  assert.deepEqual(ratchet({}, { a: 2 }), { grew: [], shrank: ['a: 0 < baseline 2'] }, 'a drained or deleted file must leave the baseline');
  assert.deepEqual(ratchet({ a: 3, b: 1 }, { a: 4 }), { grew: ['b: 1 > baseline 0'], shrank: ['a: 3 < baseline 4'] }, 'both at once');
});

test('RT5 the walk, the scan and the ratchet together, on a synthetic tree: .tsx and .ts, nested folders, tests ignored, a new file, a removed line, and the baseline file', () => {
  const root = mkdtempSync(join(tmpdir(), 'rawerr-'));
  try {
    const put = (rel: string, body: string) => { const p = join(root, rel); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, body); };
    put('src/components/A.tsx', "try {} catch (err) {\n  setError(err.message);\n  setNote(err instanceof Error ? err.message : 'x');\n}\n");
    put('src/components/sub/deeper/B.ts', "p.catch((reason) => log(reason.message));\n");
    put('src/components/C.test.ts', "setError(err.message);\n");
    put('src/components/E.tsx', "setError(typedSentence);\n");
    put('src/lib/F.ts', "setError(err.message);\n");
    const base = { 'src/components/A.tsx': 2, 'src/components/sub/deeper/B.ts': 1 };
    assert.deepEqual(countsByPath(root), base, 'counts .tsx and nested .ts; ignores tests, clean files and anything outside src/components');
    assert.deepEqual(ratchet(countsByPath(root), base), { grew: [], shrank: [] });
    put('src/components/G.tsx', "catch (e) { setError(e.message); }\n");
    assert.deepEqual(ratchet(countsByPath(root), base).grew, ['src/components/G.tsx: 1 > baseline 0'], 'a new file with one line');
    put('src/components/A.tsx', "try {} catch (err) {\n  setError(err.message);\n}\n");
    assert.deepEqual(ratchet(countsByPath(root), { ...base, 'src/components/G.tsx': 1 }).shrank, ['src/components/A.tsx: 1 < baseline 2'], 'a removed line');
    const bf = join(root, 'baseline.json');
    writeFileSync(bf, JSON.stringify({ rule: 'r', counts: { 'src/components/A.tsx': 1, 'src/components/G.tsx': 1, 'src/components/sub/deeper/B.ts': 1 } }));
    assert.deepEqual(checkTree(root, bf), { grew: [], shrank: [] }, 'the check reads the baseline FILE and matches');
    writeFileSync(bf, JSON.stringify({ rule: 'r', counts: { 'src/components/A.tsx': 1, 'src/components/G.tsx': 1, 'src/components/sub/deeper/B.ts': 0 } }));
    assert.deepEqual(checkTree(root, bf).grew, ['src/components/sub/deeper/B.ts: 1 > baseline 0'], 'the file\'s numbers decide, not the tree\'s own');
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('RT6 the wider forms count for a catch-bound name, and the neighbours do not (scanner controls)', () => {
  const flagged = (s: string) => rawErrorTextLines(s).length;
  assert.equal(flagged("try {} catch (err) {\n  setError(String(err));\n}"), 1, 'String(x)');
  assert.equal(flagged("try {} catch (err) {\n  setError(`${err}`);\n}"), 1, 'a bare template interpolation');
  assert.equal(flagged('try {} catch (err) {\n  setError(err + "");\n}'), 1, 'x + ""');
  assert.equal(flagged('try {} catch (err) {\n  setError("" + err);\n}'), 1, '"" + x');
  assert.equal(flagged('try {} catch (err) {\n  setError("Failed: " + err);\n}'), 1, '"..." + x — a sentence joined to the error');
  assert.equal(flagged("try {} catch (err) {\n  setError(err + ' failed');\n}"), 1, "x + '...' — the error joined to a trailing sentence");
  assert.equal(flagged("try {} catch (err) {\n  log('tag: ' + errorTag(err));\n}"), 0, 'a literal joined to errorTag(err) — the operand is a call, not the error');
  assert.equal(flagged("try {} catch (err) {\n  log('code: ' + err.code);\n}"), 0, 'a literal joined to err.code — a branchable code, not the text');
  assert.equal(flagged("try {} catch (err) {\n  setError(note + err);\n}"), 0, 'joined to a non-literal is none of the forms');
  assert.equal(flagged("try {} catch (err) {\n  setError(err.toString());\n}"), 1, 'x.toString()');
  assert.equal(flagged("try {} catch (err) {\n  console.error(err.stack);\n}"), 1, 'x.stack, even in a log');
  assert.equal(flagged("try {} catch (err) {\n  setError(err.cause);\n}"), 1, 'x.cause');
  assert.equal(flagged("try {} catch (err) {\n  setError(err);\n}"), 1, 'the bare error handed to a state setter');
  assert.equal(flagged("p.catch((reason) => setError(reason));"), 1, 'a .catch callback variable, bare setter');
  assert.equal(flagged("try {} catch (caught) {\n  setNote(String(caught));\n}"), 1, 'an uncommonly named caught variable');
  assert.equal(flagged("try {} catch (err) {\n  setError(err?.stack);\n}"), 1, 'optional chaining on .stack');
  assert.equal(flagged("try {} catch (err) {\n  const s = String(err) + err.toString();\n}"), 1, 'two forms on one line count once');
  assert.equal(flagged("try {} catch (err) {\n  setError(contactFailureMessage(err, 'add'));\n}"), 0, 'passing the error to a typed helper is none of the forms');
  assert.equal(flagged("try {} catch (err) {\n  if (err.name === 'AbortError') return;\n  if (err.code === 'X') return;\n}"), 0, 'branching on .name or .code is not the error\'s own text');
  assert.equal(flagged("const n = 5;\nsetError(String(n));"), 0, 'String of something that is not a caught error');
  assert.equal(flagged("const error = await onContinue(typed);\nif (error) {\n  setMessage(error);\n}"), 0, 'a typed sentence returned as `error` is not a caught error, so the bare setter does not count');
  assert.equal(flagged("try {} catch {\n  setMessage('x');\n}\nconst error = await f();\nsetMessage(error);"), 0, 'a bare catch without a binding proves nothing');
  assert.equal(flagged("setError(err);"), 0, 'a common name alone, with no catch binding in the file, does not count for the wide forms');
  assert.equal(flagged("try {} catch (err) {\n  log('failed', err);\n}"), 0, 'passing the error object to a logger is none of the forms');
  assert.equal(flagged("try {} catch (err) {\n  setError(view.message);\n}"), 0, 'a typed sentence is still not an error');
  assert.equal(flagged("try {} catch (err) {\n  // setError(err);\n}"), 0, 'a commented-out setter');
  assert.equal(flagged("try {} catch (err) {\n  obj.setError(err);\n}"), 1, 'a member setter still counts — matches, not proven sinks');
  assert.equal(flagged("try {} catch (err) {\n  throw new Error('typed', { cause: err });\n}"), 0, 'wrapping the error writes .cause, it does not read it');
});

test('RT7 each wider form turns the check red when planted in a tree, and the neighbours keep it green', () => {
  const root = mkdtempSync(join(tmpdir(), 'rawerr-wide-'));
  try {
    const put = (rel: string, body: string) => { const p = join(root, rel); mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, body); };
    const bf = join(root, 'baseline.json');
    writeFileSync(bf, JSON.stringify({ rule: 'r', counts: {} }));
    const neighbours = "try {} catch (err) {\n  setError(contactFailureMessage(err, 'add'));\n  if (err.name === 'AbortError') return;\n  if (err.code === 'X') return;\n}\nconst n = 5;\nsetError(String(n));\nconst error = await onContinue(typed);\nif (error) {\n  setMessage(error);\n}\n";
    put('src/components/N.tsx', neighbours);
    put('app/N2.tsx', neighbours);
    assert.deepEqual(checkTree(root, bf), { grew: [], shrank: [] }, 'every neighbour line stays at 0, in src/components and in app/');
    const forms: Array<[string, string]> = [
      ['String(x)', "try {} catch (err) {\n  setError(String(err));\n}\n"],
      ['template', "try {} catch (err) {\n  setError(`${err}`);\n}\n"],
      ['"..." + x', 'try {} catch (err) {\n  setError("Failed: " + err);\n}\n'],
      ['x + "..."', "try {} catch (err) {\n  setError(err + ' failed');\n}\n"],
      ['x.toString()', "try {} catch (err) {\n  setError(err.toString());\n}\n"],
      ['x.stack', "try {} catch (err) {\n  console.error(err.stack);\n}\n"],
      ['x.cause', "try {} catch (err) {\n  setError(err.cause);\n}\n"],
      ['bare setter', "try {} catch (err) {\n  setError(err);\n}\n"],
    ];
    for (const [label, body] of forms) {
      put('src/components/P.tsx', body);
      put('app/P2.tsx', body);
      assert.deepEqual(checkTree(root, bf).grew, ['app/P2.tsx: 1 > baseline 0', 'src/components/P.tsx: 1 > baseline 0'], `planted ${label} turns the check red in both scopes`);
      put('src/components/P.tsx', "setError(typedSentence);\n");
      put('app/P2.tsx', "setError(typedSentence);\n");
      assert.deepEqual(checkTree(root, bf), { grew: [], shrank: [] }, `clean again once the ${label} line is gone`);
    }
    put('app/P2.tsx', "p.catch((reason) => setError(reason));\n");
    assert.deepEqual(checkTree(root, bf).grew, ['app/P2.tsx: 1 > baseline 0'], 'a planted .catch-callback line in app/ turns the check red too');
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('RT4 THE RATCHET ON THE TREE: no file shows more of an error\'s own text than its baseline, and the baseline is exact', () => {
  const { grew, shrank } = checkTree(ROOT, BASELINE_FILE);
  assert.deepEqual(grew, [], 'a NEW line shows an error\'s own text: choose the sentence by a typed code (see src/lib/contacts/contact-io-errors.ts); the baseline never goes up');
  assert.deepEqual(shrank, [], 'a line was removed: lower the baseline to the new count in the same change (delete the path when it reaches 0), so the ratchet only tightens');
});
