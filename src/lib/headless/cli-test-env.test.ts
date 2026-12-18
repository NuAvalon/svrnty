// src/lib/headless/cli-test-env.test.ts
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import ts from 'typescript';
import { cliTestEnv, NO_AGENT_DIR, NO_RELAY } from './cli-test-env';

const ROOT = resolve(__dirname, '../../..');
const LEFT_OVER: Record<string, string> = {
  SVRNTY_RELAYS: 'http://127.0.0.1:2/left-over-list', SVRNTY_RELAY: 'http://127.0.0.1:2/left-over',
  SVRNTY_AGENT_DIR: '/nonexistent/left-over-agent', SVRNTY_MINT: '/nonexistent/left-over-mint.json', SVRNTY_SOMETHING_NEW: 'left-over',
};

/** What a child process really sees of our settings, with all of them left over in the parent. */
function childSees(own: Record<string, string | undefined>): Record<string, string> {
  const before = Object.fromEntries(Object.keys(LEFT_OVER).map((k) => [k, process.env[k]]));
  Object.assign(process.env, LEFT_OVER);
  try {
    const code = "console.log(JSON.stringify(Object.fromEntries(Object.entries(process.env).filter(([k]) => /^(SVRNTY_|CLI_TEST_)/.test(k)))))";
    const r = spawnSync(process.execPath, ['-e', code], { env: cliTestEnv(own), encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout);
  } finally {
    for (const [k, v] of Object.entries(before)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
  }
}

test('no setting left over in the shell reaches the command; told nothing, it gets a dead relay and no agent folder', () => {
  assert.deepEqual(childSees({}), { SVRNTY_RELAY: NO_RELAY, SVRNTY_AGENT_DIR: NO_AGENT_DIR });
});

test('what a test names is what the command gets: relay, list, agent folder, key file', () => {
  const dead = { SVRNTY_RELAY: NO_RELAY, SVRNTY_AGENT_DIR: NO_AGENT_DIR };
  for (const own of [{ SVRNTY_RELAY: 'http://127.0.0.1:3/r' }, { SVRNTY_RELAYS: 'http://127.0.0.1:3/a,http://127.0.0.1:4/b' }, { SVRNTY_AGENT_DIR: '/tmp/a' }, { SVRNTY_MINT: '/tmp/m.json' }]) {
    assert.deepEqual(childSees(own), { ...dead, ...own });
  }
});

test('undefined removes a variable; other values pass through', () => {
  assert.deepEqual(childSees({ SVRNTY_RELAY: undefined, SVRNTY_AGENT_DIR: undefined, CLI_TEST_EXTRA: 'x' }), { CLI_TEST_EXTRA: 'x' });
});

const STARTS = new Set(['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork']);

/** The process starts in this source, and the ones whose environment is neither cliTestEnv(...) nor written out from nothing. */
function processStarts(file: string, source: string): { all: number; bad: string[] } {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const clean = (arg: ts.Expression): boolean => ts.isObjectLiteralExpression(arg) && arg.properties.some((p) => {
    if (!ts.isPropertyAssignment(p) || p.name.getText(sf) !== 'env') return false;
    const v = p.initializer;
    if (ts.isCallExpression(v)) return v.expression.getText(sf) === 'cliTestEnv';
    return ts.isObjectLiteralExpression(v) && !v.properties.some(ts.isSpreadAssignment) && !v.getText(sf).includes('process.env.SVRNTY_');
  });
  let all = 0;
  const bad: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const f = n.expression;
      // a bare spawn(...), or cp.spawn(...) on a name for the module; pattern.exec(...) is not a process
      const name = ts.isIdentifier(f) ? f.text : ts.isPropertyAccessExpression(f) && /^(cp|child_process|childProcess)$/.test(f.expression.getText(sf)) ? f.name.text : '';
      if (STARTS.has(name)) {
        all += 1;
        if (!n.arguments.some(clean)) bad.push(`${file}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return { all, bad };
}

test('every process start in a test file that names one of our scripts gets a clean environment, call by call', () => {
  const list = (d: string) => readdirSync(join(ROOT, d), { recursive: true, encoding: 'utf8' }).map((f) => join(d, f));
  const read = (f: string) => readFileSync(join(ROOT, f), 'utf8');
  const scripts = list('scripts').filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts') && read(f).includes('process.env.SVRNTY_')).map((f) => basename(f));
  assert.ok(scripts.length >= 2, `found only ${scripts.length} scripts: the search is broken`);
  const found = [...list('src'), ...list('scripts')].filter((f) => /\.test\.tsx?$/.test(f) && scripts.some((n) => read(f).includes(n))).map((f) => processStarts(f, read(f)));
  const all = found.reduce((n, r) => n + r.all, 0);
  assert.ok(all >= 9, `found only ${all} process starts: the search is broken`);
  assert.deepEqual(found.flatMap((r) => r.bad), []);
});

test('the check itself: each wrong way to start a command is seen, each right one passes', () => {
  const bad = (s: string) => processStarts('x.ts', s).bad.length;
  for (const s of ["spawn('a', [])", "spawn('a', [], { cwd })", "spawn('a', [], { env: process.env })", "spawn('a', [], { env: { ...process.env } })", "spawn('a', [], { env: { ...all } })",
    "spawn('a', [], { env: Object.assign({}, process.env) })", "spawn('a', [], { env: { SVRNTY_MINT: process.env.SVRNTY_MINT } })", "execSync('a')", "fork('a')", "cp.execFileSync('a')"]) {
    assert.equal(bad(s), 1, s);
  }
  assert.equal(bad("spawn('a', [], { env: cliTestEnv() }); spawn('a', [])"), 1, 'a clean call does not excuse the next one');
  for (const s of ["spawn('a', [], { env: cliTestEnv({ X: '1' }) })", "spawnSync('a', [], { env: { PATH: process.env.PATH ?? '' } })", '/a/.exec(line)']) assert.equal(bad(s), 0, s);
});
