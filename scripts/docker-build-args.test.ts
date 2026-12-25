// scripts/docker-build-args.test.ts
// A NEXT_PUBLIC_* value is inlined into the browser bundle when the image is BUILT. Passed only to a running container, the
// server sees it and the bundle does not, so the two halves of the app disagree. These tests hold the two files that carry
// such a value into the build to each other: every build argument docker-compose.yml passes is declared in the Dockerfile as
// an ARG and copied to an ENV before the build runs, and the trust pilot opt-in is off unless a deployment sets it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const dockerfile = readFileSync('Dockerfile', 'utf8');
const compose = readFileSync('docker-compose.yml', 'utf8');
const dockerignore = readFileSync('.dockerignore', 'utf8');

/** The stage named `builder`, where `next build` runs: from its FROM to the next FROM (ARGs are stage-scoped). */
function buildStage(src: string): string {
  const start = src.search(/^FROM\s.*\sAS\s+builder\s*$/im);
  assert.ok(start >= 0, 'the Dockerfile has a stage named builder');
  const rest = src.slice(start + 1);
  const next = rest.search(/^FROM\s/m);
  return next >= 0 ? src.slice(start, start + 1 + next) : src.slice(start);
}

/** The NEXT_PUBLIC_* names under the app service's build.args in docker-compose.yml, with their raw values. */
function composeBuildArgs(src: string): Map<string, string> {
  const out = new Map<string, string>();
  const lines = src.split('\n');
  const at = lines.findIndex((l) => /^\s+args:\s*$/.test(l));
  assert.ok(at >= 0, 'docker-compose.yml has a build.args block');
  const indent = (lines[at].match(/^\s*/) ?? [''])[0].length;
  for (const l of lines.slice(at + 1)) {
    if (!l.trim() || l.trim().startsWith('#')) continue;
    if ((l.match(/^\s*/) ?? [''])[0].length <= indent) break;
    const m = l.match(/^\s+(NEXT_PUBLIC_[A-Z0-9_]+):\s*(.*)$/);
    if (m) out.set(m[1], m[2].trim());
  }
  return out;
}

test('every NEXT_PUBLIC_* build argument compose passes is an ARG and an ENV in the Dockerfile build stage', () => {
  const stage = buildStage(dockerfile);
  const args = composeBuildArgs(compose);
  assert.ok(args.size >= 3, `found ${args.size} NEXT_PUBLIC_* build args`);
  for (const name of args.keys()) {
    assert.match(stage, new RegExp(`^ARG ${name}(=|\\s*$)`, 'm'), `${name}: ARG in the build stage`);
    assert.match(stage, new RegExp(`^ENV ${name}=\\$\\{${name}\\}\\s*$`, 'm'), `${name}: ENV from the ARG in the build stage`);
  }
});

test('the trust pilot opt-in is OFF unless a deployment sets it: empty default in both files', () => {
  assert.match(buildStage(dockerfile), /^ARG NEXT_PUBLIC_TRUST_PILOT=\s*$/m, 'Dockerfile default is empty');
  assert.equal(composeBuildArgs(compose).get('NEXT_PUBLIC_TRUST_PILOT'), '${NEXT_PUBLIC_TRUST_PILOT:-}', 'compose passes it, empty when unset');
});

test('env files never enter the build context, so only a build argument can set a NEXT_PUBLIC_* flag', () => {
  const lines = dockerignore.split('\n').map((l) => l.trim());
  assert.ok(lines.includes('.env'), '.dockerignore excludes .env');
  assert.ok(lines.includes('.env.*'), '.dockerignore excludes .env.* (.env.local, .env.production, ...)');
  for (const l of lines.filter((x) => x.startsWith('!'))) {
    assert.equal(l, '!.env.example', `the only re-included env file is the example (found ${l})`);
  }
});

/** Every source file under src/ and app/ that is not a test. */
function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== 'node_modules') sourceFiles(p, out); continue; }
    if (/\.(ts|tsx|js|mjs)$/.test(name) && !/\.test\.|\.spec\./.test(name)) out.push(p);
  }
  return out;
}

test('every NEXT_PUBLIC_* value the app reads is a compose build argument or defined in next.config.ts', () => {
  const read = new Set<string>();
  for (const f of [...sourceFiles('src'), ...sourceFiles('app')]) {
    for (const m of readFileSync(f, 'utf8').matchAll(/\b(?:process\.env\??|env)\.(NEXT_PUBLIC_[A-Z0-9_]+)/g)) read.add(m[1]);
  }
  const config = readFileSync('next.config.ts', 'utf8');
  const defined = new Set([...config.matchAll(/^\s*(NEXT_PUBLIC_[A-Z0-9_]+)\s*:/gm)].map((m) => m[1]));
  const args = composeBuildArgs(compose);
  assert.ok(read.size >= 4, `found ${read.size} NEXT_PUBLIC_* reads`);
  for (const name of read) {
    assert.ok(args.has(name) || defined.has(name), `${name} is read by the app but is neither a compose build argument nor defined in next.config.ts`);
  }
});

test('the beacon wire and the beta gate stay OFF unless a deployment sets them', () => {
  for (const name of ['NEXT_PUBLIC_BEACON_LIVE', 'NEXT_PUBLIC_SVRNTY_BETA_GATE']) {
    assert.match(buildStage(dockerfile), new RegExp(`^ARG ${name}=\\s*$`, 'm'), `${name}: Dockerfile default is empty`);
    assert.equal(composeBuildArgs(compose).get(name), `\${${name}:-}`, `${name}: compose passes it, empty when unset`);
  }
});
