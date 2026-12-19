// The "Load sample circle" demo is gone. No non-test file under src or app names its button, its test hook, its seeds or its words, and the
// seed modules and the e2e helper that called the hook no longer exist. A static guard: a file that brings any of it back fails here.
// NOT covered: a person who tapped the button before it was removed keeps the rows it wrote; removing the code deletes nothing on any device.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SRC = new URL('../../', import.meta.url).pathname;
const APP = new URL('../../../app/', import.meta.url).pathname;
const ROOT = new URL('../../../', import.meta.url).pathname;

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { sourceFiles(p, out); continue; }
    if (!/\.(ts|tsx)$/.test(name) || /\.test\.(ts|tsx)$/.test(name)) continue;
    out.push(p);
  }
  return out;
}

const BANNED: Array<[string, RegExp]> = [
  ['the button prop', /\bonLoadSample\b/],
  ['the button state', /\bsampleBusy\b/],
  ['the button test id', /trust-map-load-sample/],
  ['the button words', /Load sample circle/],
  ['the sample paragraph', /Sample people on this device/],
  ['the window hook', /__svrntySeedSampleCircle/],
  ['the contacts seed', /\bseedSampleCircle\b/],
  ['the linked-vaults seed', /\bseedLinkedDemo\b/],
  ['the notes seed', /\bseedDemoNotes\b/],
  ['the method-history seed', /\bseedDemoMethodHistory\b/],
];

test('no app or src file names the sample circle', () => {
  const hits: string[] = [];
  for (const f of [...sourceFiles(SRC), ...sourceFiles(APP)]) {
    const text = readFileSync(f, 'utf8');
    for (const [what, re] of BANNED) if (re.test(text)) hits.push(`${f.replace(ROOT, '')}: ${what}`);
  }
  assert.deepEqual(hits, []);
});

test('the seed modules and the e2e seed helper are gone', () => {
  const gone = [
    'src/lib/trust/sample-circle.ts',
    'src/components/demo/seed-linked-demo.ts',
    'src/components/notes/seed-demo-notes.ts',
    'e2e/helpers/seed-sample-galaxy.ts',
  ];
  assert.deepEqual(gone.filter((p) => existsSync(join(ROOT, p))), []);
});
