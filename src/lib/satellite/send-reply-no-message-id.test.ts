// A source pin: nothing in the app reads a message id from a relay reply. The relay's /send reply is the same
// {"status": "queued"} for every sender (no id, no pending count), so a caller that reads one would be reading
// something that no longer exists. The whole app tree is scanned, so a new caller can't slip past.
// (Lives here, not in the satellite's Python tests: the satellite job mounts infra/svrnty only, without the app tree.)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';

const repo = join(__dirname, '..', '..', '..');

const walk = (d: string, out: string[] = []): string[] => {
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    if (statSync(p).isDirectory()) { if (n !== 'node_modules') walk(p, out); }
    else if (/\.(ts|tsx)$/.test(n) && !/\.(test|spec)\.tsx?$/.test(n)) out.push(p);
  }
  return out;
};

test('no app code reads a message id from a relay reply', () => {
  const client = readdirSync(join(repo, 'src', 'lib', 'satellite')).filter((n) => /\.ts$/.test(n) && !/\.test\.ts$/.test(n));
  assert.ok(client.length > 0, 'no relay client files found: the pin would pass vacuously');
  const files = ['src', 'app', 'scripts'].filter((d) => existsSync(join(repo, d))).flatMap((d) => walk(join(repo, d)));
  assert.ok(files.length > client.length, 'the scan found no files beyond the relay clients');
  const readers = files.filter((f) => /message_id\b/.test(readFileSync(f, 'utf8'))).map((f) => relative(repo, f));
  assert.deepEqual(readers, []);
});
