import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, lutimesSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  ATOMIC_TMP_REAPER_CURRENT_FILES,
  ATOMIC_TMP_REAPER_FILES,
  ATOMIC_TMP_REAPER_LEGACY_FILES,
  readJsonStrict,
  sweepAtomicTmpOrphans,
  writeFileAtomic,
  RATCHET_HINT,
} from './atomic-file';
import { HeadlessStore } from './headless-store';
import { cliTestEnv } from './cli-test-env';

const dir = () => mkdtempSync(join(tmpdir(), 'atomic-file-'));

function deadPid(): number {
  const child = spawnSync(process.execPath, ['-e', 'process.exit(0)'], { env: cliTestEnv() });
  assert.ok(child.pid > 0);
  return child.pid;
}
const TORN = '{"contacts": [{"id": "c1", "fingerp';          // a write caught half-way

test('writeFileAtomic: content, 0600, no tmp left behind', () => {
  const d = dir(); const p = join(d, 'store.json');
  writeFileAtomic(p, '{"a":1}');
  assert.equal(readFileSync(p, 'utf8'), '{"a":1}');
  assert.equal(statSync(p).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(d), ['store.json']);
});

test('writeFileAtomic: previous good copy kept as .bak', () => {
  const d = dir(); const p = join(d, 'store.json');
  writeFileAtomic(p, '{"v":1}');
  writeFileAtomic(p, '{"v":2}');
  assert.equal(readFileSync(p, 'utf8'), '{"v":2}');
  assert.equal(readFileSync(`${p}.bak`, 'utf8'), '{"v":1}');
  assert.deepEqual(readdirSync(d).sort(), ['store.json', 'store.json.bak']);
  assert.equal(statSync(`${p}.bak`).mode & 0o777, 0o600, '.bak holds contacts + notes: 0600');
});

test('writeFileAtomic: an invalid current file never overwrites the last good .bak', () => {
  const d = dir(); const p = join(d, 'store.json');
  writeFileAtomic(p, '{"v":1}');
  writeFileAtomic(p, '{"v":2}');                        // .bak = v1
  writeFileSync(p, TORN);                               // something else tore it
  writeFileAtomic(p, '{"v":3}');
  assert.equal(readFileSync(`${p}.bak`, 'utf8'), '{"v":1}');
});

test('writeFileAtomic: a multi-chunk backup copy is byte-identical', () => {
  const d = dir(); const p = join(d, 'store.json');
  const first = JSON.stringify({ v: 'x'.repeat(3 * 1024 * 1024 + 17) });
  writeFileAtomic(p, first);
  writeFileAtomic(p, '{"v":2}');
  assert.equal(readFileSync(`${p}.bak`, 'utf8'), first);
});

test('readJsonStrict: missing → empty, valid → parsed, torn → throws and leaves the file alone', () => {
  const d = dir(); const p = join(d, 'ratchet-sessions.json');
  assert.deepEqual(readJsonStrict(p, {}), {});
  writeFileSync(p, '{"peer":{"n":3}}');
  assert.deepEqual(readJsonStrict(p, {}), { peer: { n: 3 } });
  writeFileSync(p, TORN);
  assert.throws(() => readJsonStrict(p, {}), /not valid JSON.*refusing/);
  assert.equal(readFileSync(p, 'utf8'), TORN);
});

test('HeadlessStore: a torn store.json aborts instead of starting fresh (address book survives)', () => {
  const d = dir(); const p = join(d, 'store.json');
  writeFileSync(p, TORN);
  assert.throws(() => new HeadlessStore({ path: p }), /not valid JSON/);
  assert.equal(readFileSync(p, 'utf8'), TORN, 'the file must be untouched');
});

test('HeadlessStore: missing file = empty book; mutations persist atomically with a .bak', () => {
  const d = dir(); const p = join(d, 'store.json');
  const s = new HeadlessStore({ path: p });
  s.upsertContact({ id: 'c1', fingerprint: 'fp1', name: 'one' } as never);
  s.upsertContact({ id: 'c2', fingerprint: 'fp2', name: 'two' } as never);
  const reloaded = new HeadlessStore({ path: p });
  assert.ok(reloaded.getContactByFingerprint('fp1') && reloaded.getContactByFingerprint('fp2'));
  assert.equal(JSON.parse(readFileSync(`${p}.bak`, 'utf8')).contacts.length, 1);
  assert.equal(statSync(p).mode & 0o777, 0o600);
});

test('ratchet state: backup:false leaves nothing to restore, and the error forbids restoring', () => {
  const d = dir(); const p = join(d, 'ratchet-sessions.json');
  writeFileAtomic(p, '{"peer":{"n":1}}', { backup: false });
  writeFileAtomic(p, '{"peer":{"n":2}}', { backup: false });
  assert.deepEqual(readdirSync(d), ['ratchet-sessions.json']);
  writeFileSync(p, TORN);
  assert.throws(() => readJsonStrict(p, {}, RATCHET_HINT), /Do NOT restore a backup of ratchet state/);
});

test('writeFileAtomic: a stale tmp from a crashed run (even a symlink) is replaced, never followed', () => {
  const d = dir(); const p = join(d, 'gate.json'); const victim = join(d, 'victim');
  writeFileSync(victim, 'keep');
  symlinkSync(victim, `${p}.tmp.${process.pid}`);
  writeFileAtomic(p, '{"ok":true}');
  assert.equal(readFileSync(victim, 'utf8'), 'keep');
  assert.equal(readFileSync(p, 'utf8'), '{"ok":true}');
});

test('sweepAtomicTmpOrphans: only allow-listed dead-pid pre-start exact tmp names are removed and logged', () => {
  const d = dir();
  const startedAt = 1_700_000_000_000;
  const old = new Date(startedAt - 1_000);
  const fresh = new Date(startedAt + 1_000);
  const plant = (name: string, date: Date = old) => {
    writeFileSync(join(d, name), 'x');
    utimesSync(join(d, name), date, date);
  };
  const deadOld = [
    'store.json.tmp.100',
    'store.json.bak.tmp.100',
    'ratchet-sessions.json.tmp.100',
    'issued-codes.json.tmp.100',
    'gate.json.tmp.100',
    'decrypt-attempts.json.tmp.100',
    'dead-letters.json.tmp.100',
    `mailbox-place-${'0a'.repeat(16)}.json.tmp.100`,
    'send-attempts.jsonl.tmp.100',
    'send-attempts.jsonl.bak.tmp.100',
  ];
  const survivors = [
    'ratchet-sessions.json.tmp.200',
    'gate.json.tmp.300',
    'other-state.json.tmp.100',
    `mailbox-place-${'0a'.repeat(15)}.json.tmp.100`,
    `x-mailbox-place-${'0a'.repeat(16)}.json.tmp.100`,
    `mailbox-place-${'0a'.repeat(16)}.json`,
    'store.json.tmp.abc',
    'store.json.tmp.0100',
    'store.json.tmp.100.extra',
    '.tmp.100',
    'store.json',
    'store.json.bak',
  ];
  for (const name of deadOld) plant(name);
  for (const name of survivors) plant(name, name === 'gate.json.tmp.300' ? fresh : old);
  const logs: string[] = [];
  const removed = sweepAtomicTmpOrphans(d, {
    startedAt,
    isPidRunning: (pid) => pid === 200,
    log: (line) => logs.push(line),
  });
  assert.deepEqual(removed.sort(), [...deadOld].sort());
  assert.deepEqual(readdirSync(d).sort(), [...survivors].sort());
  assert.equal(logs.length, 1);
  const logged = JSON.parse(logs[0]);
  assert.equal(logged.atomic_tmp_reaper.dir, d);
  assert.equal(logged.atomic_tmp_reaper.count, deadOld.length);
  assert.equal(logged.atomic_tmp_reaper.total_bytes, deadOld.length);
  assert.deepEqual(logged.atomic_tmp_reaper.removed.sort(), [...deadOld].sort());
});

test('sweepAtomicTmpOrphans: unlinks the symlink itself and never follows it', () => {
  const d = dir(); const victim = join(d, 'victim'); const tmp = join(d, 'store.json.tmp.400');
  writeFileSync(victim, 'keep');
  symlinkSync(victim, tmp);
  const removed = sweepAtomicTmpOrphans(d, {
    startedAt: Date.now() + 60_000,
    isPidRunning: () => false,
    log: () => {},
  });
  assert.deepEqual(removed, ['store.json.tmp.400']);
  assert.equal(readFileSync(victim, 'utf8'), 'keep');
  assert.equal(existsSync(tmp), false);
});

test('HeadlessStore open sweeps a dead writer tmp orphan before reading', () => {
  const d = dir(); const p = join(d, 'store.json');
  const dead = deadPid();
  const tmp = `${p}.tmp.${dead}`;
  writeFileSync(tmp, 'orphan');
  utimesSync(tmp, new Date(0), new Date(0));
  new HeadlessStore({ path: p });
  assert.equal(existsSync(tmp), false);
});

test('sweepAtomicTmpOrphans: a read-only folder cannot stop HeadlessStore opening', (t) => {
  const d = dir(); const p = join(d, 'store.json');
  const dead = deadPid();
  const tmp = `${p}.tmp.${dead}`;
  writeFileSync(tmp, 'orphan');
  utimesSync(tmp, new Date(0), new Date(0));
  chmodSync(d, 0o555);
  t.after(() => chmodSync(d, 0o755));

  const logs: string[] = [];
  const removed = sweepAtomicTmpOrphans(d, { log: (line) => logs.push(line) });
  assert.deepEqual(removed, []);
  assert.equal(existsSync(tmp), true);
  assert.equal(logs.length, 1);
  const logged = JSON.parse(logs[0]);
  assert.equal(logged.atomic_tmp_reaper_error.op, 'unlink');
  assert.equal(logged.atomic_tmp_reaper_error.count, 1);

  assert.doesNotThrow(() => new HeadlessStore({ path: p }), 'cleanup failure must not cost the store');
});

test('sweepAtomicTmpOrphans real pid path: suffix names, non-files, and unsignalable/live pids survive', () => {
  const d = dir();
  const dead = deadPid();
  const old = new Date(0);
  const plantFile = (name: string) => {
    writeFileSync(join(d, name), 'x');
    utimesSync(join(d, name), old, old);
  };
  const suffixOnly = `xstore.json.tmp.${dead}`;
  const directory = `store.json.tmp.${dead}`;
  const fifo = `gate.json.tmp.${dead}`;
  const futureDead = `decrypt-attempts.json.tmp.${dead}`;
  const unsignalable = 'ratchet-sessions.json.tmp.1';
  const live = `issued-codes.json.tmp.${process.pid}`;
  plantFile(suffixOnly);
  mkdirSync(join(d, directory));
  utimesSync(join(d, directory), old, old);
  const mk = spawnSync('mkfifo', [join(d, fifo)], { env: cliTestEnv() });
  assert.equal(mk.status, 0, mk.stderr?.toString());
  utimesSync(join(d, fifo), old, old);
  plantFile(futureDead);
  utimesSync(join(d, futureDead), new Date(Date.now() + 60_000), new Date(Date.now() + 60_000));
  plantFile(unsignalable);
  plantFile(live);

  const logs: string[] = [];
  const removed = sweepAtomicTmpOrphans(d, { log: (line) => logs.push(line) });
  assert.deepEqual(removed, []);
  assert.deepEqual(logs, []);
  assert.deepEqual(readdirSync(d).sort(), [directory, fifo, futureDead, live, suffixOnly, unsignalable].sort());
});

test('sweepAtomicTmpOrphans real pid path: a dead-pid orphan symlink is removed as a link, target intact', () => {
  const d = dir(); const victim = join(d, 'victim');
  writeFileSync(victim, 'keep');
  const dead = deadPid();
  const tmp = join(d, `store.json.tmp.${dead}`);
  symlinkSync(victim, tmp);
  lutimesSync(tmp, new Date(0), new Date(0));

  const removed = sweepAtomicTmpOrphans(d, { log: () => {} });
  assert.deepEqual(removed, [`store.json.tmp.${dead}`]);
  assert.equal(existsSync(tmp), false);
  assert.equal(readFileSync(victim, 'utf8'), 'keep');
});

test('the reaper allow-list matches every production writeFileAtomic call site', () => {
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const files: string[] = [];
  const walk = (rel: string): void => {
    for (const ent of readdirSync(join(root, rel), { withFileTypes: true })) {
      const childRel = `${rel}/${ent.name}`;
      if (ent.isDirectory()) walk(childRel);
      else if (/\.tsx?$/.test(ent.name)) files.push(childRel);
    }
  };
  walk('scripts');
  walk('src');
  const callers: [string, number][] = [];
  for (const rel of files) {
    if (rel.endsWith('.test.ts') || rel.endsWith('.test.tsx') || rel.endsWith('writer-lock.helper.ts')) continue;
    if (rel === 'src/lib/headless/atomic-file.ts') continue;
    const count = (readFileSync(join(root, rel), 'utf8').match(/\bwriteFileAtomic\s*\(/g) ?? []).length;
    if (count > 0) callers.push([rel, count]);
  }
  assert.deepEqual(callers.sort(), [
    ['scripts/devin-comm.ts', 5],
    ['src/lib/headless/headless-dead-letter.ts', 1],
    ['src/lib/headless/headless-store.ts', 1],
    ['src/lib/headless/mailbox-place-file.ts', 1],
  ]);

  const comm = readFileSync(join(root, 'scripts/devin-comm.ts'), 'utf8');
  assert.match(comm, /const STORE = `\$\{DIR\}\/store\.json`/);
  assert.match(comm, /new HeadlessStore\(\{ path: STORE,/);
  assert.match(comm, /const CODES = `\$\{DIR\}\/issued-codes\.json`/);
  assert.match(comm, /\bwriteFileAtomic\(CODES,/);
  assert.match(comm, /const GATE = `\$\{DIR\}\/gate\.json`/);
  assert.match(comm, /\bwriteFileAtomic\(GATE,/);
  assert.match(comm, /const RATCHETS = `\$\{DIR\}\/ratchet-sessions\.json`/);
  assert.match(comm, /\bwriteFileAtomic\(RATCHETS,/);
  assert.match(comm, /const attemptsPath = `\$\{DIR\}\/decrypt-attempts\.json`/);
  assert.equal((comm.match(/\bwriteFileAtomic\(attemptsPath,/g) ?? []).length, 2);
  assert.match(readFileSync(join(root, 'src/lib/headless/headless-store.ts'), 'utf8'), /\bwriteFileAtomic\(\s*this\.path,/);
  assert.match(readFileSync(join(root, 'src/lib/headless/headless-dead-letter.ts'), 'utf8'), /\bwriteFileAtomic\(path,/);
  assert.match(readFileSync(join(root, 'src/lib/headless/headless-dead-letter.ts'), 'utf8'), /DEAD_LETTER_FILE = 'dead-letters\.json'/);

  assert.deepEqual([...ATOMIC_TMP_REAPER_CURRENT_FILES].sort(), [
    'dead-letters.json',
    'decrypt-attempts.json',
    'gate.json',
    'issued-codes.json',
    'ratchet-sessions.json',
    'store.json',
  ]);
  assert.deepEqual([...ATOMIC_TMP_REAPER_LEGACY_FILES], ['send-attempts.jsonl']);
  assert.deepEqual([...ATOMIC_TMP_REAPER_FILES], [
    ...ATOMIC_TMP_REAPER_CURRENT_FILES,
    ...ATOMIC_TMP_REAPER_LEGACY_FILES,
  ]);
});

test('writeFileAtomic: the tmp file is 0600 from its first byte', async (t) => {
  const d = dir();
  const p = join(d, 'store.json');
  t.after(() => rmSync(p, { force: true }));
  const root = fileURLToPath(new URL('../../../', import.meta.url));
  const moduleUrl = pathToFileURL(join(root, 'src/lib/headless/atomic-file.ts')).href;
  const payloadBytes = 128 * 1024 * 1024;
  const source =
    `const imported = await import(${JSON.stringify(moduleUrl)});` +
    `const atomic = imported.default ?? imported;` +
    `atomic.writeFileAtomic(${JSON.stringify(p)}, 'x'.repeat(${payloadBytes}), { backup: false });`;
  const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', source], { cwd: root, env: cliTestEnv(), stdio: ['ignore', 'ignore', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  let seen: { mode: number; size: number } | null = null;
  const deadline = Date.now() + 15_000;
  while (!seen && child.exitCode === null && Date.now() < deadline) {
    const tmpName = readdirSync(d).find((name) => /^store\.json\.tmp\.[1-9]\d*$/.test(name));
    if (tmpName) {
      const st = statSync(join(d, tmpName));
      seen = { mode: st.mode & 0o777, size: st.size };
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
  const exit = await new Promise((resolve) => {
    if (child.exitCode !== null) resolve(child.exitCode);
    else child.once('exit', resolve);
  });
  assert.equal(exit, 0, stderr);
  assert.ok(seen, `never observed the tmp file during a ${payloadBytes}-byte write`);
  assert.equal(seen.mode, 0o600);

  const src = readFileSync(join(root, 'src/lib/headless/atomic-file.ts'), 'utf8');
  const openAt = src.indexOf("openSync(tmp, 'wx', mode)");
  const writeAt = src.indexOf('writeFileSync(fd, data)');
  assert.ok(openAt >= 0 && writeAt > openAt, 'tmp is opened with the target mode before any byte is written');
  const bakOpenAt = src.indexOf("openSync(bakTmp, 'wx', 0o600)");
  const bakWriteAt = src.indexOf('writeFileSync(bakFd,');
  assert.ok(bakOpenAt >= 0 && bakWriteAt > bakOpenAt, 'backup tmp is opened 0600 before any byte is written');
});
