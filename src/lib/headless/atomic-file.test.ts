import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, readFileSync, statSync, symlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readJsonStrict, sweepAtomicTmpOrphans, writeFileAtomic, RATCHET_HINT } from './atomic-file';
import { HeadlessStore } from './headless-store';

const dir = () => mkdtempSync(join(tmpdir(), 'atomic-file-'));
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

test('sweepAtomicTmpOrphans: only dead-pid pre-start exact tmp names are removed and logged', () => {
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
    'decrypt-attempts.json.tmp.100',
    'send-attempts.jsonl.tmp.100',
  ];
  const survivors = [
    'ratchet-sessions.json.tmp.200',
    'gate.json.tmp.300',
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
  const child = spawnSync(process.execPath, ['-e', 'process.exit(0)']);
  const deadPid = child.pid;
  assert.ok(deadPid > 0);
  const tmp = `${p}.tmp.${deadPid}`;
  writeFileSync(tmp, 'orphan');
  utimesSync(tmp, new Date(0), new Date(0));
  new HeadlessStore({ path: p });
  assert.equal(existsSync(tmp), false);
});
