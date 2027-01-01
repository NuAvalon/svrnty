// Another process only READS the mailbox file (a backup, a look by hand): the relay's one thread must not stand still for it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const DAY = 86_400_000;
// Waits for the other process to say it holds the file, or fails after 10 s: a child that dies first must not hang the run.
const held = (p: ChildProcess) => new Promise<void>((resolve, reject) => {
  const t = setTimeout(() => { p.kill('SIGKILL'); reject(new Error('the other process never said it holds the file')); }, 10_000);
  p.stdout!.once('data', () => { clearTimeout(t); resolve(); });
});
async function other(path: string, sql: string): Promise<ChildProcess> {
  const code = `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec('BEGIN');d.prepare(${JSON.stringify(sql)}).all();process.stdout.write('held');setInterval(()=>{},1000);`;
  const p = spawn(process.execPath, ['--no-warnings', '-e', code, path], { stdio: ['ignore', 'pipe', 'inherit'] });
  await held(p);
  return p;
}
const end = (p: ChildProcess) => new Promise<void>((r) => { p.once('exit', () => r()); p.kill('SIGKILL'); });
async function store() {
  process.env.RELAY_DB_PATH = join(mkdtempSync(join(tmpdir(), 'reader-')), 'mailbox.sqlite');
  const s = await import('./mailbox-store');
  s.__closeDbForTests();
  return { s, path: process.env.RELAY_DB_PATH };
}
const ms = (run: () => unknown) => { const t = performance.now(); run(); return Math.round(performance.now() - t); };

const LIMIT = 1_000; // a wait for a reader is ~2,000 ms; well under that, with room for a slow machine
test('B0 CONTROL nobody else: a clean-up step is short and empties the log', async () => {
  const { s } = await store();
  for (let i = 0; i < 20; i++) s.depositEnvelope('m', 'x', Date.now());
  const d = s.__dbForTests();
  const t = ms(() => assert.equal(s.cleanUpStep(d, Date.now() + 400 * DAY), 20));
  console.log(`B0 clean-up, nobody else: ${t} ms`);
  s.__closeDbForTests();
  assert.ok(t < LIMIT);
});
test('B1 another process reads: the clean-up step', async () => {
  const { s, path } = await store();
  for (let i = 0; i < 20; i++) s.depositEnvelope('m', 'x', Date.now());
  const d = s.__dbForTests();
  const p = await other(path, 'SELECT COUNT(*) FROM envelopes');
  try {
    const steps: number[] = [];
    for (let i = 0; i < 3; i++) steps.push(ms(() => s.cleanUpStep(d, Date.now() + 400 * DAY)));
    const deposit = ms(() => assert.deepEqual(s.depositEnvelope('m', 'y', Date.now()), { ok: true }));
    await end(p);
    const after = ms(() => s.cleanUpStep(d, Date.now()));
    console.log(`B1 clean-up while somebody reads: ${steps.join(' ')} ms; a deposit then: ${deposit} ms; clean-up after the reader left: ${after} ms`);
    assert.ok(Math.max(...steps) < LIMIT, 'the one thread stands still behind a reader');
  } finally {
    if (p.exitCode === null && p.signalCode === null) await end(p);
    s.__closeDbForTests();
  }
});
test('B2 another process reads: the relay opens the file', async () => {
  const { s, path } = await store();
  for (let i = 0; i < 20; i++) s.depositEnvelope('m', 'x', Date.now());
  const p = await other(path, 'SELECT COUNT(*) FROM envelopes');
  const { DatabaseSync } = await import('node:sqlite');
  const keep = new DatabaseSync(path); // so that the close below doesn't empty the log
  try {
    s.depositEnvelope('m', 'x', Date.now()); // the log holds something the reader's view is older than
    keep.prepare('SELECT COUNT(*) FROM envelopes').get();
    s.__closeDbForTests();
    const t = ms(() => assert.deepEqual(s.depositEnvelope('m', 'z', Date.now()), { ok: true }));
    console.log(`B2 first request at an opening while somebody reads: ${t} ms`);
    assert.ok(t < LIMIT);
  } finally {
    await end(p); keep.close(); s.__closeDbForTests();
  }
});
test('B3 after a clean-up step, another process holds the write lock: the letter waits and is stored', async () => {
  const { s, path } = await store();
  s.depositEnvelope('m', 'x', Date.now());
  s.cleanUpStep(s.__dbForTests(), Date.now() + 400 * DAY); // empties the log, the one statement that runs with no wait
  const code = "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec('BEGIN IMMEDIATE');process.stdout.write('held');setTimeout(()=>{d.exec('COMMIT');d.close();},700);";
  const p = spawn(process.execPath, ['--no-warnings', '-e', code, path], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    await held(p);
    let said = 'ok';
    const t = ms(() => { try { s.depositEnvelope('m', 'y', Date.now()); } catch (e) { said = (e as Error).message; } });
    console.log(`B3 a deposit while another process holds the write lock, after a clean-up: ${said} after ${t} ms`);
    assert.equal(said, 'ok', 'the 2 s wait is back after the clean-up step');
  } finally {
    if (p.exitCode === null && p.signalCode === null) await end(p);
    s.__closeDbForTests();
  }
});
