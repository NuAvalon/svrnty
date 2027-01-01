// The first opening of the mailbox store while another process holds the write lock of the same file (an overlapping restart).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const HOLD_MS = 700;
/** Another process: takes the write lock, says so, lets go after HOLD_MS. */
async function holder(path: string): Promise<void> {
  const code = `const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec('BEGIN IMMEDIATE');process.stdout.write('held');setTimeout(()=>{d.exec('COMMIT');d.close();},${HOLD_MS});`;
  const p = spawn(process.execPath, ['--no-warnings', '-e', code, path], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise<void>((r) => p.stdout.once('data', () => r()));
}
function oldFile(): string {
  const path = join(mkdtempSync(join(tmpdir(), 'probe-')), 'mailbox.sqlite');
  const d = new DatabaseSync(path);
  d.exec('PRAGMA journal_mode = WAL;');
  d.exec('CREATE TABLE envelopes (mailbox_id TEXT NOT NULL, envelope_id TEXT NOT NULL, blob TEXT NOT NULL, deposited_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (mailbox_id, envelope_id));');
  d.close();
  return path;
}

test('CONTROL: no other process, the old file opens and takes a letter', async () => {
  process.env.RELAY_DB_PATH = oldFile();
  const s = await import('./mailbox-store');
  s.__closeDbForTests();
  assert.deepEqual(s.depositEnvelope('m', 'x', Date.now()), { ok: true });
  s.__closeDbForTests();
});

test('P1: another process holds the write lock while the store opens', async () => {
  const path = oldFile();
  process.env.RELAY_DB_PATH = path;
  const s = await import('./mailbox-store');
  s.__closeDbForTests();
  await holder(path);
  const t0 = Date.now();
  let said = 'ok';
  try { s.depositEnvelope('m', 'x', Date.now()); } catch (e) { said = String((e as Error).message); }
  console.log(`# P1 answer=${said} after=${Date.now() - t0}ms`);
  await new Promise((r) => setTimeout(r, HOLD_MS + 300));
  let again = 'ok';
  try { s.depositEnvelope('m', 'y', Date.now()); } catch (e) { again = String((e as Error).message); }
  console.log(`# P1 the next try=${again}`);
  s.__closeDbForTests();
  assert.equal(said, 'ok');
});
