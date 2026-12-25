// A letter that was fetched or has expired is gone from the relay's files, not only from its table.
// Run: npx tsx --test src/lib/relay/mailbox-store-scrub.test.ts
import { after, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'mailbox-scrub-'));
const file = join(dir, 'mailbox.sqlite');
process.env.RELAY_DB_PATH = file;
import { __closeDbForTests, __dbForTests, ackDelete, cleanUpStep, depositEnvelope, pollMailbox, resetMailboxStore } from './mailbox-store';

after(() => { __closeDbForTests(); rmSync(dir, { recursive: true, force: true }); });
beforeEach(() => { resetMailboxStore(); cleanUpStep(__dbForTests(), 0); });

/** The main file and the log, as somebody who copies the disk reads them. */
const onDisk = (word: string) => [file, `${file}-wal`].filter((f) => existsSync(f) && readFileSync(f).includes(word));
const letter = (word: string) => word.repeat(400); // several pages, so part of it lies in pages of its own

test('control: a letter that waits is on the disk', () => {
  depositEnvelope('mbx-wait', letter('WAITING-LETTER'), 1_000);
  assert.ok(onDisk('WAITING-LETTER').length > 0);
});

test('after an ack and the next clean-up step, neither the letter nor its mailbox id is in the file or the log', () => {
  depositEnvelope('mbx-acked-owner', letter('ACKED-LETTER'), 1_000);
  __dbForTests().exec('PRAGMA wal_checkpoint(TRUNCATE);'); // the letter is in the main file, as after a while
  const [e] = pollMailbox('mbx-acked-owner', 1_001);
  assert.equal(ackDelete('mbx-acked-owner', [e.envelope_id], 1_002), 1);
  assert.equal(cleanUpStep(__dbForTests(), 1_003), 0, 'nothing had expired: the ack alone asks for this');
  assert.deepEqual(onDisk('ACKED-LETTER'), []);
  assert.deepEqual(onDisk('mbx-acked-owner'), []);
});

test('an expired letter is gone from both after the step that removes it', () => {
  process.env.RELAY_ENVELOPE_TTL_MS = '50';
  try {
    depositEnvelope('mbx-expired-owner', letter('EXPIRED-LETTER'), 1_000);
    __dbForTests().exec('PRAGMA wal_checkpoint(TRUNCATE);');
    assert.equal(cleanUpStep(__dbForTests(), 2_000), 1);
    assert.deepEqual(onDisk('EXPIRED-LETTER'), []);
    assert.deepEqual(onDisk('mbx-expired-owner'), []);
  } finally { delete process.env.RELAY_ENVELOPE_TTL_MS; }
});

test('a step with nothing deleted leaves the log alone: an idle relay does not write to the disk every minute', () => {
  depositEnvelope('mbx-idle', 'x', 1_000);
  const before = readFileSync(`${file}-wal`).length;
  assert.ok(before > 0, 'control: the deposit is in the log');
  cleanUpStep(__dbForTests(), 1_001);
  assert.equal(readFileSync(`${file}-wal`).length, before);
});

test('a letter that still waits survives all of it', () => {
  depositEnvelope('mbx-stay', letter('STAYS'), 1_000);
  depositEnvelope('mbx-gone', letter('GOES'), 1_000);
  ackDelete('mbx-gone', [pollMailbox('mbx-gone', 1_001)[0].envelope_id], 1_002);
  cleanUpStep(__dbForTests(), 1_003);
  __closeDbForTests();
  assert.equal(pollMailbox('mbx-stay', 1_004)[0].blob, letter('STAYS'));
});
