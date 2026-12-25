// src/lib/relay/mailbox-sweep.test.ts
// The clean-up of expired mail is not part of any request, finds its rows by an index, works in bounded steps, and leaves nothing
// expired visible while it waits.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
process.env.RELAY_DB_PATH = ':memory:';
import { SWEEP_MAX, __dbForTests, ackDelete, depositEnvelope, pollMailbox, resetMailboxStore, sweepExpired } from './mailbox-store';
import { mailboxConfig } from './mailbox-config';

const T0 = 1_800_000_000_000;
const TTL = mailboxConfig().envelopeTtlMs;
const rows = () => (__dbForTests().prepare('SELECT COUNT(*) AS n FROM envelopes').get() as { n: number }).n;
const plan = (sql: string, ...args: (string | number)[]) =>
  (__dbForTests().prepare('EXPLAIN QUERY PLAN ' + sql).all(...args) as Array<{ detail: string }>).map((r) => r.detail).join(' | ');

/** `n` expired envelopes in other people's mailboxes, written past the limits. */
function fillExpired(n: number): void {
  const put = __dbForTests().prepare('INSERT INTO envelopes (mailbox_id, envelope_id, blob, deposited_at, expires_at) VALUES (?, ?, ?, ?, ?)');
  for (let i = 0; i < n; i++) put.run(`other-${i % 7}`, `e${i}`, 'x', T0 - TTL - i - 1, T0 - i - 1);
}

beforeEach(() => resetMailboxStore());

test('S1 no request cleans up: deposit, poll and ack leave the expired mail of others on disk', () => {
  fillExpired(20);
  assert.deepEqual(depositEnvelope('mine', 'a', T0), { ok: true });
  assert.equal(pollMailbox('mine', T0).length, 1);
  assert.equal(ackDelete('mine', [pollMailbox('mine', T0)[0].envelope_id], T0), 1);
  assert.equal(rows(), 20);
});

test('S2 what is expired is gone for everyone, also before the clean-up', () => {
  depositEnvelope('mine', 'old', T0 - TTL, 'aaaaaaaa-0000-4000-8000-000000000001');
  assert.equal(rows(), 1);
  assert.deepEqual(pollMailbox('mine', T0), []);
  assert.equal(ackDelete('mine', ['aaaaaaaa-0000-4000-8000-000000000001'], T0), 0);
});

test('S3 an expired envelope waiting for the clean-up is not taken for a duplicate: the new one is stored', () => {
  const id = 'aaaaaaaa-0000-4000-8000-000000000002';
  depositEnvelope('mine', 'old', T0 - TTL, id);
  assert.deepEqual(depositEnvelope('mine', 'new', T0, id), { ok: true });
  assert.deepEqual(pollMailbox('mine', T0).map((e) => e.blob), ['new']);
  assert.deepEqual(depositEnvelope('mine', 'again', T0 + 1, id), { ok: true });
  assert.deepEqual(pollMailbox('mine', T0 + 1).map((e) => e.blob), ['new']);
});

test('S4 one step removes at most SWEEP_MAX, oldest first, and never a live envelope', () => {
  fillExpired(SWEEP_MAX + 3);
  depositEnvelope('mine', 'live', T0);
  assert.equal(sweepExpired(__dbForTests(), T0), SWEEP_MAX);
  const left = __dbForTests().prepare('SELECT expires_at FROM envelopes WHERE expires_at <= ? ORDER BY expires_at DESC').all(T0) as Array<{ expires_at: number }>;
  assert.deepEqual(left.map((r) => r.expires_at), [T0 - 1, T0 - 2, T0 - 3]);
  assert.equal(sweepExpired(__dbForTests(), T0), 3);
  assert.equal(sweepExpired(__dbForTests(), T0), 0);
  assert.deepEqual(pollMailbox('mine', T0).map((e) => e.blob), ['live']);
});

test('S5 the clean-up finds its rows by the index on time, and no request reads the whole table', () => {
  const sweep = plan('DELETE FROM envelopes WHERE rowid IN (SELECT rowid FROM envelopes WHERE expires_at <= ? ORDER BY expires_at LIMIT ?)', T0, SWEEP_MAX);
  assert.match(sweep, /idx_envelopes_exp/);
  for (const p of [
    sweep,
    plan('SELECT COUNT(*) AS c FROM envelopes WHERE mailbox_id = ? AND expires_at > ?', 'm', T0),
    plan('SELECT envelope_id, blob, expires_at FROM envelopes WHERE mailbox_id = ? AND expires_at > ? ORDER BY deposited_at ASC, rowid ASC', 'm', T0),
    plan('DELETE FROM envelopes WHERE mailbox_id = ? AND expires_at > ? AND envelope_id IN (?)', 'm', T0, 'e'),
  ]) assert.doesNotMatch(p, /SCAN envelopes/, p);
});

test('S6 the clean-up runs by itself: soon again after a full step, then every minute', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: T0 });
  resetForClock();
  fillExpired(SWEEP_MAX + 3);
  t.mock.timers.tick(59_999);
  assert.equal(rows(), SWEEP_MAX + 3);
  t.mock.timers.tick(1);
  assert.equal(rows(), 3);
  t.mock.timers.tick(1_000);
  assert.equal(rows(), 0);
});

import { __closeDbForTests } from './mailbox-store';
/** A new connection under the mocked clock, so its timer is a mocked one. */
function resetForClock(): void {
  __closeDbForTests();
  __dbForTests();
}
