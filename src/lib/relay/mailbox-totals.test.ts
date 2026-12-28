// src/lib/relay/mailbox-totals.test.ts
// What a mailbox holds is one row, kept by the database itself. A real database file.
// Run: npx tsx --test src/lib/relay/mailbox-totals.test.ts

import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const DIR = mkdtempSync(join(tmpdir(), 'mailbox-totals-'));
process.env.RELAY_DB_PATH = join(DIR, 'mailbox.sqlite');
import { test, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import * as store from './mailbox-store';
import { deriveMailboxId } from './mailbox-auth';

const ENV = ['RELAY_MAILBOX_BYTES_CAP', 'RELAY_MAILBOX_CAP', 'RELAY_ENVELOPE_TTL_MS'] as const;
const KiB = 1024;
const DAY = 24 * 60 * 60 * 1000;
const T0 = 1_800_000_000_000;
const MB = deriveMailboxId('A'.repeat(64));
const MB2 = deriveMailboxId('B'.repeat(64));
const realNow = Date.now;
let clock = T0;
beforeEach(() => {
  for (const k of ENV) delete process.env[k];
  process.env.RELAY_MAILBOX_CAP = '1000000';
  clock = T0;
  Date.now = () => clock;
  store.resetMailboxStore();
});
afterEach(() => { Date.now = realNow; });
after(() => { store.__closeDbForTests(); rmSync(DIR, { recursive: true, force: true }); });

type Row = { mailbox_id: string; bytes: number };
const plain = (rows: unknown): Row[] => (rows as Row[]).map((r) => ({ mailbox_id: r.mailbox_id, bytes: r.bytes }));
const totals = (d: DatabaseSync = store.__dbForTests()) => plain(d.prepare('SELECT mailbox_id, bytes FROM mailbox_totals ORDER BY mailbox_id').all());
/** What one letter counts for, written again here and not taken from the store. */
const counts = (blob: string) => Math.max(1024, Buffer.byteLength(blob));
/** Counted here letter by letter, not with the store's own expression. */
const real = (d: DatabaseSync = store.__dbForTests()): Row[] => {
  const by = new Map<string, number>();
  for (const r of d.prepare('SELECT mailbox_id, blob FROM envelopes').all() as Array<{ mailbox_id: string; blob: string }>) by.set(r.mailbox_id, (by.get(r.mailbox_id) ?? 0) + counts(r.blob));
  return [...by].map(([mailbox_id, bytes]) => ({ mailbox_id, bytes })).sort((a, b) => (a.mailbox_id < b.mailbox_id ? -1 : 1));
};
const put = (id: string, blob: string, envelope?: string) => store.depositEnvelope(id, blob, clock, envelope);

test('T1 after any mix of deposits, acks, clean-ups, expired ids and restarts, every total is the sum of its letters, a small one counted as 1 KiB', () => {
  process.env.RELAY_ENVELOPE_TTL_MS = String(50_000);
  let seed = 7;
  const next = (n: number) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  const boxes = Array.from({ length: 6 }, (_, i) => deriveMailboxId(String(i).repeat(64)));
  let checked = 0;
  for (let i = 0; i < 900; i++) {
    clock += next(400);
    const id = boxes[next(6)];
    const what = next(10);
    if (what < 6) assert.ok(put(id, (next(5) === 0 ? 'é' : 'x').repeat(1 + next(3000)), next(4) === 0 ? `again-${next(20)}` : undefined).ok);
    else if (what < 8) store.ackDelete(id, store.pollMailbox(id, clock).slice(0, next(5)).map((e) => e.envelope_id), clock);
    else if (what === 8) store.cleanUpStep(store.__dbForTests(), clock);
    else if (next(6) === 0) store.__closeDbForTests();
    if (i % 9 === 0) { assert.deepEqual(totals(), real()); checked++; }
  }
  assert.ok(checked === 100 && real().length > 0);
});

test('T2 the row goes with the last letter, by an ack and by the clean-up: no list of mailboxes stays behind', () => {
  put(MB, 'a'); put(MB, 'b'.repeat(5000)); put(MB2, 'c');
  assert.equal(totals().length, 2);
  store.ackDelete(MB, store.pollMailbox(MB, clock).map((e) => e.envelope_id), clock);
  assert.deepEqual(totals(), [{ mailbox_id: MB2, bytes: KiB }]);
  clock += 40 * DAY;
  store.cleanUpStep(store.__dbForTests(), clock);
  assert.deepEqual([totals(), store.mailboxBytesHeld(MB, clock), store.mailboxBytesHeld(MB2, clock)], [[], 0, 0]);
});

test('T3 a start counts again: a file from before the totals, and one whose totals are wrong, are right afterwards; a second connection in the same process does not count again', () => {
  put(MB, 'a'.repeat(3000)); put(MB2, 'b');
  const right = real();
  store.__dbForTests().exec('DROP TRIGGER envelopes_total_add; DROP TRIGGER envelopes_total_take; DROP TABLE mailbox_totals;');
  store.__closeDbForTests();
  assert.deepEqual(totals(), right);
  store.__dbForTests().exec("UPDATE mailbox_totals SET bytes = 1; INSERT INTO mailbox_totals VALUES ('nobody', 5);");
  store.__closeDbForTests();
  assert.deepEqual(totals(), right);
  const counted = globalThis.__mailboxTotalsCounted;
  assert.equal(counted, process.env.RELAY_DB_PATH);
  store.__dbForTests().exec('UPDATE mailbox_totals SET bytes = bytes + 1');
  store.__closeDbForTests();
  globalThis.__mailboxTotalsCounted = counted; // as for the next route of the same process
  assert.notDeepEqual(totals(), right);
  store.__closeDbForTests(); // and a real restart puts it right again
  assert.deepEqual(totals(), right);
});

test('T4 another connection that knows nothing of the totals (an older version on the same file) keeps them right', () => {
  put(MB, 'a');
  const other = new DatabaseSync(process.env.RELAY_DB_PATH!);
  const add = other.prepare('INSERT INTO envelopes (mailbox_id, envelope_id, blob, deposited_at, expires_at) VALUES (?, ?, ?, ?, ?)');
  add.run(MB, 'x1', 'z'.repeat(4000), clock, clock + DAY);
  add.run(MB2, 'x2', 'z', clock, clock + DAY);
  other.prepare("DELETE FROM envelopes WHERE envelope_id = 'x2'").run();
  other.close();
  assert.deepEqual(totals(), [{ mailbox_id: MB, bytes: KiB + 4000 }]);
  assert.deepEqual(totals(), real());
});

test('T5 a deposit is taken or refused exactly as by adding up the letters: small and large ones, characters of two bytes, expired and confirmed ones', () => {
  process.env.RELAY_ENVELOPE_TTL_MS = String(20_000);
  process.env.RELAY_MAILBOX_BYTES_CAP = String(12 * KiB);
  let seed = 11;
  const next = (n: number) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  /** Added up letter by letter. */
  const added = (now: number) => (store.__dbForTests().prepare('SELECT blob FROM envelopes WHERE mailbox_id = ? AND expires_at > ?').all(MB, now) as Array<{ blob: string }>).reduce((n, r) => n + counts(r.blob), 0);
  const seen = { taken: 0, refused: 0, withExpired: 0 };
  for (let i = 0; i < 1500; i++) {
    clock += next(900);
    if (next(9) === 0) store.ackDelete(MB, store.pollMailbox(MB, clock).slice(0, 2).map((e) => e.envelope_id), clock);
    if (next(40) === 0) store.cleanUpStep(store.__dbForTests(), clock);
    const blob = (next(3) === 0 ? 'é' : 'x').repeat(1 + next(next(2) === 0 ? 20 : 1500));
    const held = added(clock);
    if (totals()[0] && totals()[0].bytes > held) seen.withExpired++;
    assert.equal(store.mailboxBytesHeld(MB, clock), held);
    const { ok } = put(MB, blob);
    assert.equal(ok, held + counts(blob) <= 12 * KiB, `deposit ${i}`);
    seen[ok ? 'taken' : 'refused']++;
  }
  assert.ok(seen.taken > 100 && seen.refused > 100 && seen.withExpired > 100, JSON.stringify(seen));
});

test('T6 an expired letter takes no room, also before the clean-up has come', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(KiB); // room for one letter of up to 1 KiB
  put(MB, 'a'.repeat(10));
  assert.equal(put(MB, 'b').ok, false);
  clock += 40 * DAY;
  assert.ok(put(MB, 'c'.repeat(10)).ok);
  assert.equal(put(MB, 'd').ok, false);
  // To the millisecond, as everywhere else: a letter is gone at the time it expires, not one later.
  process.env.RELAY_ENVELOPE_TTL_MS = '1000';
  put(MB2, 'e'.repeat(10));
  clock += 999;
  assert.equal(put(MB2, 'f').ok, false);
  clock += 1;
  assert.deepEqual(store.pollMailbox(MB2, clock), []);
  assert.ok(put(MB2, 'g'.repeat(10)).ok);
});

test('T7 a deposit asks for one row by its key and never adds up the letters; nothing in the relay changes a letter in place, which the triggers would not see', () => {
  const src = readFileSync('src/lib/relay/mailbox-store.ts', 'utf8');
  const fn = src.slice(src.indexOf('export function depositEnvelope('), src.indexOf('\n}\n', src.indexOf('export function depositEnvelope(')));
  assert.ok(!/SUM\(/.test(fn) && fn.includes('hasRoom(d, mailboxId, letterCharge(blob), now, cfg.mailboxBytesCap)'));
  const plan = store.__dbForTests().prepare('EXPLAIN QUERY PLAN SELECT bytes FROM mailbox_totals WHERE mailbox_id = ?').all('x') as Array<{ detail: string }>;
  assert.match(plan[0].detail, /SEARCH mailbox_totals USING PRIMARY KEY/);
  const expired = (store.__dbForTests().prepare(`EXPLAIN QUERY PLAN ${store.EXPIRED_SQL}`).all('x', 1) as Array<{ detail: string }>).map((r) => r.detail).join('\n');
  assert.match(expired, /idx_mailbox_exp \(mailbox_id=\? AND expires_at<\?\)/, 'only the expired ones are looked at');
  assert.doesNotMatch(expired, /TEMP B-TREE/, 'and they are not sorted first: the oldest come out of the index');
  for (const f of readdirSync('src/lib/relay').filter((x) => x.endsWith('.ts') && !x.endsWith('.test.ts'))) assert.doesNotMatch(readFileSync(join('src/lib/relay', f), 'utf8'), /UPDATE\s+envelopes|REPLACE\s+INTO\s+envelopes/i, f);
});

test('T8 an ack looks its letters up by id, and leaves expired and other letters alone', () => {
  const plan = (store.__dbForTests().prepare(`EXPLAIN QUERY PLAN ${store.ackSql(2)}`).all('m', 1, 'a', 'b') as Array<{ detail: string }>).map((r) => r.detail).join('\n');
  assert.match(plan, /mailbox_id=\? AND envelope_id=\?/);
  put(MB, 'a', 'one'); put(MB, 'b', 'two'); put(MB2, 'c', 'one');
  assert.equal(store.ackDelete(MB, ['one', 'nobody'], clock), 1);
  assert.deepEqual(totals().map((r) => r.bytes), [KiB, KiB]);
  clock += 40 * DAY;
  assert.equal(store.ackDelete(MB, ['two'], clock), 0);
});

test('T9 a file whose triggers count by another rule (the plain size, as the version before this one did) goes by this one after a start, for the letters it holds and for the next ones', () => {
  put(MB, 'a');
  store.__dbForTests().exec(`DROP TRIGGER envelopes_total_add; DROP TRIGGER envelopes_total_take;
    CREATE TRIGGER envelopes_total_add AFTER INSERT ON envelopes BEGIN
      INSERT INTO mailbox_totals (mailbox_id, bytes) VALUES (NEW.mailbox_id, octet_length(NEW.blob)) ON CONFLICT (mailbox_id) DO UPDATE SET bytes = bytes + excluded.bytes; END;
    CREATE TRIGGER envelopes_total_take AFTER DELETE ON envelopes BEGIN UPDATE mailbox_totals SET bytes = bytes - octet_length(OLD.blob) WHERE mailbox_id = OLD.mailbox_id; END;`);
  put(MB, 'b');
  assert.deepEqual(totals().map((r) => r.bytes), [KiB + 1], 'control: the other rule is at work');
  store.__closeDbForTests();
  assert.deepEqual(totals().map((r) => r.bytes), [2 * KiB]);
  put(MB, 'c', 'last');
  assert.deepEqual(totals().map((r) => r.bytes), [3 * KiB]);
  store.ackDelete(MB, ['last'], clock);
  assert.deepEqual(totals().map((r) => r.bytes), [2 * KiB]);
});
