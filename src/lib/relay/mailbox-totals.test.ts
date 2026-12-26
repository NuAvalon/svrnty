// src/lib/relay/mailbox-totals.test.ts
// What a mailbox holds is one row, kept by the database itself, and one network gets only a share of a mailbox that is over half full. A real database file, and the real route.
// Run: npx tsx --test src/lib/relay/mailbox-totals.test.ts

import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const DIR = mkdtempSync(join(tmpdir(), 'mailbox-totals-'));
process.env.RELAY_DB_PATH = join(DIR, 'mailbox.sqlite');
import { test, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { CLIENT_IP_HEADER } from './client-ip';
import * as store from './mailbox-store';
import { deriveMailboxId } from './mailbox-auth';
import { chargeMailboxShare, forgetExpiredShares, mailboxShareSize, mailboxShareUsedUp, resetMailboxShares } from './mailbox-share';
import { resetDepositBudget } from './deposit-budget';
import { resetDeposit429Counts } from './deposit-429-log';

const ENV = ['RELAY_RATE_LIMIT_MAX', 'RELAY_RATE_LIMIT_IP_CAP', 'RELAY_MAILBOX_BYTES_CAP', 'RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW', 'RELAY_MAILBOX_CAP', 'RELAY_ENVELOPE_TTL_MS'] as const;
const KiB = 1024;
const MiB = KiB * KiB;
const DAY = 24 * 60 * 60 * 1000;
const T0 = 1_800_000_000_000;
const MB = deriveMailboxId('A'.repeat(64));
const MB2 = deriveMailboxId('B'.repeat(64));
const realNow = Date.now;
const realWarn = console.warn;
let clock = T0;
let lines: string[] = [];
beforeEach(() => {
  for (const k of ENV) delete process.env[k];
  process.env.RELAY_RATE_LIMIT_MAX = '1000000';
  process.env.RELAY_MAILBOX_CAP = '1000000';
  process.env.RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW = String(1024 * MiB);
  globalThis.__mailboxRateLimits = undefined;
  clock = T0;
  Date.now = () => clock;
  store.resetMailboxStore();
  resetMailboxShares();
  resetDepositBudget();
  resetDeposit429Counts();
  lines = [];
  console.warn = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
});
afterEach(() => { Date.now = realNow; console.warn = realWarn; });
after(() => { store.__closeDbForTests(); rmSync(DIR, { recursive: true, force: true }); });

type Row = { mailbox_id: string; bytes: number };
const plain = (rows: unknown): Row[] => (rows as Row[]).map((r) => ({ mailbox_id: r.mailbox_id, bytes: r.bytes }));
const totals = (d: DatabaseSync = store.__dbForTests()) => plain(d.prepare('SELECT mailbox_id, bytes FROM mailbox_totals ORDER BY mailbox_id').all());
/** Counted here letter by letter, not with the store's own expression. */
const real = (d: DatabaseSync = store.__dbForTests()): Row[] => {
  const by = new Map<string, number>();
  for (const r of d.prepare('SELECT mailbox_id, blob FROM envelopes').all() as Array<{ mailbox_id: string; blob: string }>) by.set(r.mailbox_id, (by.get(r.mailbox_id) ?? 0) + Math.max(1024, Buffer.byteLength(r.blob)));
  return [...by].map(([mailbox_id, bytes]) => ({ mailbox_id, bytes })).sort((a, b) => (a.mailbox_id < b.mailbox_id ? -1 : 1));
};
const put = (id: string, blob: string, envelope?: string) => store.depositEnvelope(id, blob, clock, envelope);

test('T1 after any mix of deposits, acks, clean-ups, expired ids and restarts, every total is the sum of its letters', () => {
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
  assert.deepEqual(totals(), [{ mailbox_id: MB2, bytes: 1024 }]);
  clock += 40 * DAY;
  store.cleanUpStep(store.__dbForTests(), clock);
  assert.deepEqual([totals(), store.mailboxBytesHeld(MB), store.mailboxBytesHeld(MB2)], [[], 0, 0]);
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
  assert.deepEqual(totals(), [{ mailbox_id: MB, bytes: 1024 + 4000 }]);
  assert.deepEqual(totals(), real());
});

test('T5 a flood of one-byte letters stops at a 1024th of the size, and a mailbox can be filled exactly', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(20 * KiB);
  let taken = 0;
  while (put(MB, 'x').ok) taken++;
  assert.equal(taken, 20);
  assert.ok(put(MB2, 'x'.repeat(20 * KiB)).ok);
  assert.deepEqual(put(MB2, 'x'), { ok: false, status: 429 });
  store.resetMailboxStore();
  assert.ok(put(MB, 'x'.repeat(19 * KiB + 1)).ok);
  assert.equal(put(MB, 'x').ok, false, 'the room left is under 1 KiB, and one byte counts for that much');
});

test('T6 an expired letter counts until the clean-up has taken it, and is handed to nobody meanwhile', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(2 * KiB);
  put(MB, 'a'); put(MB, 'b');
  clock += 40 * DAY;
  assert.deepEqual(store.pollMailbox(MB, clock), []);
  assert.equal(put(MB, 'c').ok, false);
  store.cleanUpStep(store.__dbForTests(), clock);
  assert.ok(put(MB, 'c').ok);
});

test('T7 a deposit asks for one row by its key and never adds up the letters; nothing in the relay changes a letter in place, which the triggers would not see', () => {
  const src = readFileSync('src/lib/relay/mailbox-store.ts', 'utf8');
  const fn = src.slice(src.indexOf('export function depositEnvelope('), src.indexOf('\n}\n', src.indexOf('export function depositEnvelope(')));
  assert.ok(!/SUM\(/.test(fn) && fn.includes('mailboxBytesHeld(mailboxId)'));
  const plan = store.__dbForTests().prepare('EXPLAIN QUERY PLAN SELECT bytes FROM mailbox_totals WHERE mailbox_id = ?').all('x') as Array<{ detail: string }>;
  assert.match(plan[0].detail, /SEARCH mailbox_totals USING PRIMARY KEY/);
  for (const f of readdirSync('src/lib/relay').filter((x) => x.endsWith('.ts') && !x.endsWith('.test.ts'))) assert.doesNotMatch(readFileSync(join('src/lib/relay', f), 'utf8'), /UPDATE\s+envelopes|REPLACE\s+INTO\s+envelopes/i, f);
});

test('T8 an ack looks its letters up by id, and leaves expired and other letters alone', () => {
  const plan = (store.__dbForTests().prepare(`EXPLAIN QUERY PLAN ${store.ackSql(2)}`).all('m', 1, 'a', 'b') as Array<{ detail: string }>).map((r) => r.detail).join('\n');
  assert.match(plan, /mailbox_id=\? AND envelope_id=\?/);
  put(MB, 'a', 'one'); put(MB, 'b', 'two'); put(MB2, 'c', 'one');
  assert.equal(store.ackDelete(MB, ['one', 'nobody'], clock), 1);
  assert.deepEqual(totals().map((r) => r.bytes), [1024, 1024]);
  clock += 40 * DAY;
  assert.equal(store.ackDelete(MB, ['two'], clock), 0);
});

// ── The share of one network ──

const LETTER = 'x'.repeat(60 * KiB);
async function send(mailbox_id: string, blob: unknown = LETTER, ip = '203.0.113.5') {
  const { POST } = await import('../../../app/api/relay/envelope/route');
  const r = await POST(new Request('http://r.test/api/relay/envelope', { method: 'POST', headers: { 'content-type': 'application/json', [CLIENT_IP_HEADER]: ip }, body: JSON.stringify({ mailbox_id, blob }) }));
  return { status: r.status, body: await r.text(), headers: JSON.stringify([...r.headers]) };
}
/** A 4 MiB mailbox (share: 256 KiB = 4 letters of 60 KiB) taken over half by `ip`: 35 letters. */
async function overHalf(ip = '203.0.113.5') {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(4 * MiB);
  for (let i = 0; i < 35; i++) assert.equal((await send(MB, LETTER, ip)).status, 200);
}

test('S1 one network gets a mailbox to half and then its share; its neighbours in the same network share that, another network still gets in, and other mailboxes are not touched', async () => {
  await overHalf();
  assert.equal(mailboxShareSize(), 0, 'nothing is counted up to half');
  for (let i = 0; i < 4; i++) assert.equal((await send(MB)).status, 200);
  const refused = await send(MB);
  assert.equal(refused.status, 429);
  assert.equal((await send(MB, LETTER, '203.0.113.200')).status, 429, 'the same /24');
  assert.equal((await send(MB2)).status, 200);
  assert.equal((await send(MB, LETTER, '198.51.100.7')).status, 200, 'another network');
  process.env.RELAY_MAILBOX_BYTES_CAP = String(2 * MiB);
  assert.deepEqual(await send(MB, LETTER, '192.0.2.9'), refused, 'a full mailbox answers the very same');
});

test('S2 the share counts what was accepted, not what is held: an ack gives nothing back while the mailbox stays over half, and a day later it starts again', async () => {
  await overHalf();
  for (let i = 0; i < 4; i++) await send(MB);
  store.ackDelete(MB, store.pollMailbox(MB, clock).slice(-3).map((e) => e.envelope_id), clock);
  assert.ok(store.mailboxBytesHeld(MB) * 2 > 4 * MiB);
  assert.equal((await send(MB)).status, 429);
  clock += DAY - 1;
  assert.equal((await send(MB)).status, 429);
  clock += 1;
  assert.equal((await send(MB)).status, 200);
});

test('S3 made-up mailboxes cannot fill the table; below half nothing is kept', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(4 * MiB);
  for (let i = 0; i < 60_000; i++) {
    assert.equal(mailboxShareUsedUp(`made-up-${i}`, 0, 64 * KiB, '203.0.113.5', clock), false);
    chargeMailboxShare(`made-up-${i}`, 0, 64 * KiB, '203.0.113.5', clock);
  }
  chargeMailboxShare('half', 2 * MiB, 1024, '203.0.113.5', clock);
  assert.equal(mailboxShareSize(), 0);
  chargeMailboxShare('half', 2 * MiB + 1, 1024, '203.0.113.5', clock);
  assert.equal(mailboxShareSize(), 1);
});

test('S4 the table is bounded: a full one is swept, and if that frees nothing everybody new in one mailbox shares an entry, which costs no other mailbox anything', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(4 * MiB);
  process.env.RELAY_RATE_LIMIT_IP_CAP = '3';
  const held = 3 * MiB;
  const charge = (box: string) => chargeMailboxShare(box, held, 200 * KiB, '203.0.113.5', clock);
  for (const b of ['a', 'b', 'c', 'd']) charge(b);
  assert.equal(mailboxShareSize(), 4, 'three, and the shared one of d');
  assert.equal(mailboxShareUsedUp('d', held, 60 * KiB, '198.51.100.7', clock), true, 'a new network in d meets the shared entry of d');
  assert.equal(mailboxShareUsedUp('e', held, 60 * KiB, '198.51.100.7', clock), false, 'another mailbox has its own');
  assert.equal(mailboxShareUsedUp('a', held, 50 * KiB, '203.0.113.5', clock), false, 'one that has its own entry keeps it');
  clock += DAY;
  charge('e');
  assert.equal(mailboxShareSize(), 1, 'swept when it was full');
  clock += DAY;
  forgetExpiredShares(clock);
  assert.equal(mailboxShareSize(), 0);
});

test("S8 65,536 networks and one mailbox of the sender's own: a friend still gets a whole share into somebody else's mailbox, and no more than that", () => {
  const held = 9 * MiB; // over half of the default 16 MiB, whose share is 1 MiB
  for (let i = 0; i < 65_536; i++) {
    const ip = `2001:db8:${i.toString(16)}::1`;
    if (!mailboxShareUsedUp('own', held, KiB, ip, clock)) chargeMailboxShare('own', held, KiB, ip, clock);
  }
  assert.equal(mailboxShareSize(), 50_001);
  let letters = 0;
  while (letters < 100 && !mailboxShareUsedUp('friend', held, 64 * KiB, '198.51.100.7', clock)) {
    chargeMailboxShare('friend', held, 64 * KiB, '198.51.100.7', clock);
    letters++;
  }
  assert.equal(letters, 16);
});

test('S5 the table and the log name no mailbox and no network, and a new start has another key', async () => {
  await overHalf();
  for (let i = 0; i < 6; i++) await send(MB);
  assert.ok(lines.some((l) => /reason=mailbox_share/.test(l)));
  const seen = () => JSON.stringify([...(globalThis.__mailboxShares?.accepted.keys() ?? [])]);
  const first = seen();
  for (const text of [lines.join('\n'), first]) assert.ok(!text.includes(MB) && !text.includes('203.0.113'));
  resetMailboxShares();
  chargeMailboxShare(MB, 3 * MiB, 1024, '203.0.113.5', clock);
  assert.notEqual(seen(), first);
});

test('S6 a refused deposit is not charged, and a request without a letter gets its 400 whatever the mailbox holds', async () => {
  await overHalf();
  for (let i = 0; i < 4; i++) await send(MB);
  const charged = () => [...(globalThis.__mailboxShares?.accepted.values() ?? [])].map((e) => e.bytes);
  assert.deepEqual(charged(), [4 * 60 * KiB]);
  for (let i = 0; i < 3; i++) await send(MB);
  assert.deepEqual(charged(), [4 * 60 * KiB]);
  for (const blob of ['', 7, null]) assert.deepEqual([(await send(MB, blob)).status, (await send(MB2, blob)).status], [400, 400]);
});

test('S7 on a small mailbox the share is still one full-size letter, and the clean-up once a minute knows the table', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(256 * KiB);
  assert.equal(mailboxShareUsedUp(MB, 129 * KiB, 64 * KiB, '203.0.113.5', clock), false);
  chargeMailboxShare(MB, 129 * KiB, 64 * KiB, '203.0.113.5', clock);
  assert.equal(mailboxShareUsedUp(MB, 129 * KiB, 1024, '203.0.113.5', clock), true);
  assert.match(readFileSync('src/lib/relay/forget-expired.ts', 'utf8'), /^  \['mailbox bytes per network', forgetExpiredShares\],$/m);
});
