// src/lib/relay/mailbox-size.test.ts
// How much one mailbox holds and how much one address may hand in, over the real deposit route and a real database file.
// Run: npx tsx --test src/lib/relay/mailbox-size.test.ts

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const DIR = mkdtempSync(join(tmpdir(), 'mailbox-size-'));
process.env.RELAY_DB_PATH = join(DIR, 'mailbox.sqlite');
import { test, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './mailbox-store';
import { deriveMailboxId } from './mailbox-auth';
import { CLIENT_IP_HEADER } from './client-ip';
import { resetDepositBudget } from './deposit-budget';
import { resetDeposit429Counts } from './deposit-429-log';
import { POST } from '../../../app/api/relay/envelope/route';

const ENV = ['RELAY_MAILBOX_BYTES_CAP', 'RELAY_MAILBOX_CAP', 'RELAY_RATE_LIMIT_MAX', 'RELAY_RATE_LIMIT_BYTES', 'RELAY_MAX_PAYLOAD_BYTES', 'RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW'] as const;
const KiB = 1024;
const MiB = 1024 * KiB;
const MB = deriveMailboxId('A'.repeat(64));
const MB2 = deriveMailboxId('B'.repeat(64));
const realNow = Date.now;
const realWarn = console.warn;
let clock = 0;
let lines: string[] = [];
beforeEach(() => {
  for (const k of ENV) delete process.env[k];
  process.env.RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW = String(1024 * MiB); // everybody's budget is not what is tested here
  globalThis.__mailboxRateLimits = undefined;
  resetDepositBudget();
  resetDeposit429Counts();
  store.resetMailboxStore();
  clock = 1_800_000_000_000;
  Date.now = () => clock;
  lines = [];
  console.warn = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
});
afterEach(() => { Date.now = realNow; console.warn = realWarn; });
after(() => { store.__closeDbForTests(); rmSync(DIR, { recursive: true, force: true }); });

const EMPTY_BODY = JSON.stringify({ mailbox_id: MB, blob: '' }).length;
/** One deposit whose whole body is `bytes` long, over the route. */
const send = async (bytes: number, ip = '203.0.113.5', to = MB) =>
  (await POST(new Request('http://r.test/api/relay/envelope', { method: 'POST', headers: { 'content-type': 'application/json', [CLIENT_IP_HEADER]: ip }, body: JSON.stringify({ mailbox_id: to, blob: 'x'.repeat(bytes - EMPTY_BODY) }) }))).status;
const put = (id: string, blob: string, envelope?: string) => store.depositEnvelope(id, blob, clock, envelope).ok;

test('S1 one address hands in 120 small letters in a minute, the next one is refused, and the minute after it goes on', async () => {
  for (let i = 0; i < 120; i++) assert.equal(await send(1500), 200, `letter ${i + 1}`);
  assert.equal(await send(1500), 429);
  assert.match(lines.join(), /reason=rate_limit /);
  assert.equal(await send(1500, '198.51.100.9'), 200, 'another address');
  clock += 60_001;
  assert.equal(await send(1500), 200);
});

test('S2 ten letters of the largest size fit in a minute and an eleventh does not; it leaves the room for nothing larger than what is left', async () => {
  for (let i = 0; i < 9; i++) assert.equal(await send(64 * KiB), 200, `letter ${i + 1}`);
  assert.equal(await send(60 * KiB), 200);
  assert.equal(await send(64 * KiB), 429, 'only 4 KiB are left');
  assert.match(lines.join(), /reason=rate_bytes /);
  assert.equal(await send(1500), 200, 'the refused one was not charged: a small one still goes');
  assert.equal(await send(4 * KiB - 1500), 200, 'to the last byte');
  assert.equal(await send(200), 429);
  clock += 60_001;
  assert.equal(await send(64 * KiB), 200);
});

test('S3 after nine letters refused by a full mailbox and nine taken by another, the same next letters get the same answers: what is left does not tell whether a mailbox was full', async () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(KiB);
  assert.ok(put(MB2, 'full'));
  const left = async (ip: string, to: string) => {
    const answers = [];
    for (let i = 0; i < 9; i++) answers.push(await send(64 * KiB, ip, to));
    process.env.RELAY_MAILBOX_BYTES_CAP = String(128 * MiB);
    const after = [await send(64 * KiB, ip, MB), await send(64 * KiB, ip, MB)];
    process.env.RELAY_MAILBOX_BYTES_CAP = String(KiB);
    return { answers, after };
  };
  const full = await left('203.0.113.1', MB2);
  assert.deepEqual(full.answers, Array(9).fill(429), 'control: that mailbox was full');
  process.env.RELAY_MAILBOX_BYTES_CAP = String(128 * MiB);
  const open = { answers: [] as number[], after: [] as number[] };
  for (let i = 0; i < 9; i++) open.answers.push(await send(64 * KiB, '203.0.113.2', MB));
  open.after.push(await send(64 * KiB, '203.0.113.2', MB), await send(64 * KiB, '203.0.113.2', MB));
  assert.deepEqual(open.answers, Array(9).fill(200), 'control: this one was not');
  assert.deepEqual([full.after, open.after], [[200, 429], [200, 429]]);
});

test('S4 the limit in bytes is never less than one letter of the largest size, whatever is set', async () => {
  process.env.RELAY_RATE_LIMIT_BYTES = '1000';
  assert.equal(await send(64 * KiB), 200);
  assert.equal(await send(200), 429);
});

test('S5 two thousand small letters fit in one mailbox; an operator who sets a limit in letters keeps one', () => {
  for (let i = 0; i < 2000; i++) assert.ok(put(MB, 'x'.repeat(300)));
  process.env.RELAY_MAILBOX_CAP = '2000';
  assert.equal(put(MB, 'x'), false);
  assert.ok(put(MB2, 'x'));
});

test('S6 letters of one byte count for 1 KiB each, so near-empty ones fill a mailbox too', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(50 * KiB);
  let taken = 0;
  while (taken < 200 && put(MB, 'x')) taken++;
  assert.equal(taken, 50);
});

test('S7 a poll without a place hands out the first 16 MiB in the order of arrival, and after an ack the rest: nothing is lost or handed out twice', () => {
  const n = 300; // 18.75 MiB
  for (let i = 0; i < n; i++) {
    if (i === 100) clock -= 5000; // the server's clock is set back: the order of arrival stays
    assert.ok(put(MB, `${i}:`.padEnd(64 * KiB, 'x'), `e${i}`));
  }
  const ids = Array.from({ length: n }, (_, i) => `e${i}`);
  const first = store.pollMailbox(MB, clock);
  assert.equal(first.length, store.WHOLE_POLL_BYTES / (64 * KiB));
  assert.equal(store.WHOLE_POLL_BYTES, 16 * MiB);
  store.ackDelete(MB, first.map((e) => e.envelope_id), clock);
  const rest = store.pollMailbox(MB, clock);
  assert.deepEqual([...first, ...rest].map((e) => e.envelope_id), ids);
});

test('S8 a page is read in the order of the index, without a sort', () => {
  const plan = (store.__dbForTests().prepare(`EXPLAIN QUERY PLAN ${store.PAGE_SQL}`).all('m', 1, 0, 48) as Array<{ detail: string }>).map((r) => r.detail).join('\n');
  assert.match(plan, /SEARCH envelopes USING INDEX idx_mailbox_arrival \(mailbox_id=\? AND rowid>\?\)/);
  assert.doesNotMatch(plan, /TEMP B-TREE|SCAN/);
});

// Its letters never expire. A clock set back over the date of an OLDER letter lists that one again, in front, and the last one of a cut list drops off until it is gone.
test('S9 what a poll without a place listed once, it lists until the letter is gone: an older client forgets what is missing from its list', () => {
  let seed = 11;
  const next = (n: number) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  const held = () => new Set((store.__dbForTests().prepare('SELECT envelope_id FROM envelopes WHERE mailbox_id = ? AND expires_at > ?').all(MB, clock) as Array<{ envelope_id: string }>).map((r) => r.envelope_id));
  const seen = new Set<string>();
  let cut = 0;
  for (let round = 0; round < 15; round++) {
    for (let i = 0; i < (round === 0 ? 450 : 20); i++) put(MB, 'x'.repeat(30 * KiB + next(34 * KiB)), `r${round}-${i}`);
    clock += next(3) === 0 ? -5000 : 5000;
    const listed = store.pollMailbox(MB, clock).map((e) => e.envelope_id);
    const there = held();
    if (listed.length < there.size) cut++;
    for (const id of seen) if (there.has(id)) assert.ok(listed.includes(id), `round ${round}: ${id} is held and was listed before`);
    for (const id of listed) seen.add(id);
    store.ackDelete(MB, listed.filter(() => next(30) === 0), clock);
  }
  assert.equal(cut, 15, 'control: the list was cut in every round');
});

/** `n` of the smallest letters in MB, all expired and none cleaned up. */
const pile = (n: number) => { for (let i = 0; i < n; i++) assert.ok(put(MB, 'x', `old-${i}`)); clock += 31 * 86_400_000; };
const sweep = () => store.sweepExpired(store.__dbForTests(), clock);

test('S10 a deposit adds up at most 1,024 expired letters: up to there the mailbox reads as empty, and each one more counts as held until the clean-up takes it', () => {
  pile(1024);
  assert.equal(store.mailboxBytesHeld(MB, clock), 0);
  store.resetMailboxStore();
  pile(1025);
  assert.equal(store.mailboxBytesHeld(MB, clock), KiB);
  assert.equal(sweep(), 500);
  assert.equal(store.mailboxBytesHeld(MB, clock), 0);
});

test('S11 a mailbox full of expired letters takes 1 MiB of new mail at once, then answers like any full one, and has all its room again after the clean-up', async () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(2000 * KiB);
  const answer = async (ip: string) => {
    lines = [];
    const r = await POST(new Request('http://r.test/api/relay/envelope', { method: 'POST', headers: { 'content-type': 'application/json', [CLIENT_IP_HEADER]: ip }, body: JSON.stringify({ mailbox_id: MB, blob: 'x' }) }));
    return { status: r.status, body: await r.text(), headers: [...r.headers], lines: [...lines] };
  };
  for (let i = 0; i < 2000; i++) assert.ok(put(MB, 'x'));
  const full = await answer('203.0.113.7');
  assert.equal(full.status, 429, 'control: full of letters that are held');
  store.resetMailboxStore();
  resetDeposit429Counts();
  pile(2000);
  for (let i = 0; i < 1024; i++) assert.ok(put(MB, 'x'), `new letter ${i + 1}`);
  assert.deepEqual(await answer('203.0.113.8'), full, 'nothing in the answer or the log says that it is expired mail');
  assert.equal(sweep(), 500);
  assert.equal(put(MB, 'x'), true);
  while (sweep() > 0);
  assert.equal(store.mailboxBytesHeld(MB, clock), 1025 * KiB, 'exact again');
  for (let i = 0; i < 975; i++) assert.ok(put(MB, 'x'));
  assert.equal(put(MB, 'x'), false, 'to the last letter');
});

test('S12 a deposit that fits with everything counted in does not ask about the expired letters', () => {
  process.env.RELAY_MAILBOX_BYTES_CAP = String(20 * KiB);
  pile(10);
  const d = store.__dbForTests();
  const was = d.prepare;
  let asked = 0;
  d.prepare = ((sql: string) => { if (sql === store.EXPIRED_SQL) asked++; return was.call(d, sql); }) as typeof was;
  try {
    for (let i = 0; i < 10; i++) assert.ok(put(MB, 'x'));
    assert.equal(asked, 0);
    assert.ok(put(MB, 'x'));
    assert.equal(asked, 1, 'control: the next one needs their room');
  } finally {
    d.prepare = was;
  }
});
