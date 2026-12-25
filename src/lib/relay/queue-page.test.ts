// src/lib/relay/queue-page.test.ts
// The poll in pages, for an owner who never acks and keeps a place instead (an invite's one-time mailbox). Through the real route, with a real v2 key.
// Run: npx tsx --test src/lib/relay/queue-page.test.ts

process.env.RELAY_DB_PATH = ':memory:';
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { deriveMailboxAuthKeypairV2 } from '@/lib/crypto/mailbox-auth-seed';
import { deriveMailboxIdV2, signOwnerRequestV2 } from './mailbox-auth-v2';
import { CLIENT_IP_HEADER } from './client-ip';
import { __dbForTests, depositEnvelope, pollMailbox, pollMailboxPage, resetMailboxStore, POLL_PAGE_BYTES, POLL_PAGE_ROWS } from './mailbox-store';

const KEY = deriveMailboxAuthKeypairV2(new Uint8Array(32).fill(7), 0);
const BOX = deriveMailboxIdV2(KEY);
const T0 = 1_800_000_000_000;
const ENV = ['RELAY_OWNER_V2_ENABLED', 'RELAY_ENVELOPE_TTL_MS', 'INVITE_REQUIRED'];
const realNow = Date.now;
let clock = T0;
let ip = 0;

beforeEach(() => {
  for (const k of ENV) delete process.env[k];
  process.env.RELAY_OWNER_V2_ENABLED = 'true';
  clock = T0;
  Date.now = () => clock;
  resetMailboxStore();
});
afterEach(() => { Date.now = realNow; });

const put = (blob: string, box = BOX) => assert.deepEqual(depositEnvelope(box, blob, clock), { ok: true });
type Row = { envelope_id: string; blob: string; expires_at: string };
async function get(after?: string, signed = true): Promise<{ status: number; body: Row[] }> {
  const { GET } = await import('../../../app/api/relay/queue/route');
  const headers = { ...(signed ? signOwnerRequestV2({ keypair: KEY, op: 'poll', now: clock }).headers : {}), [CLIENT_IP_HEADER]: `198.18.0.${ip++ % 250}` };
  const q = new URLSearchParams({ mailbox_id: BOX, ...(after === undefined ? {} : { after }) });
  const r = await GET(new Request(`http://r.test/api/relay/queue?${q}`, { headers }));
  return { status: r.status, body: await r.json() };
}
/** Page after page until an empty one, as the phone does it. */
async function readOn(after = ''): Promise<{ blobs: string[]; pages: number; last: string }> {
  const blobs: string[] = [];
  for (let pages = 0; ; pages++) {
    const { status, body } = await get(after);
    assert.equal(status, 200);
    if (body.length === 0) return { blobs, pages, last: after };
    assert.ok(pages < 20, 'the pages never end: the place is ignored');
    blobs.push(...body.map((r) => r.blob));
    after = body.at(-1)!.envelope_id;
  }
}

test('760 answers: each is handed out exactly once, in order, over ten events with deposits in between', async () => {
  const seen: string[] = [];
  let last = '';
  for (let event = 0; event < 10; event++) {
    for (let i = 0; i < 76; i++) put(`e${event}-${i}`);
    clock += 1000;
    const r = await readOn(last);
    assert.equal(r.pages, 2, 'a page of 48 and one of 28');
    seen.push(...r.blobs);
    last = r.last;
  }
  assert.deepEqual(seen, Array.from({ length: 760 }, (_, i) => `e${Math.floor(i / 76)}-${i % 76}`));
  assert.equal(pollMailbox(BOX, clock).length, 760, 'and nothing was deleted');
});

test('a page stops at 48 envelopes or at 1 MiB, whichever comes first, and always holds one', () => {
  for (let i = 0; i < 60; i++) put('x');
  assert.equal(pollMailboxPage(BOX, '', clock).length, POLL_PAGE_ROWS);
  resetMailboxStore();
  const big = 'x'.repeat(64 * 1024);
  for (let i = 0; i < 20; i++) put(big);
  assert.equal(pollMailboxPage(BOX, '', clock).length, POLL_PAGE_BYTES / big.length);
  resetMailboxStore();
  __dbForTests().prepare('INSERT INTO envelopes VALUES (?, ?, ?, ?, ?)').run(BOX, 'huge', 'x'.repeat(POLL_PAGE_BYTES + 1), clock, clock + 1000);
  put('next');
  assert.deepEqual(pollMailboxPage(BOX, '', clock).map((e) => e.envelope_id), ['huge']);
  assert.deepEqual(pollMailboxPage(BOX, 'huge', clock).map((e) => e.blob), ['next']);
});

test('the server clock set back: what comes in afterwards is still handed out', async () => {
  put('before');
  const { last } = await readOn();
  clock -= 3_600_000;
  put('after the step');
  assert.deepEqual((await readOn(last)).blobs, ['after the step']);
});

test('a place this mailbox does not hold means from the start: unknown, expired, or an id of another mailbox', async () => {
  process.env.RELAY_ENVELOPE_TTL_MS = '1000';
  put('gone soon');
  const gone = (await readOn()).last;
  clock += 1000; // it has expired; no clean-up has run
  put('one');
  put('of somebody else', 'other-box');
  const foreign = pollMailbox('other-box', clock)[0].envelope_id;
  put('two');
  for (const after of ['', 'no-such-id', gone, foreign]) assert.deepEqual((await readOn(after)).blobs, ['one', 'two'], after);
});

test('only this mailbox, only what the plain poll shows of it, and no number that counts the relay', async () => {
  put('mine');
  put('theirs', 'other-box');
  const { body } = await get('');
  assert.deepEqual(body.map((r) => r.blob), ['mine']);
  assert.deepEqual(body, (await get()).body);
  assert.deepEqual(Object.keys(body[0]).sort(), ['blob', 'envelope_id', 'expires_at']);
});

test('without a valid signature the answer is the same with and without a place', async () => {
  put('mine');
  const plain = await get(undefined, false);
  assert.equal(plain.status, 401);
  for (const after of ['', 'no-such-id', pollMailbox(BOX, clock)[0].envelope_id]) assert.deepEqual(await get(after, false), plain);
});

test('without a place the poll is as before: the whole mailbox', async () => {
  for (let i = 0; i < 60; i++) put(`n${i}`);
  assert.deepEqual((await get()).body.map((r) => r.blob), Array.from({ length: 60 }, (_, i) => `n${i}`));
});
