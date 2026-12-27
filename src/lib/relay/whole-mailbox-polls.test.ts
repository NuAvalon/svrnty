// src/lib/relay/whole-mailbox-polls.test.ts
// The relay says once an hour how many polls asked for a whole mailbox. The real route, with a real owner's signature.
// Run: npx tsx --test src/lib/relay/whole-mailbox-polls.test.ts

process.env.RELAY_DB_PATH = ':memory:';
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { deriveMailboxAuthKeypairV2 } from '@/lib/crypto/mailbox-auth-seed';
import { deriveMailboxIdV2, signOwnerRequestV2 } from './mailbox-auth-v2';
import { CLIENT_IP_HEADER } from './client-ip';
import { REPORT_EVERY_MS, countWholeMailboxPoll, reportWholeMailboxPolls, resetWholeMailboxPolls } from './whole-mailbox-polls';

const T0 = 1_800_000_000_000;
const KEY = deriveMailboxAuthKeypairV2(new Uint8Array(32).fill(9), 0);
const BOX = deriveMailboxIdV2(KEY);
const realInfo = console.info;
let lines: string[] = [];
beforeEach(() => { resetWholeMailboxPolls(); lines = []; console.info = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); }; });
afterEach(() => { console.info = realInfo; });

test('W1 one line an hour, with 0 in it when nobody asked, and each hour starts again', () => {
  reportWholeMailboxPolls(T0);
  for (let i = 0; i < 3; i++) countWholeMailboxPoll();
  reportWholeMailboxPolls(T0 + REPORT_EVERY_MS - 1);
  assert.deepEqual(lines, []);
  reportWholeMailboxPolls(T0 + REPORT_EVERY_MS);
  reportWholeMailboxPolls(T0 + REPORT_EVERY_MS + 60_000);
  reportWholeMailboxPolls(T0 + 2 * REPORT_EVERY_MS);
  assert.deepEqual(lines, ['relay whole-mailbox polls: 3 in 60 minutes', 'relay whole-mailbox polls: 0 in 60 minutes']);
});

let ip = 0;
async function poll(query: Record<string, string>, signed = true): Promise<number> {
  const { GET } = await import('../../../app/api/relay/queue/route');
  const headers = { ...(signed ? signOwnerRequestV2({ keypair: KEY, op: 'poll', now: Date.now() }).headers : {}), [CLIENT_IP_HEADER]: `198.18.1.${ip++}` };
  return (await GET(new Request(`http://r.test/api/relay/queue?${new URLSearchParams({ mailbox_id: BOX, ...query })}`, { headers }))).status;
}

test('W2 through the route: an owner asking without a place counts, one that reads page by page does not, and neither does a stranger', async () => {
  process.env.RELAY_OWNER_V2_ENABLED = 'true';
  reportWholeMailboxPolls(T0);
  assert.deepEqual([await poll({}), await poll({}), await poll({ after: '' }), await poll({ after: 'x' }), await poll({}, false)], [200, 200, 200, 200, 401]);
  reportWholeMailboxPolls(T0 + REPORT_EVERY_MS);
  assert.deepEqual(lines, ['relay whole-mailbox polls: 2 in 60 minutes']);
  assert.ok(!lines[0].includes(BOX) && !lines[0].includes('198.18'));
});

test('W3 the relay asks for the line once a minute', () => {
  assert.match(readFileSync('src/lib/relay/forget-expired.ts', 'utf8'), /^  \['whole-mailbox polls', reportWholeMailboxPolls\],/m);
});
