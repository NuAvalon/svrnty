// src/lib/relay/deposit-refusal-uniform.test.ts
// The deposit route refuses for five reasons: per-IP rate limit, disk watermark, the global deposit budget, one network's share of it,
// and a mailbox at cap. The depositor must not be able to tell them apart: every refusal is the SAME status, the SAME body and the SAME
// headers. The reason still reaches the operator's log (deposit-429-log.ts), once per reason.
// Run: npx tsx --test src/lib/relay/deposit-refusal-uniform.test.ts

process.env.RELAY_DB_PATH = ':memory:';
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CLIENT_IP_HEADER } from './client-ip';
import { resetMailboxStore } from './mailbox-store';
import { deriveMailboxId } from './mailbox-auth';
import { resetDiskWatermarkCache } from './disk-watermark';
import { resetDepositBudget } from './deposit-budget';
import { resetDeposit429Counts } from './deposit-429-log';

const ENV = ['RELAY_RATE_LIMIT_MAX', 'RELAY_RATE_LIMIT_BYTES', 'RELAY_MAILBOX_CAP', 'RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW', 'RELAY_DISK_WATERMARK_PCT'] as const;
const realNow = Date.now;
const realWarn = console.warn;
const realError = console.error;
let lines: string[] = [];

function fresh(): void {
  for (const k of ENV) delete process.env[k];
  process.env.RELAY_DB_PATH = ':memory:';
  process.env.RELAY_RATE_LIMIT_MAX = '1000000';
  globalThis.__mailboxRateLimits = undefined;
  resetDepositBudget();
  resetDiskWatermarkCache();
}

beforeEach(() => {
  fresh();
  resetMailboxStore(); // opens the in-memory DB, so a later RELAY_DB_PATH change below only moves the watermark's statfs
  resetDeposit429Counts();
  Date.now = () => 7_000_000;
  lines = [];
  console.warn = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  console.error = () => {};
});
afterEach(() => { Date.now = realNow; console.warn = realWarn; console.error = realError; fresh(); });

async function deposit(mailboxId: string, blob: string, ip: string): Promise<Response> {
  const { POST } = await import('../../../app/api/relay/envelope/route');
  return POST(new Request('http://r.test/api/relay/envelope', {
    method: 'POST',
    headers: { 'content-type': 'application/json', [CLIENT_IP_HEADER]: ip },
    body: JSON.stringify({ mailbox_id: mailboxId, blob }),
  }));
}

/** Everything a depositor can see of a response. */
async function seen(r: Response): Promise<{ status: number; body: string; headers: Array<[string, string]> }> {
  return { status: r.status, body: await r.text(), headers: [...r.headers.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)) };
}

const MB = (c: string) => deriveMailboxId(c.repeat(64));

/** Each reason, triggered on its own; returns the refusal the depositor got. The log line proves which reason fired. */
const REASONS: Record<string, () => Promise<Response>> = {
  rate_limit: async () => {
    process.env.RELAY_RATE_LIMIT_MAX = '1';
    assert.equal((await deposit(MB('A'), 'x', '203.0.113.1')).status, 200);
    return deposit(MB('A'), 'x', '203.0.113.1');
  },
  rate_bytes: async () => {
    process.env.RELAY_RATE_LIMIT_BYTES = '65536'; // the least it can be: one deposit of the largest size
    assert.equal((await deposit(MB('F'), 'x'.repeat(60_000), '203.0.113.7')).status, 200);
    return deposit(MB('F'), 'x'.repeat(60_000), '203.0.113.7');
  },
  disk_full: async () => {
    process.env.RELAY_DB_PATH = join(mkdtempSync(join(tmpdir(), 'relay-uniform-')), 'mailbox.sqlite');
    process.env.RELAY_DISK_WATERMARK_PCT = '1'; // any real filesystem is at least 1% used
    return deposit(MB('B'), 'x', '203.0.113.2');
  },
  global_budget: async () => {
    process.env.RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW = '1000';
    return deposit(MB('C'), 'x'.repeat(2000), '203.0.113.3');
  },
  network_budget: async () => {
    process.env.RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW = '200000';
    assert.equal((await deposit(MB('D'), 'x'.repeat(60_000), '10.0.1.1')).status, 200);
    return deposit(MB('D'), 'x'.repeat(60_000), '10.0.1.2'); // same /24, past half the budget, over the network's share
  },
  mailbox_cap: async () => {
    process.env.RELAY_MAILBOX_CAP = '1';
    assert.equal((await deposit(MB('E'), 'x', '203.0.113.5')).status, 200);
    return deposit(MB('E'), 'x', '203.0.113.6');
  },
};

test('every refusal reason gives the depositor the IDENTICAL response (status, body, every header), and the log still names each reason', async () => {
  const got: Record<string, Awaited<ReturnType<typeof seen>>> = {};
  for (const [reason, trigger] of Object.entries(REASONS)) {
    fresh();
    const before = lines.length;
    got[reason] = await seen(await trigger());
    const logged = lines.slice(before).filter((l) => /reason=/.test(l));
    assert.equal(logged.length, 1, `${reason}: exactly one log line`);
    assert.match(logged[0], new RegExp(`reason=${reason}\\b`), `${reason}: the log names the reason that fired`);
  }
  assert.deepEqual(Object.keys(got), ['rate_limit', 'rate_bytes', 'disk_full', 'global_budget', 'network_budget', 'mailbox_cap']);
  const first = got.rate_limit;
  assert.equal(first.status, 429);
  assert.deepEqual(JSON.parse(first.body), { error: 'Rate limit exceeded.' });
  assert.ok(!first.headers.some(([k]) => k === 'retry-after'), 'no Retry-After for any reason');
  for (const [reason, r] of Object.entries(got)) assert.deepEqual(r, first, `${reason} must answer exactly like rate_limit`);
});
