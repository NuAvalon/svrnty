// src/lib/relay/forget-expired.test.ts
// The relay forgets who was there: what it counts per address and network leaves its memory within a minute of expiring, also when nobody comes.
// Run: npx tsx --test src/lib/relay/forget-expired.test.ts

import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { startForgetting } from './forget-expired';
import { forgetExpiredGrowCounts, growRateAllows, growShareAllows, noteGrowLink } from './grow-limits';
import { checkMailboxRateLimit, forgetExpiredMailboxRates } from './mailbox-rate-limit';
import { checkOwnerRouteBudget, forgetExpiredOwnerRates } from './owner-route-budget';
import { chargeDepositBudget, depositBudgetRefusal, forgetExpiredDeposits } from './deposit-budget';

const MINUTE = 60_000;
const WEEK = 7 * 24 * 60 * MINUTE;
const START = 1_800_000_000_000;
const V4 = '198.51.100.7';
const V6 = '2001:db8:77:1::5';
const ENV = ['RELAY_RATE_LIMIT_MAX', 'RELAY_OWNER_RATE_LIMIT_MAX', 'GROW_CREATE_RATE_MAX', 'GROW_MAX_LINKS_PER_IP', 'RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW', 'RELAY_DB_PATH'];
const realError = console.error;
let lines: string[] = [];

function forgetAll(): void {
  clearInterval(globalThis.__relayForgetting);
  globalThis.__relayForgetting = undefined;
  globalThis.__growLimits = undefined;
  globalThis.__mailboxRateLimits = undefined;
  globalThis.__ownerRouteRateLimits = undefined;
  globalThis.__depositBudget = undefined;
  for (const k of ENV) delete process.env[k];
}

beforeEach(() => {
  forgetAll();
  process.env.RELAY_DB_PATH = ':memory:';
  lines = [];
  console.error = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
});
afterEach(() => { forgetAll(); console.error = realError; });

/** Every list that is kept by address or network, and the keys in it that belong to one of the two visitors. */
function whoIsThere(): Record<string, number> {
  const mine = (m: Map<string, unknown> | undefined) => [...(m?.keys() ?? [])].filter((k) => k.includes('198.51.100.') || k.includes('2001:db8:77')).length;
  return {
    linkRate: mine(globalThis.__growLimits?.rate),
    links: mine(globalThis.__growLimits?.live),
    mailRate: mine(globalThis.__mailboxRateLimits),
    ownerRate: mine(globalThis.__ownerRouteRateLimits),
    mailBytes: mine(globalThis.__depositBudget?.byNetwork),
  };
}

function visit(ip: string, now: number): void {
  growRateAllows(ip, now);
  noteGrowLink(ip, true, 1_000, now + WEEK, now);
  noteGrowLink(ip, false, 1_000, now + WEEK, now);
  checkMailboxRateLimit(ip, now);
  checkOwnerRouteBudget(ip, now);
  chargeDepositBudget(1_000, ip, now);
}

const EVERYWHERE = { linkRate: 2, links: 8, mailRate: 2, ownerRate: 2, mailBytes: 2 };
const NOWHERE = { linkRate: 0, links: 0, mailRate: 0, ownerRate: 0, mailBytes: 0 };

test('somebody comes once and nobody comes after: their minute is gone within two, their links within a minute of expiring', (t) => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: START });
  startForgetting();
  visit(V4, START);
  visit(V6, START);
  assert.deepEqual(whoIsThere(), EVERYWHERE, 'control: every list holds both visitors');
  t.mock.timers.tick(2 * MINUTE);
  assert.deepEqual(whoIsThere(), { ...NOWHERE, links: 8 }, 'the links are live, so they still count');
  t.mock.timers.tick(WEEK - 3 * MINUTE);
  assert.equal(whoIsThere().links, 8, 'and they do until the last minute');
  t.mock.timers.tick(2 * MINUTE);
  assert.deepEqual(whoIsThere(), NOWHERE);
});

test('control: without the clean-up they all stay', (t) => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: START });
  visit(V4, START);
  visit(V6, START);
  t.mock.timers.tick(2 * WEEK);
  assert.deepEqual(whoIsThere(), EVERYWHERE);
});

test('a clean-up never reopens a limit: whoever is at one is still refused right after it', (t) => {
  Object.assign(process.env, { RELAY_RATE_LIMIT_MAX: '1', RELAY_OWNER_RATE_LIMIT_MAX: '1', GROW_CREATE_RATE_MAX: '1', GROW_MAX_LINKS_PER_IP: '1', RELAY_GLOBAL_DEPOSIT_BYTES_PER_WINDOW: '200000' });
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: START });
  startForgetting();
  t.mock.timers.tick(MINUTE - 1);
  const now = Date.now(); // one millisecond before the clean-up
  const refused = (at: number) => ({
    linkRate: !growRateAllows(V4, at),
    links: !growShareAllows(V4, true, 1, at),
    mailRate: !checkMailboxRateLimit(V4, at),
    ownerRate: !checkOwnerRouteBudget(V4, at),
    mailBytes: depositBudgetRefusal(60_000, V4, at) === 'network_budget',
  });
  growRateAllows(V4, now);
  noteGrowLink(V4, true, 1_000, now + WEEK, now);
  checkMailboxRateLimit(V4, now);
  checkOwnerRouteBudget(V4, now);
  chargeDepositBudget(60_000, V4, now);
  const all = { linkRate: true, links: true, mailRate: true, ownerRate: true, mailBytes: true };
  assert.deepEqual(refused(now), all, 'control: at every limit');
  t.mock.timers.tick(1);
  assert.deepEqual(refused(Date.now()), all);
  t.mock.timers.tick(MINUTE - 1);
  assert.deepEqual(refused(now + MINUTE - 1), all, 'the last millisecond of the minute still counts');
});

test('to the millisecond: an entry is dropped when it stops counting, not before and not later', () => {
  const at = (forget: (now: number) => void, list: string, now: number) => { forget(now); return whoIsThere()[list]; };
  const cases: Array<[list: string, forget: (now: number) => void, lastThatCounts: number, entries: number]> = [
    ['linkRate', forgetExpiredGrowCounts, START + MINUTE, 1],
    ['links', forgetExpiredGrowCounts, START + WEEK - 1, 4],
    ['mailRate', forgetExpiredMailboxRates, START + MINUTE, 1],
    ['ownerRate', forgetExpiredOwnerRates, START + MINUTE, 1],
    ['mailBytes', forgetExpiredDeposits, START + MINUTE - 1, 1],
  ];
  for (const [list, forget, last, entries] of cases) {
    forgetAll();
    process.env.RELAY_DB_PATH = ':memory:';
    visit(V4, START);
    assert.equal(at(forget, list, last), entries, `${list}: still there`);
    assert.equal(at(forget, list, last + 1), 0, `${list}: gone`);
  }
});

test('a list that fails stops neither the others nor the timer, and the log names no address', (t) => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: START });
  startForgetting();
  visit(V4, START);
  visit(V6, START);
  const broken = globalThis.__growLimits!;
  globalThis.__growLimits = { get rate(): never { throw new TypeError(`no list for ${V4}`); } } as unknown as typeof broken;
  t.mock.timers.tick(2 * MINUTE);
  assert.deepEqual(withoutLinks(), { mailRate: 0, ownerRate: 0, mailBytes: 0 }, 'the lists after the broken one are clean');
  assert.equal(lines.length, 2, 'one line for each try');
  for (const l of lines) {
    assert.match(l, /share links failed, will try again: TypeError$/);
    assert.ok(!l.includes('198.51.100'));
  }
  globalThis.__growLimits = broken;
  t.mock.timers.tick(WEEK + MINUTE);
  assert.deepEqual(whoIsThere(), NOWHERE, 'and it catches up');
  assert.equal(lines.length, 2);
});

/** The other lists, while the one for links is broken. */
function withoutLinks(): Record<string, number> {
  const kept = globalThis.__growLimits;
  globalThis.__growLimits = undefined;
  const { mailRate, ownerRate, mailBytes } = whoIsThere();
  globalThis.__growLimits = kept;
  return { mailRate, ownerRate, mailBytes };
}

test('one timer however often it is started, and it does not keep the process alive', () => {
  const real = globalThis.setInterval;
  let started = 0;
  globalThis.setInterval = ((...a: Parameters<typeof setInterval>) => { started++; return real(...a); }) as typeof setInterval;
  try {
    startForgetting();
    const path = require.resolve('./forget-expired');
    const kept = require.cache[path];
    delete require.cache[path];
    // eslint-disable-next-line @typescript-eslint/no-require-imports -- only the module cache gives a second copy
    const second = require('./forget-expired') as { startForgetting: typeof startForgetting };
    require.cache[path] = kept;
    assert.notEqual(second.startForgetting, startForgetting, 'control: really two copies');
    second.startForgetting();
  } finally { globalThis.setInterval = real; }
  assert.equal(started, 1);
  assert.equal(globalThis.__relayForgetting!.hasRef(), false);
});

test('the relay starts it, but not in the edge runtime and not while building', async () => {
  const { register } = await import('../../../instrumentation');
  const env = process.env as Record<string, string | undefined>;
  const was = { NEXT_RUNTIME: env.NEXT_RUNTIME, GROW_DB_PATH: env.GROW_DB_PATH };
  env.GROW_DB_PATH = ':memory:';
  try {
    for (const notHere of [{ NEXT_RUNTIME: 'edge' }, { NEXT_RUNTIME: 'nodejs', NEXT_PHASE: 'phase-production-build' }]) {
      Object.assign(env, notHere);
      await register();
      assert.equal(globalThis.__relayForgetting, undefined);
    }
    delete env.NEXT_PHASE;
    await register();
    assert.ok(globalThis.__relayForgetting);
  } finally {
    delete env.NEXT_PHASE;
    for (const [k, v] of Object.entries(was)) if (v === undefined) delete env[k]; else env[k] = v;
  }
});

test('every file that handles an address is known here, and every list among them is cleaned up', () => {
  const root = join(__dirname, '..', '..', '..');
  const inFolder = (d: string) => readdirSync(join(root, d), { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile()).map((f) => join(f.parentPath, f.name).slice(root.length + 1));
  const top = readdirSync(root, { withFileTypes: true }).filter((f) => f.isFile()).map((f) => f.name);
  const found = [...top, ...inFolder('app'), ...inFolder('src')]
    .filter((p) => /\.[cm]?[jt]sx?$/.test(p) && !/\.test\.[cm]?[jt]sx?$/.test(p))
    .filter((p) => /\b(getClientIP|budgetKeyOf|networkKeyOf|CLIENT_IP_HEADER|remoteAddress)\b|x-svrnty-client-ip|x-forwarded-for|x-real-ip|cf-connecting-ip/i.test(readFileSync(join(root, p), 'utf8'))).sort();
  const keepsAList = ['src/lib/relay/deposit-budget.ts', 'src/lib/relay/grow-limits.ts', 'src/lib/relay/mailbox-rate-limit.ts', 'src/lib/relay/owner-route-budget.ts'];
  // Keeps a count per network while a connection from there is open and up to 5 minutes longer, so 25 minutes at the longest. live-streams.test.ts proves both.
  const keepsWhileOpen = ['src/lib/relay/live-streams.ts'];
  const onlyPassesItOn = ['app/api/relay/envelope/route.ts', 'app/api/relay/live/route.ts', 'app/api/relay/route.ts', 'src/lib/relay/client-ip.ts', 'src/lib/satellite/forward-client-ip.ts'];
  assert.deepEqual(found, [...keepsAList, ...keepsWhileOpen, ...onlyPassesItOn].sort(), 'a new file handles addresses. If it keeps any, add its clean-up to LISTS in forget-expired.ts');
  const lists = readFileSync(join(__dirname, 'forget-expired.ts'), 'utf8');
  for (const p of keepsAList) assert.ok(lists.includes(`from './${p.split('/').pop()!.replace('.ts', '')}'`), p);
  for (const p of onlyPassesItOn) assert.doesNotMatch(readFileSync(join(root, p), 'utf8'), /new (Map|Set)\b|globalThis/, p);
});
