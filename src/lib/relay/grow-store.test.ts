// src/lib/relay/grow-store.test.ts
// Grow links survive a restart, live 7 days and no longer, and are never removed to make room. Every other link stays in memory and never
// reaches the disk. Through the real route handlers.
// Run: npx tsx --test src/lib/relay/grow-store.test.ts

import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { CLIENT_IP_HEADER } from './client-ip';

const DAY = 24 * 60 * 60 * 1000;
const WEEK = 7 * DAY;
const START = 1_800_000_000_000;
const ENV = ['GROW_DB_PATH', 'RELAY_DB_PATH', 'GROW_MAX_LINKS', 'GROW_MAX_BYTES', 'GROW_MAX_MEMORY_BYTES', 'GROW_MAX_LINKS_PER_IP', 'GROW_MAX_LINKS_PER_NETWORK', 'GROW_MAX_BYTES_PER_IP', 'GROW_MAX_BYTES_PER_NETWORK', 'GROW_MAX_MEMORY_BYTES_PER_IP', 'GROW_MAX_MEMORY_BYTES_PER_NETWORK', 'GROW_CREATE_RATE_MAX', 'RELAY_RATE_LIMIT_IP_CAP', 'RELAY_DISK_WATERMARK_PCT'];
const real = { now: Date.now, warn: console.warn, error: console.error };
let clock = START;
let dir = '';
let file = '';
let lines: string[] = [];
let seq = 0;

const store = () => import('./grow-store');
const limits = () => import('./grow-limits');

beforeEach(async () => {
  for (const k of ENV) delete process.env[k];
  dir = mkdtempSync(join(tmpdir(), 'grow-store-'));
  file = join(dir, 'data', 'grow.sqlite');
  process.env.GROW_DB_PATH = file;
  process.env.GROW_CREATE_RATE_MAX = '1000000';
  process.env.RELAY_DISK_WATERMARK_PCT = '100'; // this machine's disk is not the subject, except in the one test that sets it
  clock = START;
  Date.now = () => clock;
  lines = [];
  const keep = (...a: unknown[]) => { lines.push(a.map(String).join(' ')); };
  console.warn = keep;
  console.error = keep;
  (await store()).__closeGrowDbForTests();
  (await limits()).resetGrowLimits();
  (await import('./disk-watermark')).resetDiskWatermarkCache();
  (await import('./deposit-429-log')).resetDeposit429Counts();
});
afterEach(async () => {
  Date.now = real.now;
  console.warn = real.warn;
  console.error = real.error;
  (await store()).__closeGrowDbForTests();
  rmSync(dir, { recursive: true, force: true });
});

const freshIp = () => `198.18.${(seq >> 8) & 255}.${seq++ & 255}`;
/** As the Grow sheet asks for it: to be kept. `keep: undefined` in the body = as every other screen does. */
async function create(body: Record<string, unknown> = { encrypted: 'sealed-card' }, ip = freshIp()): Promise<Response> {
  const { POST } = await import('../../../app/api/relay/route');
  return POST(new Request('http://r.test/api/relay', { method: 'POST', headers: { 'content-type': 'application/json', [CLIENT_IP_HEADER]: ip }, body: JSON.stringify({ keep: true, ...body }) }));
}
const inMemory = (encrypted = 'sealed-card', ip?: string) => create({ encrypted, keep: undefined }, ip);
async function read(code: string): Promise<Response> {
  const { GET } = await import('../../../app/api/relay/[code]/route');
  return GET(new Request(`http://r.test/api/relay/${code}`), { params: Promise.resolve({ code }) });
}
async function codeOf(r: Response): Promise<string> {
  assert.equal(r.status, 200);
  return (await r.json()).code;
}
const rows = () => {
  const d = new DatabaseSync(file, { readOnly: true });
  try { return d.prepare('SELECT * FROM grow_drops').all() as Array<Record<string, unknown>>; } finally { d.close(); }
};

test('a link made before a restart still opens after it (two separate processes)', () => {
  const root = join(__dirname, '..', '..', '..');
  const script = join(dir, 'one-process.ts');
  writeFileSync(script, `
    import { POST } from '${root}/app/api/relay/route';
    import { GET } from '${root}/app/api/relay/[code]/route';
    (async () => {
      const code = process.argv[2];
      const r = code
        ? await GET(new Request('http://r.test/x'), { params: Promise.resolve({ code }) })
        : await POST(new Request('http://r.test/x', { method: 'POST', body: JSON.stringify({ encrypted: 'made-before-the-restart', keep: true }) }));
      process.stdout.write(JSON.stringify({ status: r.status, body: await r.json() })); // and no exit: nothing here may keep a process alive
    })();`);
  const run = (...args: string[]) => JSON.parse(execFileSync(process.execPath, ['--import', 'tsx', script, ...args], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 30_000 }));
  const made = run();
  assert.equal(made.status, 200);
  assert.deepEqual(run(made.body.code), { status: 200, body: { encrypted: 'made-before-the-restart' } });
});

test('a link opens for anyone, any number of times, until its last millisecond', async () => {
  const code = await codeOf(await create({ encrypted: 'card' }));
  for (const at of [0, 1, 6 * DAY, WEEK - 1]) {
    clock = START + at;
    assert.deepEqual(await (await read(code)).json(), { encrypted: 'card' }, `after ${at} ms`);
  }
});

test('reading an expired link is refused and deletes it, with the same answer as a link that never existed', async () => {
  const code = await codeOf(await create());
  clock = START + WEEK;
  const expired = await read(code);
  const never = await read('zzzzzz');
  assert.equal(expired.status, 404);
  assert.equal(never.status, 404);
  assert.equal(await expired.text(), await never.text());
  assert.deepEqual(rows(), [], 'the read itself deleted it: nothing was created in between');
});

test('the lifetime is set by the relay: whatever the request asks for, it is 7 days', async () => {
  const r = await create({ encrypted: 'card', expiresAt: START + 30 * DAY, expires_at: START + 30 * DAY, ttl: 30 * DAY });
  assert.equal(new Date((await r.json()).expiresAt).getTime(), START + WEEK);
  assert.equal(rows()[0].expires_at, START + WEEK);
});

test('at the most links: a new one is refused, and every link already shared still opens', async () => {
  process.env.GROW_MAX_LINKS = '3';
  const codes: string[] = [];
  for (let i = 0; i < 3; i++) codes.push(await codeOf(await create({ encrypted: `card-${i}` })));
  for (let i = 0; i < 5; i++) assert.equal((await create()).status, 429);
  for (let i = 0; i < 3; i++) assert.deepEqual(await (await read(codes[i])).json(), { encrypted: `card-${i}` });
});

test('at the most bytes: the same, and a card that still fits is kept', async () => {
  process.env.GROW_MAX_BYTES = '100';
  const a = await codeOf(await create({ encrypted: 'a'.repeat(60) }));
  assert.equal((await create({ encrypted: 'b'.repeat(41) })).status, 429);
  const c = await codeOf(await create({ encrypted: 'c'.repeat(40) }));
  assert.equal((await create({ encrypted: 'd' })).status, 429);
  assert.equal((await read(a)).status, 200);
  assert.equal((await read(c)).status, 200);
});

test('when full, links that have expired make room', async () => {
  process.env.GROW_MAX_LINKS = '2';
  await codeOf(await create());
  clock = START + DAY;
  const younger = await codeOf(await create({ encrypted: 'younger' }));
  assert.equal((await create()).status, 429);
  clock = START + WEEK;
  assert.equal((await create()).status, 200);
  assert.deepEqual(await (await read(younger)).json(), { encrypted: 'younger' });
});

test('many links expiring together are removed in steps of 50, by creating and by reading, and do not count as full', async () => {
  const s = await store();
  for (let i = 0; i < 120; i++) s.createGrowDrop('old', true, START, () => `old${i}`);
  process.env.GROW_MAX_LINKS = '2';
  clock = START + WEEK;
  const left = () => rows().filter((r) => r.encrypted === 'old').length;
  assert.equal((await create()).status, 200);
  assert.equal(left(), 70, 'a create removes 50');
  assert.equal((await read('old119')).status, 404, 'still in the table, and refused all the same');
  assert.equal(left(), 20, 'a read removes 50');
  assert.equal((await create()).status, 200, 'the 20 expired ones do not count');
  assert.equal(left(), 0);
  assert.equal((await create()).status, 429, 'two live ones do');
});

test('with no request at all, expired links leave the disk: 50 after a minute, the rest a second apart, and a live one stays', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const s = await store();
  for (let i = 0; i < 120; i++) s.createGrowDrop('old', true, START, () => `old${i}`);
  clock = START + DAY;
  s.createGrowDrop('live', true, clock, () => 'live22');
  clock = START + WEEK;
  const left = () => rows().length;
  t.mock.timers.tick(59_999);
  assert.equal(left(), 121);
  t.mock.timers.tick(1);
  assert.equal(left(), 71);
  t.mock.timers.tick(1_000);
  assert.equal(left(), 21);
  t.mock.timers.tick(1_000);
  assert.deepEqual(rows().map((r) => r.code), ['live22']);
  // and it goes on: the live one is removed when its own week is over
  clock = START + DAY + WEEK;
  t.mock.timers.tick(60_000);
  assert.deepEqual(rows(), []);
});

test('at the start, before any request: the first 50 expired links are removed at once and the rest a second apart', async (t) => {
  const s = await store();
  for (let i = 0; i < 120; i++) s.createGrowDrop('old', true, START, () => `old${i}`);
  s.__closeGrowDbForTests();
  clock = START + WEEK;
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const { register } = await import('../../../instrumentation');
  const env = process.env as Record<string, string | undefined>;
  const was = env.NEXT_RUNTIME;
  try {
    for (const notHere of [{ NEXT_RUNTIME: 'edge' }, { NEXT_RUNTIME: 'nodejs', NEXT_PHASE: 'phase-production-build' }]) {
      Object.assign(env, notHere);
      await register();
      assert.equal(rows().length, 120, 'control: not in the edge runtime and not while building');
    }
    delete env.NEXT_PHASE;
    await register();
  } finally {
    delete env.NEXT_PHASE;
    if (was === undefined) delete env.NEXT_RUNTIME; else env.NEXT_RUNTIME = was;
  }
  assert.equal(rows().length, 70);
  t.mock.timers.tick(1_000);
  assert.equal(rows().length, 20);
  t.mock.timers.tick(1_000);
  assert.deepEqual(rows(), []);
});

test('a relay that cannot open the file still starts, and says so in the log', async () => {
  writeFileSync(join(dir, 'not-a-folder'), '');
  process.env.GROW_DB_PATH = join(dir, 'not-a-folder', 'grow.sqlite');
  (await store()).startGrowStore();
  assert.equal(lines.filter((x) => x.includes('could not be opened')).length, 1);
});

test('two copies of the module share one connection and one timer', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  let timers = 0;
  const mocked = globalThis.setTimeout;
  globalThis.setTimeout = ((...a: Parameters<typeof setTimeout>) => { timers++; return mocked(...a); }) as typeof setTimeout;
  try {
    const one = await store();
    const path = require.resolve('./grow-store');
    const kept = require.cache[path];
    delete require.cache[path];
    // eslint-disable-next-line @typescript-eslint/no-require-imports -- only the module cache gives a second copy
    const two = require('./grow-store') as typeof one;
    require.cache[path] = kept;
    assert.notEqual(one.createGrowDrop, two.createGrowDrop, 'control: really two copies');
    one.createGrowDrop('card', true, START, () => 'shared');
    assert.equal(two.readGrowDrop('shared', START), 'card');
    assert.equal(timers, 1);
  } finally { globalThis.setTimeout = mocked; }
});

test('a clean-up that fails does not throw out of the timer, leaves a log line, and is tried again', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const s = await store();
  s.createGrowDrop('old', true, START, () => 'old222');
  clock = START + WEEK;
  const other = new DatabaseSync(file);
  other.exec('ALTER TABLE grow_drops RENAME TO away');
  t.mock.timers.tick(60_000);
  assert.equal(lines.filter((x) => x.includes('clean-up failed')).length, 1);
  other.exec('ALTER TABLE away RENAME TO grow_drops');
  other.close();
  t.mock.timers.tick(60_000);
  assert.deepEqual(rows(), []);
});

test('the table holds code, ciphertext, expiry and the revoke hash if one came, and nothing else', async () => {
  const code = await codeOf(await create({ encrypted: 'card' }));
  assert.deepEqual(rows().map((r) => ({ ...r })), [{ code, encrypted: 'card', expires_at: START + WEEK, revoke_hash: null }]);
  const d = new DatabaseSync(file, { readOnly: true });
  const tables = d.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((t) => (t as { name: string }).name);
  d.close();
  assert.deepEqual(tables, ['grow_drops']);
});

test('only the relay may read the files: 0600 each, in a 0700 folder', async () => {
  const before = process.umask(0o000);
  try { await codeOf(await create()); } finally { process.umask(before); }
  assert.equal(statSync(dirname(file)).mode & 0o777, 0o700);
  const names = readdirSync(dirname(file));
  assert.ok(names.includes('grow.sqlite') && names.includes('grow.sqlite-wal'), names.join(' '));
  for (const n of names) assert.equal(statSync(join(dirname(file), n)).mode & 0o777, 0o600, n);
});

const onDisk = (needle: string) => readdirSync(dirname(file)).filter((n) => readFileSync(join(dirname(file), n)).includes(needle));

for (const how of ['the sweep', 'a read'] as const) {
  test(`an expired card deleted by ${how} is in none of the files any more`, async () => {
    const secret = `find-me-${how.replace(' ', '-')}-`.repeat(300); // larger than a page, so it has pages of its own
    const code = await codeOf(await create({ encrypted: secret }));
    assert.notDeepEqual(onDisk(secret.slice(0, 40)), [], 'control: it is on disk while it lives');
    clock = START + WEEK;
    if (how === 'a read') assert.equal((await read(code)).status, 404);
    else await codeOf(await create({ encrypted: 'another' }));
    assert.deepEqual(onDisk(secret.slice(0, 40)), []);
  });
}

test('a card deleted just before a crash is gone from the files after the next start', async () => {
  const secret = 'deleted-before-the-crash-'.repeat(300);
  // The state a crash leaves behind: the delete is in the log, the main file still holds the card.
  const other = join(dir, 'crashed.sqlite');
  const d = new DatabaseSync(other);
  d.exec('PRAGMA journal_mode = WAL; PRAGMA secure_delete = ON; CREATE TABLE grow_drops (code TEXT PRIMARY KEY, encrypted TEXT NOT NULL, expires_at INTEGER NOT NULL);');
  d.prepare('INSERT INTO grow_drops VALUES (?, ?, ?)').run('gone22', secret, START - 1);
  d.exec('PRAGMA wal_checkpoint(TRUNCATE); DELETE FROM grow_drops;');
  mkdirSync(dirname(file), { mode: 0o700 });
  for (const end of ['', '-wal']) copyFileSync(other + end, file + end);
  d.close();
  assert.deepEqual(onDisk(secret.slice(0, 40)), ['grow.sqlite'], 'control: the card is still in the file');
  assert.equal((await read('zzzzzz')).status, 404); // any first use opens the store
  assert.deepEqual(onDisk(secret.slice(0, 40)), []);
});

test('while the disk is above the watermark no new link is made, and the old ones still open', async () => {
  const code = await codeOf(await create());
  process.env.RELAY_DISK_WATERMARK_PCT = '1'; // any real disk is fuller than that
  (await import('./disk-watermark')).resetDiskWatermarkCache();
  assert.equal((await create()).status, 429);
  assert.equal((await read(code)).status, 200);
});

test('more than half full: one address may have 50 live links; another address is not affected, and an expired one frees its place', async () => {
  process.env.GROW_MAX_LINKS = '100';
  const ip = '203.0.113.9';
  await codeOf(await create(undefined, ip));
  clock = START + DAY;
  for (let i = 1; i < 50; i++) await codeOf(await create(undefined, ip));
  assert.equal((await create(undefined, ip)).status, 429, 'the 51st');
  assert.equal((await create(undefined, '203.0.113.10')).status, 200);
  clock = START + WEEK;
  assert.equal((await create(undefined, ip)).status, 200, 'the first one has expired');
  assert.equal((await create(undefined, ip)).status, 429);
});

test('after a restart the number and the bytes in the file still count as used, and only the count per address starts again', async () => {
  const ip = '203.0.113.50';
  const restart = async () => { (await store()).__closeGrowDbForTests(); (await limits()).resetGrowLimits(); };
  process.env.GROW_MAX_LINKS_PER_IP = '2';
  process.env.GROW_MAX_LINKS = '4';
  for (const want of [200, 200, 429]) assert.equal((await create({ encrypted: 'x'.repeat(40) }, ip)).status, want);
  await restart();
  process.env.GROW_MAX_LINKS = '2';
  assert.equal((await create(undefined, ip)).status, 429, 'two links are in the file');
  process.env.GROW_MAX_LINKS = '100';
  process.env.GROW_MAX_BYTES = '100';
  assert.equal((await create({ encrypted: 'x'.repeat(21) }, ip)).status, 429, '80 of 100 bytes are in the file');
  assert.equal((await create({ encrypted: 'x'.repeat(20) }, ip)).status, 200, 'and the address itself may make links again');
});

test('a whole IPv6 /64 counts as one address', async () => {
  process.env.GROW_MAX_LINKS_PER_IP = '2';
  process.env.GROW_MAX_LINKS = '4';
  assert.equal((await create(undefined, '2001:db8:1:2::1')).status, 200);
  assert.equal((await create(undefined, '2001:db8:1:2::2')).status, 200);
  assert.equal((await create(undefined, '2001:db8:1:2:ffff::3')).status, 429);
  assert.equal((await create(undefined, '2001:db8:1:3::1')).status, 200);
});

test('a refused request does not count as a link', async () => {
  process.env.GROW_MAX_LINKS_PER_IP = '1';
  process.env.GROW_MAX_LINKS = '4';
  for (let i = 0; i < 2; i++) assert.equal((await create()).status, 200, 'half of the room is used, so the next one asks for the share');
  const ip = '203.0.113.20';
  assert.equal((await create({ nothing: true }, ip)).status, 400);
  assert.equal((await create(undefined, ip)).status, 200);
  assert.equal((await create(undefined, ip)).status, 429);
});

test('10 requests a minute per address, unless the operator sets another number', async () => {
  delete process.env.GROW_CREATE_RATE_MAX;
  const ip = '203.0.113.30';
  for (let i = 0; i < 10; i++) assert.equal((await create(undefined, ip)).status, 200);
  assert.equal((await create(undefined, ip)).status, 429);
  clock = START + 60_001;
  assert.equal((await create(undefined, ip)).status, 200);
});

test('a hundred thousand addresses do not grow the memory of either limit past its bound', async () => {
  process.env.RELAY_RATE_LIMIT_IP_CAP = '100';
  process.env.GROW_MAX_LINKS = '100';
  const l = await limits();
  for (let i = 0; i < 100_000; i++) l.growRateAllows(`10.${i >> 16}.${(i >> 8) & 255}.${i & 255}`, START);
  assert.ok(l.growLimitSizes().rate <= 101, `rate ${l.growLimitSizes().rate}`);
  // Links: never more live at once than the file and memory may hold together. 100 a week for 50 weeks, each from a new address.
  for (let w = 0; w < 50; w++) for (let i = 0; i < 100; i++) l.noteGrowLink(`10.1.${w}.${i}`, i % 2 === 0, 1, START + (w + 1) * WEEK, START + w * WEEK);
  assert.ok(l.growLimitSizes().live <= 401, `live ${l.growLimitSizes().live}`);
});

test('a code that is taken is never overwritten: another one is tried, and after many tries it is an error', async () => {
  const s = await store();
  const first = s.createGrowDrop('first', true, START, () => 'aaaaaa');
  assert.deepEqual(first, { ok: true, code: 'aaaaaa', expiresAt: START + WEEK });
  const next = ['aaaaaa', 'aaaaaa', 'bbbbbb'];
  assert.deepEqual(s.createGrowDrop('second', true, START, () => next.shift()!), { ok: true, code: 'bbbbbb', expiresAt: START + WEEK });
  assert.throws(() => s.createGrowDrop('third', true, START, () => 'aaaaaa'), /no free code/);
  assert.equal(s.readGrowDrop('aaaaaa', START), 'first');
});

test('if the file cannot be opened, a link that asks to be kept fails: it is not held in memory instead', async () => {
  writeFileSync(join(dir, 'not-a-folder'), '');
  process.env.GROW_DB_PATH = join(dir, 'not-a-folder', 'grow.sqlite');
  assert.equal((await create()).status, 500);
  assert.equal((await read('abcdef')).status, 500, 'and not "expired"');
});

test('without its own setting, the file lies next to the mailbox file', async () => {
  delete process.env.GROW_DB_PATH;
  const { growDbPath } = await store();
  assert.equal(growDbPath(), '/data/relay/grow.sqlite');
  process.env.RELAY_DB_PATH = join(dir, 'relay', 'mailbox.sqlite');
  assert.equal(growDbPath(), join(dir, 'relay', 'grow.sqlite'));
  await codeOf(await create());
  assert.ok(existsSync(join(dir, 'relay', 'grow.sqlite')));
});

test('a refusal leaves one log line with the reason, and no line names an address, a code or a card', async () => {
  process.env.GROW_MAX_LINKS = '1';
  const ip = '203.0.113.77';
  const code = await codeOf(await create({ encrypted: 'card-content' }, ip));
  assert.equal((await create({ encrypted: 'card-content' }, ip)).status, 429);
  await read(code);
  await read('zzzzzz');
  assert.deepEqual(lines.filter((x) => x.includes('reason=grow_full')).length, 1);
  for (const x of lines) for (const secret of [ip, code, 'card-content', 'zzzzzz']) assert.ok(!x.includes(secret), x);
});

test('both routes use the one store: no memory map and no timer is left in them', () => {
  const root = join(__dirname, '..', '..', '..', 'app', 'api', 'relay');
  for (const r of ['route.ts', join('[code]', 'route.ts')]) {
    const src = readFileSync(join(root, r), 'utf8');
    assert.match(src, /@\/lib\/relay\/grow-store/, r);
    assert.doesNotMatch(src, /__relayStore|new Map|setTimeout/, r);
  }
});

// --- Everything that does not ask to be kept ---

const held = () => (globalThis.__growStore?.memory?.db.prepare('SELECT * FROM grow_drops').all() ?? []) as Array<{ code: string; encrypted: string }>;
/** Every file below the test folder, so a second file somewhere else counts too. */
const anywhere = (needle: string) => readdirSync(dir, { recursive: true, withFileTypes: true }).filter((f) => f.isFile() && readFileSync(join(f.parentPath, f.name)).includes(needle)).map((f) => f.name);

test('an upload that does not ask to be kept never touches the disk: not while it lives, not after a restart', async () => {
  const secret = 'recovery-piece-marker-'.repeat(300);
  await codeOf(await create({ encrypted: secret.replaceAll('recovery', 'grow') }));
  assert.notDeepEqual(anywhere('grow-piece-marker-'), [], 'control: the kept one is found this way');
  const codes = [];
  // Only exactly true counts. Anything else is not a request to keep.
  for (const keep of [undefined, false, null, 'true', 1, {}, [true]]) codes.push(await codeOf(await create({ encrypted: secret, keep })));
  assert.deepEqual(anywhere('recovery-piece-marker-'), []);
  assert.equal(rows().length, 1);
  for (const c of codes) assert.deepEqual(await (await read(c)).json(), { encrypted: secret });
  assert.deepEqual(anywhere('recovery-piece-marker-'), [], 'nor by being read');
  (await store()).__closeGrowDbForTests();
  assert.deepEqual(anywhere('recovery-piece-marker-'), []);
  for (const c of codes) assert.equal((await read(c)).status, 404);
});

test('in memory too: 7 days to the millisecond, set by the relay, for anyone, and gone after it', async () => {
  const r = await create({ encrypted: 'piece', keep: undefined, expiresAt: START + 30 * DAY, ttl: 30 * DAY });
  const { code, expiresAt } = await r.json();
  assert.equal(new Date(expiresAt).getTime(), START + WEEK);
  for (const at of [0, 1, WEEK - 1]) {
    clock = START + at;
    assert.deepEqual(await (await read(code)).json(), { encrypted: 'piece' }, `after ${at} ms`);
  }
  clock = START + WEEK;
  assert.equal((await read(code)).status, 404);
  assert.deepEqual(held(), [], 'the read itself removed it');
});

test('in memory too: with no request at all, what has expired is removed, 50 after a minute and the rest a second apart', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const s = await store();
  for (let i = 0; i < 120; i++) s.createGrowDrop('old', false, START, () => `old${i}`);
  clock = START + DAY;
  s.createGrowDrop('live', false, clock, () => 'live22');
  clock = START + WEEK;
  t.mock.timers.tick(59_999);
  assert.equal(held().length, 121);
  t.mock.timers.tick(1);
  assert.equal(held().length, 71);
  t.mock.timers.tick(1_000);
  assert.equal(held().length, 21);
  t.mock.timers.tick(1_000);
  assert.deepEqual(held().map((r) => r.code), ['live22']);
});

test('a file that cannot be opened does not stop a link that does not need it', async () => {
  writeFileSync(join(dir, 'not-a-folder'), '');
  process.env.GROW_DB_PATH = join(dir, 'not-a-folder', 'grow.sqlite');
  const code = await codeOf(await inMemory('piece'));
  assert.deepEqual(await (await read(code)).json(), { encrypted: 'piece' });
  assert.equal((await create()).status, 500, 'control: the file really is out of reach');
});

test('nor does a full disk', async () => {
  await codeOf(await create()); // so the folder is there: the disk is measured where the file lies
  process.env.RELAY_DISK_WATERMARK_PCT = '1';
  (await import('./disk-watermark')).resetDiskWatermarkCache();
  assert.equal((await create()).status, 429, 'control: the disk counts as full');
  assert.equal((await inMemory()).status, 200);
});

test('each place has its own room: one that is full refuses nothing in the other, and the log does not tell which', async () => {
  process.env.GROW_MAX_BYTES = '100';
  process.env.GROW_MAX_MEMORY_BYTES = '50';
  const first = await codeOf(await inMemory('m'.repeat(50)));
  assert.equal((await inMemory('m')).status, 429);
  assert.equal((await create({ encrypted: 'f'.repeat(100) })).status, 200);
  assert.equal((await create({ encrypted: 'f' })).status, 429);
  assert.equal((await read(first)).status, 200, 'nothing was removed to make room');
  process.env.GROW_MAX_BYTES = process.env.GROW_MAX_MEMORY_BYTES = '1000';
  process.env.GROW_MAX_LINKS = '2';
  assert.equal((await inMemory()).status, 200);
  assert.equal((await inMemory()).status, 429, 'and by number');
  assert.equal((await create()).status, 200);
  process.env.RELAY_DISK_WATERMARK_PCT = '1';
  (await import('./disk-watermark')).resetDiskWatermarkCache();
  assert.equal((await create()).status, 429, 'and by the disk');
  // Refused so far: memory by bytes and by number, the file by bytes, the disk. A line has a time, so a reason of its own would say what kind of link was made then.
  assert.deepEqual(lines.filter((x) => x.includes('reason=')), ['relay grow link 429 reason=grow_full count=1 since_last=1']);
});

test('neither place may put a temporary file on the disk', async () => {
  await codeOf(await create());
  await codeOf(await inMemory());
  for (const place of ['file', 'memory'] as const) assert.equal((globalThis.__growStore![place]!.db.prepare('PRAGMA temp_store').get() as { temp_store: number }).temp_store, 2, place);
});

test('the limit per address counts each kind apart: Grow links do not stop a recovery piece, nor the other way round', async () => {
  process.env.GROW_MAX_LINKS_PER_IP = '2';
  process.env.GROW_MAX_LINKS = '5';
  for (const [ip, one, other] of [['203.0.113.40', create, inMemory], ['203.0.113.41', inMemory, create]] as const) {
    for (const want of [200, 200, 429]) assert.equal((await one(undefined, ip)).status, want);
    for (const want of [200, 200, 429]) assert.equal((await other(undefined, ip)).status, want);
  }
});

test('no answer says which kind a link is: not when it is made, not when it is opened, not when it has expired', async () => {
  const seen = async (r: Response) => ({ status: r.status, headers: [...r.headers], body: await r.json() });
  const [kept, memory] = [await seen(await create({ encrypted: 'same' })), await seen(await inMemory('same'))];
  assert.deepEqual({ ...kept, body: { ...kept.body, code: '' } }, { ...memory, body: { ...memory.body, code: '' } });
  const both = async () => [await seen(await read(kept.body.code)), await seen(await read(memory.body.code))];
  const [a, b] = await both();
  assert.deepEqual(a, b);
  assert.deepEqual(a.body, { encrypted: 'same' });
  clock = START + WEEK;
  const never = await seen(await read('zzzzzz'));
  assert.equal(never.status, 404);
  assert.deepEqual(await both(), [never, never]);
});

for (const keep of [true, false]) {
  test(`a code in use ${keep ? 'in the file' : 'in memory'} is not handed out again by the other place`, async () => {
    const s = await store();
    s.createGrowDrop('first', keep, START, () => 'aaaaaa');
    const next = ['aaaaaa', 'bbbbbb'];
    assert.deepEqual(s.createGrowDrop('second', !keep, START, () => next.shift()!), { ok: true, code: 'bbbbbb', expiresAt: START + WEEK });
    assert.equal(s.readGrowDrop('aaaaaa', START), 'first');
    assert.equal(s.readGrowDrop('bbbbbb', START), 'second');
  });
}

test('also after a restart: a code in the file is not handed out by memory before anybody opened the file', async () => {
  const s = await store();
  s.createGrowDrop('first', true, START, () => 'aaaaaa');
  s.__closeGrowDbForTests();
  const next = ['aaaaaa', 'bbbbbb'];
  assert.deepEqual(s.createGrowDrop('second', false, START, () => next.shift()!), { ok: true, code: 'bbbbbb', expiresAt: START + WEEK });
});

test('the app: a package goes to the file only when the caller asks for it, and both kinds open', async () => {
  const { createRelay, resolveRelay } = await import('../sync/relay');
  const was = globalThis.fetch;
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    if (!init) return read(url.split('/').pop()!);
    const { POST } = await import('../../../app/api/relay/route');
    return POST(new Request('http://r.test/api/relay', { ...init, headers: { [CLIENT_IP_HEADER]: freshIp() } }));
  }) as typeof fetch;
  try {
    const open = (r: { url: string; code: string }) => resolveRelay(r.code, r.url.split('#')[1]);
    const plain = await createRelay('piece');
    assert.deepEqual(held().map((r) => r.code), [plain.code]);
    const kept = await createRelay('card', { keep: true });
    assert.deepEqual(rows().map((r) => r.code), [kept.code]);
    assert.equal(await open(plain), 'piece');
    assert.equal(await open(kept), 'card');
  } finally { globalThis.fetch = was; }
});

test('only the Grow sheet and the invite maker ask for it, never a recovery piece', () => {
  const root = join(__dirname, '..', '..', '..');
  const calls: string[] = [];
  for (const top of ['src', 'app']) for (const f of readdirSync(join(root, top), { recursive: true, encoding: 'utf8' })) {
    if (!/\.tsx?$/.test(f) || /\.test\.tsx?$/.test(f)) continue;
    for (const line of readFileSync(join(root, top, f), 'utf8').split('\n')) if (/(?<!function )\bcreateRelay\(/.test(line)) calls.push(`${f}: ${/\bkeep\b/.test(line) ? 'kept' : 'not kept'}`);
  }
  assert.deepEqual(calls.sort(), [
    'components/Ceremony.tsx: not kept',
    'components/ContactManagement.tsx: not kept',
    'components/ContactShareDialog.tsx: not kept',
    'components/GrowSheet.tsx: kept',
    'components/ShardGiveDialog.tsx: not kept',
    'lib/invite/invite-relay.ts: kept',
  ]);
});

// --- The shares, once a place is more than half full ---

const CARD = 'x'.repeat(65_000); // close to the largest upload the route takes
/** Create until refused, at most `tries` times, and say how many worked. */
async function upTo(tries: number, make: () => Promise<Response>): Promise<number> {
  for (let i = 0; i < tries; i++) if ((await make()).status !== 200) return i;
  return tries;
}

test('one network gets half of a place at most, however many addresses it uses, and then another network still gets a link there', async () => {
  process.env.GROW_MAX_LINKS = '1000';
  for (const make of [create, inMemory]) {
    let made = 0;
    for (let i = 0; i < 400; i++) made += await upTo(3, () => make(undefined, `2001:db8:1:${i.toString(16)}::1`));
    assert.equal(made, 500);
    assert.equal((await make(undefined, '2001:db8:2::1')).status, 200);
  }
});

test('while there is room, 200 people behind one address all get a link', async () => {
  assert.equal(await upTo(200, () => create(undefined, '203.0.113.60')), 200);
});

test('in the second half an address gets 50 links and its network 200, with the default settings', async () => {
  process.env.GROW_MAX_LINKS = '1000';
  for (let i = 0; i < 500; i++) assert.equal((await create(undefined, `10.${i >> 8}.${i & 255}.1`)).status, 200);
  const got: number[] = [];
  for (let host = 1; host <= 5; host++) got.push(await upTo(60, () => create(undefined, `203.0.113.${host}`)));
  assert.deepEqual(got, [50, 50, 50, 50, 0]);
  assert.equal((await create(undefined, '203.0.114.1')).status, 200, 'the network next to it');
});

// 65,000 bytes a card. File: 2 MiB an address = 32 cards, 8 MiB a network = 129. Memory: 512 KiB = 8, 2 MiB = 32.
for (const [name, make, max, wanted] of [
  ['the file', (ip: string) => create({ encrypted: CARD }, ip), ['GROW_MAX_BYTES', 32], [32, 32, 32, 32, 1, 0]],
  ['memory', (ip: string) => inMemory(CARD, ip), ['GROW_MAX_MEMORY_BYTES', 8], [8, 8, 8, 8, 0, 0]],
] as const) {
  test(`the same by bytes in ${name}, with the default shares`, async () => {
    process.env[max[0]] = String(max[1] * 1024 * 1024);
    const half = Math.ceil((max[1] * 1024 * 1024) / 2 / CARD.length);
    for (let i = 0; i < half; i++) assert.equal((await make(`10.${i >> 8}.${i & 255}.1`)).status, 200);
    const got: number[] = [];
    for (let host = 1; host <= 6; host++) got.push(await upTo(60, () => make(`203.0.113.${host}`)));
    assert.deepEqual(got, wanted);
    assert.equal((await make('203.0.114.1')).status, 200, 'the network next to it');
  });
}

test('21 addresses with the largest uploads do not fill memory, so a recovery piece from somebody else is still taken', async () => {
  for (let n = 0; n < 21; n++) await upTo(600, () => inMemory(CARD, `10.0.${n}.1`));
  assert.equal((await inMemory(CARD, '203.0.113.61')).status, 200);
});

const K = 256; // the limits count a link's size in steps of 256 bytes (grow-limits.ts)
test('an expired link gives its bytes back to the share', async () => {
  process.env.GROW_MAX_BYTES = String(100 * K);
  process.env.GROW_MAX_BYTES_PER_IP = String(50 * K);
  const ip = '203.0.113.62';
  assert.equal((await create({ encrypted: 'x'.repeat(50 * K) }, ip)).status, 200);
  clock = START + DAY;
  assert.equal((await create({ encrypted: 'x'.repeat(30 * K) }, '198.51.100.1')).status, 200);
  assert.equal((await create({ encrypted: 'x'.repeat(10 * K) }, ip)).status, 429);
  clock = START + WEEK;
  assert.equal((await create({ encrypted: 'x'.repeat(25 * K) }, ip)).status, 200);
});

test('the relay counts bytes, not characters, against the share', async () => {
  process.env.GROW_MAX_BYTES = String(100 * K);
  process.env.GROW_MAX_BYTES_PER_IP = String(59 * K);
  const ip = '203.0.113.65';
  assert.equal((await create({ encrypted: '\u20ac'.repeat(10 * K) }, ip)).status, 200, '30 K bytes');
  assert.equal((await create({ encrypted: '\u20ac'.repeat(10 * K) }, ip)).status, 429, '60 K bytes would be too many');
  assert.equal((await create({ encrypted: 'x'.repeat(29 * K) }, ip)).status, 200, '59 K are not');
});

test('the share of an address and the share of its network give the same answer, and the log names no address and no place', async () => {
  process.env.GROW_MAX_LINKS = '4';
  const answers: unknown[] = [];
  for (const make of [create, inMemory]) {
    for (let i = 0; i < 2; i++) assert.equal((await make(undefined, '203.0.113.63')).status, 200);
    for (const [perIp, perNetwork, ip] of [['2', '100', '203.0.113.63'], ['100', '2', '203.0.113.64']]) {
      process.env.GROW_MAX_LINKS_PER_IP = perIp;
      process.env.GROW_MAX_LINKS_PER_NETWORK = perNetwork;
      const r = await make(undefined, ip);
      answers.push([r.status, await r.json()]);
    }
  }
  const one = [429, { error: 'No more links can be made from this network for now. Try again later.' }];
  assert.deepEqual(answers, [one, one, one, one]);
  assert.deepEqual(lines.filter((x) => x.includes('reason=')), ['relay grow link 429 reason=grow_ip_links count=1 since_last=1']);
  for (const x of lines) assert.ok(!x.includes('203.0.113'), x);
});

// ── Taking a link back ──
const TOKEN = 'a1'.repeat(32);
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
async function revoke(code: string, body: unknown = { revoke: TOKEN }): Promise<{ status: number; text: string }> {
  const { POST } = await import('../../../app/api/relay/[code]/route');
  const r = await POST(new Request(`http://r.test/api/relay/${code}`, { method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body) }), { params: Promise.resolve({ code }) });
  return { status: r.status, text: await r.text() };
}

for (const keep of [true, undefined]) {
  const place = keep ? 'in the file' : 'in memory';
  test(`${place}: the token takes the link back, and only that link`, async () => {
    const mine = await codeOf(await create({ encrypted: 'mine', keep, revoke_hash: sha(TOKEN) }));
    const other = await codeOf(await create({ encrypted: 'other', keep, revoke_hash: sha('b2'.repeat(32)) }));
    assert.equal((await read(mine)).status, 200);
    assert.equal((await revoke(mine)).status, 200);
    assert.equal((await read(mine)).status, 404);
    assert.equal((await read(other)).status, 200);
  });

  test(`${place}: a wrong token deletes nothing, and right, wrong, no such link and a link without a token all get the same answer`, async () => {
    const wrong = await codeOf(await create({ encrypted: 'a', keep, revoke_hash: sha('b2'.repeat(32)) }));
    const plain = await codeOf(await create({ encrypted: 'b', keep }));
    const right = await codeOf(await create({ encrypted: 'c', keep, revoke_hash: sha(TOKEN) }));
    const answers = [await revoke(wrong), await revoke(plain), await revoke('nosuch'), await revoke(right), await revoke(right)];
    for (const a of answers) assert.deepEqual(a, { status: 200, text: '{"ok":true}' });
    assert.equal((await read(wrong)).status, 200);
    assert.equal((await read(plain)).status, 200);
  });
}

test('the hash the relay holds is not the token: sending it back revokes nothing', async () => {
  const code = await codeOf(await create({ encrypted: 'card', revoke_hash: sha(TOKEN) }));
  assert.deepEqual(rows().map((r) => r.revoke_hash), [sha(TOKEN)]);
  assert.equal((await revoke(code, { revoke: sha(TOKEN) })).status, 200);
  assert.equal((await read(code)).status, 200);
});

test('a malformed hash is refused and makes no link, a malformed token is refused', async () => {
  for (const revoke_hash of ['', 'x', 1, true, {}, sha(TOKEN).toUpperCase(), sha(TOKEN) + '0']) assert.equal((await create({ encrypted: 'card', revoke_hash })).status, 400, JSON.stringify(revoke_hash));
  assert.equal((await create({ encrypted: 'card', revoke_hash: null })).status, 200);
  assert.equal(rows().length, 1);
  for (const body of ['', 'nope', 'null', {}, { revoke: 1 }, { revoke: TOKEN.toUpperCase() }, { revoke: TOKEN, more: 'x'.repeat(300) }]) assert.equal((await revoke('aaaaaa', body)).status, 400, JSON.stringify(body));
});

test('a revoked card is in none of the files any more', async () => {
  const code = await codeOf(await create({ encrypted: 'REVOKED-CARD-BYTES', revoke_hash: sha(TOKEN) }));
  const holds = () => readdirSync(dirname(file)).some((f) => readFileSync(join(dirname(file), f)).includes('REVOKED-CARD-BYTES'));
  assert.ok(holds(), 'control: it was there');
  await revoke(code);
  assert.ok(!holds());
});

test('a file from before links could be revoked: its links still open, nothing revokes them, and new ones can be', async () => {
  mkdirSync(dirname(file), { recursive: true });
  const d = new DatabaseSync(file);
  d.exec('CREATE TABLE grow_drops (code TEXT PRIMARY KEY, encrypted TEXT NOT NULL, expires_at INTEGER NOT NULL);');
  d.prepare('INSERT INTO grow_drops VALUES (?, ?, ?)').run('oldold', 'old-card', START + DAY);
  d.close();
  assert.equal((await read('oldold')).status, 200);
  await revoke('oldold');
  assert.equal((await read('oldold')).status, 200);
  const code = await codeOf(await create({ encrypted: 'new', revoke_hash: sha(TOKEN) }));
  (await store()).__closeGrowDbForTests(); // and it opens a second time
  await revoke(code);
  assert.equal((await read(code)).status, 404);
});

test('a revoke does not put the file on the disk, but finds a link in a file nobody has opened yet', async () => {
  assert.equal((await revoke('nosuch')).status, 200);
  assert.ok(!existsSync(file));
  const code = await codeOf(await create({ encrypted: 'card', revoke_hash: sha(TOKEN) }));
  (await store()).__closeGrowDbForTests(); // as after a restart
  await revoke(code);
  assert.deepEqual(rows(), []);
});
