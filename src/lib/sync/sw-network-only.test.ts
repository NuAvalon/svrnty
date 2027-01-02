// The service worker stores only a closed list: the three fixed static files (exact path, no query), build files under /_next/static/, and the shell "/" fetched with no query. Everything private stays out of
// Cache Storage: no /api/ answer (it would be kept in plaintext and, offline or with the relay gone, served back as a live 200), no page with a code or a name in its address (/c/<code>, /u/<name>), no
// ?_rsc= page data, nothing from another origin. A lock therefore has nothing to clear. These tests RUN the worker's handlers against a stubbed Cache Storage that keeps names, addresses and bytes.
// Run: node --import tsx --test src/lib/sync/sw-network-only.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const SRC = readFileSync(join(process.cwd(), 'public/sw.js'), 'utf8');
const ORIGIN = 'https://app.test';
const MBX_A = 'mbx_' + '1b'.repeat(16);
const MBX_B = 'mbx_' + 'b6'.repeat(16);

type Stored = { body: string; status: number };
type Req = { method: string; url: string; mode: string; headers: Headers };
type FetchStub = (request: Req) => Promise<Response>;

/** A Cache Storage stub: cache name -> (address -> stored answer). */
function makeCaches(store: Map<string, Map<string, Stored>>) {
  const key = (r: string | { url: string }) => (typeof r === 'string' ? new URL(r, ORIGIN).href : r.url);
  const cache = (name: string) => {
    if (!store.has(name)) store.set(name, new Map());
    const m = store.get(name)!;
    return {
      addAll: async (urls: string[]) => { for (const u of urls) m.set(key(u), { body: 'static ' + u, status: 200 }); },
      put: async (r: string | { url: string }, res: Response) => { m.set(key(r), { body: await res.text(), status: res.status }); },
      match: async (r: string | { url: string }) => { const s = m.get(key(r)); return s ? new Response(s.body, { status: s.status }) : undefined; },
    };
  };
  return {
    open: async (name: string) => cache(name),
    match: async (r: string | { url: string }) => { for (const name of store.keys()) { const hit = await cache(name).match(r); if (hit) return hit; } return undefined; },
    keys: async () => [...store.keys()],
    delete: async (name: string) => store.delete(name),
    has: async (name: string) => store.has(name),
  };
}

/** Load the worker once; fire() sends it requests in order, sharing one Cache Storage, like a real device across a session. */
function loadWorker(fetchStub: FetchStub, store = new Map<string, Map<string, Stored>>()) {
  const handlers: Record<string, (e: unknown) => void> = {};
  const self = { addEventListener: (t: string, fn: (e: unknown) => void) => { handlers[t] = fn; }, location: { origin: ORIGIN }, skipWaiting: () => Promise.resolve(), clients: { claim: () => Promise.resolve(), matchAll: async () => [] } };
  new Function('self', 'caches', 'fetch', 'URL', 'Response', SRC)(self, makeCaches(store), fetchStub, URL, Response);
  const name = /const CACHE_NAME = '([^']+)'/.exec(SRC)?.[1] ?? '';
  const settle = () => new Promise((r) => setTimeout(r, 5));

  async function fire(url: string, opts: { method?: string; navigate?: boolean; accept?: string } = {}) {
    const request: Req = { method: opts.method ?? 'GET', url, mode: opts.navigate ? 'navigate' : 'cors', headers: new Headers({ accept: opts.accept ?? (opts.navigate ? 'text/html' : 'application/json') }) };
    let handled = false; let answer: Response | undefined; let error: unknown; const waits: Promise<unknown>[] = [];
    handlers.fetch({ request, respondWith: (p: Promise<Response>) => { handled = true; waits.push(p.then((r) => { answer = r; }, (e) => { error = e; })); }, waitUntil: (p: Promise<unknown>) => { waits.push(p); } });
    await Promise.all(waits);
    await settle();
    return { handled, answer, error };
  }

  async function lifecycle(type: 'install' | 'activate') {
    const waits: Promise<unknown>[] = [];
    handlers[type]({ waitUntil: (p: Promise<unknown>) => { waits.push(p); } });
    await Promise.all(waits);
    await settle();
  }

  /** Every stored address, in every cache. */
  const addresses = () => [...store.values()].flatMap((m) => [...m.keys()]);
  const bodies = () => [...store.values()].flatMap((m) => [...m.values()].map((s) => s.body));
  return { fire, lifecycle, store, name, addresses, bodies };
}

const ok = (body: string) => async () => new Response(body, { status: 200 });
const mailboxUrl = (mbx: string, after = '') => `${ORIGIN}/api/relay/queue?mailbox_id=${mbx}&after=${after}`;

/** The closed list: what the worker may store, by exact address (the shell and the three fixed files) or by the build-file prefix. */
function allowed(address: string) {
  const u = new URL(address);
  if (u.origin !== ORIGIN || u.search !== '' || u.hash !== '') return false;
  return ['/', '/manifest.json', '/icon-192.svg', '/icon-512.svg'].includes(u.pathname) || u.pathname.startsWith('/_next/static/');
}

test('N1 relay gone: a mailbox check is left to the browser, so it fails as an error and is never answered 200 from an old stored copy, even when that copy is sitting in the store', async () => {
  const store = new Map([['svrnty-v5', new Map([[mailboxUrl(MBX_A), { body: '{"envelopes":["old"]}', status: 200 }]])]]);
  const w = loadWorker(async () => { throw new TypeError('Failed to fetch'); }, store);
  for (const url of [mailboxUrl(MBX_A), mailboxUrl(MBX_A, '17'), `${ORIGIN}/api/relay/ABC123`, `${ORIGIN}/api/version`]) {
    const r = await w.fire(url);
    assert.equal(r.handled, false, `the worker must not take ${url}: with the relay gone the app has to see the failure, not an old answer`);
    assert.equal(r.answer, undefined);
  }
});

test('N2 no /api/ answer is ever stored: every /api/ GET is left to the browser, the rule runs before the page rule (an /api/ GET that accepts text/html too), and a POST is never taken', async () => {
  const w = loadWorker(ok('{"private":true}'));
  const urls = [mailboxUrl(MBX_A), `${ORIGIN}/api/relay/ABC123`, `${ORIGIN}/api/contacts/list`, `${ORIGIN}/api/signals/x`, `${ORIGIN}/api/auth/slug/alice`, `${ORIGIN}/api/version`, `${ORIGIN}/api/satellite/allowed/${'ab'.repeat(32)}`, `${ORIGIN}/api/`];
  for (const url of urls) {
    assert.equal((await w.fire(url)).handled, false, `${url} is not handled`);
    assert.equal((await w.fire(url, { accept: 'text/html,application/json' })).handled, false, `${url} accepting text/html is still not handled: the /api/ rule comes first`);
    assert.equal((await w.fire(url, { navigate: true })).handled, false, `${url} opened as a page is still not handled`);
    assert.equal((await w.fire(url, { method: 'POST' })).handled, false, `a POST to ${url} is never handled`);
  }
  assert.deepEqual(w.addresses().filter((a) => new URL(a).pathname.startsWith('/api')), [], 'no /api address in any cache');
  assert.ok(!w.bodies().some((b) => b.includes('"private"')), 'no /api answer bytes in any cache');
});

test('N3 after a switch of identity no mailbox id is in the store: checks for two mailboxes in one session leave neither address, so the device does not tie the two identities together', async () => {
  const w = loadWorker(ok('{"envelopes":[]}'));
  await w.lifecycle('install');
  await w.lifecycle('activate');
  await w.fire(`${ORIGIN}/`, { navigate: true });
  for (const after of ['', '3', '9']) await w.fire(mailboxUrl(MBX_A, after));
  await w.fire(`${ORIGIN}/`, { navigate: true }); // lock, switch, unlock: the app reloads the shell
  for (const after of ['', '4']) await w.fire(mailboxUrl(MBX_B, after));
  const leaked = w.addresses().filter((a) => a.includes('mailbox_id') || a.includes('mbx_'));
  assert.deepEqual(leaked, [], 'no mailbox id in any stored address');
});

test('N4 only the closed list is stored: pages with a code or name, ?_rsc= page data, /_next/image, /_next/data and static files with a query go to the network; a check FAILS for any stored address outside the list', async () => {
  const w = loadWorker(ok('answer'));
  await w.lifecycle('install');
  const pages = [`${ORIGIN}/c/SW966TESTCODE`, `${ORIGIN}/u/sw966name`, `${ORIGIN}/sw966name`, `${ORIGIN}/?_rsc=abc12`, `${ORIGIN}/u/sw966name?_rsc=abc12`];
  for (const url of pages) await w.fire(url, { navigate: true });
  for (const url of [`${ORIGIN}/?_rsc=abc12`, `${ORIGIN}/u/sw966name?_rsc=abc12`, `${ORIGIN}/c/SW966TESTCODE?_rsc=1`]) {
    assert.equal((await w.fire(url, { accept: '*/*' })).handled, false, `app-fetched page data ${url} is not handled`);
  }
  for (const url of [`${ORIGIN}/_next/image?url=%2Fa.png&w=64&q=75`, `${ORIGIN}/_next/data/build/u/sw966name.json`, `${ORIGIN}/manifest.json?v=2`, `${ORIGIN}/favicon.ico`, `${ORIGIN}/some/other.png`]) {
    assert.equal((await w.fire(url, { accept: '*/*' })).handled, false, `${url} is not on the list and not handled`);
  }
  // CONTROL: the list itself is still served, so the check above looks at a real boundary and not a worker that handles nothing.
  for (const url of [`${ORIGIN}/_next/static/chunks/main-abc.js`, `${ORIGIN}/manifest.json`, `${ORIGIN}/icon-192.svg`]) {
    assert.equal((await w.fire(url, { accept: '*/*' })).handled, true, `${url} is on the list and handled`);
  }
  assert.equal((await w.fire(`${ORIGIN}/`, { navigate: true })).handled, true, 'the shell is handled');
  const outside = w.addresses().filter((a) => !allowed(a));
  assert.deepEqual(outside, [], 'every stored address is on the closed list');
  assert.ok(w.addresses().includes(`${ORIGIN}/`) && w.addresses().includes(`${ORIGIN}/_next/static/chunks/main-abc.js`), 'the shell and the build file were stored');
});

test('N4b the shell is stored only from a request with NO query, not redirected, ok: a query can be written into the page bytes, so /?fp=CANARY leaves no CANARY in any stored answer; pages fall back to the stored shell', async () => {
  let body = 'SHELL';
  const redirected = async () => { const r = new Response('REDIRECTED', { status: 200 }); Object.defineProperty(r, 'redirected', { value: true }); return r; };
  let stub: FetchStub = async () => new Response(body, { status: 200 });
  const w = loadWorker((req) => stub(req));
  body = 'page with fp=CANARY';
  await w.fire(`${ORIGIN}/?fp=CANARY`, { navigate: true });
  assert.ok(!w.bodies().some((b) => b.includes('CANARY')), 'no stored bytes carry the query');
  assert.ok(!w.addresses().some((a) => a.includes('CANARY')), 'no stored address carries the query');
  stub = redirected;
  await w.fire(`${ORIGIN}/`, { navigate: true });
  assert.ok(!w.bodies().includes('REDIRECTED'), 'a redirected answer is not stored as the shell');
  stub = async () => new Response('SHELL', { status: 200 });
  await w.fire(`${ORIGIN}/`, { navigate: true });
  assert.ok(w.bodies().includes('SHELL'), 'the plain shell is stored');
  stub = async () => { throw new TypeError('offline'); };
  const off = await w.fire(`${ORIGIN}/c/SW966TESTCODE`, { navigate: true });
  assert.equal(off.handled, true);
  assert.equal(await off.answer?.text(), 'SHELL', 'offline, a page falls back to the stored shell');
});

test('N5 another origin is never handled: not its API, not its build files, not its pages', async () => {
  const w = loadWorker(ok('foreign'));
  for (const [url, navigate] of [['https://other.test/api/relay/queue?mailbox_id=x', false], ['https://other.test/_next/static/chunks/a.js', false], ['https://other.test/manifest.json', false], ['https://other.test/', true], ['https://app.test.other.test/', true]] as const) {
    assert.equal((await w.fire(url, { navigate, accept: navigate ? 'text/html' : '*/*' })).handled, false, `${url} is not our origin`);
  }
  assert.deepEqual(w.addresses(), []);
});

test('N6 a refused answer is not stored: a 401 or 404 for the shell or a build file stays out of the store', async () => {
  for (const status of [401, 404, 500]) {
    const w = loadWorker(async () => new Response('refused', { status }));
    await w.fire(`${ORIGIN}/`, { navigate: true });
    await w.fire(`${ORIGIN}/_next/static/chunks/gone.js`, { accept: '*/*' });
    await w.fire(`${ORIGIN}/icon-512.svg`, { accept: '*/*' });
    assert.deepEqual(w.addresses(), [], `a ${status} is not stored`);
  }
});

test('N7 the old store goes: activate deletes every other cache name, and a page load deletes one that a late write of the old worker brought back after activate', async () => {
  const store = new Map([['svrnty-v5', new Map([[mailboxUrl(MBX_A), { body: 'old', status: 200 }], [`${ORIGIN}/c/SW966TESTCODE`, { body: 'old page', status: 200 }]])], ['svrnty-v4', new Map()]]);
  const w = loadWorker(ok('SHELL'), store);
  assert.match(w.name, /^svrnty-v(\d+)$/);
  assert.ok(Number(/\d+$/.exec(w.name)![0]) >= 6, `the cache name moved past v5 (got ${w.name}), so browsers install this worker`);
  await w.lifecycle('install');
  await w.lifecycle('activate');
  assert.deepEqual([...store.keys()], [w.name], 'only the current cache remains after activate');
  store.set('svrnty-v5', new Map([[mailboxUrl(MBX_A, '5'), { body: 'late', status: 200 }]])); // the old worker's put, in flight at takeover, lands after activate
  await w.fire(`${ORIGIN}/`, { navigate: true });
  assert.deepEqual([...store.keys()], [w.name], 'the next page load deletes the recreated old store');
  assert.deepEqual(w.addresses().filter((a) => !allowed(a)), [], 'and nothing outside the list remains');
});

test('N8 Cache-Control: no-store is set on every /api/ answer in ONE place, next.config headers(), not middleware (its matcher leaves api/relay out for the body cap)', async () => {
  const { default: config } = await import('../../../next.config');
  assert.equal(typeof config.headers, 'function', 'next.config defines headers()');
  const rules = await config.headers!();
  const api = rules.filter((r) => r.source === '/api/:path*');
  assert.equal(api.length, 1, 'exactly one rule for /api/:path*');
  const cc = api[0].headers.filter((h) => h.key.toLowerCase() === 'cache-control');
  assert.deepEqual(cc.map((h) => h.value), ['no-store'], 'its Cache-Control is no-store');
  assert.equal(api[0].has, undefined, 'no condition narrows it');
  assert.equal(api[0].missing, undefined, 'no condition narrows it');
  const mw = readFileSync(join(process.cwd(), 'middleware.ts'), 'utf8');
  assert.doesNotMatch(mw, /no-store/, 'middleware does not set it (it never sees api/relay)');
});

// N9's limit: it finds a route's own header only in the spelling 'Cache-Control': '...' inside a route.ts. One set with headers.set(...), in double quotes or through a helper passes unseen (none does today).
test('N9 a route that sends its own Cache-Control keeps it: a header from next.config REPLACES the route\'s, so each such route has its own rule with the same value AFTER the /api/ rule (the live stream\'s no-transform keeps it uncompressed)', async () => {
  const { default: config } = await import('../../../next.config');
  const rules = await config.headers!();
  const apiAt = rules.findIndex((r) => r.source === '/api/:path*');
  const own: Array<[string, string]> = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (n === 'route.ts') for (const m of readFileSync(p, 'utf8').matchAll(/'Cache-Control':\s*'([^']+)'/g)) own.push([p.slice(process.cwd().length).replace(/\/route\.ts$/, '').replace(/^\/app/, '').replace(/\[([^\]]+)\]/g, ':$1'), m[1]]);
    }
  };
  walk(join(process.cwd(), 'app/api'));
  assert.ok(own.some(([path]) => path === '/api/relay/live'), 'the scan finds the live route\'s own header (control)');
  for (const [path, value] of own) {
    const at = rules.map((r, i) => [r, i] as const).filter(([r]) => r.source === path).map(([, i]) => i);
    assert.equal(at.length, 1, `${path} sends its own Cache-Control (${value}), so it has exactly one rule of its own`);
    assert.ok(at[0] > apiAt, `${path}'s rule comes AFTER the /api/ rule, so it wins`);
    assert.deepEqual(rules[at[0]].headers.filter((h) => h.key.toLowerCase() === 'cache-control').map((h) => h.value), [value], `${path} keeps its own value`);
  }
  for (const r of rules) if (r.source !== '/api/:path*' && !own.some(([path]) => path === r.source)) assert.fail(`a rule for ${r.source} that no route's own header asks for`);
});
