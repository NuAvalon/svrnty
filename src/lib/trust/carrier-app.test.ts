// src/lib/trust/carrier-app.test.ts
// Know's carrier as the APP starts it: startCarrierInApp and appPollGate only, over the real stores, the real poll and the real relay routes. The build's switch is
// set here the way a test build fixes it; nothing else forces a path. fake-indexeddb is a test double, no browser runs, and one phone is open at a time (the store
// has one session). What the app's own events will do (part B) is done here by hand: one 'shown' to the filler.
// Run: npx tsx --test src/lib/trust/carrier-app.test.ts
process.env.RELAY_DB_PATH = ':memory:';
process.env.RELAY_OWNER_V2_ENABLED = 'true';
process.env.RELAY_RATE_LIMIT_MAX = '10000';
process.env.RELAY_RATE_LIMIT_BYTES = String(1024 ** 3);
process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = 'true'; // before the imports below run: a build fixes it before any code runs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { IDBFactory, IDBKeyRange } from 'fake-indexeddb';
import type { CarrierLocks } from '../carrier/carrier-runtime';
import type { GateArrival } from './grow-gate';
import { CARRIER_PACE } from '../relay/carrier-pace';

Object.assign(globalThis, { IDBKeyRange, indexedDB: new IDBFactory() });

const load = async () => ({
  store: await import('../identity/client-store'),
  app: await import('./carrier-app'),
  poll: await import('../sync/live-book-poll'),
  identity: await import('../identity/browser-identity'),
  joiner: await import('./joiner-accept'),
  joinerReal: await import('./joiner-accept-real'),
  giver: await import('./giver-admit'),
  again: await import('./giver-set-again'),
  pending: await import('../contacts/pending-visibility'),
  start: await import('../contacts/visibility-start'),
  _genesis: await import('./piece2-genesis-register'),
});
type App = Awaited<ReturnType<typeof load>>;
let m: App;

function memoryStorage() {
  const s = new Map<string, string>();
  return { getItem: (k: string) => s.get(k) ?? null, setItem: (k: string, v: string) => { s.set(k, v); }, removeItem: (k: string) => { s.delete(k); }, clear: () => s.clear(), key: () => null, length: 0 };
}

/** One lock manager for all tabs, as a browser has: exclusive, queued, withdrawn by its signal. */
function lockManager() {
  const held = new Set<string>();
  const waiting: Array<{ name: string; go: () => void }> = [];
  let asked = 0;
  const locks: CarrierLocks = {
    request: (name, { signal }, cb) => new Promise<void>((resolve, reject) => {
      asked++;
      const go = () => {
        held.add(name);
        void cb().then(resolve, reject).finally(() => {
          held.delete(name);
          const i = waiting.findIndex((w) => w.name === name);
          if (i >= 0) waiting.splice(i, 1)[0].go();
        });
      };
      if (signal.aborted) { reject(new Error('withdrawn')); return; }
      if (!held.has(name)) { go(); return; }
      const w = { name, go };
      waiting.push(w);
      signal.addEventListener('abort', () => { const i = waiting.indexOf(w); if (i >= 0) { waiting.splice(i, 1); reject(new Error('withdrawn')); } });
    }),
  };
  return { locks, held, asked: () => asked };
}
const lm = lockManager();
const g = globalThis as { window?: unknown };
/** The call as a page in a browser makes it. */
function startAsPage(locks: () => CarrierLocks | null = () => lm.locks) {
  g.window = {};
  try { return m.app.startCarrierInApp(locks); } finally { delete g.window; }
}
async function until(what: string, ok: () => boolean | Promise<boolean>, ms = 15_000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await ok())) {
    if (Date.now() > end) assert.fail(`waited ${ms} ms for: ${what}`);
    await new Promise((r) => setTimeout(r, 20));
  }
}

const posts: string[] = [];
globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
  const url = new URL(String(input), 'http://relay.test');
  const req = new Request(url, { method: init?.method ?? 'GET', headers: init?.headers, body: init?.body });
  if (url.pathname === '/api/relay/envelope') { posts.push(String((JSON.parse(String(init?.body)) as { mailbox_id: string }).mailbox_id)); return (await import('../../../app/api/relay/envelope/route')).POST(req); }
  if (url.pathname === '/api/relay/queue') return (await import('../../../app/api/relay/queue/route')).GET(req);
  if (url.pathname === '/api/relay/ack') return (await import('../../../app/api/relay/ack/route')).POST(req);
  throw new Error(`the test met a path it does not know: ${url.pathname}`);
}) as typeof fetch;

type Minted = Awaited<ReturnType<InstanceType<App['identity']['BrowserIdentity']>['generateIdentity']>>;
interface Phone { label: string; pass: string; idb: IDBFactory; local: ReturnType<typeof memoryStorage>; session: ReturnType<typeof memoryStorage>; me: string; minted: Minted }
let open: Phone | null = null;
const install = (p: Pick<Phone, 'idb' | 'local' | 'session'>) => Object.assign(globalThis, { indexedDB: p.idb, localStorage: p.local, sessionStorage: p.session });

async function mint(label: string): Promise<Phone> {
  const shell = { label, pass: `${label} phone passphrase for this test`, idb: new IDBFactory(), local: memoryStorage(), session: memoryStorage() };
  m.store.lockSession();
  install(shell);
  const minted = await new m.identity.BrowserIdentity().generateIdentity({ name: label, email: `${label.toLowerCase()}@example.test` }, { unlockPassphrase: shell.pass });
  open = { ...shell, me: minted.fingerprint, minted };
  return open;
}
/** Close the open phone, open this one. The host sees a lock and then an unlock, as on a real phone. */
async function enter(p: Phone): Promise<void> {
  if (open === p && m.store.isSessionUnlocked()) return;
  m.store.lockSession();
  install(p);
  await m.store.initSessionKey(p.pass);
  open = p;
}
const runs = (p: Phone) => until(`${p.label}'s carrier runs`, () => m.app._currentForTests()?.owner === p.me);
async function pollOnce(p: Phone) {
  await enter(p);
  return m.poll.pollLiveBookOnce(await m.store.loadIdentity(p.me), m.app.appPollGate());
}

const arrival = (from: Phone, invite: string, direction: GateArrival['direction']): GateArrival => ({
  fingerprint: from.me, displayName: from.label, publicKeyArmored: from.minted.identity.identity.public_key, pqKemPublicKey: from.minted.identity.post_quantum?.kem_public_key,
  pqSigPublicKey: from.minted.identity.post_quantum?.sig_public_key, epoch: 0, inviteNonce: invite, mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction,
});
async function admitAs(owner: Phone, a: GateArrival, name: string, more?: Parameters<App['pending']['admitWithVisibility']>[5]): Promise<void> {
  const s = await m.start.visibilityStart(owner.me, a);
  await m.pending.admitWithVisibility(a, s.visible, { name, tags: [], notes: '' }, s.expected, { answered: false, defaultState: s.defaultState }, more);
}
/** The two linked by an invite, over the relay, by the app's own code and its own switch. */
async function link(giver: Phone, joiner: Phone, invite: string): Promise<void> {
  await enter(joiner);
  const a = arrival(giver, invite, 'scanned_giver');
  const got = await m.joiner.acceptJoinerSheet(joiner.me, giver.me, m.joinerReal.realJoinerAcceptDeps((more) => admitAs(joiner, a, giver.label, more), false, invite));
  assert.ok(got.carried, `the Accept made a set (${got.why})`);
  await enter(giver);
  await m.store.recordIssuedGrowCode(giver.me, invite, 1, 'remote');
  assert.equal((await m.store.takeAnswerAtGate(giver.me, arrival(joiner, invite, 'inbound_joiner'), invite, joiner.me, got.carried)).taken, 'new');
  const at = await m.store.getGateArrival(giver.me, joiner.me);
  assert.ok(at);
  await m.giver.admitWithGiverSet(giver.me, { fingerprint: at.fingerprint, publicKeyArmored: at.publicKeyArmored }, (more) => admitAs(giver, at, joiner.label, more));
  assert.equal(await m.again.sendSetsOnEvent(giver.me), 1, 'the relay took the giver\'s set');
  await pollOnce(joiner);
  assert.equal(await m.store.isLinked(joiner.me, giver.me), true);
}
/** One turn of a phone: opened, its carrier up, the filler told that something changed, its letters out, its mailbox read. */
async function turn(p: Phone): Promise<void> {
  await enter(p);
  await runs(p);
  page!.nudge({ kind: 'shown' });
  page!.ring();
  await new Promise((r) => setTimeout(r, 700));
  await pollOnce(p);
  page!.ring();
  await new Promise((r) => setTimeout(r, 700));
}
const tableFrom = async (p: Phone, other: Phone) => { await enter(p); return (await m.store.createKnowTablePorts(p.me).tableOf(other.me)) ?? null; };

let ann: Phone;
let bo: Phone;
let page: ReturnType<App['app']['startCarrierInApp']> = null;

test('CA0 load the app', async () => { m = await load(); });

test('CA1 not in a browser (a server render): nothing is built and no lock is asked for; without a lock manager nothing is built and the count says so', () => {
  assert.equal(m.app.startCarrierInApp(() => lm.locks), null, 'no window');
  assert.equal(lm.asked(), 0);
  assert.equal(startAsPage(() => null), null);
  assert.equal(startAsPage(() => null), null);
  assert.deepEqual(m.app.carrierCounts(), { 'no-locks': 1 });
  const v2 = m.app.appPollGate().v2;
  assert.equal(v2?.carrier.current(), null, 'the poll leaves carrier letters at the relay');
  m.app._endCarrierForTests();
});

test('CA2 the switch off: nothing is built, and the poll\'s options are today\'s', () => {
  process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = '';
  try {
    assert.equal(startAsPage(), null);
    assert.deepEqual(m.app.appPollGate(), {});
    assert.equal(lm.asked(), 0);
  } finally { process.env.NEXT_PUBLIC_KNOW_TEST_BUILD = 'true'; }
});

test('CA3 an unlock BEFORE the page starts the carrier is not missed; a second start gives the first one back', async () => {
  ann = await mint('Ann');
  assert.ok(m.store.isSessionUnlocked());
  page = startAsPage();
  assert.ok(page);
  assert.equal(startAsPage(), page, 'one host per page');
  await runs(ann);
  assert.equal(page.running(), ann.me);
  assert.equal(lm.asked(), 1, 'one host, one lock request');
  assert.deepEqual(Object.keys(page).sort(), ['linkAgain', 'nudge', 'onPairs', 'onReport', 'pairs', 'readingSince', 'report', 'ring', 'running'], 'the runtime is not handed out');
});

test('CA4 a lock ends the run; an unlock of another identity starts a new one; a run kept from before is dead', async () => {
  const kept = m.app._currentForTests()!;
  m.store.lockSession();
  assert.equal(m.app._currentForTests(), null);
  bo = await mint('Bo');
  await enter(ann);
  await runs(ann);
  await enter(bo);
  await runs(bo);
  assert.equal(page!.running(), bo.me);
  assert.throws(() => kept.carrier.sizeFaults(), /carrier stopped/);
  assert.deepEqual([...lm.held], [`svrnty-carrier:${bo.me}`], 'the first owner\'s lock is free');
});

test('CA4b a mistyped passphrase proves nobody: no run, no lock asked for; the right one starts it', async () => {
  m.store.lockSession();
  install(ann);
  const asked = lm.asked();
  await m.store.initSessionKey('not the passphrase of this phone');
  assert.equal(await m.store.proveOwnerInSession(ann.me), false);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(page!.running(), null);
  assert.equal(lm.asked(), asked);
  m.store.lockSession();
  assert.equal(await m.store.proveOwnerInSession(ann.me), false, 'locked: false');
  open = null;
  await enter(ann);
  await runs(ann);
});

test('CA5 two phones, linked by an invite: one Know letter goes each way through the relay, and each holds the other\'s table', async () => {
  await link(ann, bo, 'invite-1');
  assert.deepEqual([await tableFrom(ann, bo), await tableFrom(bo, ann)], [null, null], 'control: no table before');
  for (let i = 0; i < 8; i++) {
    await turn(ann);
    await turn(bo);
    if ((await tableFrom(ann, bo)) && (await tableFrom(bo, ann))) break;
  }
  assert.ok(await tableFrom(ann, bo), 'Ann holds Bo\'s table');
  assert.ok(await tableFrom(bo, ann), 'Bo holds Ann\'s table');
  assert.ok(posts.every((id) => id.startsWith('mbx2_')), 'only the new mailboxes were written to');
  assert.deepEqual(m.app.carrierCounts(), {}, 'nothing was held back');
});

test('CA6 the person without a DID: all four keys, no DID; not in the book is null; a locked store throws', async () => {
  await enter(ann);
  const r = await m.app.carrierRecipient(ann.me, bo.me);
  assert.equal(r?.publicKeyArmored, bo.minted.identity.identity.public_key);
  assert.ok(bo.minted.identity.post_quantum?.sig_public_key, 'control: Bo has the second signing key');
  assert.equal(r?.pqSigPublicKey, bo.minted.identity.post_quantum?.sig_public_key, 'without it no letter to a person without a DID could leave');
  assert.equal(r?.pqKemPublicKey, bo.minted.identity.post_quantum?.kem_public_key);
  assert.deepEqual(r?.dids, []);
  assert.equal(await m.app.carrierRecipient(ann.me, 'f'.repeat(64)), null);
  m.store.lockSession();
  await assert.rejects(m.app.carrierRecipient(ann.me, bo.me), /locked/);
});

test('CA7 [static] the gate comes from live-gate alone, the strict book is the one read, and the page starts the carrier in an effect', () => {
  const src = readFileSync('src/lib/trust/carrier-app.ts', 'utf8');
  assert.match(src, /const gate = liveGate\(\);\n {2}if \(!gate\) return null;/);
  assert.doesNotMatch(src, /epochMs|GATE_EPOCH_MS|TEST_BUILD_EPOCH_MS/);
  assert.deepEqual(src.match(/getAllContacts\([^)]*\)/g), ["getAllContacts(owner, undefined, 'joined-strict')"]);
  const page = readFileSync('app/page.tsx', 'utf8');
  assert.match(page, /useEffect\(\(\) => \{ startCarrierInApp\(\); \}, \[\]\);/);
  assert.equal(page.match(/startCarrierInApp\(/g)?.length, 1);
});

test('CA8 one sending window per page: a full minute stays full through a lock and an unlock; the next minute is free again', async () => {
  await enter(ann);
  await runs(ann);
  const w = m.app._windowForTests();
  const full = { windowEnd: Date.now() + 50_000, // far enough for a busy machine, nearer than the jump of the clock below
    used: CARRIER_PACE.maxPerWindow, usedBytes: 0, stopped: false };
  Object.assign(w, full);
  await enter(bo);
  await enter(ann); // a new unlock: the host builds a new transport
  await runs(ann);
  assert.equal(m.app._windowForTests(), w, 'the same window');
  const before = posts.length;
  const peer = bo.me;
  await m.app._currentForTests()!.carrier.send({ peer, kind: 'update', feature: 'know', body: new Uint8Array(8) });
  page!.ring();
  await new Promise((r) => setTimeout(r, 1_200));
  assert.equal(posts.length, before, 'nothing leaves in a full minute');
  assert.ok(Date.now() < full.windowEnd, 'control: the minute was still running');
  assert.ok((m.app.carrierCounts().deferred ?? 0) > 0, 'control: a letter did want to leave');
  const real = Date.now;
  Date.now = () => real() + 61_000; // the letter's own wait is a minute
  try {
    page!.ring();
    await until('the next minute lets it go', () => posts.length > before, 12_000);
  } finally { Date.now = real; }
});

test('CA9 a nudge: to the filler of this tab; from another tab one walk of the book; locked, nothing, and the other tabs hear nothing; it never throws', async () => {
  await enter(ann);
  await runs(ann);
  const filler = m.app._currentForTests()!.know.filler;
  const seen: string[] = [];
  const real = { nudge: filler.nudge, repair: filler.repair };
  filler.nudge = async (e) => { seen.push(e.kind); throw new Error('a nudge that fails'); };
  filler.repair = async () => { seen.push('walk'); };
  const other = new BroadcastChannel('svrnty-know-changed-v1');
  let heard = 0;
  other.onmessage = () => { heard++; };
  try {
    assert.equal(page!.nudge({ kind: 'gone', contact: bo.me }), undefined);
    assert.deepEqual(seen, ['gone']);
    await until('the failed nudge is counted', () => m.app.carrierCounts()['nudge-dropped'] === 1);
    other.postMessage({ from: 'another tab', anything: 'is not read' });
    await until('the other tab\'s change', () => seen.includes('walk'));
    assert.deepEqual(seen, ['gone', 'walk']);
    m.store.lockSession();
    page!.nudge({ kind: 'shown' });
    other.postMessage(null);
    await new Promise((r) => setTimeout(r, 300));
    assert.deepEqual(seen, ['gone', 'walk'], 'locked: nothing');
    assert.equal(heard, 0, 'a locked tab tells the others nothing, and neither does one that has the run');
  } finally { Object.assign(filler, real); other.close(); }
});

test('CA10 a tab without the run says only THAT something changed', async () => {
  const heard: unknown[] = [];
  const other = new BroadcastChannel('svrnty-know-changed-v1');
  other.onmessage = (e: { data: unknown }) => { heard.push(e.data); };
  const release = { go: () => {} };
  await enter(bo);
  await runs(bo);
  m.store.lockSession();
  await until('the lock is free', () => lm.held.size === 0);
  // another tab takes Bo's lock first
  void lm.locks.request(`svrnty-carrier:${bo.me}`, { signal: new AbortController().signal }, () => new Promise<void>((r) => { release.go = r; }));
  try {
    await enter(bo);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(page!.running(), null, 'control: this tab has no run');
    page!.nudge({ kind: 'gone', contact: ann.me });
    await until('the message', () => heard.length > 0);
    assert.deepEqual(heard, [null], 'no person, no kind');
  } finally { other.close(); release.go(); }
});

test('CA11 with a DID on record: it is handed on for the hold; an entry with other keys is passed over; without a DID two that disagree throw, and so does an identity list that can\'t be read', async () => {
  await enter(ann);
  const { encryptContactRecord } = await import('../identity/contact-crypto');
  const list = m.store.OWNER_SEALED_SETTINGS.find((x) => x.name === 'proven-identities')!;
  const key = list.settingKey(ann.me);
  const did = 'd'.repeat(64);
  const putList = (damage: boolean) => m.store.commitExtra(async (snap) => {
    const value = await encryptContactRecord(snap.key, list.recordId, ann.me, [{ did, current_fp: bo.me, root: 'e'.repeat(64) }]);
    return { expects: [], ops: [{ store: 'settings', value: { key, value: damage ? { ...value, ciphertext: 'AAAA' } : value } }] };
  });
  await putList(false);
  const read = await m.app.carrierRecipient(ann.me, bo.me);
  assert.deepEqual(read?.dids, [did]);
  assert.equal(read?.publicKeyArmored, bo.minted.identity.identity.public_key);
  const row = (await m.store.getAllContacts(ann.me)).find((c) => c.fingerprint === bo.me)!;
  const body: Record<string, unknown> = { ...row };
  for (const k of ['owner_fingerprint', 'id', 'did', 'current_fp']) delete body[k];
  const putSecond = (kem: string | undefined) => m.store.commitExtra(async (snap) => ({ expects: [], ops: [{ store: 'contacts', value: {
    id: 'a-second-entry', owner_fingerprint: ann.me, ...await encryptContactRecord(snap.key, 'a-second-entry', ann.me, { ...body, pq_kem_public_key: kem }),
  } }] }));
  await putSecond(row.pq_kem_public_key);
  assert.deepEqual((await m.app.carrierRecipient(ann.me, bo.me))?.dids, [did], 'control: two entries that agree are one person');
  await putSecond('another key');
  const chosen = await m.app.carrierRecipient(ann.me, bo.me);
  assert.deepEqual([chosen?.pqKemPublicKey, chosen?.dids], [row.pq_kem_public_key, [did]], 'the keys the DID stands for, never the other entry\'s');
  await m.store.commitExtra(async () => ({ expects: [], ops: [{ store: 'settings', delete: key }] }));
  await assert.rejects(m.app.carrierRecipient(ann.me, bo.me), /different keys/, 'nobody says which entry is right');
  await putSecond(row.pq_kem_public_key);
  await putList(true);
  await assert.rejects(m.app.carrierRecipient(ann.me, bo.me), /identity list/);
});

let dee: Phone;
test('CA12 the page listens first, then somebody signs up: the carrier runs with no further unlock', async () => {
  m.app._endCarrierForTests();
  m.store.lockSession();
  install({ idb: new IDBFactory(), local: memoryStorage(), session: memoryStorage() });
  page = startAsPage();
  assert.ok(page);
  assert.equal(page.running(), null, 'control: nobody yet');
  dee = await mint('Dee');
  await runs(dee);
  assert.equal(page.running(), dee.me);
});

test('CA13 a second identity signs up under another passphrase while the first one runs, no lock between: the first run is dead and its owner is not proved', async () => {
  const kept = m.app._currentForTests()!;
  const cy = await new m.identity.BrowserIdentity().generateIdentity({ name: 'Cy', email: 'cy@example.test' }, { unlockPassphrase: 'a wholly different passphrase, cy' });
  await until('Cy\'s carrier runs', () => m.app._currentForTests()?.owner === cy.fingerprint);
  assert.throws(() => kept.carrier.sizeFaults(), /carrier stopped/);
  assert.equal(await m.store.proveOwnerInSession(dee.me), false);
  assert.deepEqual([...lm.held], [`svrnty-carrier:${cy.fingerprint}`]);
});

test('CA14 a contact saved after a mistyped passphrase proves nobody', async () => {
  m.store.lockSession();
  install(dee);
  await m.store.setActiveFingerprint(dee.me);
  await m.store.initSessionKey('not the passphrase of this phone');
  assert.equal(await m.store.proveOwnerInSession(dee.me), false, 'control: the typo proves nobody');
  const { identity, post_quantum } = bo.minted.identity;
  await m.store.addContact(dee.me, { fingerprint: bo.me, name: 'Bo', public_key: identity.public_key, pq_kem_public_key: post_quantum?.kem_public_key, pq_sig_public_key: post_quantum?.sig_public_key } as never);
  assert.equal(await m.store.proveOwnerInSession(dee.me), false);
  assert.equal(m.store.isOwnerVerifiedBySession(dee.me), false);
});

test('CA15 end', () => { m.app._endCarrierForTests(); m.store.lockSession(); });
