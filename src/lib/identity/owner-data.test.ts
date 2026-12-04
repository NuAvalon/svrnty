// src/lib/identity/owner-data.test.ts
// #1081: the owner's own contact data (method history, owner card, signal / site drafts) is sealed at rest and held in memory only while unlocked; the old plaintext
// localStorage keys are moved into the sealed rows once, then removed. Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not
// covered here) and a Map in place of localStorage.
//
// What is pinned, by the plan's condition names (shared plan v2): migration and the plaintext search (N1), locked = empty and refused (N2), M1 no save before load,
// M2 the sealed row wins, M3 a load never lands after a lock or switch, M4 unreadable is not absent, M5 three ids bound to the owner, M6 listed and in the owner snapshot,
// M7 a save rebases onto the stored row or is refused, M8 the plaintext is found by enumeration (every case spelling, never a longer id) and joined or kept, never lost,
// C1 one owner form (every caller spelling reaches one slot and one sealed row), M9 nothing is written for an owner the session cannot open, X1 exportAll carries none of the three rows, forget who I told, the demo seed, copies not references.
// Run: npx tsx --test src/lib/identity/owner-data.test.ts

import 'fake-indexeddb/auto';
import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  exportAll,
  initSessionKey,
  lockSession,
  OWNER_SEALED_SETTINGS,
  readOwnerDataRow,
  sessionMayWriteOwner,
  setActiveFingerprint,
  snapshotOwnerRows,
  storeKey,
  updateOwnerDataRow,
} from '@/lib/identity/client-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { __resetOwnerDataForTests, loadOwnerRow, readOwnerRow, subscribeOwnerData, whenOwnerRowWritten } from '@/lib/identity/owner-data';
import { LOCAL_METHODS_ROW, loadLocalMethods, saveLocalMethods } from '@/components/identity/local-methods';
import { OWNER_CARD_ROW, addOwnerMethod, hydrateOwnerCard, saveOwnerCard, type OwnerCardBag } from '@/components/identity/owner-card';
import {
  METHOD_HISTORY_ROW,
  appendMethodRevision,
  forgetRecipients,
  loadMethodHistory,
  revisionsForPeer,
  seedDemoMethodHistory,
  type MethodRevision,
} from '@/components/identity/method-history';

const PASS = 'owner-data-test-passphrase';
const OTHER_PASS = 'a-different-passphrase-for-this-device';
const ROWS = [METHOD_HISTORY_ROW, OWNER_CARD_ROW, LOCAL_METHODS_ROW] as const;
let n = 0;
const fp = (): string => `${(++n + 0x40).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);

type Mem = { getItem(k: string): string | null; setItem(k: string, v: string): void; removeItem(k: string): void; clear(): void; keys(): string[]; readonly length: number; key(i: number): string | null };
function memStorage(onGet?: (k: string) => void): Mem {
  const map = new Map<string, string>();
  return {
    getItem: (k) => { onGet?.(k); return map.has(k) ? map.get(k)! : null; },
    setItem: (k, v) => { map.set(k, v); },
    removeItem: (k) => { map.delete(k); },
    clear: () => map.clear(),
    keys: () => [...map.keys()],
    get length() { return map.size; },
    key: (i) => [...map.keys()][i] ?? null,
  };
}
const ls = (): Mem => (globalThis as unknown as { localStorage: Mem }).localStorage;
const legacyKeys = (o: string): string[] => [`svrnty.method-history.v1:${o}`, `svrnty.owner-card.${o}`, `svrnty.local-methods.${o}`];

const HISTORY = (peer: string): MethodRevision[] => [
  { id: 'rev_a', localVersion: 1, created_at: '2026-12-01T00:00:00Z', kind: 'phone', value: '+15550100', recipientFingerprints: [], status: 'local-only' },
  { id: 'rev_b', localVersion: 2, created_at: '2026-12-02T00:00:00Z', kind: 'phone', value: '+15550199', previousValue: '+15550100', recipientFingerprints: [peer], status: 'local-only' },
];
const CARD: OwnerCardBag = {
  methods: [{ id: 'm-phone', kind: 'phone', value: '+15550199' }, { id: 'm-ig', kind: 'instagram', value: '@festival-face' }],
  lenses: [
    { id: 'lens-everyone', name: 'Everyone', methodIds: ['m-phone'] },
    { id: 'lens-festival', name: 'Festival', methodIds: ['m-ig'], profile: { displayName: 'Ash' } },
  ],
  defaultLensId: 'lens-everyone',
};
const DRAFTS = { signal: 'signal-handle-planted', site: 'https://site-planted.example' };
const PLANTED = ['+15550100', '+15550199', '@festival-face', 'signal-handle-planted', 'site-planted.example', 'Festival'];

function plantPlaintext(o: string, peer = 'cc'.repeat(32)): void {
  ls().setItem(`svrnty.method-history.v1:${o}`, JSON.stringify(HISTORY(peer)));
  ls().setItem(`svrnty.owner-card.${o}`, JSON.stringify(CARD));
  ls().setItem(`svrnty.local-methods.${o}`, JSON.stringify(DRAFTS));
}

async function openRaw(): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
}
async function rawSettings(): Promise<Array<{ key: string; value: unknown }>> {
  const db = await openRaw();
  const rows = await new Promise<Array<{ key: string; value: unknown }>>((res, rej) => { const q = db.transaction('settings').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  db.close();
  return rows;
}
async function rawRow(key: string): Promise<unknown> {
  return (await rawSettings()).find((r) => r.key === key)?.value;
}
async function plantRow(key: string, value: unknown): Promise<void> {
  const db = await openRaw();
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
const ownerRowKeys = (o: string): string[] => [`method_history:${o}`, `owner_card:${o}`, `local_methods:${o}`];

/** Unlocked, with a key record for `o` that this session opens (the owner is provable). */
async function unlockedOwner(o = fp(), pass = PASS): Promise<string> {
  await initSessionKey(pass);
  await storeKey(o, `pk-${o}`, pass);
  return o;
}
async function loadAll(o: string): Promise<void> {
  for (const r of ROWS) await loadOwnerRow(r as never, o);
}
/** A new session on the same device: lock (the mirror is forgotten), then unlock with `pass`. */
async function relock(pass = PASS): Promise<void> {
  lockSession();
  await initSessionKey(pass);
}

beforeEach(() => {
  lockSession();
  __resetOwnerDataForTests();
  (globalThis as unknown as { localStorage: Mem }).localStorage = memStorage();
});

test('N1 migration: the plaintext moves into three sealed rows, then a raw search finds no key with the three prefixes for that owner and no planted value; another owner and a lookalike key are untouched', async () => {
  const a = await unlockedOwner();
  const b = fp(); // another owner on this device, never unlocked here
  plantPlaintext(a);
  plantPlaintext(b);
  ls().setItem(`svrnty.method-history.v1:${a}0`, 'lookalike'); // raw-fp form: a longer key is another owner's, not a's
  await loadAll(a);
  assert.deepEqual(loadMethodHistory(a), HISTORY('cc'.repeat(32)), 'the history is held');
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a).value, CARD, 'the card is held');
  assert.deepEqual(loadLocalMethods(a), DRAFTS, 'the drafts are held');
  // the plaintext is gone, for a only
  for (const k of legacyKeys(a)) assert.equal(ls().getItem(k), null, `${k} removed`);
  for (const k of legacyKeys(b)) assert.notEqual(ls().getItem(k), null, `${k} (owner b) untouched`);
  assert.equal(ls().getItem(`svrnty.method-history.v1:${a}0`), 'lookalike', 'the lookalike key is untouched');
  // a save, then the whole device's plain storage holds nothing of a's
  saveLocalMethods(a, { site: 'https://new-site.example' });
  const added = appendMethodRevision(a, { kind: 'email', value: 'new@x.example', recipientFingerprints: [b] });
  assert.ok(added);
  await readOwnerRowWritten(a);
  const aKeys = ls().keys().filter((k) => k === `svrnty.method-history.v1:${a}` || k === `svrnty.owner-card.${a}` || k === `svrnty.local-methods.${a}`);
  assert.deepEqual(aKeys, [], 'no key of the three prefixes for this owner');
  const plain = ls().keys().filter((k) => !legacyKeys(b).includes(k)).map((k) => `${k}=${ls().getItem(k)}`).join('\n');
  for (const v of [...PLANTED, 'new-site.example', 'new@x.example']) assert.ok(!plain.includes(v), `no plaintext copy of ${v}`);
  // and the rows are sealed: the stored settings hold no planted or saved value in the clear
  const stored = JSON.stringify(await rawSettings());
  for (const v of [...PLANTED, 'new-site.example', 'new@x.example']) assert.ok(!stored.includes(v), `${v} is not in any stored row in the clear`);
  for (const k of ownerRowKeys(a)) assert.ok(await rawRow(k), `${k} is stored`);
});

/** Wait until every save queued for this owner has been written. */
async function readOwnerRowWritten(o: string): Promise<void> {
  for (let i = 0; i < 50; i += 1) {
    await new Promise((r) => setTimeout(r, 5));
    const h = await readOwnerDataRow(o, 'method-history', (x) => x);
    const l = await readOwnerDataRow(o, 'local-methods', (x) => x);
    const lh = loadMethodHistory(o);
    if (h.state === 'ok' && JSON.stringify(h.value) === JSON.stringify(lh) && l.state === 'ok' && JSON.stringify(l.value) === JSON.stringify(loadLocalMethods(o))) return;
  }
}

test('N2 locked: every getter is empty, every save is refused and writes nothing; a lock forgets what was held', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  await loadAll(a);
  assert.equal(loadMethodHistory(a).length, 2);
  const before = JSON.stringify(await rawSettings());
  lockSession();
  assert.deepEqual(loadMethodHistory(a), [], 'history empty when locked');
  assert.deepEqual(loadLocalMethods(a), {}, 'drafts empty when locked');
  assert.deepEqual(hydrateOwnerCard(a).methods, [], 'card empty when locked');
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'not-loaded');
  assert.deepEqual(saveLocalMethods(a, { signal: 'locked-save' }), {}, 'refused');
  assert.equal(appendMethodRevision(a, { kind: 'email', value: 'locked@x.example' }), null, 'refused');
  saveOwnerCard(a, addOwnerMethod(CARD, 'email', 'locked-card@x.example'));
  assert.equal(seedDemoMethodHistory(a), false, 'the demo seed is refused');
  assert.equal(forgetRecipients(a, 'rev_b'), false, 'forget is refused');
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(JSON.stringify(await rawSettings()), before, 'nothing was written while locked');
});

test('M1 no save before load: a save before the row is loaded (none started, or the load still running) is refused; after the load the real data is intact', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  // nothing loaded yet: refused (and the load starts)
  assert.deepEqual(saveLocalMethods(a, { signal: 'too-early' }), {}, 'refused before any load');
  // a load in flight: refused too
  const pending = loadOwnerRow(OWNER_CARD_ROW, a);
  saveOwnerCard(a, { methods: [], lenses: [], defaultLensId: undefined });
  assert.equal(appendMethodRevision(a, { kind: 'email', value: 'too-early@x.example' }), null, 'refused while the history has not loaded');
  await pending;
  await loadAll(a);
  assert.deepEqual(loadLocalMethods(a), DRAFTS, 'the real drafts, not the early save');
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a).value, CARD, 'the real card, not the empty one saved while loading');
  assert.equal(loadMethodHistory(a).length, 2, 'the real history');
  const card = await readOwnerDataRow(a, 'owner-card', (x) => x as OwnerCardBag);
  assert.deepEqual(card, { state: 'ok', value: CARD }, 'the stored card is the real one');
});

test('M2 the sealed row wins: a sealed row and a plaintext key both present -> the sealed value is held, the plaintext is removed, never merged and never written over the row', async () => {
  const a = await unlockedOwner();
  await loadOwnerRow(LOCAL_METHODS_ROW, a);
  const saved = saveLocalMethods(a, { signal: 'sealed-A' });
  assert.equal(saved.signal, 'sealed-A');
  await waitFor(async () => (await readOwnerDataRow(a, 'local-methods', (x) => x)).state === 'ok');
  const sealedBefore = JSON.stringify(await rawRow(`local_methods:${a}`));
  ls().setItem(`svrnty.local-methods.${a}`, JSON.stringify({ signal: 'plain-B', site: 'https://plain-b.example' }));
  await relock();
  await loadOwnerRow(LOCAL_METHODS_ROW, a);
  assert.deepEqual(loadLocalMethods(a), { signal: 'sealed-A' }, 'the sealed value; nothing of the plaintext merged in');
  assert.equal(ls().getItem(`svrnty.local-methods.${a}`), null, 'the plaintext is removed');
  assert.equal(JSON.stringify(await rawRow(`local_methods:${a}`)), sealedBefore, 'the sealed row was not rewritten');
});

async function waitFor(cond: () => Promise<boolean> | boolean, tries = 100): Promise<void> {
  for (let i = 0; i < tries; i += 1) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 5));
  }
  assert.fail('condition never held');
}

test('M3a a load that resolves after a lock lands nothing: getters stay empty, nothing is sealed, the plaintext stays', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  const loads = ROWS.map((r) => loadOwnerRow(r as never, a));
  lockSession();
  await Promise.all(loads);
  assert.deepEqual(loadMethodHistory(a), []);
  assert.deepEqual(loadLocalMethods(a), {});
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'not-loaded');
  for (const k of ownerRowKeys(a)) assert.equal(await rawRow(k), undefined, `${k} not written`);
  for (const k of legacyKeys(a)) assert.notEqual(ls().getItem(k), null, `${k} kept for the next unlock`);
});

test('M3a+ a lock DURING the migration (between reading the plaintext and sealing it): nothing is sealed and the plaintext stays (a failed write is never a loss)', async () => {
  const a = await unlockedOwner();
  let armed = true;
  (globalThis as unknown as { localStorage: Mem }).localStorage = memStorage((k) => {
    if (armed && k === `svrnty.local-methods.${a}`) { armed = false; lockSession(); }
  });
  plantPlaintext(a);
  await loadOwnerRow(LOCAL_METHODS_ROW, a);
  assert.equal(await rawRow(`local_methods:${a}`), undefined, 'not sealed');
  assert.equal(ls().getItem(`svrnty.local-methods.${a}`), JSON.stringify(DRAFTS), 'the plaintext is intact');
  assert.deepEqual(loadLocalMethods(a), {}, 'nothing held');
  // the next unlock completes it
  await initSessionKey(PASS);
  await loadOwnerRow(LOCAL_METHODS_ROW, a);
  assert.deepEqual(loadLocalMethods(a), DRAFTS);
  assert.equal(ls().getItem(`svrnty.local-methods.${a}`), null);
});

test('M3b a switch to B while A loads: B holds none of A\'s data, A\'s load lands nothing', async () => {
  const a = await unlockedOwner();
  const b = fp();
  await storeKey(b, `pk-${b}`, PASS);
  plantPlaintext(a);
  const loads = ROWS.map((r) => loadOwnerRow(r as never, a));
  await setActiveFingerprint(b);
  await Promise.all(loads);
  await loadAll(b);
  assert.deepEqual(loadMethodHistory(b), [], 'B: no history of A');
  assert.deepEqual(loadLocalMethods(b), {}, 'B: no drafts of A');
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, b).value.methods, [], 'B: no card of A');
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'not-loaded', 'A: the stale load did not land');
  for (const k of legacyKeys(a)) assert.notEqual(ls().getItem(k), null, `${k} kept`);
});

test('M4 unreadable is not absent: an undecryptable sealed row + plaintext -> nothing written, plaintext intact, saves refused, the state says unreadable', async () => {
  const a = await unlockedOwner();
  const other = await unlockedOwner();
  await loadOwnerRow(LOCAL_METHODS_ROW, other);
  saveLocalMethods(other, { signal: 'other-owner' });
  await waitFor(async () => !!(await rawRow(`local_methods:${other}`)));
  await plantRow(`local_methods:${a}`, await rawRow(`local_methods:${other}`)); // sealed for another owner: does not open as a's
  plantPlaintext(a);
  const planted = JSON.stringify(await rawSettings());
  await loadOwnerRow(LOCAL_METHODS_ROW, a);
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, a).state, 'unreadable');
  assert.deepEqual(loadLocalMethods(a), {}, 'nothing held (never the plaintext, never the other owner\'s)');
  assert.equal(ls().getItem(`svrnty.local-methods.${a}`), JSON.stringify(DRAFTS), 'the plaintext is kept');
  assert.deepEqual(saveLocalMethods(a, { signal: 'over-it' }), {}, 'a save is refused');
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(JSON.stringify(await rawSettings()), planted, 'nothing was written over the unreadable row');
});

test("M5 three ids bound to the owner: a's history ciphertext moved into a's card row, and a's drafts moved into b's row, both read as unreadable, never as the other record", async () => {
  const a = await unlockedOwner();
  const b = fp();
  await storeKey(b, `pk-${b}`, PASS);
  await loadAll(a);
  assert.ok(appendMethodRevision(a, { kind: 'email', value: 'moved@x.example' }));
  saveLocalMethods(a, { signal: 'moved-signal' });
  await waitFor(async () => !!(await rawRow(`method_history:${a}`)) && !!(await rawRow(`local_methods:${a}`)));
  await plantRow(`owner_card:${a}`, await rawRow(`method_history:${a}`));
  await plantRow(`local_methods:${b}`, await rawRow(`local_methods:${a}`));
  await relock();
  await loadOwnerRow(OWNER_CARD_ROW, a);
  await loadOwnerRow(LOCAL_METHODS_ROW, b);
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'unreadable', 'history ciphertext in the card row');
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, b).state, 'unreadable', 'a\'s drafts in b\'s row');
  assert.deepEqual(loadLocalMethods(b), {});
  // and directly: the record ids differ, so the store reader refuses them too
  assert.equal((await readOwnerDataRow(a, 'owner-card', (x) => x)).state, 'unreadable');
  assert.equal((await readOwnerDataRow(b, 'local-methods', (x) => x)).state, 'unreadable');
});

test('M6 all three are in OWNER_SEALED_SETTINGS, so the owner snapshot (and the held set the restore walks) sees each one', async () => {
  const names = OWNER_SEALED_SETTINGS.map((s) => s.name);
  for (const name of ['method-history', 'owner-card', 'local-methods']) assert.ok(names.includes(name), `${name} listed`);
  const a = await unlockedOwner();
  const empty = await snapshotOwnerRows(a);
  for (const name of ['method-history', 'owner-card', 'local-methods']) assert.equal(empty[`sealed:${name}`]?.n, 0, `${name}: none yet`);
  plantPlaintext(a);
  await loadAll(a);
  const held = await snapshotOwnerRows(a);
  for (const name of ['method-history', 'owner-card', 'local-methods']) assert.equal(held[`sealed:${name}`]?.n, 1, `${name}: in the snapshot`);
  for (const s of OWNER_SEALED_SETTINGS.filter((x) => ['method-history', 'owner-card', 'local-methods'].includes(x.name))) {
    assert.ok(ownerRowKeys(a).includes(s.settingKey(a)), `${s.name}: the listed key is the row written`);
  }
});

test('M7 two copies, two saves: a save rebases onto the row as stored (both changes kept), and a whole-card replace decided on an older card is refused and reloaded', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  await loadAll(a);
  // "the other tab": a change committed straight to the stored rows, not through this copy
  const otherTab = <T,>(row: 'method-history' | 'local-methods' | 'owner-card', parse: (x: unknown) => T | null, change: (v: T) => T) =>
    updateOwnerDataRow<T>(a, row, parse, () => true)((h) => (h.state === 'ok' ? { write: change(h.value), result: null } : { result: null }));
  await otherTab('method-history', METHOD_HISTORY_ROW.parse, (v) => [...v, { id: 'rev_other', localVersion: 3, created_at: '', kind: 'site', value: 'https://other-tab.example', recipientFingerprints: [], status: 'local-only' } satisfies MethodRevision]);
  await otherTab('local-methods', LOCAL_METHODS_ROW.parse, (v) => ({ ...v, site: 'https://other-tab-site.example' }));
  // this copy still holds the old values; its saves must keep the other tab's changes
  const mine = appendMethodRevision(a, { kind: 'email', value: 'this-tab@x.example' });
  assert.ok(mine);
  saveLocalMethods(a, { signal: 'this-tab-signal' });
  await waitFor(async () => {
    const h = await readOwnerDataRow(a, 'method-history', METHOD_HISTORY_ROW.parse);
    const l = await readOwnerDataRow(a, 'local-methods', LOCAL_METHODS_ROW.parse);
    return h.state === 'ok' && h.value.length === 4 && l.state === 'ok' && l.value.signal === 'this-tab-signal';
  });
  const h = await readOwnerDataRow(a, 'method-history', METHOD_HISTORY_ROW.parse);
  assert.ok(h.state === 'ok');
  assert.deepEqual(h.value.map((r) => r.value), ['+15550100', '+15550199', 'https://other-tab.example', 'this-tab@x.example'], 'both appends, in order');
  assert.equal(h.value[3].localVersion, 4, 'the version is counted on the stored log');
  const l = await readOwnerDataRow(a, 'local-methods', LOCAL_METHODS_ROW.parse);
  assert.deepEqual(l, { state: 'ok', value: { signal: 'this-tab-signal', site: 'https://other-tab-site.example' } }, 'both changes');
  // the card: the other tab replaces it; this copy's replace was decided on the old card -> refused, and this copy reloads the other tab's card
  const otherCard: OwnerCardBag = { ...CARD, methods: [...CARD.methods, { id: 'm-other', kind: 'email', value: 'other-tab-card@x.example' }] };
  await otherTab('owner-card', OWNER_CARD_ROW.parse, () => otherCard);
  saveOwnerCard(a, addOwnerMethod(CARD, 'telegram', '@this-tab'));
  await waitFor(() => readOwnerRow(OWNER_CARD_ROW, a).state === 'ok' && readOwnerRow(OWNER_CARD_ROW, a).value.methods.some((m) => m.id === 'm-other'));
  const stored = await readOwnerDataRow(a, 'owner-card', OWNER_CARD_ROW.parse);
  assert.deepEqual(stored, { state: 'ok', value: otherCard }, 'the other tab\'s card was not written over');
  assert.ok(!readOwnerRow(OWNER_CARD_ROW, a).value.methods.some((m) => m.value === '@this-tab'), 'this copy no longer shows a change the row does not hold');
});

test('M9 an owner this session cannot open: nothing read into memory, nothing sealed, the plaintext kept (no key record here; a different passphrase)', async () => {
  await initSessionKey(PASS);
  const stranger = fp(); // no key record on this device
  plantPlaintext(stranger);
  await loadAll(stranger);
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, stranger).state, 'unverified');
  assert.deepEqual(loadLocalMethods(stranger), {});
  for (const k of ownerRowKeys(stranger)) assert.equal(await rawRow(k), undefined, `${k} not written`);
  for (const k of legacyKeys(stranger)) assert.notEqual(ls().getItem(k), null, `${k} kept`);
  // a's key record is under PASS; unlocked with another passphrase, a's plaintext must not be sealed under the wrong key
  const a = await unlockedOwner();
  plantPlaintext(a);
  await relock(OTHER_PASS);
  await loadAll(a);
  assert.equal(readOwnerRow(METHOD_HISTORY_ROW, a).state, 'unverified');
  assert.deepEqual(saveLocalMethods(a, { signal: 'wrong-key' }), {}, 'a save is refused');
  for (const k of ownerRowKeys(a)) assert.equal(await rawRow(k), undefined, `${k} not written under the wrong key`);
  for (const k of legacyKeys(a)) assert.notEqual(ls().getItem(k), null, `${k} kept for a's own unlock`);
  // a's own passphrase then migrates it
  await relock(PASS);
  await loadAll(a);
  assert.equal(loadMethodHistory(a).length, 2);
  for (const k of legacyKeys(a)) assert.equal(ls().getItem(k), null);
});

/** An owner id with hex letters in it, so its upper-case spelling is a different key name. */
const fpLetters = (): string => `abcdef${fp().slice(6)}`;
const REV = (id: string, day: number): MethodRevision => ({ id, localVersion: 1, created_at: `2026-11-0${day}T00:00:00Z`, kind: 'phone', value: `+1555010${day}`, recipientFingerprints: [], status: 'local-only' });

test('M8 two case spellings of one owner\'s history: both keys gone, every revision of both in the sealed row; a longer id (either case) is untouched', async () => {
  const a = await unlockedOwner(fpLetters());
  assert.notEqual(a.toUpperCase(), a, 'the id has letters: two spellings exist');
  const upper = `svrnty.method-history.v1:${a.toUpperCase()}`;
  const lower = `svrnty.method-history.v1:${a}`;
  assert.notEqual(upper, lower, 'two different names (the test is not vacuous)');
  ls().setItem(upper, JSON.stringify([REV('rev_up', 1)]));
  ls().setItem(lower, JSON.stringify([REV('rev_low', 2), REV('rev_up', 1)])); // rev_up in both: kept once
  ls().setItem(`svrnty.method-history.v1:${a}ef`, 'longer-lower');
  ls().setItem(`svrnty.method-history.v1:${a.toUpperCase()}EF`, 'longer-upper');
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  assert.deepEqual(loadMethodHistory(a).map((r) => r.id), ['rev_up', 'rev_low'], 'both spellings joined, each revision once, oldest first');
  const sealed = await readOwnerDataRow(a, 'method-history', (x) => x as MethodRevision[]);
  assert.equal(sealed.state, 'ok');
  assert.deepEqual((sealed.state === 'ok' ? sealed.value : []).map((r) => r.id), ['rev_up', 'rev_low'], 'the sealed row holds both');
  assert.equal(ls().getItem(upper), null, 'the upper-case key is removed');
  assert.equal(ls().getItem(lower), null, 'the lower-case key is removed');
  assert.equal(ls().getItem(`svrnty.method-history.v1:${a}ef`), 'longer-lower', 'a longer id is another owner: untouched');
  assert.equal(ls().getItem(`svrnty.method-history.v1:${a.toUpperCase()}EF`), 'longer-upper', 'a longer id in upper case: untouched');
});

test('M8+M2 a sealed row already present: it wins over both spellings; both keys are removed, nothing merged, the row not rewritten', async () => {
  const a = await unlockedOwner(fpLetters());
  assert.notEqual(a.toUpperCase(), a, 'the id has letters: two spellings exist');
  await updateOwnerDataRow<MethodRevision[]>(a, 'method-history', (x) => x as MethodRevision[], () => true)(() => ({ write: [REV('r1', 1)], result: null }));
  const before = JSON.stringify(await rawRow(`method_history:${a}`));
  ls().setItem(`svrnty.method-history.v1:${a.toUpperCase()}`, JSON.stringify([REV('r2', 2)]));
  ls().setItem(`svrnty.method-history.v1:${a}`, JSON.stringify([REV('r3', 3)]));
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  assert.deepEqual(loadMethodHistory(a).map((r) => r.id), ['r1'], 'the sealed row, nothing of the plaintext');
  assert.equal(ls().getItem(`svrnty.method-history.v1:${a.toUpperCase()}`), null);
  assert.equal(ls().getItem(`svrnty.method-history.v1:${a}`), null);
  assert.equal(JSON.stringify(await rawRow(`method_history:${a}`)), before, 'the sealed row was not rewritten');
});

test('M8 a row that cannot join two different copies (the card) is not migrated: unreadable, nothing written, both keys kept; equal copies migrate and both go', async () => {
  const a = await unlockedOwner(fpLetters());
  assert.notEqual(a.toUpperCase(), a, 'the id has letters: two spellings exist');
  const upper = `svrnty.owner-card.${a.toUpperCase()}`;
  ls().setItem(upper, JSON.stringify(CARD));
  ls().setItem(`svrnty.owner-card.${a}`, JSON.stringify({ ...CARD, defaultLensId: 'lens-festival' }));
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'unreadable', 'never one copy picked over the other');
  assert.equal(await rawRow(`owner_card:${a}`), undefined, 'nothing written');
  assert.notEqual(ls().getItem(upper), null, 'kept');
  assert.notEqual(ls().getItem(`svrnty.owner-card.${a}`), null, 'kept');
  // the same copy under both spellings: one value, moved in, both removed
  ls().setItem(`svrnty.owner-card.${a}`, JSON.stringify(CARD));
  await relock();
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a).value, CARD);
  assert.equal(ls().getItem(upper), null);
  assert.equal(ls().getItem(`svrnty.owner-card.${a}`), null);
});

test('C1 one owner form: a save through "ABCD.." reads back through "abcd..", there is exactly one sealed row, and the proof check answers the same for both', async () => {
  const a = await unlockedOwner(fpLetters()); // the key record is stored under the minted (lower-case) form
  const upper = a.toUpperCase();
  assert.notEqual(upper, a);
  assert.equal(await sessionMayWriteOwner(upper), true, 'the upper-case spelling is the same owner');
  assert.equal(await sessionMayWriteOwner(a), true);
  await loadOwnerRow(LOCAL_METHODS_ROW, upper);
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, a).state, 'ok', 'loaded through one spelling = loaded for the other');
  saveLocalMethods(upper, { signal: 'one-row-sig' });
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), true);
  assert.deepEqual(loadLocalMethods(a), { signal: 'one-row-sig' }, 'read back through the other spelling');
  await relock();
  await loadOwnerRow(LOCAL_METHODS_ROW, a);
  assert.deepEqual(loadLocalMethods(upper), { signal: 'one-row-sig' }, 'and after a new session, through either');
  const rows = (await rawSettings()).filter((r) => r.key.toLowerCase() === `local_methods:${a}`);
  assert.deepEqual(rows.map((r) => r.key), [`local_methods:${a}`], 'exactly one sealed row, under the canonical form');
});

test('C1+M8 legacy keys in both spellings, loaded through the upper-case spelling: both move into the single canonical row', async () => {
  const a = await unlockedOwner(fpLetters());
  const upper = a.toUpperCase();
  ls().setItem(`svrnty.method-history.v1:${upper}`, JSON.stringify([REV('rev_up', 1)]));
  ls().setItem(`svrnty.method-history.v1:${a}`, JSON.stringify([REV('rev_low', 2)]));
  await loadOwnerRow(METHOD_HISTORY_ROW, upper);
  assert.deepEqual(loadMethodHistory(a).map((r) => r.id), ['rev_up', 'rev_low']);
  assert.equal(ls().getItem(`svrnty.method-history.v1:${upper}`), null);
  assert.equal(ls().getItem(`svrnty.method-history.v1:${a}`), null);
  const rows = (await rawSettings()).filter((r) => r.key.toLowerCase() === `method_history:${a}`);
  assert.deepEqual(rows.map((r) => r.key), [`method_history:${a}`], 'one row, canonical');
});

test('X1 exportAll (with and without private keys) carries none of the three rows: no field named for them and no held value; the control finds the values in the store', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Owner', email: 'owner@example.com' } as never, { unlockPassphrase: PASS });
  const a = gen.fingerprint;
  plantPlaintext(a);
  await loadAll(a);
  assert.deepEqual(loadLocalMethods(a), DRAFTS, 'control: the rows are held (the search below is not over nothing)');
  for (const k of ownerRowKeys(a)) assert.ok(await rawRow(k), `control: ${k} is stored`);
  for (const withKeys of [false, true]) {
    const out = JSON.stringify(await exportAll(a, withKeys));
    for (const name of ['method-history', 'method_history', 'methodHistory', 'owner-card', 'owner_card', 'ownerCard', 'local-methods', 'local_methods', 'localMethods']) {
      assert.ok(!out.includes(name), `exportAll(${withKeys}) names no ${name}`);
    }
    for (const v of PLANTED) assert.ok(!out.includes(v), `exportAll(${withKeys}) holds no ${v}`);
  }
});

test('W written: true only once the sealed row holds the save; false when nothing was saved, when refused, or when the write fails; saveOwnerCard resolves the same', async () => {
  const a = await unlockedOwner();
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), false, 'not open: false');
  await loadAll(a);
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), false, 'open, nothing saved: false (no claim)');
  saveLocalMethods(a, { signal: 'committed-sig' });
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), true, 'after the commit: true');
  const row = await readOwnerDataRow(a, 'local-methods', (x) => x as { signal?: string });
  assert.equal(row.state === 'ok' ? row.value.signal : null, 'committed-sig', 'and the sealed row holds it');
  assert.equal(await saveOwnerCard(a, addOwnerMethod(readOwnerRow(OWNER_CARD_ROW, a).value, 'telegram', '@ok')), true, 'a card save that commits: true');
  assert.equal(await saveOwnerCard(a, { methods: 'not-a-list' } as never), false, 'a card the reader refuses is never accepted: false');
  // another copy (another tab) changes the stored card first: this copy's whole-card replace is refused -> false
  await updateOwnerDataRow<OwnerCardBag>(a, 'owner-card', (x) => x as OwnerCardBag, () => true)((h) => ({ write: addOwnerMethod(h.state === 'ok' ? h.value : CARD, 'telegram', '@other-tab'), result: null }));
  assert.equal(await saveOwnerCard(a, addOwnerMethod(readOwnerRow(OWNER_CARD_ROW, a).value, 'telegram', '@stale')), false, 'decided on an older card: false');
  // locked mid-write: the save lands nothing here, and nothing is claimed
  saveLocalMethods(a, { site: 'https://never-claimed.example' });
  const pending = whenOwnerRowWritten(LOCAL_METHODS_ROW, a);
  lockSession();
  assert.equal(await pending, false, 'a lock before the seal: false');
});

test('FORGET who I told: one write sets that revision\'s recipients to []; the change stays; no other revision changes; that peer\'s list omits it', async () => {
  const a = await unlockedOwner();
  const p1 = 'd1'.repeat(32);
  const p2 = 'd2'.repeat(32);
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  const r1 = appendMethodRevision(a, { kind: 'phone', value: '+15550123', recipientFingerprints: [p1, p2] });
  const r2 = appendMethodRevision(a, { kind: 'phone', value: '+15550124', previousValue: '+15550123', recipientFingerprints: [p1] });
  assert.ok(r1 && r2);
  assert.equal(forgetRecipients(a, r1.id), true);
  assert.equal(forgetRecipients(a, 'rev_not_there'), false, 'an unknown revision is refused');
  const list = loadMethodHistory(a);
  assert.deepEqual(list.find((r) => r.id === r1.id)?.recipientFingerprints, [], 'who was told: forgotten');
  assert.equal(list.find((r) => r.id === r1.id)?.recipientsForgotten, true, 'marked forgotten (the row then says so, never a "told 0" line)');
  assert.equal(list.find((r) => r.id === r1.id)?.value, '+15550123', 'the change itself stays');
  assert.deepEqual(list.find((r) => r.id === r2.id), { ...r2 }, 'the other revision is unchanged');
  assert.deepEqual(revisionsForPeer(list, p1).map((r) => r.id), [r2.id], 'p1\'s list omits the forgotten revision');
  await waitFor(async () => {
    const h = await readOwnerDataRow(a, 'method-history', METHOD_HISTORY_ROW.parse);
    return h.state === 'ok' && h.value.find((r) => r.id === r1.id)?.recipientFingerprints.length === 0 && h.value.find((r) => r.id === r1.id)?.recipientsForgotten === true;
  });
  const stored = JSON.stringify(await rawSettings());
  assert.ok(!stored.includes(p2), 'no stored row names p2 in the clear');
});

test('the demo seed: refused before the load; seeds once onto an empty stored log; never on top of a real log', async () => {
  const a = await unlockedOwner();
  assert.equal(seedDemoMethodHistory(a), false, 'refused before the load');
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  assert.equal(seedDemoMethodHistory(a), true);
  assert.equal(loadMethodHistory(a).length, 2);
  assert.equal(seedDemoMethodHistory(a), false, 'not twice');
  const b = await unlockedOwner();
  plantPlaintext(b);
  await loadOwnerRow(METHOD_HISTORY_ROW, b);
  assert.equal(seedDemoMethodHistory(b), false, 'not on top of a real log');
  assert.deepEqual(loadMethodHistory(b).map((r) => r.id), ['rev_a', 'rev_b']);
});

test('copies, not references: changing what a getter returned changes nothing held; a re-render hook hears every landed load', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  let heard = 0;
  const off = subscribeOwnerData(() => { heard += 1; });
  await loadAll(a);
  off();
  assert.ok(heard >= 3, 'one notice per landed row at least');
  const card = hydrateOwnerCard(a, 'owner@x.example');
  card.methods.push({ id: 'm-x', kind: 'url', value: 'https://mutated.example' });
  card.lenses[0].methodIds.push('m-x');
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a).value, CARD, 'the held card is unchanged by hydrate or by the caller');
  const hist = loadMethodHistory(a);
  hist.pop();
  assert.equal(loadMethodHistory(a).length, 2);
});

test('G1 a key replaced WITHOUT a lock (an unlock over an unlocked session, e.g. a typo at the export gate): what was held is dropped, and nothing is saved under the new key', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  await loadAll(a);
  assert.equal(loadMethodHistory(a).length, 2);
  const before = JSON.stringify(await rawSettings());
  await initSessionKey(OTHER_PASS); // no lockSession: no lock hook fires
  assert.deepEqual(loadLocalMethods(a), {}, 'the copy read under the old key is not served under the new one');
  assert.equal(appendMethodRevision(a, { kind: 'email', value: 'new-key@x.example' }), null, 'refused');
  await loadAll(a);
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, a).state, 'unverified', 'the new key cannot open a: nothing loads');
  assert.deepEqual(saveLocalMethods(a, { signal: 'new-key' }), {}, 'refused');
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(JSON.stringify(await rawSettings()), before, 'nothing written under the new key');
});
