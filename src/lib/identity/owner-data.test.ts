// src/lib/identity/owner-data.test.ts
// The owner's own contact data (method history, owner card, signal / site drafts) is sealed at rest and held in memory only while unlocked; the old plaintext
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
  addContact,
  exportAll,
  initSessionKey,
  lockSession,
  OWNER_SEALED_SETTINGS,
  readOwnerDataRow,
  ownerDataOwner, sessionMayWriteOwner,
  setActiveFingerprint,
  snapshotOwnerRows,
  storeKey,
  updateOwnerDataRow,
} from '@/lib/identity/client-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { __resetOwnerDataForTests, loadOwnerRow, readOwnerRow, saveOwnerRow, subscribeOwnerData, whenOwnerRowWritten } from '@/lib/identity/owner-data';
import { LOCAL_METHODS_ROW, loadLocalMethods, saveLocalMethods } from '@/components/identity/local-methods';
import { OWNER_CARD_ROW, addOwnerMethod, hydrateOwnerCard, loadCardForSheet, openOwnerCard, saveOwnerCard, type OwnerCardBag } from '@/components/identity/owner-card';
import {
  METHOD_HISTORY_ROW,
  appendMethodRevision, recordMethodRevision,
  forgetRecipients,
  loadMethodHistory,
  revisionsForPeer,
  type MethodRevision,
} from '@/components/identity/method-history';

import { clearAll as clearEverything } from '@/lib/identity/client-store';
import { OWNER_DATA_LEGACY_PREFIX } from '@/lib/identity/owner-data-legacy';
import { historyForSend, requestRestorePrevious as restorePrevious } from '@/components/identity/method-history';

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
  assert.equal(await forgetRecipients(a, 'rev_b'), false, 'forget is refused');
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
  const names: string[] = OWNER_SEALED_SETTINGS.map((s) => s.name);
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

test('C2 an owner from before canonical ids (40 hex): the plaintext moves in, reads back after a relock, and every spelling reaches the one row', async () => {
  const a = await unlockedOwner(fpLetters().slice(0, 40));
  const spaced = a.toUpperCase().replace(/(....)/g, '$1 ').trim();
  assert.deepEqual([ownerDataOwner(a), ownerDataOwner(spaced)], [a, a]);
  plantPlaintext(a);
  await loadAll(a);
  assert.deepEqual(loadLocalMethods(a), DRAFTS);
  assert.deepEqual(legacyKeys(a).map((k) => ls().getItem(k)), [null, null, null], 'the old plain copies are gone');
  await relock();
  await loadAll(spaced);
  assert.deepEqual(loadLocalMethods(a), DRAFTS, 'and the sealed row opens again');
});

test('C3 a malformed id is no owner: it is never cleaned into somebody, nothing is read or written for it', async () => {
  const a = await unlockedOwner(fpLetters());
  plantPlaintext(a);
  for (const bad of [`0x${a}`, `${a.slice(0, 10)}z${a.slice(10)}`, `${a}!`, a.slice(0, 63), a.slice(0, 41), a.slice(0, 39), `${a}00`, `${a.slice(0, 10)}z${a.slice(10, 40)}`, `#${a.slice(0, 40)}`, '', ' ']) {
    assert.equal(ownerDataOwner(bad), '', JSON.stringify(bad));
    assert.equal(await sessionMayWriteOwner(bad), false);
    await loadOwnerRow(LOCAL_METHODS_ROW, bad);
    assert.equal(readOwnerRow(LOCAL_METHODS_ROW, bad).state, 'not-loaded');
  }
  assert.ok(legacyKeys(a).every((k) => ls().getItem(k) !== null), "the real owner's plain copies were not touched");
  assert.deepEqual((await rawSettings()).filter((r) => ownerRowKeys(a).includes(r.key)), []);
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

test('W written: true only once the sealed row holds the save; false when nothing was saved, when refused, or when the write fails; saveOwnerCard says which', async () => {
  const a = await unlockedOwner();
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), false, 'not open: false');
  await loadAll(a);
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), false, 'open, nothing saved: false (no claim)');
  saveLocalMethods(a, { signal: 'committed-sig' });
  assert.equal(await whenOwnerRowWritten(LOCAL_METHODS_ROW, a), true, 'after the commit: true');
  const row = await readOwnerDataRow(a, 'local-methods', (x) => x as { signal?: string });
  assert.equal(row.state === 'ok' ? row.value.signal : null, 'committed-sig', 'and the sealed row holds it');
  assert.equal(await saveOwnerCard(a, addOwnerMethod(readOwnerRow(OWNER_CARD_ROW, a).value, 'telegram', '@ok')), 'written', 'a card save that commits');
  assert.equal(await saveOwnerCard(a, { methods: 'not-a-list' } as never), 'not-written', 'a card the reader refuses is never accepted, and no other window is blamed');
  // another copy (another tab) changes the stored card first: this copy's whole-card replace is refused -> false
  await updateOwnerDataRow<OwnerCardBag>(a, 'owner-card', (x) => x as OwnerCardBag, () => true)((h) => ({ write: addOwnerMethod(h.state === 'ok' ? h.value : CARD, 'telegram', '@other-tab'), result: null }));
  assert.equal(await saveOwnerCard(a, addOwnerMethod(readOwnerRow(OWNER_CARD_ROW, a).value, 'telegram', '@stale')), 'changed-elsewhere', 'decided on an older card: the one case that names another window');
  // locked mid-write: the save lands nothing here, and nothing is claimed
  saveLocalMethods(a, { site: 'https://never-claimed.example' });
  const pending = whenOwnerRowWritten(LOCAL_METHODS_ROW, a);
  lockSession();
  assert.equal(await pending, false, 'a lock before the seal: false');
});

test('KEPT: a history entry counts as kept only once its sealed write committed; a refused one and a failed disk write do not', async () => {
  const a = await unlockedOwner();
  const entry = { kind: 'email' as const, value: 'kept@x.example', recipientFingerprints: ['d3'.repeat(32)] };
  assert.equal(await recordMethodRevision(a, entry), false, 'the history is not open: not kept');
  await loadAll(a);
  assert.equal(await recordMethodRevision(a, entry), true, 'committed: kept');
  const proto = IDBObjectStore.prototype;
  const realPut = proto.put;
  let tried = 0;
  proto.put = function put(): never { tried += 1; throw new DOMException('the disk is full', 'QuotaExceededError'); };
  try {
    assert.equal(await recordMethodRevision(a, { ...entry, value: 'lost@x.example' }), false, 'the disk refused it: not kept');
  } finally { proto.put = realPut; }
  assert.ok(tried > 0, 'control: the write was really tried');
  await loadAll(a); // after a failed write the row is read again from the disk
  const log = readOwnerRow(METHOD_HISTORY_ROW, a);
  assert.deepEqual(log.state === 'ok' ? log.value.map((r) => r.value) : log.state, ['kept@x.example'], 'the lost entry is not shown as if it had been kept');
  assert.equal(await recordMethodRevision(a, { ...entry, value: 'again@x.example' }), true, 'and the next one is kept again');
});

test('FORGET who I told: one write sets that revision\'s recipients to []; the change stays; no other revision changes; that peer\'s list omits it', async () => {
  const a = await unlockedOwner();
  const p1 = 'd1'.repeat(32);
  const p2 = 'd2'.repeat(32);
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  const r1 = appendMethodRevision(a, { kind: 'phone', value: '+15550123', recipientFingerprints: [p1, p2] });
  const r2 = appendMethodRevision(a, { kind: 'phone', value: '+15550124', previousValue: '+15550123', recipientFingerprints: [p1] });
  assert.ok(r1 && r2);
  assert.equal(await forgetRecipients(a, r1.id), true);
  assert.equal(await forgetRecipients(a, 'rev_not_there'), false, 'an unknown revision is refused');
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

/** Runs `run` with one hook on WebCrypto: when the first `method` call has finished, `then` runs to its end before the caller goes on. */
async function after<T>(method: 'encrypt' | 'decrypt', then: () => unknown, run: () => Promise<T>): Promise<T> {
  const subtle = globalThis.crypto.subtle;
  const real = subtle[method] as (...a: unknown[]) => Promise<unknown>;
  let fired = false;
  Object.defineProperty(subtle, method, { configurable: true, value: async (...a: unknown[]) => {
    const out = await Reflect.apply(real, subtle, a);
    if (!fired) { fired = true; await then(); }
    return out;
  } });
  try { return await run(); } finally {
    delete (subtle as unknown as Record<string, unknown>)[method];
    assert.ok(fired, `the hook on ${method} was reached`);
  }
}

test('M9b only the owner\'s own sealed key record counts: a contact row that opens under this session moves nothing', async () => {
  const a = fp();
  await initSessionKey(PASS);
  await addContact(a, { name: 'Row only', email: '', trust_level: 'known', metadata: {} } as never);
  plantPlaintext(a);
  await relock(); // the unlock's own check sees the contact row open
  await loadAll(a);
  for (const r of ROWS) assert.equal(readOwnerRow(r as never, a).state, 'unverified', r.row);
  assert.deepEqual(saveLocalMethods(a, { signal: 'row-only' }), {}, 'a save is refused');
  for (const k of ownerRowKeys(a)) assert.equal(await rawRow(k), undefined, `${k} not written`);
  for (const k of legacyKeys(a)) assert.notEqual(ls().getItem(k), null, `${k} kept`);
  // the control: the same device, once the owner's key record is there and opens
  await storeKey(a, `pk-${a}`, PASS);
  await relock();
  await loadAll(a);
  assert.equal(loadMethodHistory(a).length, 2);
  for (const k of legacyKeys(a)) assert.equal(ls().getItem(k), null, `${k} moved`);
});

const INTERRUPTIONS: Array<[string, () => unknown]> = [
  ['a lock', () => lockSession()],
  ['another unlock, another passphrase', () => initSessionKey(OTHER_PASS)],
  ['another unlock, the same passphrase', () => initSessionKey(PASS)],
];
for (const [what, interrupt] of INTERRUPTIONS) for (const at of ['decrypt', 'encrypt'] as const) {
  test(`M10 a save caught by ${what} ${at === 'decrypt' ? 'before' : 'during'} its seal does not commit: the stored row keeps every byte`, async () => {
    const a = await unlockedOwner();
    plantPlaintext(a);
    await loadAll(a);
    const before = JSON.stringify(await rawRow(`local_methods:${a}`));
    const committed = await after(at, interrupt, async () => {
      const save = saveOwnerRow(LOCAL_METHODS_ROW, a, (held) => ({ ...held, signal: 'caught' }));
      assert.ok(save.accepted);
      return save.written;
    });
    assert.equal(committed, 'not-written', 'the caller hears that it was not written, and no other window is blamed');
    assert.equal(JSON.stringify(await rawRow(`local_methods:${a}`)), before);
    await relock();
    await loadAll(a);
    assert.equal(loadLocalMethods(a).signal, DRAFTS.signal, 'the row still opens under its own passphrase, with the value it had');
  });
  test(`M10 the move caught by ${what} ${at === 'decrypt' ? 'before' : 'during'} its seal: nothing sealed under a session that ended, the plaintext kept, and the next unlock moves it`, async () => {
    const a = await unlockedOwner();
    plantPlaintext(a);
    await after(at, interrupt, () => loadOwnerRow(LOCAL_METHODS_ROW, a));
    assert.equal(await rawRow(`local_methods:${a}`), undefined, 'not written');
    assert.notEqual(ls().getItem(`svrnty.local-methods.${a}`), null, 'kept');
    await relock();
    await loadAll(a);
    assert.equal(loadLocalMethods(a).signal, DRAFTS.signal);
    assert.equal(ls().getItem(`svrnty.local-methods.${a}`), null);
  });
}

test('M11 the plaintext goes only after the sealed copy was read back: when that read fails it stays, also across a lock, and a later unlock finishes', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  const subtle = globalThis.crypto.subtle; const real = subtle.decrypt; let failed = 0;
  await after('encrypt', () => {
    Object.defineProperty(subtle, 'decrypt', { configurable: true, value: async () => { failed += 1; throw new DOMException('planted', 'OperationError'); } });
  }, () => loadOwnerRow(LOCAL_METHODS_ROW, a)).finally(() => { delete (subtle as unknown as Record<string, unknown>).decrypt; });
  assert.equal(subtle.decrypt, real); assert.ok(failed > 0, 'the read back was tried');
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, a).state, 'unreadable');
  assert.notEqual(ls().getItem(`svrnty.local-methods.${a}`), null, 'kept');
  lockSession();
  assert.notEqual(ls().getItem(`svrnty.local-methods.${a}`), null, 'a lock removes nothing that was not read back');
  await initSessionKey(PASS);
  await loadAll(a);
  assert.equal(loadLocalMethods(a).signal, DRAFTS.signal);
  assert.equal(ls().getItem(`svrnty.local-methods.${a}`), null);
});

test('M11b a move that stopped between the sealed copy and the removal: both copies exist, and the lock removes the plain one', async () => {
  const a = await unlockedOwner();
  plantPlaintext(a);
  const mem = ls(); const remove = mem.removeItem;
  mem.removeItem = () => { throw new Error('planted: storage refuses'); };
  await loadAll(a);
  mem.removeItem = remove;
  assert.equal(loadMethodHistory(a).length, 2, 'the sealed copy is held');
  for (const k of legacyKeys(a)) assert.notEqual(ls().getItem(k), null, `${k} still there`);
  lockSession();
  for (const k of legacyKeys(a)) assert.equal(ls().getItem(k), null, `${k} gone at the lock`);
  await initSessionKey(PASS);
  await loadAll(a);
  assert.equal(loadMethodHistory(a).length, 2);
});

test('M9c the owner check answers for the session it was asked in: a lock or another unlock while the key record is tried makes it a no', async () => {
  for (const [what, interrupt] of INTERRUPTIONS) {
    const a = await unlockedOwner();
    assert.equal(await sessionMayWriteOwner(a), true, 'the control');
    assert.equal(await after('decrypt', interrupt, () => sessionMayWriteOwner(a)), false, what);
  }
});

// ── A read that fails, a delete, other spellings, the disk ──────────────────────────────────────────────────────────────────────────────────────
/** Storage whose reads can be made to fail: `get` = the next n value reads throw, `walk` = key(i) throws from this index on. */
function faultyStorage(): { get: number; walk: number } {
  const fault = { get: 0, walk: Infinity };
  const m = memStorage(() => { if (fault.get > 0) { fault.get -= 1; throw new Error('planted read fault'); } });
  const key = m.key;
  m.key = (i) => { if (i >= fault.walk) throw new Error('planted walk fault'); return key(i); };
  (globalThis as unknown as { localStorage: Mem }).localStorage = m;
  return fault;
}

test('R1 a read of the old plain copy that FAILS is not an empty value: nothing is written or removed, the row says it cannot be opened, and the next unlock moves everything', async () => {
  for (const how of ['value', 'walk'] as const) {
    const a = await unlockedOwner();
    const fault = faultyStorage();
    plantPlaintext(a);
    ls().setItem(`svrnty.method-history.v1:${a.toUpperCase()}`, JSON.stringify(HISTORY('cc'.repeat(32)))); // a second spelling: a walk can fail after it found the first
    const before = ls().keys().map((k) => [k, k]);
    for (const [i, r] of ROWS.entries()) {
      if (how === 'value') fault.get = 1; else fault.walk = 1;
      await loadOwnerRow(r as never, a);
      assert.equal(readOwnerRow(r as never, a).state, 'unreadable', `${how}: ${r.row} is not shown as empty`);
      assert.equal(await rawRow(ownerRowKeys(a)[i]), undefined, `${how}: ${r.row}: nothing sealed`);
    }
    fault.get = 0; fault.walk = Infinity;
    assert.deepEqual(ls().keys().map((k) => [k, k]), before, `${how}: every plain copy is still there`);
    lockSession();
    assert.equal(ls().keys().length, before.length, `${how}: and a lock removes none of them`);
    await initSessionKey(PASS);
    await loadAll(a);
    assert.equal(loadMethodHistory(a).length, 2, `${how}: the next unlock moves the history`);
    assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a).value, CARD, `${how}: and the card`);
    assert.equal(ls().keys().length, 0, `${how}: and only now the plain copies go`);
    lockSession(); __resetOwnerDataForTests();
  }
});

test('R2 with a sealed row present, a plain copy that cannot be read costs nothing: the sealed value is used, the copy stays until it can be read', async () => {
  const a = await unlockedOwner();
  await loadAll(a);
  assert.equal(await saveOwnerCard(a, CARD), 'written');
  await relock();
  const fault = faultyStorage();
  ls().setItem(`svrnty.owner-card.${a}`, JSON.stringify({ methods: [], lenses: [] }));
  fault.get = 1;
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a), { state: 'ok', value: CARD });
  assert.equal(ls().keys().length, 1, 'not read, so not removed');
  await relock();
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.equal(ls().keys().length, 0, 'read at the next unlock, then removed');
});

test('R3 delete local copy removes the old plain copies of EVERY owner and nothing else; when one cannot be removed it says so and has deleted nothing else', async () => {
  const a = await unlockedOwner();
  const b = fp();
  plantPlaintext(a); plantPlaintext(b);
  ls().setItem('svrnty.theme', 'dark');
  const remove = ls().removeItem;
  ls().removeItem = (k) => { if (!k.includes(b)) remove(k); }; // storage that silently keeps a key
  await assert.rejects(clearEverything('I understand this deletes all keys'), /Could not delete local copy/);
  assert.equal(await sessionMayWriteOwner(a), true, 'the key record is still there');
  ls().removeItem = remove;
  await clearEverything('I understand this deletes all keys');
  assert.deepEqual(ls().keys(), ['svrnty.theme']);
  assert.equal(await sessionMayWriteOwner(a), false, 'and the database is empty');
});

test('R4 the id in an old key name is found with capitals, colons or spaces; a name with anything else in it is another name', async () => {
  for (const [what, spell] of [['colons', (o: string) => o.match(/../g)!.join(':')], ['capitals and spaces', (o: string) => o.toUpperCase().match(/.{4}/g)!.join(' ')]] as const) {
    const a = await unlockedOwner();
    for (const r of ROWS) ls().setItem(r.legacyPrefix + spell(a), JSON.stringify(r === METHOD_HISTORY_ROW ? HISTORY('cc'.repeat(32)) : r === OWNER_CARD_ROW ? CARD : DRAFTS));
    const others = [`svrnty.owner-card.${a}ab`, `svrnty.owner-card.${a}.bak`, `svrnty.owner-card.${a}:zz`, `svrnty.owner-card.${a.slice(0, 62)}`];
    for (const k of others) ls().setItem(k, JSON.stringify(CARD));
    await loadAll(a);
    assert.equal(loadMethodHistory(a).length, 2, what);
    assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a).value, CARD, what);
    assert.deepEqual(readOwnerRow(LOCAL_METHODS_ROW, a).value, DRAFTS, what);
    assert.deepEqual(ls().keys().sort(), [...others].sort(), `${what}: only the owner's own keys went`);
    ls().clear(); lockSession(); __resetOwnerDataForTests();
  }
});

test('R5 the move is reported only once it is on disk (the old copy goes right after); an ordinary save asks for nothing special', async () => {
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: IDBDatabase } }).IDBDatabase.prototype;
  const real = proto.transaction;
  const asked: Array<string | undefined> = [];
  proto.transaction = function (this: IDBDatabase, stores: string | string[], mode?: IDBTransactionMode, opts?: IDBTransactionOptions) {
    if (mode === 'readwrite') asked.push(opts?.durability);
    return real.call(this, stores, mode, opts);
  } as typeof real;
  try {
    const a = await unlockedOwner();
    plantPlaintext(a);
    asked.length = 0;
    await loadAll(a);
    assert.deepEqual(asked, ['strict', 'strict', 'strict'], 'one move per row, each on disk');
    asked.length = 0;
    assert.equal(await saveOwnerCard(a, addOwnerMethod(CARD, 'telegram', '@later')), 'written');
    assert.deepEqual(asked, [undefined], 'a save as everywhere else');
  } finally { proto.transaction = real; }
});

test('R6 one list: each row moves out of exactly the key prefix that a delete removes', () => {
  assert.deepEqual(Object.fromEntries(ROWS.map((r) => [r.row, r.legacyPrefix])), { ...OWNER_DATA_LEGACY_PREFIX });
});

test('R7 "no revisions yet" only for an open, empty history; locked and unreadable say that it is not open, and nothing is written', async () => {
  const a = await unlockedOwner();
  const ask = async (): Promise<string> => (await restorePrevious({ ownerFingerprint: a, revisionId: 'rev_b' })).message;
  await loadAll(a);
  assert.match(await ask(), /^No method revisions yet/, 'open and empty');
  lockSession();
  assert.equal(await ask(), "Not restored. Your change history isn't open right now, so nothing was changed.");
  await initSessionKey(PASS);
  await plantRow(ownerRowKeys(a)[0], { iv: 'AAAA', ciphertext: 'AAAA' });
  __resetOwnerDataForTests();
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  assert.equal(await ask(), "Not restored. Your change history can't be opened on this device right now, so nothing was changed.");
  assert.deepEqual(await rawRow(ownerRowKeys(a)[0]), { iv: 'AAAA', ciphertext: 'AAAA' });
});

test('R8 a card save ended by a lock is "not written" and blames no other window', async () => {
  const a = await unlockedOwner();
  await loadAll(a);
  const end = saveOwnerCard(a, CARD);
  lockSession();
  assert.equal(await end, 'not-written');
});

test('R9 a card save whose write fails, with no lock and no other window, is "not written" too; the card shown is the stored one again', async () => {
  const a = await unlockedOwner();
  await loadAll(a);
  assert.equal(await saveOwnerCard(a, CARD), 'written');
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: IDBDatabase } }).IDBDatabase.prototype;
  const real = proto.transaction;
  proto.transaction = function (this: IDBDatabase, stores: string | string[], mode?: IDBTransactionMode, opts?: IDBTransactionOptions) {
    if (mode === 'readwrite') throw new Error('planted write fault');
    return real.call(this, stores, mode, opts);
  } as typeof real;
  try {
    assert.equal(await saveOwnerCard(a, addOwnerMethod(CARD, 'telegram', '@lost')), 'not-written');
  } finally { proto.transaction = real; }
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a), { state: 'ok', value: CARD });
});

test('R10 the pair "not saved, your stored card was not changed" stands on: a card save that COMMITTED just before a lock is "written", and the stored row holds it', async () => {
  const a = await unlockedOwner();
  await loadAll(a);
  const proto = (globalThis as unknown as { IDBDatabase: { prototype: IDBDatabase } }).IDBDatabase.prototype;
  const real = proto.transaction;
  let locked = 0;
  proto.transaction = function (this: IDBDatabase, stores: string | string[], mode?: IDBTransactionMode, opts?: IDBTransactionOptions) {
    const tx = real.call(this, stores, mode, opts);
    if (mode === 'readwrite') tx.addEventListener('complete', () => { locked += 1; lockSession(); }); // before the store's own handler hears of it
    return tx;
  } as typeof real;
  let end: string;
  try { end = await saveOwnerCard(a, CARD); } finally { proto.transaction = real; }
  assert.equal(locked, 1, 'the lock came with the commit');
  assert.equal(end, 'written');
  await initSessionKey(PASS);
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, a), { state: 'ok', value: CARD });
});

test('R11 a send goes on without its history entry only when the history cannot be opened, and nothing is ever written over that row', async () => {
  assert.deepEqual((['ok', 'unreadable', 'unverified', 'not-loaded'] as const).map(historyForSend), ['record', 'skip', 'skip', 'wait']);
  const a = await unlockedOwner();
  plantPlaintext(a);
  await loadAll(a);
  const key = ownerRowKeys(a)[0];
  const entry = { kind: 'phone' as const, value: '+15550123', recipientFingerprints: ['dd'.repeat(32)] };
  const good = await rawRow(key);
  await relock(OTHER_PASS); // a session that does not open the owner's key record
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  assert.equal(readOwnerRow(METHOD_HISTORY_ROW, a).state, 'unverified');
  assert.equal(appendMethodRevision(a, entry), null);
  assert.deepEqual(await rawRow(key), good, 'unverified: every byte as it was');
  await relock();
  const damaged = { iv: 'AAAA', ciphertext: 'AAAA' };
  await plantRow(key, damaged);
  await loadOwnerRow(METHOD_HISTORY_ROW, a);
  assert.equal(readOwnerRow(METHOD_HISTORY_ROW, a).state, 'unreadable');
  assert.equal(appendMethodRevision(a, entry), null);
  assert.deepEqual(await rawRow(key), damaged, 'unreadable: every byte as it was');
});

test('a card that can\'t be opened is null for the screens, never the empty card with "Everyone"; a card not loaded yet, absent or open is a card', async () => {
  const a = await unlockedOwner();
  assert.equal(openOwnerCard(a, 'me@x.example')?.lenses.length, 1, 'still loading: the empty card, as before');
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'ok');
  assert.deepEqual(openOwnerCard(a, 'me@x.example'), hydrateOwnerCard(a, 'me@x.example'), 'nothing stored: the starting card');
  await relock();
  await plantRow(`owner_card:${a}`, { iv: 'AAAA', ciphertext: 'AAAA' });
  await loadOwnerRow(OWNER_CARD_ROW, a);
  assert.equal(readOwnerRow(OWNER_CARD_ROW, a).state, 'unreadable');
  assert.equal(openOwnerCard(a, 'me@x.example'), null, 'damaged');
  const stranger = fp(); // no key record: this session can't prove that the row is this owner's
  await loadOwnerRow(OWNER_CARD_ROW, stranger);
  assert.equal(readOwnerRow(OWNER_CARD_ROW, stranger).state, 'unverified');
  assert.equal(openOwnerCard(stranger, 'me@x.example'), null, 'unverified');
});

test('the card for the sheet of a new person: a lock and an unlock while it loads give "not loaded", never the empty card; the next look gives the stored one', async () => {
  const a = await unlockedOwner();
  await loadOwnerRow(OWNER_CARD_ROW, a);
  const work: OwnerCardBag = { ...CARD, lenses: [{ ...CARD.lenses[0], id: 'lens-work', name: 'Work' }], defaultLensId: 'lens-work' };
  assert.equal(await saveOwnerCard(a, work), 'written');
  await relock();
  const during = loadCardForSheet(a, 'me@x.example');
  await relock(); // the session is open again when the answer comes
  assert.equal(await during, 'not-loaded');
  const next = await loadCardForSheet(a, 'me@x.example');
  assert.ok(next && next !== 'not-loaded');
  assert.equal(next.defaultLensId, 'lens-work', 'control: without a lock it is the stored card');
  await relock();
  await plantRow(`owner_card:${a}`, { iv: 'AAAA', ciphertext: 'AAAA' });
  assert.equal(await loadCardForSheet(a, 'me@x.example'), null, 'a card that cannot be opened is null here too');
});
