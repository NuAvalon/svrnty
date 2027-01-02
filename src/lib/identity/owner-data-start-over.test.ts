// src/lib/identity/owner-data-start-over.test.ts
// S113, the way out for a record of the owner's own data that won't open: offered only for that one case, only for the rows on the short list, and in one transaction that keeps the
// old bytes and starts a new sealed record. Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/owner-data-start-over.test.ts
import 'fake-indexeddb/auto';
import { readdirSync, readFileSync } from 'node:fs';
import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { createElement } from 'react';
import { renderToString } from 'react-dom/server';
import {
  KeyEpochMoved, deleteSetAsideRow, exportAll, getSetAsideRow, initSessionKey, lockSession, OWNER_SEALED_SETTINGS, passphraseOpensEveryHeldKeyRecord, setOwnerRowAside, storeKey, updateOwnerDataRow,
  type SealedRow, type SetAsideOutcome,
} from '@/lib/identity/client-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { decryptContactRecord, encryptContactRecord } from '@/lib/identity/contact-crypto';
import { __resetOwnerDataForTests, loadOwnerRow, mayStartOver, ownerRowCannot, readOwnerRow, saveOwnerRow, startOwnerRowOver, whenOwnerRowWritten, type OwnerRowSpec } from '@/lib/identity/owner-data';
import { LOCAL_METHODS_ROW } from '@/components/identity/local-methods';
import { forgetRecipientsAndOlder, lookForOlderHistory, METHOD_HISTORY_ROW, type MethodRevision } from '@/components/identity/method-history';
import { MethodHistoryPanel } from '@/components/identity/MethodHistoryPanel';
import { FORGET_ALSO_OLDER, FORGET_NOT_FINISHED, FORGET_OLDER_KEPT, forgetAlso, OWNER_DATA_COPY, START_OVER_ALREADY, START_OVER_COPY, START_OVER_KEYS_CHANGED, START_OVER_NOTHING, START_OVER_NOT_REMOVED } from '@/components/identity/owner-data-copy';
import { emptyOwnerCard, hydrateOwnerCard, OWNER_CARD_ROW, type OwnerCardBag } from '@/components/identity/owner-card';
import { withNewLensIds } from '@/lib/identity/owner-data-rows';
import { DefaultLensChanged, lensGrantMoreRows } from '@/lib/lenses/lens-grant-rows';
import { parseLensGrantBook, setRecipientLens } from '@/lib/lenses/lens-grants';
import { planLensReassign } from '@/lib/lenses/lens-plan';
import { lensForSend, methodsForSend } from '@/lib/lenses/lens-send';
import { prepareOwedSend, readOwedUpdatesForUi } from '@/lib/sync/owed-live';

const PASS = 'owner-data-test-passphrase';
const OTHER_PASS = 'a-different-passphrase-for-this-device';
let n = 0;
const fp = (): string => `${(++n + 0x40).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
function memStorage(onGet?: (k: string) => void) {
  const map = new Map<string, string>();
  return {
    getItem: (k: string) => { onGet?.(k); return map.has(k) ? map.get(k)! : null; },
    setItem: (k: string, v: string) => { map.set(k, v); },
    removeItem: (k: string) => { map.delete(k); },
    clear: () => map.clear(),
    keys: () => [...map.keys()],
    get length() { return map.size; },
    key: (i: number) => [...map.keys()][i] ?? null,
  };
}
type Mem = ReturnType<typeof memStorage>;
const ls = (): Mem => (globalThis as unknown as { localStorage: Mem }).localStorage;
const setLs = (m: Mem): void => { (globalThis as unknown as { localStorage: Mem }).localStorage = m; };

async function openRaw(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
}
async function rawAll(): Promise<Array<{ key: string; value?: unknown }>> {
  const db = await openRaw();
  const rows = await new Promise<Array<{ key: string; value?: unknown }>>((res, rej) => { const q = db.transaction('settings').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  db.close();
  return rows;
}
const raw = async (key: string): Promise<unknown> => (await rawAll()).find((r) => r.key === key)?.value;
async function plant(key: string, value: unknown): Promise<void> {
  const db = await openRaw();
  await new Promise<void>((res, rej) => { const x = db.transaction('settings', 'readwrite'); x.objectStore('settings').put({ key, value }); x.oncomplete = () => res(); x.onerror = () => rej(x.error); });
  db.close();
}
async function unlocked(o = fp(), pass = PASS): Promise<string> {
  await initSessionKey(pass);
  await storeKey(o, `pk-${o}`, pass);
  return o;
}
beforeEach(() => { lockSession(); __resetOwnerDataForTests(); setLs(memStorage()); });

const BAD = { enc_version: 1, iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };
type Case = { spec: OwnerRowSpec<unknown>; name: 'local-methods' | 'method-history' | 'owner-card'; live: (o: string) => string; aside: (o: string) => string; id: string; empty: unknown; old: unknown; oldKey: (o: string) => string; change: (h: unknown) => unknown; read?: (v: unknown) => unknown };
const REV: MethodRevision = { id: 'rev_a', localVersion: 1, created_at: '2026-12-01T00:00:00Z', kind: 'phone', value: '+15550100', recipientFingerprints: [], status: 'local-only' };
const NEW_ID = /^lens-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
/** A card written by the way out, with its lens ids replaced by their place, so it can be compared. Each id must be a new one, and no two the same. */
function byPlace(v: unknown): unknown {
  const card = v as OwnerCardBag;
  const ids = card.lenses.map((l) => l.id);
  for (const id of ids) assert.match(id, NEW_ID);
  assert.equal(new Set(ids).size, ids.length);
  const place = (id: string | undefined): string => `place-${ids.indexOf(id ?? '')}`;
  return { ...card, lenses: card.lenses.map((l) => ({ ...l, id: place(l.id) })), defaultLensId: place(card.defaultLensId) };
}
// The old plaintext card is WIDER than one the owner may have made since: "Close" shows the phone, and it is the default.
const OLD_CARD: OwnerCardBag = {
  methods: [{ id: 'm-email', kind: 'email', value: 'old@example.com' }, { id: 'm-phone', kind: 'phone', value: '+15550100' }],
  lenses: [{ id: 'lens-everyone', name: 'Everyone', methodIds: ['m-email'] }, { id: 'lens-close', name: 'Close', methodIds: ['m-email', 'm-phone'], preferredMethodId: 'm-phone' }],
  defaultLensId: 'lens-close',
};
const CASES: Case[] = [
  { spec: LOCAL_METHODS_ROW as OwnerRowSpec<unknown>, name: 'local-methods', live: (o) => `local_methods:${o}`, aside: (o) => `set_aside:local-methods:${o}`, id: 'owner:local-methods', empty: {}, old: { signal: 'old-signal' }, oldKey: (o) => `svrnty.local-methods.${o}`, change: () => ({ signal: 'new-signal' }) },
  { spec: METHOD_HISTORY_ROW as OwnerRowSpec<unknown>, name: 'method-history', live: (o) => `method_history:${o}`, aside: (o) => `set_aside:method-history:${o}`, id: 'owner:method-history', empty: [], old: [REV], oldKey: (o) => `svrnty.method-history.v1:${o}`, change: () => [{ ...REV, id: 'rev_new' }] },
  {
    spec: OWNER_CARD_ROW as OwnerRowSpec<unknown>, name: 'owner-card', live: (o) => `owner_card:${o}`, aside: (o) => `set_aside:owner-card:${o}`, id: 'owner:owner-card',
    empty: { methods: [], lenses: [{ id: 'place-0', name: 'Everyone', methodIds: [] }], defaultLensId: 'place-0' },
    old: OLD_CARD, oldKey: (o) => `svrnty.owner-card.${o}`, change: () => ({ methods: [], lenses: [{ id: 'lens-mine', name: 'Mine', methodIds: [] }], defaultLensId: 'lens-mine' }), read: byPlace,
  },
];
/** What the row holds, with a card's new lens ids named by their place. */
function held(c: Case, o: string): { state: string; value: unknown } {
  const r = readOwnerRow(c.spec, o);
  return c.read && r.state === 'ok' ? { state: r.state, value: c.read(r.value) } : r;
}
const oldAsStart = (c: Case): unknown => (c.name === 'owner-card' ? { ...OLD_CARD, lenses: OLD_CARD.lenses.map((l, i) => ({ ...l, id: `place-${i}` })), defaultLensId: 'place-1' } : c.old);
/** A record this session's key opens, with content the row's own reader refuses: sealed by the store itself, through a reader that accepts anything. */
async function sealedByTheStore(c: Case, o: string, value: unknown): Promise<unknown> {
  await dropRow(c.live(o));
  await updateOwnerDataRow<unknown>(o, c.name, (x) => x, () => true)(() => ({ write: value, result: value }));
  return raw(c.live(o));
}
async function dropRow(key: string): Promise<void> {
  const db = await openRaw();
  await new Promise<void>((res, rej) => { const x = db.transaction('settings', 'readwrite'); x.objectStore('settings').delete(key); x.oncomplete = () => res(); x.onerror = () => rej(x.error); });
  db.close();
}
const judged = (key: string, value: unknown): SealedRow => ({ key, value }) as SealedRow;

/** The delete as the screen does it: the record that was looked at goes in. */
async function dropAside(c: Pick<Case, 'name'>, o: string): Promise<boolean> {
  const kept = await getSetAsideRow(o, c.name);
  assert.ok(kept);
  return deleteSetAsideRow(o, c.name, kept);
}

for (const c of CASES) {
  test(`T1 ${c.name}: a record that won't open gets the way out; the old bytes are kept, a save works, also after a lock and unlock`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    await loadOwnerRow(c.spec, o);
    assert.equal(readOwnerRow(c.spec, o).state, 'unreadable');
    assert.equal(ownerRowCannot(c.spec, o), 'wont-open');
    assert.equal(mayStartOver(c.spec, o), true);
    assert.equal(saveOwnerRow(c.spec, o, c.change).accepted, false, 'control: before the tap every save is refused');
    assert.equal(await startOwnerRowOver(c.spec, o), 'done');
    assert.deepEqual(await raw(c.aside(o)), BAD, 'the old bytes, unchanged, under their own name');
    assert.deepEqual(held(c, o), { state: 'ok', value: c.empty });
    assert.equal(mayStartOver(c.spec, o), false);
    assert.equal(saveOwnerRow(c.spec, o, c.change).accepted, true);
    assert.equal(await whenOwnerRowWritten(c.spec, o), true);
    lockSession(); __resetOwnerDataForTests(); await initSessionKey(PASS);
    await loadOwnerRow(c.spec, o);
    assert.deepEqual(readOwnerRow(c.spec, o), { state: 'ok', value: c.change(null) });
    assert.deepEqual(await raw(c.aside(o)), BAD);
    assert.equal(await dropAside(c, o), true);
    assert.equal(await raw(c.aside(o)), undefined);
    assert.equal(await getSetAsideRow(o, c.name), null);
    assert.deepEqual(await raw(c.live(o)) !== undefined, true, 'the live record stays');
  });

  test(`T2 ${c.name}: no way out for a record from another format, one with other content, an unusable old copy, a failed read, or while locked; the function refuses each by itself`, async () => {
    const o = await unlocked();
    const other = { a: 'string where a record belongs' };
    const wrongShape = c.name === 'local-methods' ? ['not', 'an', 'object'] : other;
    const states: Array<[string, unknown, string]> = [
      ['a version we do not know', { ...BAD, enc_version: 99 }, 'not-understood'],
      ['a version we do not know, without an iv', { enc_version: 99, body: 'x' }, 'not-understood'],
      ['it opens, and the strict reader refuses it', await sealedByTheStore(c, o, wrongShape), 'not-understood'],
    ];
    for (const [what, value, why] of states) {
      await plant(c.live(o), value);
      __resetOwnerDataForTests(); await loadOwnerRow(c.spec, o);
      assert.equal(ownerRowCannot(c.spec, o), why, what);
      assert.equal(mayStartOver(c.spec, o), false, what);
      assert.equal(await startOwnerRowOver(c.spec, o), 'refused', what);
      assert.equal(await setOwnerRowAside(o, c.name, judged(c.live(o), value)), 'refused', what);
      assert.deepEqual(await raw(c.live(o)), value, what);
      assert.equal(await raw(c.aside(o)), undefined, what);
    }
    // an old plaintext copy its own reader refuses: it may be the only one left
    await plant(c.live(o), BAD);
    ls().setItem(c.oldKey(o), '{"cut off');
    __resetOwnerDataForTests(); await loadOwnerRow(c.spec, o);
    assert.equal(ownerRowCannot(c.spec, o), 'old-copy');
    assert.equal(mayStartOver(c.spec, o), false);
    assert.equal(await setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), 'old-copy');
    // an old plaintext copy that can't be read at all
    const failing = memStorage((k) => { if (k === c.oldKey(o)) throw new Error('storage error'); });
    failing.setItem(c.oldKey(o), JSON.stringify(c.old)); setLs(failing);
    __resetOwnerDataForTests(); await loadOwnerRow(c.spec, o);
    assert.equal(ownerRowCannot(c.spec, o), 'old-copy');
    assert.equal(await setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), 'old-copy');
    assert.equal(ls().keys().length, 1, 'the copy is still there');
    // locked
    setLs(memStorage());
    lockSession();
    assert.equal(mayStartOver(c.spec, o), false);
    assert.equal(await startOwnerRowOver(c.spec, o), 'refused');
    await assert.rejects(setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), /locked/i);
    assert.deepEqual(await raw(c.live(o)), BAD);
    assert.equal(await raw(c.aside(o)), undefined);
  });

  test(`T3 ${c.name}: the record changed between the look and the tap: refused, nothing written, and the new record is shown`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    await loadOwnerRow(c.spec, o);
    const later = { ...BAD, iv: 'BBBBBBBBBBBBBBBB' };
    await plant(c.live(o), later);
    assert.equal(await startOwnerRowOver(c.spec, o), 'changed');
    assert.deepEqual(await raw(c.live(o)), later);
    assert.equal(await raw(c.aside(o)), undefined);
    assert.equal(await startOwnerRowOver(c.spec, o), 'done', 'the next tap judges the record that is there now');
    assert.deepEqual(await raw(c.aside(o)), later);
  });

  test(`T4 ${c.name}: one is set aside already: it is never overwritten; of two taps at once exactly one writes`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    await plant(c.aside(o), { kept: 'from before' });
    await loadOwnerRow(c.spec, o);
    assert.equal(await startOwnerRowOver(c.spec, o), 'already');
    assert.deepEqual(await raw(c.aside(o)), { kept: 'from before' });
    assert.deepEqual(await raw(c.live(o)), BAD);
    assert.equal(await dropAside(c, o), true);
    const two = await Promise.all([setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), setOwnerRowAside(o, c.name, judged(c.live(o), BAD))]);
    assert.deepEqual(two.filter((x: SetAsideOutcome) => x === 'done').length, 1, two.join());
    assert.deepEqual(await raw(c.aside(o)), BAD);
  });

  test(`T3+ ${c.name}: another write lands in the last instant before the commit: the transaction itself refuses, for the record and for the set-aside name`, async () => {
    for (const [key, value] of [[c.live, { ...BAD, iv: 'BBBBBBBBBBBBBBBB' }], [c.aside, { kept: 'by another tab' }]] as const) {
      const o = await unlocked();
      await plant(c.live(o), BAD);
      const db = await openRaw();
      let walks = 0;
      const calm = memStorage();
      // the function looks at the old copies twice; the second walk is the last thing before its commit, so this write is queued right in front of it
      const racing = Object.defineProperty({ ...calm }, 'length', { get: () => { if (++walks === 2) db.transaction('settings', 'readwrite').objectStore('settings').put({ key: key(o), value }); return 0; } }) as unknown as Mem;
      setLs(racing);
      assert.equal(await setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), 'changed');
      assert.ok(walks >= 2, 'control: the write was made');
      db.close();
      assert.deepEqual(await raw(key(o)), value, 'the other write stands');
      assert.deepEqual(await raw(key === c.live ? c.aside(o) : c.live(o)), key === c.live ? undefined : BAD);
      setLs(memStorage());
    }
  });

  test(`T5 ${c.name}: a readable old plaintext copy is what the new record starts with; it goes only after the new record was read back; changed meanwhile = refused`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    ls().setItem(c.oldKey(o), JSON.stringify(c.old));
    await loadOwnerRow(c.spec, o);
    assert.equal(mayStartOver(c.spec, o), true);
    // changed between the first look inside the function and the commit
    let reads = 0;
    const moving = memStorage((k) => { if (k === c.oldKey(o) && ++reads === 2) moving.setItem(k, JSON.stringify(c.change(null))); });
    moving.setItem(c.oldKey(o), JSON.stringify(c.old)); setLs(moving);
    assert.equal(await setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), 'changed');
    assert.deepEqual(await raw(c.live(o)), BAD);
    assert.equal(await raw(c.aside(o)), undefined);
    const calm = memStorage(); calm.setItem(c.oldKey(o), JSON.stringify(c.old)); setLs(calm);
    assert.equal(await setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), 'done');
    assert.deepEqual(calm.keys(), [c.oldKey(o)], 'the store function leaves the copy alone');
    __resetOwnerDataForTests(); await loadOwnerRow(c.spec, o);
    assert.deepEqual(held(c, o), { state: 'ok', value: oldAsStart(c) });
    assert.deepEqual(calm.keys(), []);
  });

  test(`T6 ${c.name}: before the tap the right passphrase can't pass the restore's check, after it it can; a wrong one never does`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    assert.equal(await passphraseOpensEveryHeldKeyRecord(o, PASS), false);
    await loadOwnerRow(c.spec, o);
    assert.equal(await startOwnerRowOver(c.spec, o), 'done');
    assert.equal(await passphraseOpensEveryHeldKeyRecord(o, PASS), true);
    assert.equal(await passphraseOpensEveryHeldKeyRecord(o, OTHER_PASS), false);
  });

  test(`T9 ${c.name}: a lock at any moment while it runs: either nothing is written or all of it, never one half`, async () => {
    const seen = new Set<string>();
    for (let wait = 0; wait < 24; wait += 1) {
      __resetOwnerDataForTests();
      const o = await unlocked();
      await plant(c.live(o), BAD);
      await loadOwnerRow(c.spec, o);
      const going = startOwnerRowOver(c.spec, o);
      for (let i = 0; i < wait; i += 1) await new Promise((r) => setImmediate(r));
      lockSession();
      const outcome = await going;
      seen.add(outcome);
      if (outcome === 'done') {
        assert.deepEqual(await raw(c.aside(o)), BAD, `lock after ${wait}`);
        assert.notDeepEqual(await raw(c.live(o)), BAD, `lock after ${wait}`);
      } else {
        assert.equal(outcome, 'not-written', `lock after ${wait}`);
        assert.deepEqual(await raw(c.live(o)), BAD, `lock after ${wait}`);
        assert.equal(await raw(c.aside(o)), undefined, `lock after ${wait}`);
      }
    }
    assert.deepEqual([...seen].sort(), ['done', 'not-written'], 'control: the locks fell on both sides of the commit');
  });

  test(`T12 ${c.name}: a record sealed under an earlier passphrase looks the same as a damaged one; set aside, it still opens under that passphrase`, async () => {
    const o = await unlocked();
    const earlier = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await plant(c.live(o), await encryptContactRecord(earlier, c.id, o, c.old));
    await loadOwnerRow(c.spec, o);
    assert.equal(ownerRowCannot(c.spec, o), 'wont-open');
    assert.equal(await startOwnerRowOver(c.spec, o), 'done');
    assert.deepEqual(await decryptContactRecord(earlier, c.id, o, (await raw(c.aside(o))) as SealedRow['value']), c.old);
  });

  test(`T17 ${c.name}: what the two refusals tell the owner to do works: a reload after the keys changed, and deleting the older one first`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    await loadOwnerRow(c.spec, o);
    await plant('key_epoch', 1);
    try {
      assert.equal(await startOwnerRowOver(c.spec, o), 'keys-changed');
      assert.equal(await startOwnerRowOver(c.spec, o), 'keys-changed', 'a second tap without a reload never helps');
      lockSession();
      __resetOwnerDataForTests(); // the reload: nothing held, then the unlock
      await initSessionKey(PASS);
      await loadOwnerRow(c.spec, o);
      assert.equal(mayStartOver(c.spec, o), true, 'offered again after the reload');
      await plant(c.aside(o), { kept: 'from before' });
      assert.equal(await startOwnerRowOver(c.spec, o), 'already');
      assert.equal(await dropAside(c, o), true);
      assert.equal(mayStartOver(c.spec, o), true, 'still offered after deleting the older one');
      assert.equal(await startOwnerRowOver(c.spec, o), 'done');
      assert.deepEqual(await raw(c.aside(o)), BAD);
      assert.equal(readOwnerRow(c.spec, o).state, 'ok');
    } finally {
      await dropRow('key_epoch');
    }
  });

  test(`T13 ${c.name}: another tab changed this device's keys: the tap writes nothing and says that only a reload helps`, async () => {
    const o = await unlocked();
    await plant(c.live(o), BAD);
    await loadOwnerRow(c.spec, o);
    await plant('key_epoch', 1);
    try {
      await assert.rejects(setOwnerRowAside(o, c.name, judged(c.live(o), BAD)), KeyEpochMoved);
      assert.equal(await startOwnerRowOver(c.spec, o), 'keys-changed');
      assert.deepEqual(await raw(c.live(o)), BAD);
      assert.equal(await raw(c.aside(o)), undefined);
    } finally {
      await dropRow('key_epoch');
    }
  });
}

for (const c of CASES) {
  test(`T18 ${c.name}: the delete takes only the record the question was about: replaced or gone meanwhile, or keys changed in another window = nothing is deleted`, async () => {
    const o = await unlocked();
    await plant(c.aside(o), BAD);
    const asked = await getSetAsideRow(o, c.name);
    assert.ok(asked);
    const another = { ...BAD, iv: 'BBBBBBBBBBBBBBBB' };
    await plant(c.aside(o), another); // another window, between the question and the tap
    assert.equal(await deleteSetAsideRow(o, c.name, asked), false);
    assert.deepEqual(await raw(c.aside(o)), another, 'the one nobody was asked about stands');
    await dropRow(c.aside(o));
    assert.equal(await deleteSetAsideRow(o, c.name, asked), false, 'gone already');
    await assert.rejects(deleteSetAsideRow(o, c.name, null as unknown as SealedRow), /no such/, 'without a record nothing can be asked for');
    await plant(c.aside(o), BAD);
    await plant('key_epoch', 1);
    try {
      await assert.rejects(deleteSetAsideRow(o, c.name, asked), KeyEpochMoved);
      assert.deepEqual(await raw(c.aside(o)), BAD);
    } finally {
      await dropRow('key_epoch');
    }
    lockSession();
    await assert.rejects(deleteSetAsideRow(o, c.name, asked));
    assert.deepEqual(await raw(c.aside(o)), BAD, 'locked: nothing is deleted');
  });
}

test('T2+ an owner whose keys this session cannot prove: no way out, and the function refuses', async () => {
  await initSessionKey(PASS);
  const o = fp(); // no key record
  await plant(`local_methods:${o}`, BAD);
  await loadOwnerRow(LOCAL_METHODS_ROW, o);
  assert.equal(readOwnerRow(LOCAL_METHODS_ROW, o).state, 'unverified');
  assert.equal(mayStartOver(LOCAL_METHODS_ROW, o), false);
  assert.equal(await setOwnerRowAside(o, 'local-methods', judged(`local_methods:${o}`, BAD)), 'refused');
  assert.deepEqual(await raw(`local_methods:${o}`), BAD);
});

test('T7 exportAll carries neither the set-aside bytes nor their name; the list a restore walks does not name them', async () => {
  const o = (await new BrowserIdentity().generateIdentity({ name: 'Owner', email: 'owner@example.com' } as never, { unlockPassphrase: PASS })).fingerprint;
  await plant(`local_methods:${o}`, BAD);
  await loadOwnerRow(LOCAL_METHODS_ROW, o);
  assert.equal(await startOwnerRowOver(LOCAL_METHODS_ROW, o), 'done');
  assert.deepEqual(await raw(`set_aside:local-methods:${o}`), BAD, 'control: it is stored (the search below is not over nothing)');
  for (const withKeys of [false, true]) {
    const out = JSON.stringify(await exportAll(o, withKeys));
    assert.ok(out.includes('owner@example.com'), 'control: a real export');
    assert.equal(out.includes(BAD.ciphertext), false);
    assert.equal(/set.aside/i.test(out), false);
  }
  assert.deepEqual(OWNER_SEALED_SETTINGS.filter((s) => /set.aside/i.test(s.name + s.settingKey(o))), []);
});

test('T11 any name that is not on the list is refused: a row joins only by its own review', async () => {
  const o = await unlocked();
  await plant(`owner_card:${o}`, BAD);
  for (const name of ['suppression', 'toString', '__proto__', '']) assert.equal(await setOwnerRowAside(o, name as never, judged(`owner_card:${o}`, BAD)), 'refused', name);
  assert.deepEqual(await raw(`owner_card:${o}`), BAD);
});

test('T23 a new card: every lens has an id nobody holds, the default follows, there is always a lens, and the methods keep their ids', () => {
  const twice = [withNewLensIds(OLD_CARD), withNewLensIds(OLD_CARD)];
  assert.notDeepEqual(twice[0].lenses.map((l) => l.id), twice[1].lenses.map((l) => l.id));
  for (const card of twice) {
    byPlace(card);
    assert.equal(card.defaultLensId, card.lenses[1].id, 'the default is still "Close"');
    assert.deepEqual(card.methods, OLD_CARD.methods);
    assert.deepEqual(card.lenses.map((l) => l.methodIds), OLD_CARD.lenses.map((l) => l.methodIds));
  }
  assert.equal(OLD_CARD.lenses[0].id, 'lens-everyone', 'the card handed in is not changed');
  const two = withNewLensIds({ ...OLD_CARD, lenses: [OLD_CARD.lenses[0], OLD_CARD.lenses[0]], defaultLensId: 'lens-everyone' });
  byPlace(two); // the same id twice in an old copy: two new ones
  for (const lenses of [[], OLD_CARD.lenses]) {
    const card = withNewLensIds({ methods: OLD_CARD.methods, lenses, defaultLensId: 'lens-gone' });
    byPlace(card);
    assert.equal(card.lenses.length, Math.max(lenses.length, 1));
    assert.equal(card.defaultLensId, card.lenses[0].id, 'a default that names no lens becomes the first');
  }
});

const PERSON = 'ab'.repeat(32);
const NO_GRANTS = parseLensGrantBook(null);
/** What a person holding this lens would be sent from the card as the app opens it (email and drafts put in, as every screen does). */
const sentBy = (o: string, lensId: string): string[] => {
  const card = hydrateOwnerCard(o, 'me@example.com');
  return methodsForSend(card, lensForSend(card, setRecipientLens(NO_GRANTS, PERSON, lensId), PERSON)).map((m) => m.value);
};

test('T24 whoever was given a lens before gets nothing from the new card: from an empty start, from a wider old copy, and after a reload', async () => {
  for (const old of [null, OLD_CARD]) {
    const o = await unlocked();
    // CONTROL: the same card moved in the ordinary way keeps its ids, and the person is sent what the lens shows.
    if (old) {
      ls().setItem(`svrnty.owner-card.${o}`, JSON.stringify(old));
      await loadOwnerRow(OWNER_CARD_ROW, o);
      assert.deepEqual(readOwnerRow(OWNER_CARD_ROW, o), { state: 'ok', value: old });
      assert.ok(sentBy(o, 'lens-close').includes('+15550100'));
    } else {
      await loadOwnerRow(OWNER_CARD_ROW, o);
      assert.deepEqual(sentBy(o, 'lens-everyone'), ['me@example.com'], 'a card nobody stored has the fixed first lens');
    }
    await plant(`owner_card:${o}`, BAD);
    if (old) ls().setItem(`svrnty.owner-card.${o}`, JSON.stringify(old));
    __resetOwnerDataForTests(); await loadOwnerRow(OWNER_CARD_ROW, o);
    assert.equal(await startOwnerRowOver(OWNER_CARD_ROW, o), 'done');
    for (const when of ['at once', 'after a reload']) {
      const card = readOwnerRow(OWNER_CARD_ROW, o).value;
      assert.equal(card.methods.some((m) => m.value === '+15550100'), old !== null, 'the old copy is what it started from');
      for (const id of ['lens-everyone', 'lens-close']) assert.deepEqual(sentBy(o, id), [], `${id}, ${when}`);
      assert.ok(sentBy(o, card.defaultLensId ?? '').includes('me@example.com'), 'control: given again, the new lens works');
      lockSession(); __resetOwnerDataForTests(); await initSessionKey(PASS); await loadOwnerRow(OWNER_CARD_ROW, o);
    }
  }
});

test('T25 a sheet that was drawn from the old card can give no lens once the new card is there', async () => {
  const o = await unlocked();
  const drawn = emptyOwnerCard();
  await plant(`owner_card:${o}`, BAD);
  await loadOwnerRow(OWNER_CARD_ROW, o);
  assert.equal(await startOwnerRowOver(OWNER_CARD_ROW, o), 'done');
  const plan = planLensReassign(drawn, NO_GRANTS, PERSON, 'lens-everyone');
  for (const shown of [undefined, 'lens-everyone']) await assert.rejects(lensGrantMoreRows(o, drawn, plan, shown)(), (e: unknown) => e instanceof DefaultLensChanged);
  const now = readOwnerRow(OWNER_CARD_ROW, o).value;
  const id = now.defaultLensId ?? '';
  assert.ok((await lensGrantMoreRows(o, now, planLensReassign(now, NO_GRANTS, PERSON, id), id)()).ops.length > 0, 'control: the new default can be given');
});

test('T26 the card editor shows the way out in both of its answers, at the same place, and never two lines for one card that will not open (source)', () => {
  const src = readFileSync('src/components/identity/OwnerCardStudio.tsx', 'utf8');
  assert.equal(src.split('<StartOverNotice row="owner-card" ownerFingerprint={fingerprint} />').length - 1, 1);
  assert.equal((src.match(/return \(\s*<div style=\{column\}>\s*\{startOver\}/g) ?? []).length, 2);
  assert.match(src, /\{cannot === 'wont-open' \|\| cannot === 'not-understood' \? null : <div/);
});

test('T15 nobody can hand the new record its content: the function takes the owner, the row and the judged record, and no more', () => {
  assert.equal(setOwnerRowAside.length, 3);
  const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
  assert.match(src, /export async function setOwnerRowAside\(ownerFingerprint: string, row: SetAsideRow, judgedRow: SealedRow\): Promise<SetAsideOutcome> \{/);
  // @ts-expect-error a fourth argument is a type error
  const call = (): unknown => setOwnerRowAside('', 'local-methods', judged('', BAD), { signal: 'mine' });
  assert.equal(typeof call, 'function');
});

test('T7+ the set-aside name is written in one place of the app, so no backup, export or restore can pick the record up by name', () => {
  const files = (readdirSync('src', { recursive: true }) as string[]).filter((f) => /\.(ts|tsx)$/.test(f) && !/\.test\./.test(f));
  assert.ok(files.length > 200, 'control: the whole app was walked');
  const named = files.filter((f) => /set_aside/.test(readFileSync(`src/${f}`, 'utf8')));
  assert.deepEqual(named.sort(), ['lib/identity/client-store.ts', 'lib/identity/sealed-stores.ts'], 'the second only says what is stored: its test T7');
  assert.equal(readFileSync('src/lib/identity/client-store.ts', 'utf8').split('set_aside:').length - 1, 1);
});

const TOLD: MethodRevision = { ...REV, id: 'rev_told', recipientFingerprints: ['ab'.repeat(32)] };
async function historyWithOlder(): Promise<string> {
  const o = await unlocked();
  await plant(`method_history:${o}`, BAD);
  await loadOwnerRow(METHOD_HISTORY_ROW, o);
  assert.equal(await startOwnerRowOver(METHOD_HISTORY_ROW, o), 'done');
  assert.equal(saveOwnerRow(METHOD_HISTORY_ROW, o, () => [TOLD]).accepted, true);
  assert.equal(await whenOwnerRowWritten(METHOD_HISTORY_ROW, o), true);
  await prepareOwedSend(o, { method: TOLD.kind, value: TOLD.value, people: TOLD.recipientFingerprints });
  return o;
}

test('T8 "Forget who I told" empties the list and deletes the older history that may hold the same names', async () => {
  const o = await historyWithOlder();
  const older = await getSetAsideRow(o, 'method-history');
  assert.ok(older, 'control: an older one is kept');
  assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', older), 'forgotten');
  assert.equal(await whenOwnerRowWritten(METHOD_HISTORY_ROW, o), true);
  assert.deepEqual(readOwnerRow(METHOD_HISTORY_ROW, o).value.map((r) => [r.id, r.recipientFingerprints, r.recipientsForgotten]), [['rev_told', [], true]]);
  assert.equal(await raw(`set_aside:method-history:${o}`), undefined);
});

test('T8 a refused "Forget" deletes nothing', async () => {
  const o = await historyWithOlder();
  const older = await getSetAsideRow(o, 'method-history');
  assert.ok(older);
  __resetOwnerDataForTests(); // the history isn't loaded: the first half is refused
  assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', older), 'refused');
  assert.deepEqual(await raw(`set_aside:method-history:${o}`), BAD);
});

test('T19 "Forget who I told": another window replaced the older history after the question, or we could not look: the list goes, the unseen record stays and it is said', async () => {
  for (const looked of [true, false]) {
    const o = await historyWithOlder();
    const older = (await getSetAsideRow(o, 'method-history')) ?? undefined;
    const another = { ...BAD, iv: 'CCCCCCCCCCCCCCCC' };
    await plant(`set_aside:method-history:${o}`, another);
    assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', looked ? older : undefined), 'older-kept');
    assert.deepEqual(await raw(`set_aside:method-history:${o}`), another);
    assert.deepEqual(readOwnerRow(METHOD_HISTORY_ROW, o).value.map((r) => r.recipientFingerprints), [[]]);
  }
  const o = await historyWithOlder();
  await dropRow(`set_aside:method-history:${o}`);
  assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', undefined), 'forgotten', "couldn't look before, and there is none");
});

test('T21 "Forget who I told": the write fails (disk full): nothing older is deleted, the names are still there, and it is never called forgotten; with an older history and without one', async () => {
  for (const withOlder of [true, false]) for (const full of [true, false]) {
    const o = await historyWithOlder();
    const older = await getSetAsideRow(o, 'method-history');
    assert.ok(older);
    if (!withOlder) await dropRow(`set_aside:method-history:${o}`);
    const proto = IDBObjectStore.prototype, put = proto.put;
    let failed = 0;
    if (full) proto.put = function (this: IDBObjectStore, v: { key?: string }, ...rest: []) {
      if (v?.key === `method_history:${o}`) { failed += 1; throw new DOMException('full', 'QuotaExceededError'); }
      return put.call(this, v, ...rest);
    } as never;
    let said: string;
    try { said = await forgetRecipientsAndOlder(o, 'rev_told', withOlder ? older : null); } finally { proto.put = put; }
    assert.equal(failed > 0, full, 'the write was really tried and failed');
    __resetOwnerDataForTests();
    await loadOwnerRow(METHOD_HISTORY_ROW, o); // what a reload shows
    assert.equal(said, full ? 'not-written' : 'forgotten');
    assert.deepEqual(readOwnerRow(METHOD_HISTORY_ROW, o).value.map((r) => r.recipientFingerprints), full ? [TOLD.recipientFingerprints] : [[]]);
    const owed = await readOwedUpdatesForUi(o);
    const owedLeft = owed.state === 'ok' ? owed.value.people.flatMap((p) => Object.values(p.methods).map((m) => m.value)) : [];
    assert.deepEqual(owedLeft, full ? [TOLD.value] : [], 'a failed history write drops no owed entry');
    assert.deepEqual(await raw(`set_aside:method-history:${o}`), withOlder && full ? BAD : undefined);
  }
});

test('T21b a failed owed write leaves the panel retryable, and the second Forget through that action finishes with nobody owed', async () => {
  const o = await historyWithOlder();
  const proto = IDBObjectStore.prototype, put = proto.put;
  let failed = 0;
  proto.put = function (this: IDBObjectStore, v: { key?: string }, ...rest: []) {
    if (v?.key === `owed_updates:${o}`) { failed += 1; throw new DOMException('full', 'QuotaExceededError'); }
    return put.call(this, v, ...rest);
  } as never;
  let first: string;
  try { first = await forgetRecipientsAndOlder(o, 'rev_told', null); } finally { proto.put = put; }
  assert.equal(first, 'not-finished', 'the names are gone, so it may not say that nothing was changed');
  assert.ok(failed > 0, 'control: the owed write was really tried and failed');
  const unresolved = readOwnerRow(METHOD_HISTORY_ROW, o).value.find((r) => r.id === 'rev_told');
  assert.deepEqual(unresolved?.recipientFingerprints, [], 'the first history write emptied the names');
  assert.equal(unresolved?.recipientsForgetPending, true, 'the unfinished Forget is marked pending');
  assert.equal(unresolved?.recipientsForgotten, undefined, 'planted fault: the forgotten mark is written before the owed row is clear');
  const still = await readOwedUpdatesForUi(o);
  assert.equal(still.state, 'ok');
  if (still.state === 'ok') assert.deepEqual(still.value.people.flatMap((p) => Object.values(p.methods).map((m) => m.value)), [TOLD.value], 'the owed write did not land');

  __resetOwnerDataForTests();
  await loadOwnerRow(METHOD_HISTORY_ROW, o);
  const storedUnresolved = readOwnerRow(METHOD_HISTORY_ROW, o).value.find((r) => r.id === 'rev_told');
  assert.equal(storedUnresolved?.recipientsForgetPending, true, 'the pending mark is read back from the sealed row');
  assert.equal(storedUnresolved?.recipientsForgotten, undefined, 'the sealed row still does not call it forgotten');
  const drawn = renderToString(createElement(MethodHistoryPanel, { ownerFingerprint: o, revisions: readOwnerRow(METHOD_HISTORY_ROW, o).value }));
  assert.match(drawn, /data-testid="forget-who-i-told"/, 'the panel still offers the action while anybody is owed');
  assert.equal(drawn.includes(OWNER_DATA_COPY.forgotten), false, 'the panel does not claim forgotten while anybody is owed');

  const panelSource = readFileSync('src/components/identity/MethodHistoryPanel.tsx', 'utf8');
  assert.match(panelSource, /onClick=\{\(\) => forget\(r\.id\)\}/, 'the drawn button confirms this revision');
  assert.match(panelSource, /const ended = await forgetRecipientsAndOlder\(ownerFingerprint, revisionId, older\);[\s\S]*?void forgetAndSay\(revisionId, older\);/, 'that button action is the forget run below');
  assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', null), 'forgotten');
  const after = await readOwedUpdatesForUi(o);
  assert.equal(after.state, 'ok');
  if (after.state === 'ok') assert.deepEqual(after.value.people, [], 'the second Forget finishes the job');
  const finished = readOwnerRow(METHOD_HISTORY_ROW, o).value.find((r) => r.id === 'rev_told');
  assert.deepEqual(finished?.recipientFingerprints, []);
  assert.equal(finished?.recipientsForgetPending, undefined);
  assert.equal(finished?.recipientsForgotten, true);
});

async function lookAtForget(o: string) {
  const html = renderToString(createElement(MethodHistoryPanel, { ownerFingerprint: o, revisions: readOwnerRow(METHOD_HISTORY_ROW, o).value }));
  const owed = await readOwedUpdatesForUi(o);
  return { owed: owed.state === 'ok' ? owed.value.people.length : owed.state, button: html.includes('data-testid="forget-who-i-told"'), saysForgotten: html.includes(OWNER_DATA_COPY.forgotten) };
}
/** Fails every put of `key` from the nth on, while fn runs. */
async function failPut<T>(key: string, from: number, fn: () => Promise<T>): Promise<{ out: T; failed: number }> {
  const proto = IDBObjectStore.prototype, put = proto.put;
  let seen = 0, failed = 0;
  proto.put = function (this: IDBObjectStore, v: { key?: string }, ...rest: []) {
    if (v?.key === key) { seen += 1; if (seen >= from) { failed += 1; throw new DOMException('full', 'QuotaExceededError'); } }
    return put.call(this, v, ...rest);
  } as never;
  try { return { out: await fn(), failed }; } finally { proto.put = put; }
}

test('T21c only the last write fails (the forgotten mark): it says not finished, nobody is owed, "forgotten" is not said after a reload either, and a second Forget ends it', async () => {
  const o = await historyWithOlder();
  await dropRow(`set_aside:method-history:${o}`);
  const { out, failed } = await failPut(`method_history:${o}`, 2, () => forgetRecipientsAndOlder(o, 'rev_told', null));
  assert.ok(failed > 0, 'control: the last write was really tried and failed');
  assert.equal(out, 'not-finished', 'the names are gone, so it may not say that nothing was changed');
  __resetOwnerDataForTests();
  await loadOwnerRow(METHOD_HISTORY_ROW, o);
  assert.deepEqual(readOwnerRow(METHOD_HISTORY_ROW, o).value.map((r) => r.recipientFingerprints), [[]]);
  assert.deepEqual(await lookAtForget(o), { owed: 0, button: true, saysForgotten: false });
  assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', null), 'forgotten');
  assert.deepEqual(await lookAtForget(o), { owed: 0, button: false, saysForgotten: true });
});

for (const tap of ['rev_told', 'rev_again'] as const)
  test(`T21d the same value sent again, to one more person, while a Forget is unfinished; then Forget from the line ${tap}: everybody goes, on every line`, async () => {
    const o = await historyWithOlder();
    await dropRow(`set_aside:method-history:${o}`);
    const { failed } = await failPut(`owed_updates:${o}`, 1, () => forgetRecipientsAndOlder(o, 'rev_told', null));
    assert.ok(failed > 0, 'control: the owed write was really tried and failed');
    const again = [...TOLD.recipientFingerprints, 'cd'.repeat(32)];
    saveOwnerRow(METHOD_HISTORY_ROW, o, (h) => [...h, { ...TOLD, id: 'rev_again', localVersion: 2, recipientFingerprints: again }]);
    assert.equal(await whenOwnerRowWritten(METHOD_HISTORY_ROW, o), true);
    await prepareOwedSend(o, { method: TOLD.kind, value: TOLD.value, people: again });
    assert.deepEqual(await lookAtForget(o), { owed: 2, button: true, saysForgotten: false }, 'control: two people are owed and one line is unfinished');
    assert.equal(await forgetRecipientsAndOlder(o, tap, null), 'forgotten');
    __resetOwnerDataForTests();
    await loadOwnerRow(METHOD_HISTORY_ROW, o);
    assert.deepEqual(readOwnerRow(METHOD_HISTORY_ROW, o).value.map((r) => [r.id, r.recipientFingerprints.length, r.recipientsForgotten, r.recipientsForgetPending]), [['rev_told', 0, true, undefined], ['rev_again', 0, true, undefined]]);
    assert.deepEqual(await lookAtForget(o), { owed: 0, button: false, saysForgotten: true });
  });

test('T22 the "Forget who I told" question promises to delete an older history only when one was seen; a look that fails promises nothing and deletes nothing older', async () => {
  const o = await historyWithOlder();
  const seen = await lookForOlderHistory(o);
  assert.ok(seen);
  assert.equal(forgetAlso(seen), ` ${FORGET_ALSO_OLDER}`);
  const proto = IDBObjectStore.prototype, get = proto.get;
  proto.get = function () { throw new DOMException('no', 'UnknownError'); } as never;
  let older: SealedRow | null | undefined;
  try { older = await lookForOlderHistory(o); } finally { proto.get = get; }
  assert.equal(older, undefined, 'the look failed');
  assert.equal(forgetAlso(older), '');
  assert.equal(await forgetRecipientsAndOlder(o, 'rev_told', older), 'older-kept');
  assert.deepEqual(await raw(`set_aside:method-history:${o}`), BAD);
  assert.doesNotMatch(FORGET_OLDER_KEPT, /try again/i, 'the button is gone by then');
  await dropRow(`set_aside:method-history:${o}`);
  assert.equal(await lookForOlderHistory(o), null);
  assert.equal(forgetAlso(null), '');
});

test('T20 the screens hand over the record of the question, not the newest look (source)', () => {
  const notice = readFileSync('src/components/identity/StartOverNotice.tsx', 'utf8'), panel = readFileSync('src/components/identity/MethodHistoryPanel.tsx', 'utf8');
  assert.match(notice, /onClick=\{\(\) => setAsking\(kept\)\}/);
  assert.match(notice, /onClick=\{\(\) => void remove\(asking\)\}/);
  assert.match(notice, /deleteSetAsideRow\(ownerFingerprint, row, about\)/);
  assert.match(panel, /const older = await lookForOlderHistory\(ownerFingerprint\);\s*setConfirmForget\(\{ id, older \}\);/, 'the look is back before the question stands');
  assert.match(panel, /const older = confirmForget\?\.older;[^\n]*\n\s*setConfirmForget\(null\);\s*void forgetAndSay\(revisionId, older\);/);
  assert.match(panel, /if \(ended === 'not-written'\) \{\s*setStatus\(START_OVER_NOTHING\);\s*return;/, 'a failed write never reads "forgotten"');
  assert.match(panel, /if \(ended === 'not-finished'\) \{\s*setStatus\(FORGET_NOT_FINISHED\);\s*onHistoryChange\?\.\(\);[^\n]*\n\s*return;/, 'a Forget that stopped halfway has its own line, and the list is drawn again');
  assert.equal(FORGET_NOT_FINISHED, "Forgetting didn't finish. Try again.");
  assert.match(panel, /\{OWNER_DATA_COPY\.forgetConfirm\}\{forgetAlso\(confirmForget\?\.older\)\}/);
  assert.match(panel, /setNoticeTurn\(\(n\) => n \+ 1\);[\s\S]*<StartOverNotice key=\{`\$\{ownerFingerprint\}:\$\{noticeTurn\}`\}/, 'after a Forget the notice looks again');
});

test('T10 the Accept sheet: only the newest draw may put anything on the screen (source)', () => {
  const s = readFileSync('src/components/JoinerCeremony.tsx', 'utf8');
  const draw = s.slice(s.indexOf('const drawSheet = useCallback'), s.indexOf('const knownChecks = useCallback'));
  assert.match(draw, /const turn = \+\+drawTurn\.current;\s*const late = \(\) => turn !== drawTurn\.current;/);
  const lastRead = draw.indexOf('await loadLensGrants(');
  const check = draw.indexOf('if (late()) return;', lastRead);
  const firstSet = draw.indexOf('set', check);
  assert.ok(lastRead > 0 && check > lastRead && firstSet > check);
  assert.doesNotMatch(draw.slice(lastRead, check).replace(/\/\/[^\n]*/g, ''), /\bset[A-Z]\w*\(/, 'nothing is drawn between the last read and the check');
  assert.match(draw, /catch \(err\) \{\s*if \(late\(\)\) return;/);
  assert.match(draw, /finally \{\s*if \(!late\(\)\) setDrawing\(false\);/);
  assert.equal(draw.split('await ').length - 1 >= 6, true, 'control: the reads are there');
});

test('T16 the words: never "damaged", the cost stands before the tap, the delete line says it may still open', () => {
  const all = [...Object.values(START_OVER_COPY).flatMap((w) => Object.values(w)), START_OVER_KEYS_CHANGED, START_OVER_ALREADY, START_OVER_NOTHING, START_OVER_NOT_REMOVED, FORGET_ALSO_OLDER];
  assert.equal(all.length, 29);
  for (const line of all) assert.doesNotMatch(line, /damag|broken|corrupt|lost|empty/i, line);
  for (const w of Object.values(START_OVER_COPY)) {
    assert.match(w.offer, /stay(s)? on this device/);
    assert.match(w.removeConfirm, /might still open with an earlier passphrase/);
  }
});
