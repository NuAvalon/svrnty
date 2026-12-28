// src/lib/identity/invite-store.test.ts
// The sealed store of the open invites, on the real client-store against fake-indexeddb (a test double: a real browser is not covered here).
// Run: npx tsx --test src/lib/identity/invite-store.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { OWNER_SEALED_SETTINGS, exportAll, initSessionKey, inviteStoreFor, isCodeOutstanding, loadIssuedCodeMap, lockSession, recordAcceptedJoiner, recordIssuedGrowCode, storeKey } from '@/lib/identity/client-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { parseInviteBook } from '@/lib/invite/invite-book';
import { deriveMeetingKeys, newMeetingRoot } from '@/lib/invite/meeting';
import { INVITE_LIFETIME_MS, MAX_HELD_INVITES, UNFINISHED_AFTER_MS, changeInviteCap, revokeInvite, tidyInvites, type InvitePorts, type InviteStore, type MeetingRecord } from '@/lib/invite/mint-invite';

const PASS = 'invite-store-test-passphrase';
const DAY = 24 * 60 * 60 * 1000;
let n = 0;
/** A new owner whose own key record opens under this session: without one no sealed row may be written. */
const owner = async (): Promise<string> => {
  const fp = `${(++n).toString(16).padStart(2, '0')}ee`.repeat(16);
  await storeKey(fp, 'PRIV', PASS);
  return fp;
};
const boxOf = (i: number): string => `mbx2_${i.toString(16).padStart(2, '0').repeat(32)}`;
const rec = (i: number, over: Partial<MeetingRecord> = {}): MeetingRecord => {
  const made = Date.now();
  return { box: boxOf(i), made, expires: made + INVITE_LIFETIME_MS, cap: 3, channel: 'remote', code: null, after: null, ...over };
};
const rootOf = (i: number): Uint8Array => new Uint8Array(32).fill(i);
const unlocked = () => initSessionKey(PASS);
const codeRow = async (fp: string, code: string) => (await loadIssuedCodeMap(fp))[fp]?.[code];

/** The settings store, read past the module. */
async function rawRow(key: string): Promise<unknown> {
  const db = await openRaw();
  const out = await new Promise<unknown>((ok, no) => { const r = db.transaction('settings').objectStore('settings').get(key); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  db.close();
  return out;
}
async function putRaw(row: unknown): Promise<void> {
  const db = await openRaw();
  await new Promise<void>((ok, no) => { const tx = db.transaction('settings', 'readwrite'); tx.objectStore('settings').put(row); tx.oncomplete = () => ok(); tx.onerror = () => no(tx.error); });
  db.close();
}
async function openRaw(): Promise<IDBDatabase> {
  const [{ name }] = await indexedDB.databases();
  return new Promise((ok, no) => { const r = indexedDB.open(name!); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
}

test('an invite is held across a lock, and its root is nowhere in the clear', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  assert.equal(await store.begin(rec(1), rootOf(0xa7), Date.now(), 10), true);
  await store.publish(boxOf(1), 'abc234');
  lockSession();
  await assert.rejects(store.list(), /locked/i);
  await assert.rejects(store.begin(rec(2), rootOf(2), Date.now(), 10), /locked/i);
  await unlocked();
  const [held] = await store.list();
  assert.equal(held.code, 'abc234');
  assert.equal('root' in held, false, 'a list never carries the root');
  assert.deepEqual(await store.getRoot(boxOf(1)), rootOf(0xa7));
  assert.equal(await store.getRoot(boxOf(9)), null);
  const row = await rawRow(`open_invites:${fp}`);
  assert.ok(row, 'the row is where the list of sealed records says');
  const text = JSON.stringify(row);
  for (const clear of [bytesToHex(rootOf(0xa7)), boxOf(1), 'abc234']) assert.equal(text.includes(clear), false);
  assert.equal(OWNER_SEALED_SETTINGS.find((e) => e.name === 'open-invites')?.settingKey(fp), `open_invites:${fp}`);
});

test('publish writes the code into both rows, with the end and the number of the record', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  const r = rec(1, { made: Date.now() - DAY, expires: Date.now() + 2 * DAY, cap: 4 });
  await store.begin(r, rootOf(1), Date.now(), 10);
  assert.equal(await codeRow(fp, 'abc234'), undefined);
  await store.publish(r.box, 'abc234');
  assert.deepEqual(await codeRow(fp, 'abc234'), { acceptUntil: r.expires, accepted: [], cap: 4, channel: 'remote' });
  await assert.rejects(store.publish(r.box, 'def567'), /nothing was written/, 'a record gets one code');
  await assert.rejects(store.publish(boxOf(8), 'def567'), /nothing was written/, 'no record, no code');
  assert.equal(await codeRow(fp, 'def567'), undefined);
});

test('a code the owner already has a row for, or that is no code, is refused and changes nothing', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  await recordIssuedGrowCode(fp, 'old234', 1);
  await recordAcceptedJoiner(fp, 'old234', 'cc'.repeat(32));
  const before = await codeRow(fp, 'old234');
  await store.begin(rec(1), rootOf(1), Date.now(), 10);
  await assert.rejects(store.publish(boxOf(1), 'old234'), /taken/);
  assert.deepEqual(await codeRow(fp, 'old234'), before);
  for (const bad of ['', '__proto__', 'a b', 'x'.repeat(65)]) await assert.rejects(store.publish(boxOf(1), bad), /nothing was written/);
  assert.equal((await store.list())[0].code, null);
});

test('the limit counts unexpired invites only, also when two are made at the same moment', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  const old = Date.now() - 8 * DAY;
  await store.begin(rec(1, { made: old, expires: old + INVITE_LIFETIME_MS }), rootOf(1), old, 2);
  assert.equal(await store.begin(rec(2), rootOf(2), Date.now(), 2), true);
  const both = await Promise.all([store.begin(rec(3), rootOf(3), Date.now(), 2), store.begin(rec(4), rootOf(4), Date.now(), 2)]);
  assert.deepEqual(both.sort(), [false, true]);
  assert.equal((await store.list()).length, 3);
});

test('what is held in all has a limit: a new invite is refused there, and one can still be taken back', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  const old = Date.now() - 8 * DAY;
  for (let i = 1; i < MAX_HELD_INVITES; i++) assert.equal(await store.begin(rec(i, { made: old, expires: old + INVITE_LIFETIME_MS }), rootOf(i), Date.now(), 10), true);
  const last = MAX_HELD_INVITES;
  assert.equal(await store.begin(rec(last), rootOf(last), Date.now(), 10), true, 'control: the last place');
  await store.publish(boxOf(last), 'abc234');
  assert.equal(await store.begin(rec(last + 1), rootOf(last + 1), Date.now(), 10), false);
  assert.equal(await store.close(boxOf(last), { code: 'abc234', token: 'ab'.repeat(32), until: Date.now() + DAY }), true);
  assert.equal(await store.begin(rec(last + 1), rootOf(last + 1), Date.now(), 10), false, 'the note counts too');
  await store.forgetNote('abc234');
  assert.equal(await store.begin(rec(last + 1), rootOf(last + 1), Date.now(), 10), true);
});

test('the strict reader refuses more than the limit', () => {
  const notes = (k: number) => ({ open: [], notes: Array.from({ length: k }, (_, i) => ({ code: `c${i}`, token: 'ab'.repeat(32), until: 1 })) });
  assert.ok(parseInviteBook(notes(MAX_HELD_INVITES)));
  assert.equal(parseInviteBook(notes(MAX_HELD_INVITES + 1)), null);
});

/** The store as a second tab sees it: right after this caller has read the list, the other tab stores the code. Once. */
const racing = (store: InviteStore, box: string, code: string): InviteStore => {
  let done = false;
  return { ...store, list: async () => { const l = await store.list(); if (!done) { done = true; await store.publish(box, code); } return l; } };
};
const portsOf = (store: InviteStore): InvitePorts => ({ store, now: Date.now, relay: { upload: async () => { throw new Error('unused'); }, revoke: async () => { throw new Error('the relay is away'); } } });

test('taken back while another tab stores the code: it is taken back the full way, and the relay will be told', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  await store.begin(rec(1), rootOf(1), Date.now(), 10);
  assert.equal(await revokeInvite(boxOf(1), portsOf(racing(store, boxOf(1), 'abc234'))), true);
  assert.equal(await store.getRoot(boxOf(1)), null);
  assert.ok((await codeRow(fp, 'abc234'))!.acceptUntil <= Date.now(), 'the code takes nobody');
  assert.deepEqual((await store.notes()).map((x) => x.code), ['abc234']);
});

test('tidied while a slow mint stores its code: the invite stays, with its root', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  const made = Date.now() - UNFINISHED_AFTER_MS - 1000;
  await store.begin(rec(1, { made, expires: made + INVITE_LIFETIME_MS }), rootOf(1), made, 10);
  await store.begin(rec(2, { made, expires: made + INVITE_LIFETIME_MS }), rootOf(2), made, 10);
  await tidyInvites(portsOf(racing(store, boxOf(1), 'abc234')));
  assert.deepEqual((await store.list()).map((r) => [r.box, r.code]), [[boxOf(1), 'abc234']], 'control: the one without a code went');
  assert.ok(await store.getRoot(boxOf(1)));
});

test('changes that race are all kept, in both rows', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  for (const i of [1, 2]) await store.begin(rec(i), rootOf(i), Date.now(), 10);
  await Promise.all([store.publish(boxOf(1), 'aaa234'), store.publish(boxOf(2), 'bbb234'), recordIssuedGrowCode(fp, 'ccc234', 5)]);
  const map = (await loadIssuedCodeMap(fp))[fp];
  assert.deepEqual(Object.keys(map).sort(), ['aaa234', 'bbb234', 'ccc234']);
  await Promise.all([store.setCap(boxOf(1), 9, Date.now()), recordAcceptedJoiner(fp, 'aaa234', 'cc'.repeat(32))]);
  const row = await codeRow(fp, 'aaa234');
  assert.equal(row?.cap, 9);
  assert.deepEqual(row?.accepted, ['cc'.repeat(32)]);
});

test('a person accepted between the read and the commit is not lost', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  await store.begin(rec(1), rootOf(1), Date.now(), 10);
  await store.publish(boxOf(1), 'abc234');
  // Sealing sits between the two, so the other write is put exactly there, once.
  const real = crypto.subtle.encrypt.bind(crypto.subtle);
  let between = 0;
  crypto.subtle.encrypt = (async (...args: Parameters<typeof real>) => {
    if (between++ === 0) await recordAcceptedJoiner(fp, 'abc234', 'cc'.repeat(32));
    return real(...args);
  }) as typeof real;
  try {
    assert.equal(await store.setCap(boxOf(1), 9, Date.now()), true);
  } finally {
    crypto.subtle.encrypt = real;
  }
  assert.equal(between, 5, 'two seals, the other write, and two seals again: it was decided a second time, on the new rows');
  const row = await codeRow(fp, 'abc234');
  assert.deepEqual([row?.cap, row?.accepted], [9, ['cc'.repeat(32)]]);
});

test('a new number of people moves no end, and is refused for an invite that is not open', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  const r = rec(1);
  await store.begin(r, rootOf(1), Date.now(), 10);
  assert.equal(await store.setCap(r.box, 5, Date.now()), false, 'its link was never shown');
  await store.publish(r.box, 'abc234');
  assert.equal(await store.setCap(r.box, 5, Date.now()), true);
  assert.equal((await codeRow(fp, 'abc234'))?.acceptUntil, r.expires);
  assert.equal((await codeRow(fp, 'abc234'))?.cap, 5);
  assert.equal((await store.list())[0].cap, 5);
  assert.equal(await store.setCap(r.box, 6, r.expires), false, 'past its end');
  assert.equal(await store.setCap(boxOf(7), 6, Date.now()), false);
  await store.begin(rec(2, { channel: 'in_person', cap: 1 }), rootOf(2), Date.now(), 10);
  await store.publish(boxOf(2), 'def567');
  assert.equal(await store.setCap(boxOf(2), 6, Date.now()), false, 'made in person is for one');
});

test('taken back: the code takes nobody, the root is gone, who joined stays, the note waits', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  const root = newMeetingRoot();
  const box = deriveMeetingKeys(root).box;
  await store.begin(rec(1, { box }), root, Date.now(), 10);
  await store.publish(box, 'abc234');
  await recordAcceptedJoiner(fp, 'abc234', 'cc'.repeat(32));
  const told: string[] = [];
  let down = true;
  const ports: InvitePorts = { store, now: Date.now, relay: { upload: async () => { throw new Error('unused'); }, revoke: async (code) => { if (down) throw new Error('down'); told.push(code); } } };
  assert.equal(await revokeInvite(box, ports), true);
  const row = await codeRow(fp, 'abc234');
  assert.equal(isCodeOutstanding(await loadIssuedCodeMap(fp), fp, 'abc234', Date.now() + 1), false);
  assert.deepEqual(row?.accepted, ['cc'.repeat(32)]);
  assert.deepEqual(await store.list(), []);
  assert.equal(await store.getRoot(box), null);
  assert.equal((await store.notes()).length, 1);
  assert.equal(await changeInviteCap(box, 5, ports), false);
  assert.equal(isCodeOutstanding(await loadIssuedCodeMap(fp), fp, 'abc234', Date.now() + 1), false, 'a new number wakes no code');
  down = false;
  await store.forgetNote('zzz999');
  assert.equal((await store.notes()).length, 1);
  await store.forgetNote('abc234');
  assert.deepEqual(await store.notes(), []);
  await store.drop(box); // nothing there: nothing happens
});

test('an unreadable record stops everything and is never written over', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  await store.begin(rec(1), rootOf(1), Date.now(), 10);
  const row = (await rawRow(`open_invites:${fp}`)) as { key: string; value: { ciphertext: string } };
  const broken = { ...row, value: { ...row.value, ciphertext: `AAAA${row.value.ciphertext.slice(4)}` } };
  await putRaw(broken);
  for (const go of [() => store.list(), () => store.notes(), () => store.getRoot(boxOf(1)), () => store.begin(rec(2), rootOf(2), Date.now(), 10), () => store.publish(boxOf(1), 'abc234'), () => store.drop(boxOf(1))]) await assert.rejects(go(), /unreadable/);
  assert.deepEqual(await rawRow(`open_invites:${fp}`), broken);
  assert.equal(await codeRow(fp, 'abc234'), undefined);
});

test('a published code is nowhere in the clear', async () => {
  await unlocked();
  const fp = await owner();
  const store = inviteStoreFor(fp);
  await store.begin(rec(1), rootOf(1), Date.now(), 10);
  await store.publish(boxOf(1), 'abc234');
  assert.ok(await rawRow(`atrest:codes:${fp}`), 'control: the sealed code row was written');
  for (const key of [`atrest:codes:${fp}`, `open_invites:${fp}`, 'issued_grow_codes']) assert.equal(JSON.stringify((await rawRow(key)) ?? null).includes('abc234'), false, key);
});

test('a mistyped passphrase makes no invite', async () => {
  await unlocked();
  const fp = await owner();
  lockSession();
  await initSessionKey('not-the-passphrase');
  await assert.rejects(inviteStoreFor(fp).begin(rec(1), rootOf(1), Date.now(), 10), /locked/i);
  assert.equal(await rawRow(`open_invites:${fp}`), undefined);
  lockSession();
  await unlocked();
  assert.equal(await inviteStoreFor(fp).begin(rec(1), rootOf(1), Date.now(), 10), true, 'control: the right one does');
});

test('one owner never sees or changes another owner\'s invites', async () => {
  await unlocked();
  const [a, b] = [inviteStoreFor(await owner()), inviteStoreFor(await owner())];
  await a.begin(rec(1), rootOf(1), Date.now(), 10);
  assert.deepEqual(await b.list(), []);
  assert.equal(await b.getRoot(boxOf(1)), null);
  await b.drop(boxOf(1));
  assert.equal((await a.list()).length, 1);
});

test('the plain export holds nothing of an open invite', async () => {
  const { fingerprint: fp } = await new BrowserIdentity().generateIdentity({ name: 'Ann', email: 'ann@example.org', unlockPassphrase: PASS } as never);
  await inviteStoreFor(fp).begin(rec(1), rootOf(0xa7), Date.now(), 10);
  const text = JSON.stringify(await exportAll(fp, true));
  for (const clear of [bytesToHex(rootOf(0xa7)), boxOf(1), 'open_invites']) assert.equal(text.includes(clear), false);
});

test('the strict reader', () => {
  const good = () => ({ open: [{ ...rec(1, { code: 'abc234' }), root: '0a'.repeat(32) }], notes: [{ code: 'def567', token: '0b'.repeat(32), until: 5 }] });
  assert.ok(parseInviteBook(good()));
  assert.ok(parseInviteBook({ open: [], notes: [] }));
  const bad: Array<(b: ReturnType<typeof good>) => unknown> = [
    (b) => ({ ...b, more: 1 }), (b) => ({ open: b.open }), () => [], () => null,
    (b) => { b.open.push({ ...b.open[0], code: 'other2' }); return b; },
    (b) => { b.notes[0].code = 'abc234'; return b; },
    (b) => { b.open[0].root = '0A'.repeat(32); return b; },
    (b) => { b.open[0].cap = 0; return b; },
    (b) => { b.open[0].cap = 1001; return b; },
    (b) => { b.open[0].channel = 'in_person'; return b; },
    (b) => { b.open[0].expires = b.open[0].made + INVITE_LIFETIME_MS + 1; return b; },
    (b) => { b.open[0].box = 'mbx_1'; return b; },
    (b) => { b.open[0].after = ''; return b; },
    (b) => { b.notes[0].token = 'x'; return b; },
    (b) => { (b.open[0] as Record<string, unknown>).extra = 1; return b; },
  ];
  bad.forEach((f, i) => assert.equal(parseInviteBook(f(good())), null, `case ${i}`));
});
