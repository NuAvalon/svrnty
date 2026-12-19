// src/lib/identity/trust-line-store.test.ts
// The viewer's trust-line tables at rest: ONE sealed cache row per owner, every change one compare-and-swap, the read filtered to allowed senders and
// recomputed, nothing of a superseded or aged-out table left in the store (0 hits), and the unreadable-row reset (only while unlocked, only the exact
// unreadable row, loud when it repeats). Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/trust-line-store.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, randomBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  lockSession,
  deviceHoldsOwner,
  acceptTrustLineTable,
  advanceTrustLineRoll,
  dropTrustLineSender,
  readTrustLines,
  resetTrustLineTables,
  readTrustLineResetNotice,
  writeDeliveryDefault,
  readDeliveryDefault,
  _readTrustLineTablesForTests,
} from './client-store';
import { TRUST_LINE_SLOT_BYTES, mySlotFor } from '../trust/trust-line-slot';
import { TRUST_LINE_TABLE_VERSION, type HeldTable } from '../trust/trust-line-matcher';

const PASS = 'trust-line-store-test-passphrase';
const R = 20061;
let n = 0;
const owner = (): string => `a${(++n).toString(16).padStart(3, '0')}`.repeat(16); // a fresh 64-hex owner (the viewer) per test
const bob = '1'.repeat(64);
const sally = '5'.repeat(64);
const carol = '7'.repeat(64);
const pairSecret = (a: string, b: string) => sha256(utf8ToBytes(a < b ? a + b : b + a));

function table(viewer: string, sender: string, roll: number, peers: string[], rollSeq = 0): HeldTable {
  const slots = peers.map((peer) =>
    mySlotFor({ kBS: pairSecret(sender, peer), myFp: sender, peerFp: peer, viewerFp: viewer, roll, role: 'alpha' }),
  );
  while (slots.length < 4) slots.push(randomBytes(TRUST_LINE_SLOT_BYTES));
  return { roll, rollSeq, version: TRUST_LINE_TABLE_VERSION, slots };
}

const ALL = new Set([bob, sally, carol]);
const lines = async (o: string, cur = R, allowed: Set<string> = ALL): Promise<string[]> => {
  const r = await readTrustLines(o, cur, allowed);
  assert.equal(r.state, 'ok');
  return r.state === 'ok' ? r.value.map((l) => `${l.presenter[0]}-${l.voucher[0]}@${l.roll - R}`) : [];
};

// ---- the raw rows, straight from the (fake) database ----
async function rawDb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open('svrnty');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function rawRows(): Promise<{ key: string; value: unknown }[]> {
  const db = await rawDb();
  try {
    return await new Promise((res, rej) => {
      const q = db.transaction('settings', 'readonly').objectStore('settings').getAll();
      q.onsuccess = () => res(q.result);
      q.onerror = () => rej(q.error);
    });
  } finally {
    db.close();
  }
}
async function rawPut(row: { key: string; value: unknown }): Promise<void> {
  const db = await rawDb();
  try {
    await new Promise<void>((res, rej) => {
      const t = db.transaction('settings', 'readwrite');
      t.objectStore('settings').put(row);
      t.oncomplete = () => res();
      t.onerror = () => rej(t.error);
    });
  } finally {
    db.close();
  }
}
const tablesRow = async (o: string) => (await rawRows()).find((r) => r.key === `trust_line_tables:${o}`);
/** Every form a slot could be stored in: hex either case, base64, and the byte list. */
const forms = (slot: Uint8Array) => [bytesToHex(slot), bytesToHex(slot).toUpperCase(), Buffer.from(slot).toString('base64').replace(/=+$/, ''), Array.from(slot).join(',')];
const anyRawHit = async (slot: Uint8Array) => {
  const text = JSON.stringify(await rawRows());
  return forms(slot).some((f) => text.includes(f));
};
/** Flip one byte of the stored ciphertext: the row no longer opens. */
async function corrupt(o: string): Promise<void> {
  const row = (await tablesRow(o)) as { key: string; value: { iv: string; ciphertext: string; enc_version?: number } };
  const ct = Buffer.from(row.value.ciphertext, 'base64');
  ct[5] = ct[5]! ^ 0x01;
  await rawPut({ key: row.key, value: { ...row.value, ciphertext: ct.toString('base64') } });
}

test('accept + read: a line lights once both ends\' tables are held; the stored row is sealed (no slot in any form); locked accept throws', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.deepEqual(await readTrustLines(o, R, ALL), { state: 'ok', value: [] }, 'never written: ok and empty, not unreadable');
  const b = table(o, bob, R, [sally]);
  assert.equal(await acceptTrustLineTable(o, bob, b, R), 'accepted');
  assert.deepEqual(await lines(o), []);
  assert.equal(await acceptTrustLineTable(o, sally, table(o, sally, R, [bob]), R), 'accepted');
  assert.deepEqual(await lines(o), ['1-5@0']);
  for (const s of b.slots) assert.equal(await anyRawHit(s), false, 'sealed at rest');
  assert.ok(await tablesRow(o), 'ONE row for the owner');
  assert.equal((await rawRows()).filter((r) => r.key.startsWith('trust_line_tables:') && r.key.includes(bob)).length, 0, 'no sender fingerprint in any key');
  lockSession();
  await assert.rejects(acceptTrustLineTable(o, carol, table(o, carol, R, []), R), /Session locked/);
  assert.equal((await readTrustLines(o, R, ALL)).state, 'unreadable', 'a locked read is unreadable, never empty');
  await initSessionKey(PASS);
  assert.deepEqual(await lines(o), ['1-5@0']);
});

test('refusals write nothing: stale, out-of-window and bad-version leave the stored row byte-for-byte unchanged', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.equal(await acceptTrustLineTable(o, bob, table(o, bob, R, [sally], 5), R), 'accepted');
  const before = JSON.stringify(await tablesRow(o));
  assert.equal(await acceptTrustLineTable(o, bob, table(o, bob, R, [], 5), R), 'stale');
  assert.equal(await acceptTrustLineTable(o, bob, table(o, bob, R - 2, []), R), 'out-of-window');
  assert.equal(await acceptTrustLineTable(o, carol, { ...table(o, carol, R, []), version: 2 }, R), 'bad-version');
  assert.equal(JSON.stringify(await tablesRow(o)), before);
});

test('the read lights only allowed senders: a blocked sender\'s table that is still held lights nothing on the very next read', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R);
  await acceptTrustLineTable(o, sally, table(o, sally, R, [bob]), R);
  assert.deepEqual(await lines(o), ['1-5@0']);
  assert.deepEqual(await lines(o, R, new Set([sally, carol])), [], 'Bob blocked: held, but no Bob line');
  assert.deepEqual(await lines(o, R, new Set([bob, carol])), [], 'Sally removed: no Sally line');
  await assert.rejects(readTrustLines(o, R, [bob, sally] as unknown as Set<string>), /must be a Set/);
});

test('supersede and advance leave 0 hits: nothing of an older or aged-out table remains, opened or raw', async () => {
  await initSessionKey(PASS);
  const o = owner();
  const old = table(o, sally, R - 1, [bob]);
  await acceptTrustLineTable(o, sally, old, R);
  await acceptTrustLineTable(o, bob, table(o, bob, R - 1, [sally]), R);
  assert.deepEqual(await lines(o), ['1-5@-1']);
  const before = await _readTrustLineTablesForTests(o);
  assert.ok(before.state === 'ok' && before.value.get(sally)!.slots.some((t) => bytesToHex(t) === bytesToHex(old.slots[0]!)), 'control: the opened search finds a held slot');
  // Sally's newer table supersedes: her r-1 table is gone from the opened record too.
  assert.equal(await acceptTrustLineTable(o, sally, table(o, sally, R, []), R), 'accepted');
  assert.deepEqual(await lines(o), []);
  // Search the OPENED record (the raw row is sealed, so a raw search alone would pass trivially).
  const planted = bytesToHex(old.slots[0]!);
  const openedHits = async () => {
    const r = await _readTrustLineTablesForTests(o);
    assert.equal(r.state, 'ok');
    return r.state === 'ok' ? [...r.value.values()].flatMap((t) => t.slots.map(bytesToHex)).filter((h) => h === planted).length : -1;
  };
  assert.equal(await openedHits(), 0, 'supersede: 0 hits in the opened record');
  assert.equal(await anyRawHit(old.slots[0]!), false, 'and none raw');
  // Advance two rolls: Bob's r-1 table goes, Sally's r table goes at r+2.
  assert.deepEqual(await advanceTrustLineRoll(o, R + 1), [bob]);
  assert.deepEqual(await advanceTrustLineRoll(o, R + 1), [], 'nothing more to delete');
  assert.deepEqual(await advanceTrustLineRoll(o, R + 2), [sally]);
  assert.deepEqual(await lines(o, R + 2), []);
  const left = await _readTrustLineTablesForTests(o);
  assert.ok(left.state === 'ok' && left.value.size === 0, 'advance: no table left in the opened record');
});

test('dropSender removes the held table; a second drop and a drop on an empty store are no-ops', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.equal(await dropTrustLineSender(o, bob), false, 'nothing stored yet');
  await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R);
  await acceptTrustLineTable(o, sally, table(o, sally, R, [bob]), R);
  assert.equal(await dropTrustLineSender(o, bob), true);
  assert.equal(await dropTrustLineSender(o, bob), false);
  assert.deepEqual(await lines(o), [], 'dark even with every sender allowed: the table is gone');
});

test('an unreadable row: accept writes nothing and says so; reset (unlocked) deletes it; the next accepts land and lines recover', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R);
  await corrupt(o);
  const bad = JSON.stringify(await tablesRow(o));
  assert.equal(await acceptTrustLineTable(o, sally, table(o, sally, R, [bob]), R), 'unreadable');
  assert.equal(await advanceTrustLineRoll(o, R + 1), 'unreadable');
  assert.equal(await dropTrustLineSender(o, bob), 'unreadable');
  assert.equal((await readTrustLines(o, R, ALL)).state, 'unreadable');
  assert.equal(JSON.stringify(await tablesRow(o)), bad, 'never overwritten by an ordinary write');
  // Locked: never reset (a locked session reads every row as unreadable).
  lockSession();
  assert.equal(await resetTrustLineTables(o, R), 'locked');
  assert.equal(JSON.stringify(await tablesRow(o)), bad);
  await initSessionKey(PASS);
  assert.equal(await resetTrustLineTables(o, R), 'reset');
  assert.equal(await tablesRow(o), undefined, 'the unreadable row is gone');
  assert.equal(await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R), 'accepted');
  assert.equal(await acceptTrustLineTable(o, sally, table(o, sally, R, [bob]), R), 'accepted');
  assert.deepEqual(await lines(o), ['1-5@0']);
});

test('a lock that lands while a reset awaits the database never deletes a GOOD row (the decode reads it as unreadable only because the session locked)', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.equal(await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R), 'accepted');
  const good = JSON.stringify(await tablesRow(o));
  const pending = resetTrustLineTables(o, R); // passes the first lock check synchronously
  lockSession(); // the session locks while the reset awaits the database
  const out = await pending;
  await initSessionKey(PASS);
  assert.equal(out, 'locked');
  assert.equal(JSON.stringify(await tablesRow(o)), good, 'the row is untouched');
  assert.equal((await _readTrustLineTablesForTests(o)).state, 'ok', 'and still readable');
});

test('reset never touches a readable or absent row, nor any owner record', async () => {
  await initSessionKey(PASS);
  const o = owner();
  assert.equal(await resetTrustLineTables(o, R), 'not-unreadable', 'absent');
  await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R);
  const good = JSON.stringify(await tablesRow(o));
  assert.equal(await resetTrustLineTables(o, R), 'not-unreadable', 'readable');
  assert.equal(JSON.stringify(await tablesRow(o)), good);
  await writeDeliveryDefault(o, { v: 1, value: 'off' } as never);
  const delivery = JSON.stringify((await rawRows()).find((r) => r.key === `delivery_receipts:${o}`));
  await corrupt(o);
  assert.equal(await resetTrustLineTables(o, R), 'reset');
  assert.equal(JSON.stringify((await rawRows()).find((r) => r.key === `delivery_receipts:${o}`)), delivery, 'the owner record is untouched');
  assert.equal((await readDeliveryDefault(o)).state, 'ok');
  assert.equal(await readTrustLineResetNotice(o, R), false, 'one reset is not loud');
});

test('repeat notice: a second reset within 2 rolls is loud until resets stop; resets far apart are not; a malformed marker is loud', async () => {
  await initSessionKey(PASS);
  const resetAt = async (o: string, roll: number) => {
    await acceptTrustLineTable(o, bob, table(o, bob, roll, []), roll);
    await corrupt(o);
    assert.equal(await resetTrustLineTables(o, roll), 'reset');
  };
  const a = owner();
  await resetAt(a, R);
  assert.equal(await readTrustLineResetNotice(a, R), false);
  await resetAt(a, R + 2);
  assert.equal(await readTrustLineResetNotice(a, R + 2), true, 'two resets within 2 rolls');
  assert.equal(await readTrustLineResetNotice(a, R + 4), true, 'still within 2 rolls of the latest');
  assert.equal(await readTrustLineResetNotice(a, R + 5), false, 'resets stopped');
  await resetAt(a, R + 10);
  assert.equal(await readTrustLineResetNotice(a, R + 10), false, 'the marker keeps the last two: R+2 and R+10 are far apart');
  const b = owner();
  await resetAt(b, R);
  await resetAt(b, R + 3);
  assert.equal(await readTrustLineResetNotice(b, R + 3), false, 'three rolls apart: not a repeat');
  const c = owner();
  await rawPut({ key: `trust_line_resets:${c}`, value: { resets: ['x'] } });
  assert.equal(await readTrustLineResetNotice(c, R), true, 'a malformed marker is loud, never quiet');
  await rawPut({ key: `trust_line_resets:${c}`, value: { resets: [R - 9, R - 8, R - 7] } });
  assert.equal(await readTrustLineResetNotice(c, R), true, 'more than two rolls is malformed: loud');
  // A reset over a malformed marker keeps it loud (it never erases the evidence), for 2 rolls.
  await acceptTrustLineTable(c, bob, table(c, bob, R, []), R);
  await corrupt(c);
  assert.equal(await resetTrustLineTables(c, R), 'reset');
  assert.equal(await readTrustLineResetNotice(c, R), true, 'still loud after the reset');
  assert.equal(await readTrustLineResetNotice(c, R + 2), true);
  assert.equal(await readTrustLineResetNotice(c, R + 3), false, 'quiet once 2 rolls pass with no new reset');
  // The marker holds only roll numbers.
  const m = (await rawRows()).find((r) => r.key === `trust_line_resets:${a}`);
  assert.deepEqual(m?.value, { resets: [R + 2, R + 10] });
});

test('a tables row alone does not make the device hold the owner: a cache never counts toward a restore', async () => {
  await initSessionKey(PASS);
  const o = owner();
  await acceptTrustLineTable(o, bob, table(o, bob, R, [sally]), R);
  assert.equal(await deviceHoldsOwner(o), false);
});

test('the reset compares the exact unreadable row and writes the marker in the same commit (static)', () => {
  const src = readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');
  const a = src.indexOf('export async function resetTrustLineTables(');
  const body = src.slice(a, src.indexOf('\n}\n', a));
  assert.match(body, /if \(!_sessionKey\) return 'locked';/);
  assert.match(body, /\[\{ store: 'settings', key, expected: row as StoredRow \}, \{ store: 'settings', key: trustLineResetsSettingKey\(ownerFingerprint\), expected: marker\.row as StoredRow \}, epochExpectOf\(snap\)\]/);
  assert.match(body, /\[\{ store: 'settings', delete: key \}, \{ store: 'settings', value: \{ key: trustLineResetsSettingKey\(ownerFingerprint\), value: \{ resets \} \} \}\]/);
});
