// src/lib/identity/know-clock-ports.test.ts
// Gate for createKnowClockPorts: the periodic check's one stored time per owner (know-filler.ts digest.clock) over the real client-store against fake-indexeddb
// (a test double: real-browser behaviour is not covered here). Absent reads null; a row that can't be opened reads null ONLY with proof (read, opened under a session
// that this unlock verified for the owner, still unlocked after the open) and is never deleted; anything else throws. A lower time replaces a higher one.
// Run: npx tsx --test src/lib/identity/know-clock-ports.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '@/lib/identity/client-store';
import { STORED_THINGS } from './sealed-stores';

const PASS_A = 'know-clock-ports-pass-A';
const PASS_B = 'know-clock-ports-pass-B';
let n = 0;
const fp = (): string => `${(++n % 256).toString(16).padStart(2, '0')}c4`.repeat(16);
const rowKey = (owner: string): string => `know_clock:${owner}`;

async function unlock(pass: string): Promise<void> {
  store.lockSession();
  await store.initSessionKey(pass);
}
/** An owner whose private key is sealed under `pass`, so an unlock with `pass` verifies them. */
async function sealedOwner(pass: string): Promise<string> {
  const f = fp();
  await unlock(pass);
  await store.storeIdentity(f, { name: 'keeper' });
  await store.storeKey(f, 'private-key-material', 'p');
  await unlock(pass);
  assert.equal(store.isOwnerVerifiedBySession(f), true, 'setup: the owner is verified');
  return f;
}

/** A stored time, the way a round writes it: a read on the port first, then the write. */
async function put(owner: string, at: number): Promise<void> {
  const port = store.createKnowClockPorts(owner);
  await port.read();
  await port.write(at);
}

function rawDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
}
async function rawGet(key: string): Promise<unknown> {
  const db = await rawDb();
  try {
    return await new Promise((resolve, reject) => { const r = db.transaction('settings').objectStore('settings').get(key); r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
  } finally { db.close(); }
}
async function rawPut(row: unknown): Promise<void> {
  const db = await rawDb();
  try {
    await new Promise<void>((resolve, reject) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put(row); t.oncomplete = () => resolve(); t.onerror = () => reject(t.error); });
  } finally { db.close(); }
}

test('KC1 absent reads null; a write reads back through a new port; a lower time replaces a higher one; owners have their own rows', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  assert.equal(await store.createKnowClockPorts(o).read(), null, 'nothing stored: null');
  await put(o, 5_000_000);
  assert.equal(await store.createKnowClockPorts(o).read(), 5_000_000);
  await put(o, 1_000);
  assert.equal(await store.createKnowClockPorts(o).read(), 1_000, 'never only-forward: the lower time is stored');
  const raw = await rawGet(rowKey(o)) as { value?: unknown } | undefined;
  assert.equal(typeof raw?.value, 'string', 'the row is stored as a sealed string');
  assert.doesNotMatch(String(raw?.value), /1000|5000000/, 'the time is not readable in the stored row');
  const other = await sealedOwner(PASS_A);
  assert.equal(await store.createKnowClockPorts(other).read(), null, 'another owner has their own row');
});

test('KC2 locked: read and write throw, through a port built before the lock and one built after', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await put(o, 42_000);
  const held = store.createKnowClockPorts(o);
  store.lockSession();
  await assert.rejects(held.read());
  await assert.rejects(held.write(43_000));
  await assert.rejects(store.createKnowClockPorts(o).read());
  await assert.rejects(store.createKnowClockPorts(o).write(43_000));
  await unlock(PASS_A);
  assert.equal(await store.createKnowClockPorts(o).read(), 42_000, 'nothing was written while locked');
});

test('KC3 a row that will not open reads null and stays as it was (no clear); the next write replaces it', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  const p = await sealedOwner(PASS_A);
  await put(p, 77_000);
  const moved = await rawGet(rowKey(p)) as { value: string };
  await rawPut({ key: rowKey(o), value: moved.value }); // sealed for another owner: it does not open as o's
  assert.equal(await store.createKnowClockPorts(o).read(), null, 'unreadable, with proof: null');
  assert.deepEqual(await rawGet(rowKey(o)), { key: rowKey(o), value: moved.value }, 'the row was not deleted or changed');
  await rawPut({ key: rowKey(o), value: '{"iv":1}' });
  assert.equal(await store.createKnowClockPorts(o).read(), null, 'malformed: null');
  assert.deepEqual(await rawGet(rowKey(o)), { key: rowKey(o), value: '{"iv":1}' }, 'still not deleted');
  await put(o, 9_000);
  assert.equal(await store.createKnowClockPorts(o).read(), 9_000, 'the next write replaces it');
});

test('KC4 a time that is not a whole, non-negative number of ms is refused at the write and nothing is stored', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  for (const bad of [Number.NaN, -1, 1.5, Number.POSITIVE_INFINITY]) {
    const port = store.createKnowClockPorts(o);
    assert.equal(await port.read(), null);
    await assert.rejects(port.write(bad), Error, String(bad));
  }
  assert.equal(await rawGet(rowKey(o)), undefined, 'nothing stored');
});

test('KC5 a storage error at the read throws (never null) and the row is unchanged', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await put(o, 12_000);
  const before = await rawGet(rowKey(o));
  const get = IDBObjectStore.prototype.get;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['get']>) {
    if (args[0] === rowKey(o)) throw new DOMException('planted read failure', 'UnknownError');
    return get.apply(this, args);
  };
  try {
    await assert.rejects(store.createKnowClockPorts(o).read());
  } finally { IDBObjectStore.prototype.get = get; }
  assert.deepEqual(await rawGet(rowKey(o)), before);
});

test('KC6 a lock that lands between the read of the bytes and the open throws (never null) and the row is unchanged', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await put(o, 13_000);
  const before = await rawGet(rowKey(o));
  const port = store.createKnowClockPorts(o);
  const get = IDBObjectStore.prototype.get;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['get']>) {
    const r = get.apply(this, args);
    if (args[0] === rowKey(o)) store.lockSession();
    return r;
  };
  try {
    await assert.rejects(port.read());
  } finally { IDBObjectStore.prototype.get = get; }
  await unlock(PASS_A);
  assert.deepEqual(await rawGet(rowKey(o)), before);
  assert.equal(await store.createKnowClockPorts(o).read(), 13_000);
});

test('KC7 a session this unlock did not verify for the owner can neither read (never null) nor write the row', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await put(o, 14_000);
  const before = await rawGet(rowKey(o));
  await sealedOwner(PASS_B); // the session is now B's, verified for another owner only
  assert.equal(store.isOwnerVerifiedBySession(o), false);
  await assert.rejects(store.createKnowClockPorts(o).read(), Error, 'a row it cannot open is not taken for a damaged one');
  await assert.rejects(store.createKnowClockPorts(o).write(15_000));
  assert.deepEqual(await rawGet(rowKey(o)), before, 'nothing written under the wrong session');
  await unlock(PASS_A);
  assert.equal(await store.createKnowClockPorts(o).read(), 14_000);
});

test('KC8 a write refuses when the session it read under has ended (lock and unlock between the read and the write)', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await put(o, 16_000);
  const port = store.createKnowClockPorts(o);
  assert.equal(await port.read(), 16_000);
  await unlock(PASS_A);
  await assert.rejects(port.write(17_000));
  assert.equal(await store.createKnowClockPorts(o).read(), 16_000, 'nothing written');
});

test('KC11 a write with no read before it on that port is refused: on a fresh port, and after a read that threw; a read that found nothing does count', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await assert.rejects(store.createKnowClockPorts(o).write(20_000), Error, 'a fresh port never takes the current session as its own');
  assert.equal(await rawGet(rowKey(o)), undefined, 'no row appeared');
  const first = store.createKnowClockPorts(o);
  assert.equal(await first.read(), null);
  await first.write(21_000); // the first run: a read that found nothing pins, and its write goes through
  assert.equal(await store.createKnowClockPorts(o).read(), 21_000);
  const before = await rawGet(rowKey(o));
  const port = store.createKnowClockPorts(o);
  const get = IDBObjectStore.prototype.get;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['get']>) {
    if (args[0] === rowKey(o)) throw new DOMException('planted read failure', 'UnknownError');
    return get.apply(this, args);
  };
  try {
    await assert.rejects(port.read());
  } finally { IDBObjectStore.prototype.get = get; }
  await assert.rejects(port.write(22_000), Error, 'a read that threw pinned nothing');
  assert.deepEqual(await rawGet(rowKey(o)), before, 'the row is unchanged');
});

test('KC12 only the last read counts: a read that answers, then a read on the same port that throws, leaves nothing to write on', { timeout: 60_000 }, async () => {
  const o = await sealedOwner(PASS_A);
  await put(o, 30_000);
  const before = await rawGet(rowKey(o));
  const port = store.createKnowClockPorts(o);
  assert.equal(await port.read(), 30_000);
  const get = IDBObjectStore.prototype.get;
  IDBObjectStore.prototype.get = function (this: IDBObjectStore, ...args: Parameters<IDBObjectStore['get']>) {
    if (args[0] === rowKey(o)) throw new DOMException('planted read failure', 'UnknownError');
    return get.apply(this, args);
  };
  try {
    await assert.rejects(port.read());
  } finally { IDBObjectStore.prototype.get = get; }
  await assert.rejects(port.write(31_000), Error, 'the first read no longer counts');
  assert.deepEqual(await rawGet(rowKey(o)), before, 'the row is unchanged');
});

const sources = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
  const p = join(dir, f);
  if (statSync(p).isDirectory()) return f === 'node_modules' ? [] : sources(p);
  return /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f) ? [p] : [];
});
const SRC = readFileSync(join(process.cwd(), 'src/lib/identity/client-store.ts'), 'utf8');
const bodyOf = (head: string): string => {
  const at = SRC.indexOf(head);
  assert.ok(at >= 0, `${head} exists`);
  return SRC.slice(at, SRC.indexOf('\n}\n', at));
};

test('KC9 static: one family, one write, no delete; never read by the held set, an export, the vault, an import or a restore', () => {
  assert.ok(SRC.includes("const KNOW_CLOCK_FAMILY = 'know_clock:';"), 'the family');
  assert.ok(SRC.includes("const KNOW_CLOCK_AAD = 'know-clock:';"), 'its AAD');
  const port = bodyOf('export function createKnowClockPorts(');
  assert.equal([...port.matchAll(/store: 'settings', value:/g)].length, 1, 'one write site');
  assert.doesNotMatch(port, /delete/, 'no clear site: an unreadable row is replaced by the next write, never deleted');
  assert.doesNotMatch(port, /Math\.max/, 'never only-forward');
  assert.match(port, /isOwnerVerifiedBySession\(ownerFingerprint\)/, 'the proof that this session is the owner\'s');
  assert.match(port, /epochExpectOf\(/, 'the write is judged by the session it read under');
  assert.deepEqual(STORED_THINGS.filter((t) => /^know-clock/.test(t.name)).map((t) => [t.held, t.snapshot]), [[undefined, undefined]], 'the two walks go by the table (sealed-stores.ts), and it keeps them out');
  for (const head of ['async function readHeldSet(', 'export async function exportAll(', 'export async function importAll(', 'async function readLinksForVault(', 'async function snapshotOwnerRows(']) {
    assert.doesNotMatch(bodyOf(head), /KNOW_CLOCK|know_clock|KnowClock|knowClock/, `${head} never reads it`);
  }
  assert.equal(store.OWNER_SEALED_SETTINGS.some((s) => /clock/i.test(s.name)), false, 'not an owner record: it would join the held set and refuse restores');
});

test('KC10 static: no other source file names the row; the filler is the one meant to read it', () => {
  const files = sources(join(process.cwd(), 'src'));
  assert.ok(files.length > 100, 'the scan sees the sources');
  const naming = files.filter((f) => /know_clock|KNOW_CLOCK|createKnowClockPorts/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(naming.map((f) => f.slice(process.cwd().length + 1)).sort(), ['src/lib/identity/client-store.ts', 'src/lib/identity/sealed-stores.ts', 'src/lib/trust/know-fill.ts'], 'only the store names it, the Know fill that hands it to the filler, and the table of what is stored, which only says (its test T7)');
});
