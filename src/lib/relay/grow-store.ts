// src/lib/relay/grow-store.ts
// Where the relay keeps what a share link opens, under a short code, for 7 days. It was encrypted before it left the device; the key is in
// the link's #fragment and never reaches the server. Both routes (create and read) use this one module.
//
// Two places, the same rules and the same code for both:
//  - the file (SQLite), only for an upload that asks to be kept. The app asks for a Grow link and for nothing else. A restart or a deploy
//    doesn't drop it.
//  - memory, for everything else that is sent as a link: handshake, invite, a contact passed on, a recovery piece on its way to a keeper.
//    Gone at the next restart, as before this module existed.
// Memory is the default: an older app or a forgotten mark never puts anything on disk.
//
// What either one holds: code, ciphertext, expiry, and for a link that can be revoked the hash of its revoke token. No address, no creation time, no
// reader. The token is random for each link, so its hash ties the link to nobody and to no other link.
//
// Rules, each pinned in grow-store.test.ts:
//  - The expiry is set here and checked on every READ. The sweep is housekeeping, not the guard: every call removes a few expired links,
//    never all of them, because this runs on the relay's only thread (20,000 at once took 6.5 s, and no mail moved meanwhile).
//  - The same sweep runs when the relay starts (instrumentation.ts) and then on a timer, so an expired card also leaves the disk when nobody
//    makes or opens a link: whoever gets a copy of the file later and has the old link could still open it.
//  - Full means no NEW links. A link that was already shared is never removed to make room.
//  - More than half full: whoever already holds their share of the place gets no new link, everybody else does (grow-limits.ts knows the shares).
//  - Never in a backup. A copy of this file opens with the links people still have in their chats, also after the 7 days.
//  - Gone means gone: freed pages are overwritten (secure_delete) and the write-ahead log is emptied after a sweep that removed rows.
//  - No quiet fallback: if the file can't be opened, creating a link that asks to be kept fails. The others don't need the file.
//  - A code is in use once, in either place.

import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { growConfig } from './mailbox-config';
import { dbPath } from './mailbox-store';

/** How long a link lives. Not a setting a client can influence. Same length as the giver's acceptance window (client-store R1_ACCEPTANCE_WINDOW_MS). */
export const GROW_TTL_MS = 7 * 24 * 60 * 60 * 1000;

// Safe alphabet: no 0, O, l, I, 1
const ALPHABET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_LENGTH = 6;
const CODE_TRIES = 20;
const SWEEP_MAX = 50;
const SWEEP_EVERY_MS = 60_000;
/** Wait this long instead while a sweep was full, so a backlog runs out in minutes and other work gets its turn in between. */
const SWEEP_AGAIN_MS = 1_000;

/** GROW_DB_PATH, or grow.sqlite next to the mailbox file, so an install that already mounts a volume for the mailbox needs no new setting. */
export function growDbPath(): string {
  const p = process.env.GROW_DB_PATH;
  if (p && p.length > 0) return p;
  const mailbox = dbPath();
  return mailbox === ':memory:' ? ':memory:' : join(dirname(mailbox), 'grow.sqlite');
}

declare global {
  // One connection and one timer per place, for every copy of this module: Next.js bundles the two routes and the start hook separately.
  // eslint-disable-next-line no-var
  var __growStore: Partial<Record<Place, Store>> | undefined;
}
type Place = 'file' | 'memory';
interface Store { db: DatabaseSync; timer?: ReturnType<typeof setTimeout> }
const shared = () => (globalThis.__growStore ??= {});

function db(place: Place): DatabaseSync {
  const open = shared()[place];
  if (open) return open.db;
  const path = place === 'file' ? growDbPath() : ':memory:';
  if (path !== ':memory:') {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    // Created here with 0600, before SQLite opens it: the -wal and -shm files take their mode from this file.
    closeSync(openSync(path, 'a', 0o600));
    chmodSync(path, 0o600);
  }
  const d = new DatabaseSync(path);
  try {
    d.exec('PRAGMA busy_timeout = 2000;');
    d.exec('PRAGMA journal_mode = WAL;');
    d.exec('PRAGMA synchronous = NORMAL;');
    d.exec('PRAGMA secure_delete = ON;');
    d.exec('PRAGMA temp_store = MEMORY;'); // no temporary file anywhere, for either place
    d.exec(`CREATE TABLE IF NOT EXISTS grow_drops (
      code       TEXT    PRIMARY KEY,
      encrypted  TEXT    NOT NULL,
      expires_at INTEGER NOT NULL,
      revoke_hash TEXT
    );`);
    // A file from before links could be revoked: its links keep a NULL there, and nothing revokes them.
    const columns = d.prepare('PRAGMA table_info(grow_drops)').all() as Array<{ name: string }>;
    if (!columns.some((c) => c.name === 'revoke_hash')) d.exec('ALTER TABLE grow_drops ADD COLUMN revoke_hash TEXT;');
    d.exec('CREATE INDEX IF NOT EXISTS idx_grow_exp ON grow_drops(expires_at);');
    // What was deleted just before the last stop may still be in the log.
    emptyLog(d);
    const swept = sweepExpired(d, Date.now()); // after a long stop the file may be full of expired links
    const store: Store = { db: d };
    shared()[place] = store;
    sweepLater(store, swept);
  } catch (e) {
    d.close();
    throw e;
  }
  return d;
}

/** Called once when the relay starts: opens the file and starts the clean-up, before any request. A relay that can't open it still starts and delivers mail. */
export function startGrowStore(): void {
  try {
    db('file');
  } catch (e) {
    console.error('grow store: the file could not be opened, so no Grow link can be made or opened:', e);
  }
}

function emptyLog(d: DatabaseSync): void {
  d.exec('PRAGMA wal_checkpoint(TRUNCATE);');
}

/** Remove the oldest expired links, at most SWEEP_MAX, and say how many. Each call creates one link at most, so what has expired always runs out. */
function sweepExpired(d: DatabaseSync, now: number): number {
  const swept = d.prepare('DELETE FROM grow_drops WHERE code IN (SELECT code FROM grow_drops WHERE expires_at <= ? ORDER BY expires_at LIMIT ?)').run(now, SWEEP_MAX);
  if (Number(swept.changes) > 0) emptyLog(d);
  return Number(swept.changes);
}

/** The next step: soon while the last one was full. It never keeps the process alive, and a step that fails is logged and tried again: an error in a timer would end the relay. */
function sweepLater(store: Store, lastSwept: number): void {
  const timer = setTimeout(() => {
    let swept = 0;
    try {
      swept = sweepExpired(store.db, Date.now());
    } catch (e) {
      console.error('grow store: clean-up failed, will try again:', e);
    }
    sweepLater(store, swept);
  }, lastSwept === SWEEP_MAX ? SWEEP_AGAIN_MS : SWEEP_EVERY_MS);
  timer.unref();
  store.timer = timer;
}

function newCode(): string {
  // Rejection sampling, so every letter is equally likely.
  const limit = 256 - (256 % ALPHABET.length);
  let code = '';
  while (code.length < CODE_LENGTH) {
    for (const b of crypto.getRandomValues(new Uint8Array(CODE_LENGTH))) {
      if (b < limit && code.length < CODE_LENGTH) code += ALPHABET[b % ALPHABET.length];
    }
  }
  return code;
}

export type GrowCreate = { ok: true; code: string; expiresAt: number } | { ok: false; reason: 'full' | 'share' };

const FIND = 'SELECT encrypted, expires_at FROM grow_drops WHERE code = ?';

/** The place an upload did NOT go to, to check that its code is free there too. Memory that was never used holds nothing. A file that can't be
 *  opened hands out nothing either, and it must not stop a link that doesn't need it. */
function otherPlace(keep: boolean): DatabaseSync | undefined {
  if (keep) return shared().memory?.db;
  try {
    return db('file');
  } catch {
    return undefined; // logged when the relay started, and by every request that does need the file
  }
}

/** Hold one encrypted card and return its code: in the file with `keep`, else in memory. `full` = over the number or the bytes this place may hold; nothing is removed to make room.
 *  `revokeHash` = revokeHashOf(token), for a link its maker can take back.
 *  `share` = the place would be more than half full, and `shareAllows`, which is asked only then, said no. */
export function createGrowDrop(encrypted: string, keep: boolean, now: number, code: () => string = newCode, shareAllows: () => boolean = () => true, revokeHash: string | null = null): GrowCreate {
  const cfg = growConfig();
  const d = db(keep ? 'file' : 'memory');
  const other = otherPlace(keep)?.prepare(FIND);
  sweepExpired(d, now);
  // Only live links count: expired ones may still be waiting for the sweep. octet_length reads each length from the record header, not the card itself.
  const held = d.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(octet_length(encrypted)), 0) AS b FROM grow_drops WHERE expires_at > ?').get(now) as { n: number; b: number };
  const [links, bytes, maxBytes] = [held.n + 1, held.b + Buffer.byteLength(encrypted), keep ? cfg.maxBytes : cfg.maxMemoryBytes];
  if (links > cfg.maxLinks || bytes > maxBytes) return { ok: false, reason: 'full' };
  if ((links * 2 > cfg.maxLinks || bytes * 2 > maxBytes) && !shareAllows()) return { ok: false, reason: 'share' };
  const expiresAt = now + GROW_TTL_MS;
  const insert = d.prepare('INSERT INTO grow_drops (code, encrypted, expires_at, revoke_hash) VALUES (?, ?, ?, ?) ON CONFLICT(code) DO NOTHING');
  for (let i = 0; i < CODE_TRIES; i++) {
    const c = code();
    if (other?.get(c)) continue;
    if (Number(insert.run(c, encrypted, expiresAt, revokeHash).changes) === 1) return { ok: true, code: c, expiresAt };
  }
  throw new Error('grow store: no free code');
}

/** The encrypted card for a code, or null when there is none or it has expired. Reading does not use it up. Memory first: what is there opens even without the file. */
export function readGrowDrop(code: string, now: number): string | null {
  const memory = shared().memory?.db;
  return (memory ? readFrom(memory, code, now) : null) ?? readFrom(db('file'), code, now);
}

function readFrom(d: DatabaseSync, code: string, now: number): string | null {
  const row = d.prepare(FIND).get(code) as { encrypted: string; expires_at: number } | undefined;
  sweepExpired(d, now);
  return row && row.expires_at > now ? row.encrypted : null;
}

/** What the relay keeps of a revoke token: SHA-256 of its text, in hex. The device sends this at creation and the token itself only to revoke. */
export const revokeHashOf = (token: string): string => createHash('sha256').update(token).digest('hex');

/** Delete the link with this code if `token` is the one whose hash came with it. Says nothing about whether there was such a link, and the route must not either. */
export function revokeGrowDrop(code: string, token: string): void {
  const hash = revokeHashOf(token);
  // A request without a proof must not be what puts the file on the disk: no file = no link in it.
  const file = shared().file || existsSync(growDbPath()) ? db('file') : undefined;
  for (const d of [shared().memory?.db, file]) {
    if (d && Number(d.prepare('DELETE FROM grow_drops WHERE code = ? AND revoke_hash = ?').run(code, hash).changes) > 0) emptyLog(d);
  }
}

/** Tests only: close both, so the next call opens the file again, and memory is empty, as after a restart. */
export function __closeGrowDbForTests(): void {
  for (const s of Object.values(shared())) {
    clearTimeout(s.timer);
    s.db.close();
  }
  globalThis.__growStore = undefined;
}
