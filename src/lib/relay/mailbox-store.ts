// src/lib/relay/mailbox-store.ts
// Return-channel mailbox: a persistent, recipient-keyed DELTA on the single-use dead-drop relay.
// The relay gains a mailbox + poll + ack WITHOUT becoming smart about the social graph
// (joint design §1/§5). It stores ONLY opaque blobs + relay-assigned ids —
// NO sender field, no edge-list (custody I-1). Sender identity + sender_signature live INSIDE the
// E2E-encrypted blob and are verified by the RECIPIENT on consume, never by the relay (§4).
//
// DURABLE (OPT-2): backed by a local SQLite file (node:sqlite, built into Node 22 — zero new dep,
// no native build on the node:22-alpine image) so a process restart no longer drops pending mail.
// Single-node, synchronous API → the public functions keep their exact SYNC signatures and
// custody-I-1 / I-4 semantics; only the storage substrate changes (Redis = scale-later, not now).
// At-rest posture (Flint co-verify): sealed opaque blobs only (no keys), schema carries NO sender /
// no edge (mailbox_id → blobs), ack-delete + TTL keep it ephemeral, DB file is 0600 in a 0700 dir,
// WAL journaling with autocheckpoint. The DB path is a DIRECTORY-mounted persistent volume in prod
// (RELAY_DB_PATH) — a directory mount, never a single-file bind (WAL writes -wal/-shm sidecars).

import { DatabaseSync } from 'node:sqlite';
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { mailboxConfig } from './mailbox-config';
import { safeEnvelopeId } from '@/lib/sync/dead-letter';

export interface Envelope {
  /** Relay-assigned unique id — the handle for ack-delete + client-side dedup. Unique within a mailbox. Over HTTP the relay
   *  ALWAYS assigns it (see depositEnvelope's clientEnvelopeId note). */
  envelope_id: string;
  /** Opaque payload (≤ maxPayloadBytes). The relay never reads or interprets this. */
  blob: string;
  deposited_at: number;
  expires_at: number;
}

/** Resolve the SQLite path. Prod: a DIRECTORY-mounted persistent volume (RELAY_DB_PATH). Tests:
 *  in-memory (fresh per process; reset between tests via resetMailboxStore). */
export function dbPath(): string {
  const p = process.env.RELAY_DB_PATH;
  if (p && p.length > 0) return p;
  // Prod default: an ABSOLUTE path under the mounted persistent-volume directory (/data/relay).
  // Always a real file → no silent in-memory fallback if the env is unset (that would resurrect the
  // exact restart-drops-mail bug OPT-2 closes). Tests opt into ':memory:' via RELAY_DB_PATH
  // explicitly (the test runner does NOT set NODE_ENV).
  return '/data/relay/mailbox.sqlite';
}

let _db: DatabaseSync | undefined;

function db(): DatabaseSync {
  if (_db) return _db;
  const path = dbPath();
  if (path !== ':memory:') {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  }
  const d = new DatabaseSync(path);
  // At an overlapping restart another process can hold the write lock while this one opens: wait up to 2 s for it,
  // as grow-store.ts does, instead of failing the first request with "database is locked".
  d.exec('PRAGMA busy_timeout = 2000;');
  // Durability + concurrent-reader posture; autocheckpoint folds the WAL back periodically.
  d.exec('PRAGMA journal_mode = WAL;');
  d.exec('PRAGMA synchronous = NORMAL;');
  d.exec('PRAGMA wal_autocheckpoint = 1000;');
  // A deleted letter is overwritten in the file, not only unlinked. Whether SQLite does this by default depends on how it was built.
  d.exec('PRAGMA secure_delete = ON;');
  // custody I-1 schema: mailbox_id → opaque blobs. NO sender column, NO edge. Composite PK
  // (mailbox_id, envelope_id) so the same client id in two mailboxes never collides, and
  // retry-dedup is scoped to the recipient's mailbox (Apollo's upsert-by-envelope_id contract).
  d.exec(`CREATE TABLE IF NOT EXISTS envelopes (
    mailbox_id   TEXT    NOT NULL,
    envelope_id  TEXT    NOT NULL,
    blob         TEXT    NOT NULL,
    deposited_at INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, envelope_id)
  );`);
  d.exec('CREATE INDEX IF NOT EXISTS idx_mailbox_exp ON envelopes(mailbox_id, expires_at);');
  // For the clean-up, which asks by time alone: the index above starts with the mailbox and can't answer it, so without this one
  // every sweep read the whole table.
  d.exec('CREATE INDEX IF NOT EXISTS idx_envelopes_exp ON envelopes(expires_at);');
  // For a page of a poll, which asks for the next envelopes of one mailbox in the order of arrival: every index row ends in the rowid, so this one holds them in that order and a page needs no sort.
  d.exec('CREATE INDEX IF NOT EXISTS idx_mailbox_arrival ON envelopes(mailbox_id);');
  keepTotals(d, path);
  if (path !== ':memory:') {
    try { chmodSync(path, 0o600); } catch { /* best-effort; dir is 0700 */ }
  }
  logHoldsDeleted = !emptyLog(d); // what was deleted just before the last stop may still be in the log
  _db = d;
  sweepLater(d, 0);
  return d;
}

// ── What each mailbox holds ──
declare global {
  // The file whose totals were recounted in this process. Next.js bundles each route with its own copy of this module and its own connection; one recount is enough for all of them.
  // eslint-disable-next-line no-var
  var __mailboxTotalsCounted: string | undefined;
}

/** What the smallest letter counts for: a mailbox has a limit in bytes and none in letters, and near-empty ones cost a row each all the same. */
export const LETTER_MIN_BYTES = 1024;
/** What one letter counts for. ONE rule for the total, the count at start, the expired ones and the deposit (letterCharge): a second version of it would let them drift apart. */
const chargeSql = (blob: string) => `MAX(octet_length(${blob}), ${LETTER_MIN_BYTES})`;
const letterCharge = (blob: string) => Math.max(Buffer.byteLength(blob), LETTER_MIN_BYTES);

/**
 * One row per mailbox that holds a letter: the bytes it is charged for, so that a deposit costs the same whatever is held. Two triggers change it in the statement that adds or removes the letter, so no
 * writer can forget it. The row of an emptied mailbox goes with its last letter: this must not become a list of every mailbox that ever got mail.
 * A letter that has expired is in it until the clean-up takes it; mailboxBytesHeld takes those off. The first opening in a process makes both triggers new and counts again from the letters,
 * in one transaction: so a file whose triggers count by another version's rule goes by this one's.
 */
function keepTotals(d: DatabaseSync, path: string): void {
  const first = path === ':memory:' || globalThis.__mailboxTotalsCounted !== path;
  d.exec('BEGIN IMMEDIATE');
  try {
    if (first) d.exec('DROP TRIGGER IF EXISTS envelopes_total_add; DROP TRIGGER IF EXISTS envelopes_total_take;');
    d.exec('CREATE TABLE IF NOT EXISTS mailbox_totals (mailbox_id TEXT PRIMARY KEY NOT NULL, bytes INTEGER NOT NULL) WITHOUT ROWID;');
    d.exec(`CREATE TRIGGER IF NOT EXISTS envelopes_total_add AFTER INSERT ON envelopes BEGIN
      INSERT INTO mailbox_totals (mailbox_id, bytes) VALUES (NEW.mailbox_id, ${chargeSql('NEW.blob')}) ON CONFLICT (mailbox_id) DO UPDATE SET bytes = bytes + excluded.bytes;
    END;`);
    d.exec(`CREATE TRIGGER IF NOT EXISTS envelopes_total_take AFTER DELETE ON envelopes BEGIN
      UPDATE mailbox_totals SET bytes = bytes - ${chargeSql('OLD.blob')} WHERE mailbox_id = OLD.mailbox_id;
      DELETE FROM mailbox_totals WHERE mailbox_id = OLD.mailbox_id AND bytes <= 0;
    END;`);
    if (first) {
      d.exec('DELETE FROM mailbox_totals');
      d.exec(`INSERT INTO mailbox_totals (mailbox_id, bytes) SELECT mailbox_id, SUM(${chargeSql('blob')}) FROM envelopes GROUP BY mailbox_id`);
    }
    d.exec('COMMIT');
  } catch (e) {
    d.exec('ROLLBACK');
    throw e;
  }
  globalThis.__mailboxTotalsCounted = path;
}

/** Most expired letters one deposit adds up. */
export const EXPIRED_MAX = 1024;
/** The expired letters the clean-up hasn't taken yet, the oldest EXPIRED_MAX of them: found by date in the index of this mailbox, so it costs neither what is held nor what has piled up. */
export const EXPIRED_SQL = `SELECT COALESCE(SUM(c), 0) AS b FROM (SELECT ${chargeSql('blob')} AS c FROM envelopes WHERE mailbox_id = ? AND expires_at <= ? ORDER BY expires_at LIMIT ${EXPIRED_MAX})`;

/**
 * What the letters this mailbox holds that have not expired are charged for, in bytes. 0 for one that is empty or was never used.
 * With more than EXPIRED_MAX expired ones it says too much, until the clean-up has caught up: never too little.
 */
export function mailboxBytesHeld(mailboxId: string, now: number): number {
  const d = db();
  const row = d.prepare('SELECT bytes FROM mailbox_totals WHERE mailbox_id = ?').get(mailboxId) as { bytes: number } | undefined;
  return row ? row.bytes - (d.prepare(EXPIRED_SQL).get(mailboxId, now) as { b: number }).b : 0;
}

/** Whether a letter charged `bytes` fits. The expired ones are only asked about when it does not fit with them counted in. */
function hasRoom(d: DatabaseSync, mailboxId: string, bytes: number, now: number, cap: number): boolean {
  const all = d.prepare('SELECT bytes FROM mailbox_totals WHERE mailbox_id = ?').get(mailboxId) as { bytes: number } | undefined;
  return (all?.bytes ?? 0) + bytes <= cap || mailboxBytesHeld(mailboxId, now) + bytes <= cap;
}

/** True while the write-ahead log may still hold letters that were deleted. */
let logHoldsDeleted = false;

/** False if a reader held the log, so that it could not be emptied now. */
function emptyLog(d: DatabaseSync): boolean {
  d.exec('PRAGMA busy_timeout = 0;'); // never wait here: every request stands behind this on the one thread, and the next step tries again
  try {
    return (d.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as { busy: number }).busy === 0;
  } finally {
    d.exec('PRAGMA busy_timeout = 2000;');
  }
}

/** One clean-up step: remove what has expired, then empty the log if anything was deleted since the last time, by this step or by an ack.
 *  Here and not in the ack itself: it waits for the disk, and a request must not. So a deleted letter can stay in the log for about a minute. */
export function cleanUpStep(d: DatabaseSync, now: number): number {
  const swept = sweepExpired(d, now);
  if (swept > 0) logHoldsDeleted = true;
  if (logHoldsDeleted) logHoldsDeleted = !emptyLog(d);
  return swept;
}

/** Most envelopes one clean-up step removes: a step must stay short, because every request waits behind it on the one thread. */
export const SWEEP_MAX = 500;
/** The wait after a step that found less than a full batch, and after a full one. */
const SWEEP_EVERY_MS = 60_000;
const SWEEP_AGAIN_MS = 1_000;

/**
 * Backstop TTL GC (ack-delete is primary): remove the oldest expired envelopes, at most SWEEP_MAX, and say how many.
 * NEVER called by a request: what a request costs must not depend on how much mail the relay holds for others. An expired envelope
 * can therefore stay on disk about a minute longer; every read below asks for `expires_at > now`, so nobody is handed one.
 */
export function sweepExpired(d: DatabaseSync, now: number): number {
  const swept = d
    .prepare('DELETE FROM envelopes WHERE rowid IN (SELECT rowid FROM envelopes WHERE expires_at <= ? ORDER BY expires_at LIMIT ?)')
    .run(now, SWEEP_MAX);
  return Number(swept.changes);
}

/** The next step: soon while the last one was full. It never keeps the process alive, it ends with its connection, and a step that
 *  fails is logged and tried again: an error in a timer would end the relay. */
function sweepLater(d: DatabaseSync, lastSwept: number): void {
  const timer = setTimeout(() => {
    if (_db !== d) return;
    let swept = 0;
    try {
      swept = cleanUpStep(d, Date.now());
    } catch (e) {
      console.error('mailbox store: clean-up failed, will try again:', e);
    }
    sweepLater(d, swept);
  }, lastSwept === SWEEP_MAX ? SWEEP_AGAIN_MS : SWEEP_EVERY_MS);
  timer.unref();
}

/** Test-only: the open connection, to run a clean-up step by hand and to read query plans. */
export function __dbForTests(): DatabaseSync {
  return db();
}

/** Test-only reset (replaces the old getMailboxStore().clear()). Truncates all mailboxes. */
export function resetMailboxStore(): void {
  db().exec('DELETE FROM envelopes');
}

/** Test-only: close + drop the connection so the next access reopens from disk — lets a durability
 *  test prove mail survives a simulated process restart (file-backed path only). */
export function __closeDbForTests(): void {
  if (_db) {
    _db.close();
    _db = undefined;
    globalThis.__mailboxTotalsCounted = undefined; // a new process counts again
  }
}

export type DepositResult = { ok: true } | { ok: false; status: 400 | 413 | 429 };

/**
 * Deposit one opaque envelope into a mailbox (lazy-create).
 *
 * The OUTCOME is uniform w.r.t. the recipient's mailbox state (I-4 deposit-side, §4): a depositor
 * cannot probe whether R's mailbox exists / is empty / has mail. The ONLY mailbox-state-dependent
 * signal is the at-cap 429 — a bounded I-4 residual: it leaks only the coarse "at-capacity" fact,
 * never who/read-state, and probing it requires filling a stranger's mailbox to cap (itself
 * rate-limited + costly).
 *
 * (400/413 are request-shape errors — about the deposit itself, NOT R's mailbox state.)
 *
 * NOT REACHABLE OVER HTTP (lane:svrnty #2310-#2315): the deposit route (app/api/relay/envelope/route.ts) never passes
 * `clientEnvelopeId`, so every envelope that arrives over the network gets a relay-assigned random id, and a depositor cannot
 * choose or reuse one. #720 v5.2's malformed-id rule and #318's held-frame schedule rely on that. The parameter below is
 * internal/test-only; wiring it into the route trips envelope-id-relay-assigned.test.ts on purpose (re-check v5.2 first).
 *
 * `clientEnvelopeId` (optional, the designed-but-unwired retry-dedup contract): when a caller supplies a STABLE id,
 * a retry with the same (mailbox, id) is IDEMPOTENT — returns ok:true without a second row and
 * without re-counting against cap. Absent → the relay assigns a random id (every HTTP deposit today). The
 * idempotent-OK is uniform with a fresh OK (no read-state leak). [Flint co-verified GREEN: the only
 * residual is AT-CAP + OWN-MESSAGE — the dedup SELECT ignores expired rows, so re-depositing a
 * still-PENDING X returns ok (dedup, pre-cap) while a consumed/expired X returns 429, letting a
 * sender learn ONLY whether their OWN X is still-pending (vs gone — consumed-vs-expired ambiguous),
 * and ONLY when the mailbox is at cap. A sub-case of the already-accepted cap-429 residual; moving
 * dedup after cap would break idempotent-retry-at-cap (the reliability regression OPT-2 exists to
 * kill), so accepted as-is. Cross-sender UUID collision ≈ 2^-122, negligible.]
 */
export function depositEnvelope(
  mailboxId: string,
  blob: string,
  now: number,
  clientEnvelopeId?: string,
): DepositResult {
  const cfg = mailboxConfig();
  if (!mailboxId || typeof mailboxId !== 'string') return { ok: false, status: 400 };
  if (!blob || typeof blob !== 'string') return { ok: false, status: 400 };
  if (blob.length > cfg.maxPayloadBytes) return { ok: false, status: 413 };

  // §5.1 LAUNCH seam (config-driven, NOT built for 9/10): under the svrnty.is nursery profile
  // (cfg.inviteRequired), mailbox CREATION is gated behind an explicit owner-claim carrying an
  // invite_token+chain. A deposit to an as-yet-UNCLAIMED mailbox is still ACCEPTED UNIFORMLY —
  // buffered + TTL'd + unreadable until claimed — and is NEVER rejected: rejecting would reintroduce
  // exactly the occupancy-oracle / silent-drop that the uniform-ack design closes. The demo/family
  // profile (inviteRequired=false, default) lazy-creates on first deposit below. Referenced here so
  // the policy branch reads config, not a literal — the image never forks (Invariant 8).
  void cfg.inviteRequired;

  const d = db();

  // A client-chosen id must pass the SAME rule the consumer applies (#720 v5.2 E1: hardening; the consume side's check is the
  // real guard, since any relay can hand back any id). No route passes one today; whoever wires it inherits this. Absent → ours.
  if (clientEnvelopeId !== undefined && safeEnvelopeId(clientEnvelopeId) === null) return { ok: false, status: 400 };
  const envId = clientEnvelopeId ?? crypto.randomUUID();

  // Retry-dedup (Apollo): a re-deposit of the same (mailbox, envelope_id) is idempotent — already
  // stored + already counted, so return OK without a duplicate row (uniform with a fresh OK).
  const existing = d
    .prepare('SELECT expires_at FROM envelopes WHERE mailbox_id = ? AND envelope_id = ?')
    .get(mailboxId, envId) as { expires_at: number } | undefined;
  if (existing && existing.expires_at > now) return { ok: true };

  // Per-mailbox cap in bytes → 429 at-cap (documented bounded I-4 residual).
  if (!hasRoom(d, mailboxId, letterCharge(blob), now, cfg.mailboxBytesCap)) return { ok: false, status: 429 };
  // And in envelopes, only where the operator asks for it: it counts every one that is held, so it costs more the fuller the mailbox is. Same 429.
  if (cfg.cap > 0 && (d.prepare('SELECT COUNT(*) AS c FROM envelopes WHERE mailbox_id = ? AND expires_at > ?').get(mailboxId, now) as { c: number }).c >= cfg.cap) return { ok: false, status: 429 };

  // The same id, expired but not cleaned up yet, is gone for everybody: it makes room for the new one.
  if (existing) d.prepare('DELETE FROM envelopes WHERE mailbox_id = ? AND envelope_id = ? AND expires_at <= ?').run(mailboxId, envId, now);
  d.prepare(
    'INSERT INTO envelopes (mailbox_id, envelope_id, blob, deposited_at, expires_at) VALUES (?, ?, ?, ?, ?)',
  ).run(mailboxId, envId, blob, now, now + cfg.envelopeTtlMs);
  return { ok: true };
}

/**
 * Non-destructive poll (owner-only — the route enforces owner-auth BEFORE calling this).
 * Returns the pending envelopes as `{envelope_id, blob, expires_at}` in the order of arrival, the first WHOLE_POLL_BYTES of them: a caller that asks without a place (an older client) gets the
 * rest once it has acked these. Never the whole of a full mailbox: that would be one answer of its limit in bytes, made on the relay's one thread. `expires_at` (ms) is the stored column every
 * read and the clean-up go by, so it IS the moment the relay stops handing the envelope out; a client must show this, never its own first-poll time + TTL
 * (the TTL runs from deposit). A never-used mailbox reads as empty (`[]`), indistinguishable to the owner from a drained one —
 * and never reachable by a non-owner at all.
 */
export function pollMailbox(mailboxId: string, now: number): Array<{ envelope_id: string; blob: string; expires_at: number }> {
  const d = db();
  const all: Array<{ envelope_id: string; blob: string; expires_at: number }> = [];
  let from = 0;
  let bytes = 0;
  for (;;) {
    const next = nextInOrder(d, mailboxId, from, now, all.length > 0 ? WHOLE_POLL_BYTES - bytes : Infinity);
    if (next.page.length === 0) return all;
    all.push(...next.page);
    from = next.last;
    bytes += next.bytes;
  }
}

/** The next envelopes in the order of arrival. The index is named, so that the choice is not SQLite's: by the date index each page would read and sort everything the mailbox holds. */
export const PAGE_SQL = 'SELECT rowid AS r, octet_length(blob) AS b FROM envelopes INDEXED BY idx_mailbox_arrival WHERE mailbox_id = ? AND expires_at > ? AND rowid > ? ORDER BY rowid LIMIT ?';

/** One page of what came in after the rowid `from`: `last` is the rowid it ends on. Nothing that takes it past `room` bytes, not even the first one. */
function nextInOrder(d: DatabaseSync, mailboxId: string, from: number, now: number, room = Infinity): { page: Array<{ envelope_id: string; blob: string; expires_at: number }>; last: number; bytes: number } {
  // Sizes first (octet_length reads a header, not the letter), then only the letters that fit.
  const next = d.prepare(PAGE_SQL).all(mailboxId, now, from, POLL_PAGE_ROWS) as Array<{ r: number; b: number }>;
  const read = d.prepare('SELECT envelope_id, blob, expires_at FROM envelopes WHERE rowid = ?');
  const page: Array<{ envelope_id: string; blob: string; expires_at: number }> = [];
  let last = from;
  let bytes = 0;
  for (const { r, b } of next) {
    if (bytes + b > room || (page.length > 0 && bytes + b > POLL_PAGE_BYTES)) break;
    const e = read.get(r) as { envelope_id: string; blob: string; expires_at: number };
    page.push({ envelope_id: e.envelope_id, blob: e.blob, expires_at: e.expires_at });
    last = r;
    bytes += b;
  }
  return { page, last, bytes };
}

/** Most bytes a poll without a place hands out, unless the first envelope alone is larger. */
export const WHOLE_POLL_BYTES = 16 * 1024 * 1024;

/** One page of {@link pollMailboxPage}: at most this many envelopes, and at most this many bytes unless the first one alone is larger. */
export const POLL_PAGE_ROWS = 48;
export const POLL_PAGE_BYTES = 1024 * 1024;

/**
 * One page of the same poll, for an owner who never acks and keeps a place instead: what came in after the envelope named by `after`, oldest
 * first. An id this mailbox does not hold (empty, expired, never there) = from the start. An empty page = nothing more.
 *
 * In the order of arrival (rowid), not of `deposited_at`: when the server's clock is set back, a new envelope can carry an earlier time than the
 * reader's place, and would never be handed out. While the envelope at that place is held, every later one gets a higher rowid.
 * The rowid stays in here: it counts the deposits of the whole relay.
 */
export function pollMailboxPage(mailboxId: string, after: string, now: number): Array<{ envelope_id: string; blob: string; expires_at: number }> {
  const d = db();
  const place = d.prepare('SELECT rowid AS r FROM envelopes WHERE mailbox_id = ? AND envelope_id = ? AND expires_at > ?').get(mailboxId, after, now) as { r: number } | undefined;
  return nextInOrder(d, mailboxId, place?.r ?? 0, now).page;
}

/** The `+` keeps SQLite from walking the whole mailbox by date: each letter is looked up by its id, so an ack costs the same whatever else is held. */
export const ackSql = (ids: number): string => `DELETE FROM envelopes WHERE mailbox_id = ? AND +expires_at > ? AND envelope_id IN (${Array(ids).fill('?').join(',')})`;

/** Ack-delete (owner-only). Removes the listed ids from the mailbox. Returns the count removed. */
export function ackDelete(mailboxId: string, envelopeIds: string[], now: number): number {
  const d = db();
  if (!Array.isArray(envelopeIds) || envelopeIds.length === 0) return 0;
  const res = d
    .prepare(ackSql(envelopeIds.length))
    .run(mailboxId, now, ...envelopeIds);
  if (Number(res.changes) > 0) logHoldsDeleted = true;
  return Number(res.changes);
}
