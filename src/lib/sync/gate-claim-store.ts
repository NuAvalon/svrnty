// src/lib/sync/gate-claim-store.ts
// The PERSISTED replay store for the v2 gate, slice RS-1: the PURE state machine over injected ports. No storage, no clock, no randomness, no network, no importer yet.
//
// WHY IT EXISTS. The in-memory store (createGateReplayStore) forgets on every reload, so every reload reopens replay for every unexpired envelope. This store keeps one claim row per message.
//   key  K = HMAC-SHA256(salt, label || pass id (16) || msg nonce (16)), fixed width, domain separated. The salt is ONE sealed record per owner. The 16-byte nonce is random per message and is kept
//        nowhere else once the message is gone, so a stored K cannot be joined to the book even by someone who holds the salt and the book. No pass id, nonce, sender or body is ever stored.
//   row  `gc:<owner>:<tag>:<K>`, owner = the canonical 64-hex fingerprint, tag = first 8 bytes of HMAC(salt, tag label): one owner's rows under one salt are one key range, and without the salt a
//        tag names no one. The owner is in clear (as in gc_salt:<owner>) so that this owner's rows under ANOTHER tag are computable without any old salt: that is what lets an orphan sweep exist.
//   value (sealed by the caller's seal, never read here in the clear): { st: 'pending' | 'done', until: keep-until epoch, leaseUntil: ms, env: the envelope that took the claim, by: the pass's tag }.
//   by   = first 8 bytes of HMAC(salt, own label || pass id), INSIDE the sealed value: a copied, locked disk shows a row count per owner, as before, and nothing per contact. It goes with the salt.
//
// NO CONTACT CAN USE THE STORE UP. A full store refuses everybody's mail, so from HALF full on one pass may hold at most a SHARE of the rows; a new message over it is answered 'pass-full' BEFORE its row
// is written (or the refusals themselves would fill the store). Under half nobody is refused. The count per pass is in memory only and is made by tidy(), which opens every row once per unlock; until
// it has run nobody is refused. Two tabs count apart, so the share may be passed by a little.
//
// tidy() ALSO FREES the rows no pass can use any more: those of a pass that is not in the owner's book (a Block, a Remove, a set that ended), and the expired ones. THE ORDER MATTERS: it opens a piece of rows
// FIRST and reads the book AFTER that, right before the delete. A pass is in the book before its first row exists, so a row whose pass is missing then belongs to a pass that has left; a pass id is 16 fresh
// random bytes and never comes back by an Unblock or a new link. (A backup from before the Remove, loaded on the same phone, does bring it back: a restored phone has no rows for anybody either.)
// Expired is judged by the caller's epoch over the WHOLE range, so a clock far ahead would empty the store: without a clock somebody has checked the caller gives null (live-book-poll.ts).
// It asks the BOOK, not the button, so no Remove or Block has to tell it anything, and nothing is written down: stopped by a lock or a reload, the first tidy after the next unlock does it all.
//
// claim() answers 'won' | 'duplicate' | 'busy' | 'pass-full' and THROWS on every fault. It never answers a bare false: false would read as "duplicate", be acked, and lose a legitimate message.
//   absent                                  -> add() one pending row: 'won'. Of two concurrent add()s exactly one wins; that is the whole cross-tab atomicity.
//   past its keep-until epoch (any state)   -> free again: taken over, 'won' (an expired record never blocks).
//   done                                    -> 'duplicate' (safe to ack).
//   pending, lease live                     -> 'busy' (another tab is mid-apply: NOT acked, retried).
//   pending, lease expired, SAME envelope   -> taken over, 'won' (a worker that died before the save; the retry is the same envelope).
//   pending, lease expired, OTHER envelope  -> 'duplicate' (the same claim key from a different envelope IS a replay).
// settle() flips pending -> done for the envelope that holds the row; the caller runs it after the store save and before the ack.
//
// Every write that must be atomic is ONE port call, and the port is where one IndexedDB transaction lives: the sealed value is built BEFORE the call (an awaited WebCrypto call inside a
// transaction would let it auto-commit), so add() and the compare-and-swap never await anything but their own request.

import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export const CLAIM_KEY_LABEL = 'svrnty:gate-claim:v1';
export const CLAIM_TAG_LABEL = 'svrnty:gate-claim-tag:v1';
export const CLAIM_PASS_LABEL = 'svrnty:gate-claim-pass:v1';
export const CLAIM_ROW_PREFIX = 'gc:';
/** The owner segment of every row key: the CANONICAL fingerprint (strict 64 lower-case hex), so a mistyped owner can never open a second range that a sweep would not see. */
export const CLAIM_OWNER_PATTERN = /^[0-9a-f]{64}$/;
export const CLAIM_SALT_BYTES = 32;
export const CLAIM_PASS_ID_BYTES = 16;
export const CLAIM_NONCE_BYTES = 16;
/** The most claim rows one owner holds. A store full of them THROWS (a fault), exactly like the in-memory store. */
export const CLAIM_CAP = 100_000;
/** How long a pending row says "another tab is applying this". It must exceed the longest apply; it only bounds 'busy'. Too SHORT: two tabs both apply one message. Too LONG: a crashed apply is retried late. */
export const CLAIM_LEASE_MS = 5 * 60 * 1000;
export const CLAIM_MAX_ATTEMPTS = 5;
/** The most rows one prune opens: each row is sealed, so a prune pays one decrypt per row it looks at. */
export const CLAIM_PRUNE_BUDGET = 2_000;
/** From cap / CLAIM_PRESSURE rows on, one pass may hold at most cap / CLAIM_SHARE of them (50,000 and 10,000 with the default cap). */
export const CLAIM_PRESSURE = 2;
export const CLAIM_SHARE = 10;
/** The longest listing a database takes (an unsigned 32-bit count): tidy asks for every row. */
const ALL_ROWS = 0xffffffff;
/** How many rows tidy opens before it pauses: opening 500 at a time held a slowed browser for over a second. */
export const CLAIM_TIDY_PIECE = 50;
const ENV_MAX_CHARS = 512;

/** 'pass-full' = the store is under pressure and this pass holds its share: nothing was written, and it is not a fault of this device. */
export type ClaimAnswer = 'won' | 'duplicate' | 'busy' | 'pass-full';

export interface ClaimRecord {
  st: 'pending' | 'done';
  until: number;
  leaseUntil: number;
  env: string;
  /** Whose row it is: claimPassTagHex, 16 hex. Never the pass id. */
  by: string;
}

/** The rows. `raw` is whatever the store returned for a row: it is the compare token of cas()/remove(), never interpreted here. */
export interface ClaimRows {
  /** ONE atomic add: 'added' or 'exists' (a unique-key violation). Any other failure THROWS. */
  /**
   * Add the row only if it is ABSENT AND the salt row is still exactly `token` (the sealed row as load() returned it), in ONE transaction. 'stale' = the salt row is no longer `token` (another tab rotated
   * or replaced it): nothing was written. The sealed value is computed BEFORE this call: a transaction that awaited a seal would auto-commit and split the check from the write.
   */
  add(key: string, sealed: unknown, token: ClaimSaltToken): Promise<'added' | 'exists' | 'stale'>;
  get(key: string): Promise<unknown | null>;
  /** Replace the row only if it still holds `expected` (compared in the same transaction). 'lost' = the row changed. When `token` is given the salt row must ALSO still be `token`: 'stale' = it is not. No token = the settle path (a wrong prefix finds no row). */
  cas(key: string, expected: unknown, next: unknown, token?: ClaimSaltToken): Promise<'ok' | 'lost' | 'stale'>;
  /** Delete the row only if it still holds `expected`. */
  remove(key: string, expected: unknown): Promise<boolean>;
  count(prefix: string): Promise<number>;
  keys(prefix: string, limit: number): Promise<string[]>;
  /** The keys under `range` that are NOT under `keep`, at most `limit`: the two ranges around `keep`, so the budget is spent on candidates only (a current tag that sorts first and holds more rows than the budget cannot starve the sweep). */
  keysOutside(range: string, keep: string, limit: number): Promise<string[]>;
  /** Delete exactly these keys only if the salt row is still exactly `token`, in ONE transaction. 'stale' = it is not: nothing was deleted. */
  removeAllIfSalt(keys: string[], token: ClaimSaltToken): Promise<'ok' | 'stale'>;
}

/** The salt row is PRESENT but fails AUTHENTICATION (or does not parse): the store's key changed or the row was damaged. Never raised for a locked key or an engine fault: those are plain faults. */
export class ClaimSaltCorrupt extends Error {
  constructor(message = 'the replay salt row does not authenticate') {
    super(message);
    this.name = 'ClaimSaltCorrupt';
  }
}

/**
 * The salt row changed between this claim's key derivation and its commit (another tab rotated or replaced it, or this tab did): NOTHING was decided. A FAULT, never an answer: the envelope is held and
 * retried, and the retry reloads the new salt and wins ONCE. It must never be mapped to 'duplicate' or 'busy'.
 */
export class ClaimSaltStale extends Error {
  constructor(message = 'the replay salt changed under the claim: nothing was decided') {
    super(message);
    this.name = 'ClaimSaltStale';
  }
}

/**
 * The salt row's GENERATION: the sealed row exactly as the port read it, opaque to the store. Every seal draws a fresh IV, so a rotation or a re-seal can never reproduce the old bytes (no ABA; only
 * raw database write access could put the old row back, and that is far worse already). Compared by its FULL VALUE, never by object identity (a database hands back a fresh clone on every read).
 */
export type ClaimSaltToken = unknown;

/** What load() returns: the salt AND the token of the very row it was read from. */
export interface LoadedSalt {
  salt: Uint8Array;
  token: ClaimSaltToken;
}

/** The sealed per-owner salt. */
export interface ClaimSalt {
  /** null = ABSENT only. THROWS ClaimSaltCorrupt for a row that is there and does not authenticate; any other failure is a plain throw. Returns a FRESH salt copy on every call (the store zeroes what it is handed). */
  load(): Promise<LoadedSalt | null>;
  /** ONE compare-and-swap on the very row load() just rejected: store `fresh` (copied) in its place. false = the row changed first (another tab replaced it): the caller reloads. */
  replaceCorrupt(fresh: Uint8Array): Promise<boolean>;
  /** ONE atomic add of the salt record: true = stored, false = one is already there. */
  create(salt: Uint8Array): Promise<boolean>;
  /** ONE transaction: if the range under `prefix` holds NO row and the stored salt still equals `expected`, store `next`. false = not empty, or the salt changed. */
  rotateIfEmpty(prefix: string, expected: Uint8Array, next: Uint8Array): Promise<boolean>;
  /** Delete every row under `prefix` and the salt record (an identity's deletion: the one case where the salt goes with the rows). */
  purge(prefix: string): Promise<void>;
}

export interface ClaimDeps {
  /** The canonical fingerprint of the identity this store belongs to. */
  owner: string;
  rows: ClaimRows;
  salt: ClaimSalt;
  /** `rowKey` is the row this value is sealed FOR: a sealer must bind it (AAD), so a value moved to another key does not open. */
  seal(value: ClaimRecord, rowKey: string): Promise<unknown>;
  /**
   * The record, or null when the row is CORRUPT: its authentication fails or its plaintext is not a record. It THROWS for anything else (the crypto engine failing, a locked session key):
   * that is a transient FAULT, never "corrupt", so nothing is deleted on it.
   */
  open(raw: unknown, rowKey: string): Promise<unknown | null>;
  /** Milliseconds, for the lease only. */
  now(): number;
  random(bytes: number): Uint8Array;
  cap?: number;
  leaseMs?: number;
}

export interface ClaimArgs {
  passId: Uint8Array;
  nonce: Uint8Array;
  /** The identity of the envelope asking (the session's `epk.nonce`): only the envelope that took a row may take it over after its lease. */
  env: string;
  nowEpoch: number;
  keepUntilEpoch: number;
}

export type SettleArgs = Omit<ClaimArgs, 'keepUntilEpoch'>;

/** One letter of a page: what claim() is asked with, without the clock, which is read once for the page. */
export type PageLetter = Omit<ClaimArgs, 'nowEpoch'>;

/**
 * What takePage() says about one letter. 'taken' = its mark is on disk, in the same commit as what `write` put there. 'repeat' = claim()'s 'duplicate'. 'store-full' = where claim() throws because
 * the store is full of live records. 'left' = `write` chose not to keep it, and no mark was written.
 */
export type PageAnswer = 'taken' | 'repeat' | 'busy' | 'pass-full' | 'store-full' | 'left';

/** One mark to be written: only if its place still holds exactly `expected` (null = empty). `sealed` is sealed for `key`. */
export interface PageMark {
  key: string;
  expected: unknown | null;
  sealed: unknown;
}

/**
 * How `write` ended. 'ok' = ONE commit holds the marks of the `kept` letters and everything `write` wanted beside them. 'mark' / 'salt' = that place, or the salt row, was no longer what was read: nothing was
 * written. 'stop' = `write` gave up for a reason of its own, and nothing was written.
 */
export type PageWrite = { end: 'ok'; kept: readonly number[] } | { end: 'mark' | 'salt' | 'stop' };

export interface TakePageArgs {
  letters: readonly PageLetter[];
  nowEpoch: number;
  /**
   * Commit the page. `free` = the letters (by index) whose mark may be written; `mark` seals the marks of those it keeps, and must be awaited BEFORE the transaction opens. The commit compares `token` with
   * the salt row and every mark's place, all in one transaction. A throw is a fault: nothing was decided. It may be called more than once.
   */
  write: (free: readonly number[], mark: (kept: readonly number[]) => Promise<PageMark[]>, token: ClaimSaltToken) => Promise<PageWrite>;
}

export interface TidyArgs {
  /** null = nobody has checked this phone's clock now: nothing counts as expired, and only the rows of passes that have left go. */
  nowEpoch: number | null;
  /** The ids of the passes in the owner's book NOW, 32 lower-case hex each. Asked again for every piece. It must THROW when the book cannot be read: an unreadable book is never an empty one. */
  passIds: () => Promise<readonly string[]>;
  /** Between two pieces: lets the screen breathe. */
  pause: () => Promise<void>;
}

export interface GateClaimStore {
  claim(a: ClaimArgs): Promise<ClaimAnswer>;
  settle(a: SettleArgs): Promise<void>;
  /**
   * claim() and settle() for a whole page at once: the marks are written as 'done', by `write`, in ONE commit with the letters themselves. A mark that is already there gets the answer claim() gives. null =
   * `write` stopped. A page with nothing to keep never calls `write`. Throws on every fault, as claim() does, and then no mark was written.
   */
  takePage(a: TakePageArgs): Promise<PageAnswer[] | null>;
  /**
   * Delete this owner's expired rows AND its corrupt rows, opening at most CLAIM_PRUNE_BUDGET, and return how many were deleted. It walks ONLY the owner's own key range (rows of another identity
   * are sealed under another key and would all look corrupt). A corrupt row is deleted, not thrown on: one bad row must not stall every claim at the cap; the cost is that one hash's replay
   * protection is gone until its envelope expires. A THROW from open() (an engine fault, a locked key) deletes nothing and throws.
   */
  prune(nowEpoch: number): Promise<number>;
  /** Counts since the last call, then cleared: { 'pruned-corrupt': n } when a prune deleted n corrupt rows; { 'store-reset': n } when a salt that failed authentication was replaced. */
  takeCounts(): Record<string, number>;
  /** A new salt, ONLY when the store holds no row at all. Throws when it does not. */
  rotateSalt(nowEpoch: number): Promise<void>;
  /**
   * Delete this owner's rows that sit under a tag that is NOT the current one (what a store-reset leaves behind), at most CLAIM_PRUNE_BUDGET per call; `more` = the listing hit the budget. They need no decrypt:
   * the decision is made on the KEY alone, and only keys of the exact shape gc:<owner>:<16 hex>:<64 hex> are deleted (anything else under the owner prefix is left and counted). The delete is conditioned on the salt
   * row still being the token the prefix was read with, so a tab holding a STALE salt cannot delete a NEWER tag's live rows: it throws ClaimSaltStale and deletes nothing.
   */
  sweepOrphans(): Promise<{ removed: number; more: boolean }>;
  /**
   * Open every row once, in pieces: delete the rows whose pass is not in the book, the expired and the corrupt ones, and count the rest per pass. It runs only when it is OWED: the first time after an unlock,
   * in a new epoch, or when a pass that holds rows has left the book. null = not owed, or already running. A throw deletes nothing more and leaves it owed.
   */
  tidy(a: TidyArgs): Promise<{ freed: number; expired: number; kept: number } | null>;
  /** Delete this owner's rows and salt, then lock. */
  purge(): Promise<void>;
  /** Lock: drop the salt from memory. The rows stay sealed on disk; a new store over the same ports reads them again. */
  unload(): void;
}

const isWhole = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0;

/** K, 64 hex. Fixed width inputs, so the concatenation has no length ambiguity. */
export function claimKeyHex(salt: Uint8Array, passId: Uint8Array, nonce: Uint8Array): string {
  if (!(salt instanceof Uint8Array) || salt.length !== CLAIM_SALT_BYTES) throw new Error(`the claim salt must be exactly ${CLAIM_SALT_BYTES} bytes`);
  if (!(passId instanceof Uint8Array) || passId.length !== CLAIM_PASS_ID_BYTES) throw new Error(`the pass id must be exactly ${CLAIM_PASS_ID_BYTES} bytes`);
  if (!(nonce instanceof Uint8Array) || nonce.length !== CLAIM_NONCE_BYTES) throw new Error(`the message nonce must be exactly ${CLAIM_NONCE_BYTES} bytes`);
  return bytesToHex(hmac(sha256, salt, concatBytes(utf8ToBytes(CLAIM_KEY_LABEL), passId, nonce)));
}

/** Which pass a row belongs to, 16 hex: fixed width, its own label, and nobody can join it to a pass id without the salt. */
export function claimPassTagHex(salt: Uint8Array, passId: Uint8Array): string {
  if (!(salt instanceof Uint8Array) || salt.length !== CLAIM_SALT_BYTES) throw new Error(`the claim salt must be exactly ${CLAIM_SALT_BYTES} bytes`);
  if (!(passId instanceof Uint8Array) || passId.length !== CLAIM_PASS_ID_BYTES) throw new Error(`the pass id must be exactly ${CLAIM_PASS_ID_BYTES} bytes`);
  return bytesToHex(hmac(sha256, salt, concatBytes(utf8ToBytes(CLAIM_PASS_LABEL), passId)).slice(0, 8));
}

/** The owner's range tag, 16 hex. */
export function claimTagHex(salt: Uint8Array): string {
  if (!(salt instanceof Uint8Array) || salt.length !== CLAIM_SALT_BYTES) throw new Error(`the claim salt must be exactly ${CLAIM_SALT_BYTES} bytes`);
  return bytesToHex(hmac(sha256, salt, utf8ToBytes(CLAIM_TAG_LABEL)).slice(0, 8));
}

/**
 * `gc:<owner>:<tag>:`. The owner is named in clear (like gc_salt:<owner> and every other per-owner setting key), so "this owner's rows under ANOTHER tag" is computable without any old
 * salt: that is what lets an orphan sweep exist without ever reaching another identity's rows. A locked disk therefore shows per-OWNER row counts, not only per-tag ones.
 */
export function claimPrefix(owner: string, salt: Uint8Array): string {
  if (typeof owner !== 'string' || !CLAIM_OWNER_PATTERN.test(owner)) throw new Error('the replay store owner must be a canonical 64-character lower-case hex fingerprint');
  return `${CLAIM_ROW_PREFIX}${owner}:${claimTagHex(salt)}:`;
}

/**
 * `gc:<owner>:`, the range of EVERY salt generation of this owner (what purge deletes: a store-reset leaves rows under a dead tag that the current tag's prefix never reaches). The range is the owner's own
 * because the owner is fixed-width hex AND is followed by ':' (a real key is gc:<64 hex>:<tag>:<key>, so a shorter owner plus ':' lands on a hex digit and matches no real key: measured on the real range
 * by G39). The canonical-owner check keeps ONE definition of an owner (claimPrefix uses the same pattern) and refuses garbage early; it is defence in depth, not the only barrier.
 */
export function claimOwnerPrefix(owner: string): string {
  if (typeof owner !== 'string' || !CLAIM_OWNER_PATTERN.test(owner)) throw new Error('the replay store owner must be a canonical 64-character lower-case hex fingerprint');
  return `${CLAIM_ROW_PREFIX}${owner}:`;
}

function parseRecord(x: unknown): ClaimRecord {
  if (!x || typeof x !== 'object' || Array.isArray(x)) throw new Error('a replay record is unreadable');
  const r = x as Record<string, unknown>;
  if (Object.keys(r).length !== 5) throw new Error('a replay record is unreadable');
  if ((r.st !== 'pending' && r.st !== 'done') || !isWhole(r.until) || !isWhole(r.leaseUntil) || typeof r.env !== 'string' || r.env.length === 0 || r.env.length > ENV_MAX_CHARS || typeof r.by !== 'string' || !/^[0-9a-f]{16}$/.test(r.by)) {
    throw new Error('a replay record is unreadable');
  }
  return { st: r.st, until: r.until, leaseUntil: r.leaseUntil, env: r.env, by: r.by };
}

/**
 * What a callback that reads the salt may hand back: strings only. No buffer type is assignable to it, and withDetachedSalt checks the value again when it runs (an `any` or a cast gets past the
 * compiler, not past this).
 */
export type SaltDerived = string | readonly string[] | { readonly [k: string]: string };

const isSaltDerived = (x: unknown): x is SaltDerived => {
  if (typeof x === 'string') return true;
  if (Array.isArray(x)) return x.every((e) => typeof e === 'string');
  return x !== null && typeof x === 'object' && Object.getPrototypeOf(x) === Object.prototype && Object.values(x as Record<string, unknown>).every((v) => typeof v === 'string');
};

/**
 * The salt is only ever READ through a callback that gets a COPY of it. The copy is zeroed and then DETACHED (its buffer is transferred away) when the callback returns or throws, so a copy that a callback kept
 * has length 0, and every derivation from it (claimKeyHex, claimPrefix) throws. It fails CLOSED: with no structuredClone it throws; it never settles for zeroing alone. Pure, and exported so the tests reach it.
 */
export function withDetachedSalt<T extends SaltDerived>(salt: Uint8Array, fn: (copy: Uint8Array) => T): T {
  if (typeof structuredClone !== 'function') throw new Error('the replay store needs structuredClone to detach a salt copy');
  const copy = salt.slice();
  try {
    const out = fn(copy);
    if (!isSaltDerived(out)) throw new Error('the salt callback must return only strings');
    return out;
  } finally {
    copy.fill(0);
    structuredClone(copy.buffer, { transfer: [copy.buffer] });
  }
}

/**
 * THE CLAIM IS ATOMIC WITH THE SALT ROW IT LOADED. One store object per owner lives in EACH TAB, so a rotation in one tab cannot be seen through memory. The generation is
 * the sealed salt ROW itself (the token load() returned): the port's add and cas write ONLY while the salt row is still exactly that token, in ONE transaction, and answer 'stale' otherwise. A stale claim
 * DECIDES NOTHING: the cached salt is zeroed and dropped, `salt-stale` is counted, and ClaimSaltStale is thrown (a FAULT: held and retried; the retry reloads the new salt and wins once). It is never mapped
 * to duplicate or busy.
 *  - NO ABA: every seal draws a fresh IV, so a rotation or a re-seal can never reproduce the old row's bytes. Only someone with raw database write access could put the old row back, and they can do far worse.
 *  - SEAL BEFORE THE TRANSACTION: add and cas take the SEALED value and this module awaits the seal first. A transaction that awaited a WebCrypto call would auto-commit and split the check from the write.
 *  - ONE exception: settle calls cas with NO token. It only touches a row that already exists, and under a stale salt it derives a key with no row, so it returns without writing (a wrong prefix = no row).
 *  - unload and purge are not generations: a claim in flight across either fails on its own (the seal needs the session key; a purged salt row is no longer the token): pinned by T4, T5 and G34.
 *  - THE SWEEP IS SAFE because of what cannot change between its listing and its delete: no row can APPEAR under an old tag (add and cas carry a token the salt row no longer matches); settle's token-less cas can only
 *    UPDATE an existing one, and old-tag rows are never read for a decision, so deleting the listed set under the token condition cannot remove anything the protection depends on.
 *  - TWO COMPARES, ONE DIRECTION: this module compares the token by IDENTITY (staleFault: the cache and the claim hold the very same object that load() returned); the PORT compares the token by FULL VALUE
 *    (the whole raw row, including the sealed value and its fresh IV). The full-row compare is order-sensitive, which can only fail CLOSED: a re-put of the same logical row with another key order reads
 *    as 'different', so the claim gets a spurious 'stale' (one held retry that reloads and wins); it can never make an old salt look current.
 */
export function createGateClaimStore(deps: ClaimDeps): GateClaimStore {
  if (!deps || !deps.rows || !deps.salt || typeof deps.seal !== 'function' || typeof deps.open !== 'function' || typeof deps.now !== 'function' || typeof deps.random !== 'function') {
    throw new Error('the replay store needs its rows, salt, seal, open, clock and random');
  }
  if (typeof deps.owner !== 'string' || !CLAIM_OWNER_PATTERN.test(deps.owner)) throw new Error('the replay store owner must be a canonical 64-character lower-case hex fingerprint');
  const owner = deps.owner;
  const cap = deps.cap ?? CLAIM_CAP;
  const leaseMs = deps.leaseMs ?? CLAIM_LEASE_MS;
  if (!Number.isSafeInteger(cap) || cap < 1) throw new Error('the replay store needs a positive whole capacity');
  if (!Number.isSafeInteger(leaseMs) || leaseMs < 1) throw new Error('the replay lease must be a positive whole number of milliseconds');
  const { rows, salt: saltPort } = deps;

  let cached: Uint8Array | null = null;
  let cachedToken: ClaimSaltToken = null; // the salt row as it was loaded: the claim's write is atomic with it
  let locked = false;
  let counts: Record<string, number> = {};
  const pressure = Math.max(1, Math.floor(cap / CLAIM_PRESSURE));
  const share = Math.max(1, Math.floor(cap / CLAIM_SHARE));
  /** Rows per pass tag, in memory only: null until tidy has walked the whole range in this unlock. */
  let held: { epoch: number | null; prefix: string; of: Map<string, number> } | null = null;
  /** The rows added while tidy walks (key -> pass tag): its listing may or may not hold them, so they are counted from here and skipped there. */
  let meanwhile: Map<string, string> | null = null;
  const one = (of: Map<string, number>, by: string, n: 1 | -1): void => {
    const next = (of.get(by) ?? 0) + n;
    if (next > 0) of.set(by, next);
    else of.delete(by);
  };

  // The store's OWN salt buffer never leaves this closure. ensureSalt() makes sure it is loaded and returns nothing; withSalt() is the way to READ it (a detached copy, strings out); takeSaltCopy()
  // is the one raw exit (rotateSalt's port takes bytes). unload, purge and rotateSalt zero the cached buffer in place, which is safe because nobody else holds it.
  async function loadSaltRow(): Promise<void> {
    if (locked) throw new Error('the replay store is locked');
    if (cached) return;
    const freshSalt = (): Uint8Array => {
      const f = deps.random(CLAIM_SALT_BYTES);
      if (!(f instanceof Uint8Array) || f.length !== CLAIM_SALT_BYTES) throw new Error(`the claim salt must be exactly ${CLAIM_SALT_BYTES} bytes`);
      return f;
    };
    let loaded: LoadedSalt | null;
    try {
      loaded = await saltPort.load();
    } catch (e) {
      if (!(e instanceof ClaimSaltCorrupt)) throw e; // a locked key or an engine fault: a FAULT, nothing is reset
      // The row is there and does not authenticate: this store is LOST (a damaged row, or a key that changed). Replace it by ONE compare-and-swap and say so: never silent.
      const fresh = freshSalt();
      if (locked) {
        fresh.fill(0); // a lock that landed during the load: check after every await, before every write
        throw new Error('the replay store is locked');
      }
      const replaced = await saltPort.replaceCorrupt(fresh);
      if (replaced) counts['store-reset'] = (counts['store-reset'] ?? 0) + 1;
      fresh.fill(0); // we hold the TOKEN of the stored row, so we read it back: the port hands out a fresh copy
      loaded = await saltPort.load(); // when another tab replaced it first this is theirs (a second failure is a fault)
      if (loaded === null) throw new Error('the replay salt could not be replaced');
    }
    if (loaded === null) {
      const fresh = freshSalt();
      if (locked) {
        fresh.fill(0);
        throw new Error('the replay store is locked');
      }
      const made = await saltPort.create(fresh);
      fresh.fill(0);
      loaded = await saltPort.load();
      if (loaded === null) throw new Error(made ? 'the replay salt could not be read back' : 'the replay salt could not be created');
    }
    const s = loaded.salt;
    if (!(s instanceof Uint8Array) || s.length !== CLAIM_SALT_BYTES) throw new Error('the replay salt is unreadable');
    if (locked) {
      s.fill(0); // refused after the load: nothing will hold this buffer
      throw new Error('the replay store is locked');
    }
    cached = s;
    cachedToken = loaded.token;
  }

  // The salt loads in flight: purge drains them after it locks (a claim that entered the load before the lock can still CREATE a salt row, and that row must land before the port's delete, not after).
  const loads = new Set<Promise<void>>();
  function ensureSalt(): Promise<void> {
    const p = loadSaltRow();
    loads.add(p);
    const done = (): void => { loads.delete(p); };
    p.then(done, done);
    return p;
  }

  /**
   * SYNCHRONOUS on purpose: the lock and the cache are checked at the instant of use, so an unload that landed after ensureSalt() resolved is a loud throw, never a key derived from zeros. It returns what the
   * callback derived TOGETHER WITH the token of the very row that salt came from, read in the same step: a key and its token can never come from two different loads.
   */
  function withSalt<T extends SaltDerived>(fn: (copy: Uint8Array) => T): { value: T; token: ClaimSaltToken } {
    if (locked) throw new Error('the replay store is locked');
    if (!cached) throw new Error('the replay salt is not loaded');
    return { value: withDetachedSalt(cached, fn), token: cachedToken };
  }

  /** The ONE raw-buffer exit: rotateSalt's port compares the old salt as bytes in an async call, so it gets a COPY that rotateSalt zeroes in a finally. Nothing else may call this (pinned). */
  function takeSaltCopy(): Uint8Array {
    if (locked) throw new Error('the replay store is locked');
    if (!cached) throw new Error('the replay salt is not loaded');
    return cached.slice();
  }

  const readRecord = async (raw: unknown, rowKey: string): Promise<ClaimRecord> => parseRecord(await deps.open(raw, rowKey));

  /** The salt row is not the one this claim loaded: drop what we cached (only if the cache still holds THAT row: the same token object), count it, and THROW. Nothing was decided. */
  function staleFault(token: ClaimSaltToken): never {
    if (cached && cachedToken === token) {
      cached.fill(0);
      cached = null;
      cachedToken = null;
    }
    counts['salt-stale'] = (counts['salt-stale'] ?? 0) + 1;
    throw new ClaimSaltStale();
  }

  function checkArgs(a: ClaimArgs | SettleArgs, withKeep: boolean): void {
    if (!a || typeof a !== 'object') throw new Error('the claim needs its arguments');
    if (typeof a.env !== 'string' || a.env.length === 0 || a.env.length > ENV_MAX_CHARS) throw new Error('the claim needs the identity of its envelope');
    if (!isWhole(a.nowEpoch)) throw new Error('the current epoch must be a whole number, 0 or more');
    if (withKeep) {
      const k = (a as ClaimArgs).keepUntilEpoch;
      if (!isWhole(k) || k <= a.nowEpoch) throw new Error('the keep-until epoch must be a whole number after the current epoch');
    }
  }

  async function tidy(a: TidyArgs): Promise<{ freed: number; expired: number; kept: number } | null> {
    if (!a || (a.nowEpoch !== null && !isWhole(a.nowEpoch))) throw new Error('the current epoch must be a whole number, 0 or more');
    const { nowEpoch } = a;
    const lives = (rec: ClaimRecord): boolean => nowEpoch === null || rec.until > nowEpoch;
    if (meanwhile) return null;
    const added = new Map<string, string>();
    meanwhile = added; // before the first await: a second caller finds it running, and no row added from here on is missed
    try {
      await ensureSalt();
      /** The tags of the passes in the book at this moment, under the salt this walk started with. */
      const inBook = async (): Promise<ReadonlySet<string>> => {
        const ids = await a.passIds();
        if (!Array.isArray(ids) || !ids.every((id) => typeof id === 'string' && /^[0-9a-f]{32}$/.test(id))) throw new Error('the pass book is unreadable');
        return new Set(withSalt((s) => ids.map((id) => claimPassTagHex(s, hexToBytes(id)))).value);
      };
      const { value: prefix, token } = withSalt((s) => claimPrefix(owner, s));
      if (held && held.prefix === prefix && (nowEpoch === null || held.epoch === nowEpoch)) {
        const live = await inBook();
        if ([...held.of.keys()].every((by) => live.has(by))) return null;
      }
      const of = new Map<string, number>();
      const seen = { freed: 0, expired: 0, kept: 0 };
      const keys = await rows.keys(prefix, ALL_ROWS);
      for (let at = 0; at < keys.length; at += CLAIM_TIDY_PIECE) {
        if (at > 0) await a.pause();
        const opened: Array<{ key: string; raw: unknown; rec: ClaimRecord | null }> = [];
        for (const key of keys.slice(at, at + CLAIM_TIDY_PIECE)) {
          const raw = added.has(key) ? null : await rows.get(key);
          if (raw === null) continue;
          const plain = await deps.open(raw, key); // a throw here is a FAULT: this piece deletes nothing
          let rec: ClaimRecord | null = null;
          try {
            rec = plain === null ? null : parseRecord(plain);
          } catch {
            rec = null; // opens, but is not a record: corrupt
          }
          opened.push({ key, raw, rec });
        }
        const live = await inBook(); // AFTER the rows were read, right before the delete (see the header)
        if (cachedToken !== token) staleFault(token); // the salt was reloaded under the walk: the tags above are not of these rows
        const gone = opened.filter((r) => r.rec !== null && lives(r.rec) && !live.has(r.rec.by));
        if (gone.length > 0) {
          if ((await rows.removeAllIfSalt(gone.map((r) => r.key), token)) === 'stale') staleFault(token);
          seen.freed += gone.length;
        }
        for (const r of opened) {
          if (r.rec !== null && lives(r.rec)) {
            if (live.has(r.rec.by)) {
              one(of, r.rec.by, 1);
              seen.kept++;
            }
          } else if (await rows.remove(r.key, r.raw)) { // compared: an expired row a claim has just taken over stays
            if (r.rec === null) counts['pruned-corrupt'] = (counts['pruned-corrupt'] ?? 0) + 1;
            else seen.expired++;
          }
        }
      }
      if (locked) throw new Error('the replay store is locked');
      if (cachedToken !== token) staleFault(token);
      for (const by of added.values()) one(of, by, 1);
      held = { epoch: nowEpoch, prefix, of };
      return seen;
    } finally {
      meanwhile = null;
    }
  }

  async function prune(nowEpoch: number): Promise<number> {
    if (!isWhole(nowEpoch)) throw new Error('the current epoch must be a whole number, 0 or more');
    await ensureSalt();
    const { value: prefix } = withSalt((s) => claimPrefix(owner, s));
    let removed = 0;
    for (const key of await rows.keys(prefix, CLAIM_PRUNE_BUDGET)) {
      const raw = await rows.get(key);
      if (raw === null) continue;
      const opened = await deps.open(raw, key); // a throw here is a FAULT: nothing is deleted, the prune throws
      let rec: ClaimRecord | null = null;
      if (opened !== null) {
        try {
          rec = parseRecord(opened);
        } catch {
          rec = null; // opens, but is not a record: corrupt
        }
      }
      if (rec === null) {
        if (await rows.remove(key, raw)) {
          removed++;
          counts['pruned-corrupt'] = (counts['pruned-corrupt'] ?? 0) + 1;
        }
      } else if (rec.until <= nowEpoch && (await rows.remove(key, raw))) {
        removed++;
        if (held) one(held.of, rec.by, -1);
      }
    }
    return removed;
  }

  return {
    async claim(a) {
      checkArgs(a, true);
      await ensureSalt();
      // the key, the prefix and the token come out of ONE withSalt call: the write below is atomic with that very salt row
      const { value: { key, prefix, by }, token } = withSalt((s) => ({ key: `${claimPrefix(owner, s)}${claimKeyHex(s, a.passId, a.nonce)}`, prefix: claimPrefix(owner, s), by: claimPassTagHex(s, a.passId) }));
      const born = async (): Promise<unknown> => deps.seal({ st: 'pending', until: a.keepUntilEpoch, leaseUntil: deps.now() + leaseMs, env: a.env, by }, key);

      const total = await rows.count(prefix);
      // A message that already has its row goes on to its own answer below: only a NEW row is refused.
      if (total >= pressure && held?.prefix === prefix && (held.of.get(by) ?? 0) >= share && (await rows.get(key)) === null) return 'pass-full';
      if (total >= cap) {
        await prune(a.nowEpoch);
        if ((await rows.count(prefix)) >= cap) throw new Error('the replay store is full of live records');
      }

      for (let attempt = 0; attempt < CLAIM_MAX_ATTEMPTS; attempt++) {
        const added = await rows.add(key, await born(), token);
        if (added === 'added') {
          if (meanwhile) meanwhile.set(key, by);
          else if (held?.prefix === prefix) one(held.of, by, 1);
          return 'won';
        }
        if (added === 'stale') staleFault(token);
        const raw = await rows.get(key);
        if (raw === null) continue; // pruned between the add and the read: try the add again
        const rec = await readRecord(raw, key);
        if (rec.until <= a.nowEpoch) {
          const took = await rows.cas(key, raw, await born(), token);
          if (took === 'ok') return 'won';
          if (took === 'stale') staleFault(token);
          continue;
        }
        if (rec.st === 'done') return 'duplicate';
        if (rec.leaseUntil > deps.now()) return 'busy';
        if (rec.env !== a.env) return 'duplicate';
        const took = await rows.cas(key, raw, await born(), token);
        if (took === 'ok') return 'won';
        if (took === 'stale') staleFault(token);
      }
      throw new Error('the replay claim kept changing under it');
    },

    async settle(a) {
      checkArgs(a, false);
      await ensureSalt();
      const { value: key } = withSalt((s) => `${claimPrefix(owner, s)}${claimKeyHex(s, a.passId, a.nonce)}`);
      for (let attempt = 0; attempt < CLAIM_MAX_ATTEMPTS; attempt++) {
        const raw = await rows.get(key);
        if (raw === null) return; // pruned: nothing to settle, and settle never creates a row
        const rec = await readRecord(raw, key);
        if (rec.st === 'done' || rec.env !== a.env) return;
        if ((await rows.cas(key, raw, await deps.seal({ ...rec, st: 'done' }, key))) === 'ok') return; // NO token: the one write path without the salt expectation (a settle under a stale salt finds no row)
      }
      throw new Error('the replay settle kept changing under it');
    },

    async takePage(a) {
      if (!a || !Array.isArray(a.letters) || typeof a.write !== 'function') throw new Error('the page needs its letters and its write');
      for (const l of a.letters) checkArgs({ ...l, nowEpoch: a.nowEpoch }, true);
      const { letters, nowEpoch } = a;
      for (let attempt = 0; attempt < CLAIM_MAX_ATTEMPTS; attempt++) {
        await ensureSalt();
        // every key, the prefix and the token come out of ONE withSalt call, as in claim()
        const { value, token } = withSalt((s) => ({ prefix: claimPrefix(owner, s), keys: letters.map((l) => claimKeyHex(s, l.passId, l.nonce)).join(' '), tags: letters.map((l) => claimPassTagHex(s, l.passId)).join(' ') }));
        const prefix = value.prefix;
        const keys = value.keys.split(' ').map((k) => `${prefix}${k}`);
        const tags = value.tags.split(' ');
        const there: unknown[] = await Promise.all(keys.map((k) => rows.get(k)));
        let total = await rows.count(prefix);
        if (total + there.filter((raw) => raw === null).length > cap) {
          await prune(nowEpoch); // it may take one of the rows just read: then the commit loses on that place, and the page is asked again
          total = await rows.count(prefix);
        }
        const answers: PageAnswer[] = [];
        const free: number[] = [];
        const inPage = new Set<string>();
        const more = new Map<string, number>(); // new rows this page adds, per pass
        for (let i = 0; i < letters.length; i++) {
          const raw = there[i];
          let answer: PageAnswer | null = inPage.has(keys[i]) ? 'repeat' : null; // the same letter twice in one page
          if (answer === null && raw !== null) {
            const plain = await deps.open(raw, keys[i]); // a throw here is a FAULT of the engine or a lock: nothing is decided for the page
            let rec: ClaimRecord | null = null;
            try {
              rec = plain === null ? null : parseRecord(plain);
            } catch {
              rec = null;
            }
            // A corrupt mark holds back its OWN letter, never the page: it stays at the mailbox until tidy() or a prune has taken the row away.
            if (rec === null) answer = 'busy';
            else if (rec.until > nowEpoch) {
              if (rec.st === 'done') answer = 'repeat';
              else if (rec.leaseUntil > deps.now()) answer = 'busy';
              else if (rec.env !== letters[i].env) answer = 'repeat';
            }
          }
          if (answer === null && raw === null) {
            const mine = more.get(tags[i]) ?? 0;
            const added = [...more.values()].reduce((n, x) => n + x, 0);
            if (total + added >= pressure && held?.prefix === prefix && (held.of.get(tags[i]) ?? 0) + mine >= share) answer = 'pass-full';
            else if (total + added >= cap) answer = 'store-full';
            else more.set(tags[i], mine + 1);
          }
          if (answer === null) {
            inPage.add(keys[i]);
            free.push(i);
          }
          answers.push(answer ?? 'left');
        }
        if (free.length === 0) return answers;
        const mayWrite = new Set(free);
        const wrote = await a.write(
          free,
          (kept) => {
            if (!kept.every((i) => mayWrite.has(i)) || new Set(kept).size !== kept.length) throw new Error('the page may only mark letters that are free');
            return Promise.all(kept.map(async (i) => ({ key: keys[i], expected: there[i], sealed: await deps.seal({ st: 'done', until: letters[i].keepUntilEpoch, leaseUntil: 0, env: letters[i].env, by: tags[i] }, keys[i]) })));
          },
          token,
        );
        if (wrote.end !== 'ok') {
          if (wrote.end === 'stop') return null;
          if (wrote.end === 'salt') staleFault(token);
          continue; // 'mark': another tab was faster for one of them, so every place is asked again
        }
        for (const i of wrote.kept) {
          answers[i] = 'taken';
          if (there[i] !== null) continue; // taken over: the row was counted when it was made
          if (meanwhile) meanwhile.set(keys[i], tags[i]);
          else if (held?.prefix === prefix) one(held.of, tags[i], 1);
        }
        return answers;
      }
      throw new Error('the page kept changing under it');
    },

    prune,
    tidy,

    async rotateSalt(nowEpoch) {
      await prune(nowEpoch);
      const next = deps.random(CLAIM_SALT_BYTES);
      if (!(next instanceof Uint8Array) || next.length !== CLAIM_SALT_BYTES) throw new Error(`the claim salt must be exactly ${CLAIM_SALT_BYTES} bytes`);
      await ensureSalt();
      // the old prefix and the old bytes are read in ONE synchronous step (the same salt), and the port is handed its OWN copy: an unload that lands while the port works cannot zero what it was given
      const { value: oldPrefix } = withSalt((s) => claimPrefix(owner, s));
      const old = takeSaltCopy();
      try {
        if (!(await saltPort.rotateIfEmpty(oldPrefix, old, next))) throw new Error('the replay salt was not rotated: the store still holds records');
      } finally {
        old.fill(0);
        next.fill(0); // the port stored its own sealed copy; the next use reloads the new row and its token
      }
      if (cached) cached.fill(0);
      cached = null;
      cachedToken = null;
    },

    async purge() {
      if (locked) throw new Error('the replay store is locked');
      // Lock and zero FIRST, as unload does: purge reads no salt, so nothing else stops a claim that starts while the port works from loading or CREATING a salt row under the old key, and that row
      // would survive this purge. A claim already past its salt read holds only strings and a token: its write is refused ('stale') once the salt row is gone.
      locked = true;
      if (cached) cached.fill(0);
      cached = null;
      cachedToken = null;
      await Promise.allSettled([...loads]); // lock, DRAIN, delete: a salt row created by a load that began before the lock lands before the delete below
      await saltPort.purge(claimOwnerPrefix(owner)); // the owner's whole range (every salt generation) and the salt row: no salt is read, so a damaged salt row cannot stall it
    },

    async sweepOrphans() {
      await ensureSalt();
      const shape = new RegExp(`^gc:${owner}:[0-9a-f]{16}:[0-9a-f]{64}$`); // owner is validated hex
      const { value: keep, token } = withSalt((s) => claimPrefix(owner, s)); // the prefix and the token come out of ONE call: never a prefix from one salt checked against another's token
      const listed = await rows.keysOutside(claimOwnerPrefix(owner), keep, CLAIM_PRUNE_BUDGET + 1);
      if (locked) throw new Error('the replay store is locked'); // after the await, whether or not anything was found; no await sits between this and the write below
      const more = listed.length > CLAIM_PRUNE_BUDGET;
      const batch = listed.slice(0, CLAIM_PRUNE_BUDGET);
      const mine = batch.filter((k) => shape.test(k));
      if (batch.length > mine.length) counts['orphans-unrecognised'] = (counts['orphans-unrecognised'] ?? 0) + (batch.length - mine.length);
      if (mine.length === 0) return { removed: 0, more };
      if ((await rows.removeAllIfSalt(mine, token)) === 'stale') staleFault(token);
      counts['orphans-swept'] = (counts['orphans-swept'] ?? 0) + mine.length;
      return { removed: mine.length, more };
    },

    takeCounts() {
      const out = counts;
      counts = {};
      return out;
    },

    unload() {
      locked = true; // FIRST: whatever the fill does, the store refuses from here on
      try {
        if (cached) cached.fill(0);
      } finally {
        cached = null; // the failure is NOT swallowed: it reaches the caller after the salt is dropped
        cachedToken = null;
      }
    },
  };
}
