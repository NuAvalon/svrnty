// src/lib/carrier/carrier-store.ts
// The SEALED carrier store: the persistence behind the update carrier's CarrierStore and CarrierDeviceStore (update-carrier.ts), for one owner.
//
// DARK: nothing ships that constructs it. It adapts over two INJECTED things, as know-session-store.ts does, so the rules are tested without IndexedDB:
//  - CarrierKV: get / swap / swapAll / keys over opaque strings. `swap` and `swapAll` are the only writes: compare what was read, then replace or delete,
//    all keys of one swapAll in one atomic step.
//  - CarrierSealer: seals a value under an AAD and opens it again, THROWING on any doubt (tag, shape, wrong AAD, locked).
//
// Rules:
//  - DEVICE ONLY: every row here stays on this phone. None is in the restore's held set, exportAll, the vault or a backup. A restore is "keys kept, rows
//    gone" (the case the carrier's restore tests prove). A row holds its own sending epoch and row secret, so whatever loses a row loses both.
//  - KEYS never name the peer: a contact's rows are keyed by tag = hex(HMAC-SHA256(k, peer)) with k the owner's own row-id key (the caller's peerTag),
//    plus the pair key's id (already a labelled hash). The carrier's own row id (peer:keyId) lives INSIDE the sealed value, which is how rows() answers.
//    BOUND: the NUMBER of rows is visible, and so is how many key sets each contact has (rows share the contact's tag).
//  - AAD = the row's kind, the owner and its key suffix, sealed under the owner as well, so a row moved to another key, kind or owner does not open; the
//    opened value must also name the id its key was made from.
//  - FAIL-CLOSED reads: a row that is there but cannot be opened THROWS (CarrierRowUnreadableError for a carrier row). It is never read as absent, because
//    a write decided on "absent" would replace it. A seal count that cannot be read throws RekeyRequiredError: read as exhausted, never as 0, so no seal is
//    ever undercounted (the carrier then seals nothing more under that key and flags the pair for a new pass exchange). Nothing here deletes a count:
//    the restore key's count spans every reset.
//  - Every change is ONE swap (or one swapAll); a lost swap re-reads and decides again. A row is never written over bytes that cannot be opened.
//  - CANARY: one sealed constant per owner, written before the first carrier row. If it does not open, or is ABSENT while rows exist, the key (not a row)
//    is in doubt and no reset may be decided (canaryOpens = false).
//  - resetRow deletes a carrier row on the exact bytes read, only while unlocked. The row's epoch and secret go with it, so the next send draws new
//    ones: a fresh row never numbers under a key the contact already saw.
//  - A ROW IS WHOLE OR UNREADABLE: a stored row whose take fields disagree (an epoch taken without its count or its order era, an epoch without its
//    secret) does not parse, so it is held in doubt like any row that cannot be opened, never used half-written.
//  - GENERATIONS: every key carries a generation, gen = 16 hex of HMAC(the tag key, NUL || "carrier-generation"), so a store sees only the rows of its own
//    key (a passphrase change makes another; the re-key itself is the passphrase change's own work). A peer containing NUL is refused, so no contact's tag
//    can equal it.
//  - DUE INDEX: 16 sealed shards carrier_due:<owner>:<gen>:<hex digit>, by the first digit of a row's tag, each mapping tag:keyId -> { id, at }. A row
//    and its shard entry are written in ONE swapAll (putRow with dueAt), so an entry is never later than its row. A shard is derived data: one that can't
//    be opened is never written over by a row write (CarrierDueIndexUnreadableError); only rebuild() replaces it, on its exact bytes, while unlocked.
import { RekeyRequiredError, SLOT_BYTES } from './update-seal';
import { ANSWERED_EPOCHS_KEPT, CarrierDueIndexUnreadableError, CarrierEraFloorUnreadableError, CarrierRowUnreadableError, MAX_ACKED_OWED, MAX_BATCHES_PER_ROW, MAX_PARTING, MAX_HELD_PER_PEER, MAX_REF_LEN, MAX_INBOX_PER_ROW, type CarrierDeviceStore, type CarrierDueIndex, type CarrierRepairPorts, type CarrierStore, type PartingCell, type PeerState, type SentEntry } from './update-carrier';

export interface CarrierKV {
  /** undefined = absent. A read FAILURE throws; it is never reported as absent. */
  get(key: string): Promise<string | undefined>;
  /** Atomically: if the stored value still equals `expected` (undefined = absent), replace it with `next` (undefined = delete). Returns whether it wrote. */
  swap(key: string, expected: string | undefined, next: string | undefined): Promise<boolean>;
  /** The same for several keys at once: all compare and all write, or nothing does. */
  swapAll(ops: { key: string; expected: string | undefined; next: string | undefined }[]): Promise<boolean>;
  /** Keys that start with `prefix`. */
  keys(prefix: string): Promise<string[]>;
}

export interface CarrierSealer {
  seal(aad: string, value: unknown): Promise<string>;
  /** Throws on a bad tag, a wrong AAD, a malformed blob or a locked session. Never returns a partial value. */
  open(aad: string, blob: string): Promise<unknown>;
}

export interface CarrierStoreDeps {
  kv: CarrierKV;
  sealer: CarrierSealer;
  owner: string;
  /** hex(HMAC-SHA256(k, peer)) under the owner's own row-id key. */
  peerTag: (peer: string) => Promise<string>;
  /** Whether the session is unlocked now. A reset is decided only while it is. */
  unlocked: () => boolean;
}

export { CarrierDueIndexUnreadableError, CarrierRowUnreadableError };

/** The device store plus the restore mark: when this phone was last restored, written only by the restore flow. */
export interface SealedCarrierDeviceStore extends CarrierDeviceStore {
  /** null = never restored. Throws when stored but unreadable (the caller treats that as SET). */
  getRestoredAt(): Promise<number | null>;
  setRestoredAt(t: number | null): Promise<void>;
}

export interface SealedCarrierStores {
  store: CarrierStore;
  device: SealedCarrierDeviceStore;
  /** The carrier's repair side (CarrierRepairPorts): the canary, the reset, the reset log and the restore mark. */
  repairs: CarrierRepairPorts;
  /** Delete one carrier row on the exact bytes read (its epoch and secret live in it). 'absent' = nothing stored; 'locked' = nothing decided. */
  resetRow(row: string): Promise<'reset' | 'absent' | 'raced' | 'locked'>;
  /** Whether the owner's canary row opens (written before the first row). A false answer means the key, not a row, is in doubt. */
  canaryOpens(): Promise<boolean>;
  /** This store's generation and key prefixes. */
  layout(): Promise<CarrierStoreLayout>;
}

export interface CarrierStoreLayout {
  gen: string;
  row: string; relink: string; count: string; resets: string; owner: string; canary: string; restored: string; due: string; sent: string; parting: string; era: string;
}

const CANONICAL = /^[0-9a-f]{64}$/;
const TAG = /^[0-9a-f]{64}$/;
const KEY_ID = /^[0-9a-f]{32}$/;
const HEX = /^(?:[0-9a-f]{2})*$/;
const MAX_SWAP_ATTEMPTS = 8;
const EPOCH_BYTES = 16;
const CANARY = 'svrnty:carrier:canary:v1';
/** Reset times kept per row (newest last); the carrier's cap reads a rolling day of them. */
const RESETS_KEPT = 16;
/** Deposit records kept (a rolling hour of batches; older ones are dropped on write). */
const SENT_KEPT = 4096;
/** The largest sealed cell a parting record may hold (a bulk cell with room to spare). */
const MAX_PARTING_CELL_BYTES = 16384;
const GEN = /^[0-9a-f]{16}$/;
const SHARDS = 16;
const ENTRY_KEY = /^[0-9a-f]{64}:[0-9a-f]{32}$/;
/** What the generation is the tag of: no peer can be it (peers never contain NUL). */
const GEN_INPUT = '\u0000carrier-generation';

/** The settings keys of one owner's generation. Exported so the export and backup pins can name every kind. */
export function carrierStorePrefixes(owner: string, gen: string): CarrierStoreLayout {
  if (typeof owner !== 'string' || !CANONICAL.test(owner)) throw new Error('carrier store: the owner is not a canonical durable id');
  if (typeof gen !== 'string' || !GEN.test(gen)) throw new Error('carrier store: a malformed generation');
  return {
    gen,
    row: `carrier_row:${owner}:${gen}:`,
    relink: `carrier_relink:${owner}:${gen}:`,
    count: `carrier_count:${owner}:${gen}:`,
    resets: `carrier_resets:${owner}:${gen}:`,
    owner: `carrier_owner:${owner}:${gen}`,
    canary: `carrier_canary:${owner}:${gen}`,
    restored: `carrier_restored:${owner}:${gen}`,
    due: `carrier_due:${owner}:${gen}:`,
    sent: `carrier_sent:${owner}:${gen}`,
    parting: `carrier_parting:${owner}:${gen}`,
    era: `carrier_era:${owner}:${gen}:`,
  };
}

/** Every settings-key family this module writes (for the allow-list pins). */
export const CARRIER_STORE_KEY_FAMILIES = ['carrier_row:', 'carrier_relink:', 'carrier_count:', 'carrier_resets:', 'carrier_owner:', 'carrier_canary:', 'carrier_restored:', 'carrier_due:', 'carrier_sent:', 'carrier_parting:', 'carrier_era:'] as const;

// ── strict parsing: anything not recognised is unreadable, never repaired ─────────────────────────────────────────────────────────────────────────────────
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o: object, allowed: string[], required: string[]): boolean => Object.keys(o).every((k) => allowed.includes(k)) && required.every((k) => k in o);
const isTime = (x: unknown): x is number => typeof x === 'number' && Number.isFinite(x);
const isDec = (x: unknown): x is string => typeof x === 'string' && /^(?:0|[1-9][0-9]*)$/.test(x);
const isHexStr = (x: unknown): x is string => typeof x === 'string' && HEX.test(x);
const isBool = (x: unknown): x is boolean => typeof x === 'boolean';

const isEpoch = (x: unknown): x is string => isHexStr(x) && x.length === 2 * EPOCH_BYTES;
const isCount = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 0;
const MAX_REF_CHARS = 64;
/** The version of a stored row's value: a row of any other version is unreadable (never converted). */
const ROW_VALUE_VERSION = 2;
/** How many of each rolling-day list a row may hold: well above what the carrier's own caps let it write. */
const MAX_DAY_ENTRIES = 256;

function parseOut(e: unknown): boolean {
  if (!isObj(e) || !exactKeys(e, ['seq', 'marker', 'ref', 'dueNow', 'inner', 'breakKind', 'sentAt', 'lastDepositAt', 'mailboxAck', 'holdUntil', 'refusals', 'waited'],
    ['seq', 'inner', 'breakKind', 'sentAt', 'lastDepositAt', 'mailboxAck'])) return false;
  // The one marker entry carries no payload (it is rebuilt from the row at every seal); an update's number is a decimal and its payload is not empty.
  if ('marker' in e) {
    if (e.marker !== true || e.seq !== 'marker' || e.inner !== '' || 'waited' in e) return false;
  } else if (!isDec(e.seq) || !isHexStr(e.inner) || e.inner.length === 0) return false;
  if ('waited' in e && e.waited !== true) return false;
  if (!isBool(e.breakKind) || !isTime(e.sentAt) || !isTime(e.lastDepositAt) || !isBool(e.mailboxAck)) return false;
  if ('ref' in e && !(typeof e.ref === 'string' && e.ref.length > 0 && e.ref.length <= MAX_REF_CHARS)) return false;
  if ('dueNow' in e && e.dueNow !== undefined && !isBool(e.dueNow)) return false;
  if ('refusals' in e && e.refusals !== undefined && !isCount(e.refusals)) return false;
  return !('holdUntil' in e) || e.holdUntil === undefined || isTime(e.holdUntil);
}

function parseHeld(h: unknown): boolean {
  return isObj(h) && exactKeys(h, ['seq', 'g', 'feature', 'body', 'slot', 'cut'], ['seq', 'g', 'feature', 'body', 'slot'])
    && isDec(h.seq) && Number.isInteger(h.g) && typeof h.feature === 'string' && isHexStr(h.body)
    && isHexStr(h.slot) && h.slot.length === 2 * SLOT_BYTES && (!('cut' in h) || isBool(h.cut));
}

function parseInbox(h: unknown): boolean {
  if (!isObj(h) || !('era' in h) || !isCount(h.era)) return false;
  if ('hooked' in h && h.hooked !== true) return false;
  const held: Record<string, unknown> = { ...h };
  delete held.era;
  delete held.hooked;
  return parseHeld(held);
}

function parseState(x: unknown): PeerState | null {
  if (!isObj(x) || !exactKeys(x, ['nextSeq', 'myEpoch', 'rowSecret', 'opened', 'recvEpoch', 'takes', 'takesAt', 'proofOwed', 'answered', 'answeredOnce', 'inbox', 'ackedOwed', 'batches', 'era', 'ackSeq', 'peerAckSeq', 'peerHas',
    'ackAnswer', 'out', 'recvHighest', 'held', 'ackOwedAt', 'ended', 'restoredOwed', 'posOwed', 'relinkOwed', 'proved', 'gOwed', 'relinkEndOwed', 'resetOwed'],
    ['nextSeq', 'recvEpoch', 'out', 'recvHighest', 'held', 'ackOwedAt', 'ended'])) return null;
  if (!isDec(x.nextSeq) || !isDec(x.recvHighest) || !isBool(x.ended)) return null;
  if (x.recvEpoch !== null && !isEpoch(x.recvEpoch)) return null;
  if (!Array.isArray(x.out) || !x.out.every(parseOut) || x.out.filter((e) => 'marker' in (e as object)).length > 1) return null;
  if (!Array.isArray(x.held) || x.held.length > MAX_HELD_PER_PEER || !x.held.every(parseHeld)) return null;
  if (x.ackOwedAt !== null && !isTime(x.ackOwedAt)) return null;
  for (const k of ['myEpoch', 'rowSecret', 'proofOwed'] as const) if (k in x && !isEpoch(x[k])) return null;
  if (('myEpoch' in x) !== ('rowSecret' in x)) return null; // drawn together, stored together
  for (const k of ['takes', 'era'] as const) if (k in x && !isCount(x[k])) return null;
  if ('restoredOwed' in x && !(isCount(x.restoredOwed) && x.restoredOwed >= 1)) return null;
  for (const k of ['ackSeq', 'peerAckSeq', 'peerHas'] as const) if (k in x && !isDec(x[k])) return null;
  if ('ackAnswer' in x && !(isHexStr(x.ackAnswer) && x.ackAnswer.length === 64)) return null;
  if ('takesAt' in x && !(Array.isArray(x.takesAt) && x.takesAt.length <= MAX_DAY_ENTRIES && x.takesAt.every(isTime))) return null;
  if ('answered' in x && !(Array.isArray(x.answered) && x.answered.length <= MAX_DAY_ENTRIES
    && x.answered.every((a) => isObj(a) && exactKeys(a, ['epoch', 'at'], ['epoch', 'at']) && isEpoch(a.epoch) && isTime(a.at)))) return null;
  if ('answeredOnce' in x && !(Array.isArray(x.answeredOnce) && x.answeredOnce.length <= ANSWERED_EPOCHS_KEPT && x.answeredOnce.every(isEpoch))) return null;
  if ('inbox' in x && !(Array.isArray(x.inbox) && x.inbox.length >= 1 && x.inbox.length <= MAX_INBOX_PER_ROW && x.inbox.every(parseInbox))) return null;
  if ('ackedOwed' in x && !(Array.isArray(x.ackedOwed) && x.ackedOwed.length >= 1 && x.ackedOwed.length <= MAX_ACKED_OWED && x.ackedOwed.every((v) => typeof v === 'string' && v.length >= 1 && v.length <= MAX_REF_LEN))) return null;
  if ('batches' in x && !(Array.isArray(x.batches) && x.batches.length >= 1 && x.batches.length <= MAX_BATCHES_PER_ROW && x.batches.every((v) => typeof v === 'string' && v.length >= 1 && v.length <= MAX_REF_LEN))) return null;
  for (const k of ['opened', 'posOwed', 'relinkOwed', 'proved'] as const) if (k in x && !isBool(x[k])) return null;
  if ('relinkEndOwed' in x && x.relinkEndOwed !== true) return null; // an owed mark is set or absent
  if ('resetOwed' in x && !(isCount(x.resetOwed) && x.resetOwed >= 1)) return null; // the mark of the reset that is owed
  if ('gOwed' in x && !isCount(x.gOwed)) return null;
  // A take is whole: an epoch is held exactly when the row has counted a take, and then it has its order era and its own epoch.
  const taken = x.recvEpoch !== null;
  if (taken !== (((x.takes as number | undefined) ?? 0) >= 1)) return null;
  if (taken && !('era' in x && 'myEpoch' in x)) return null;
  if (x.opened === true && !('myEpoch' in x)) return null;
  // A marker announces this row's epoch, and a restore report is owed only by a take.
  if (x.out.some((e) => 'marker' in (e as object)) && !('myEpoch' in x)) return null;
  if ('restoredOwed' in x && !taken) return null;
  // A taken marker's counter and a relink flag's end are owed only by a take.
  if (('gOwed' in x || 'relinkEndOwed' in x) && !taken) return null;
  return x as unknown as PeerState;
}

/** A carrier row id, split: the peer and the pair key's id. Throws unless it is in the carrier's shape. */
function splitRow(row: string): { peer: string; keyId: string } {
  if (typeof row !== 'string') throw new Error('carrier store: a malformed row id');
  const at = row.lastIndexOf(':');
  const peer = row.slice(0, at), keyId = row.slice(at + 1);
  if (at <= 0 || !KEY_ID.test(keyId)) throw new Error('carrier store: a malformed row id');
  return { peer, keyId };
}

export function createSealedCarrierStores(deps: CarrierStoreDeps): SealedCarrierStores {
  const { kv, sealer, owner, peerTag, unlocked } = deps;
  carrierStorePrefixes(owner, '0'.repeat(16)); // the owner is checked now, before anything else
  if (!kv || !sealer || typeof peerTag !== 'function' || typeof unlocked !== 'function') {
    throw new Error('carrier store: every dependency is required; there are no defaults');
  }
  /** This store's layout, from its own tag key; kept only once it is derived (a locked first call is tried again later). */
  let layoutP: Promise<CarrierStoreLayout> | null = null;
  function L(): Promise<CarrierStoreLayout> {
    if (!layoutP) {
      const p = (async () => {
        const t = await peerTag(GEN_INPUT);
        if (typeof t !== 'string' || !TAG.test(t)) throw new Error('carrier store: a malformed generation tag');
        return carrierStorePrefixes(owner, t.slice(0, 16));
      })();
      layoutP = p;
      p.catch(() => { if (layoutP === p) layoutP = null; });
    }
    return layoutP;
  }
  const aadOf = (key: string) => `${key.replace(/^carrier_/, 'carrier-').replace(/:.*$/, '')}:${key.slice(key.indexOf(':') + 1)}`;

  async function tagOf(peer: string): Promise<string> {
    if (typeof peer !== 'string' || peer.length === 0 || peer.includes('\u0000')) throw new Error('carrier store: a malformed peer');
    const t = await peerTag(peer);
    if (typeof t !== 'string' || !TAG.test(t)) throw new Error('carrier store: a malformed peer tag');
    return t;
  }
  const rowKey = async (row: string) => { const { peer, keyId } = splitRow(row); return `${(await L()).row}${await tagOf(peer)}:${keyId}`; };
  const resetsKey = async (row: string) => { const { peer, keyId } = splitRow(row); return `${(await L()).resets}${await tagOf(peer)}:${keyId}`; };
  const relinkKey = async (peer: string) => `${(await L()).relink}${await tagOf(peer)}`;
  const eraKey = async (peer: string) => `${(await L()).era}${await tagOf(peer)}`;
  const countKey = async (keyId: string) => {
    if (typeof keyId !== 'string' || !KEY_ID.test(keyId)) throw new Error('carrier store: a malformed count id');
    return `${(await L()).count}${keyId}`;
  };
  /** A row's due-index entry: its tag and key id, the shard from the tag's first digit. */
  async function entryOf(row: string): Promise<{ ek: string; shard: number; sk: string }> {
    const { peer, keyId } = splitRow(row);
    const tag = await tagOf(peer);
    const shard = parseInt(tag[0], 16);
    return { ek: `${tag}:${keyId}`, shard, sk: `${(await L()).due}${shard.toString(16)}` };
  }
  /** A shard's stored bytes and its map (absent = empty). THROWS CarrierDueIndexUnreadableError when bytes are there and don't open. */
  async function readShard(shard: number, sk: string): Promise<{ raw?: string; map: DueMap }> {
    const raw = await kv.get(sk);
    if (raw === undefined) return { map: {} };
    const map = await openRaw(sk, raw, parseShard(shard));
    if (map === null) throw new CarrierDueIndexUnreadableError(shard);
    return { raw, map };
  }
  const sealShard = async (shard: number, sk: string, map: DueMap) =>
    Object.keys(map).length === 0 ? undefined : sealer.seal(aadOf(sk), { v: 1, shard, due: map });
  /** ONE swap on a shard, the map computed from what is there on each attempt. */
  async function editShard(shard: number, sk: string, edit: (map: DueMap) => DueMap | null): Promise<void> {
    for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
      const { raw, map } = await readShard(shard, sk);
      const next = edit({ ...map });
      if (next === null) return;
      if (await kv.swap(sk, raw, await sealShard(shard, sk, next))) return;
    }
    throw new Error('carrier store: a due-index shard kept changing');
  }

  /** These exact bytes opened and checked by `parse`, or null when they cannot be read. */
  async function openRaw<T>(key: string, raw: string, parse: (v: unknown) => T | null): Promise<T | null> {
    try { return parse(await sealer.open(aadOf(key), raw)); } catch { return null; }
  }

  /** The stored string and its value (absent = both undefined). `unreadable` builds the error thrown when something is there but cannot be read. */
  async function readAt<T>(key: string, parse: (v: unknown) => T | null, unreadable: () => Error): Promise<{ raw?: string; value?: T }> {
    const raw = await kv.get(key);
    if (raw === undefined) return {};
    const value = await openRaw(key, raw, parse);
    if (value === null) throw unreadable();
    return { raw, value };
  }

  /**
   * ONE swap: write `value` (undefined = delete) over whatever readable value is there now, never over bytes that cannot be opened. A function value is
   * computed from the value read on EACH attempt, so a lost swap decides again on what is there now.
   */
  async function write<T>(key: string, parse: (v: unknown) => T | null, unreadable: () => Error, next: unknown | ((now: T | undefined) => unknown)): Promise<void> {
    for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
      const { raw, value: current } = await readAt(key, parse, unreadable);
      const value = typeof next === 'function' ? (next as (now: T | undefined) => unknown)(current) : next;
      if (value === undefined && raw === undefined) return;
      const blob = value === undefined ? undefined : await sealer.seal(aadOf(key), value);
      if (await kv.swap(key, raw, blob)) return;
    }
    throw new Error('carrier store: the row kept changing');
  }

  const plain = (msg: string) => () => new Error(`carrier store: ${msg} cannot be read`);
  const floorUnreadable = () => new CarrierEraFloorUnreadableError();

  // value shapes
  const parseRowValue = (expectId: string) => (v: unknown): PeerState | null =>
    isObj(v) && exactKeys(v, ['v', 'id', 'state'], ['v', 'id', 'state']) && v.v === ROW_VALUE_VERSION && v.id === expectId ? parseState(v.state) : null;
  const parseRowAny = (v: unknown): { id: string; state: PeerState } | null => {
    if (!isObj(v) || !exactKeys(v, ['v', 'id', 'state'], ['v', 'id', 'state']) || v.v !== ROW_VALUE_VERSION || typeof v.id !== 'string') return null;
    const state = parseState(v.state);
    return state ? { id: v.id, state } : null;
  };
  const parseRelink = (expectPeer: string) => (v: unknown): string | null =>
    isObj(v) && exactKeys(v, ['v', 'peer', 'passId'], ['v', 'peer', 'passId']) && v.v === 1 && v.peer === expectPeer && typeof v.passId === 'string' && v.passId.length > 0 ? v.passId : null;
  const parseEra = (expectPeer: string) => (v: unknown): number | null =>
    isObj(v) && exactKeys(v, ['v', 'peer', 'era'], ['v', 'peer', 'era']) && v.v === 1 && v.peer === expectPeer && Number.isSafeInteger(v.era) && (v.era as number) > 0 ? (v.era as number) : null;
  const parseCount = (expectId: string) => (v: unknown): bigint | null =>
    isObj(v) && exactKeys(v, ['v', 'keyId', 'n'], ['v', 'keyId', 'n']) && v.v === 1 && v.keyId === expectId && isDec(v.n) ? BigInt(v.n) : null;
  const parseTimeValue = (field: string) => (v: unknown): number | null =>
    isObj(v) && exactKeys(v, ['v', field], ['v', field]) && v.v === 1 && isTime(v[field]) ? (v[field] as number) : null;
  const parseResets = (expectId: string) => (v: unknown): number[] | null =>
    isObj(v) && exactKeys(v, ['v', 'id', 'at'], ['v', 'id', 'at']) && v.v === 1 && v.id === expectId && Array.isArray(v.at) && v.at.length <= RESETS_KEPT && v.at.every(isTime) ? (v.at as number[]) : null;
  const parseSent = (v: unknown): SentEntry[] | null =>
    isObj(v) && exactKeys(v, ['v', 'sent'], ['v', 'sent']) && v.v === 1 && Array.isArray(v.sent) && v.sent.length <= SENT_KEPT &&
    v.sent.every((e) => isObj(e) && exactKeys(e, ['at', 'bytes', 'id'], ['at', 'bytes']) && isTime(e.at) && Number.isSafeInteger(e.bytes) && (e.bytes as number) >= 0 && (!('id' in e) || (isHexStr(e.id) && (e.id as string).length === 16)))
      ? (v.sent as SentEntry[])
      : null;
  const isParting = (e: unknown): e is PartingCell =>
    isObj(e) && exactKeys(e, ['peer', 'sealed', 'at', 'tries', 'nextAt'], ['peer', 'sealed', 'at', 'tries', 'nextAt']) && typeof e.peer === 'string' && CANONICAL.test(e.peer) &&
    typeof e.sealed === 'string' && e.sealed.length >= 2 && e.sealed.length <= 2 * MAX_PARTING_CELL_BYTES && HEX.test(e.sealed) && isTime(e.at) && isCount(e.tries) && isTime(e.nextAt);
  const parseParting = (v: unknown): PartingCell[] | null =>
    isObj(v) && exactKeys(v, ['v', 'cells'], ['v', 'cells']) && v.v === 1 && Array.isArray(v.cells) && v.cells.length <= MAX_PARTING && v.cells.every(isParting) ? (v.cells as PartingCell[]) : null;
  const parseCanary = (v: unknown): true | null => (isObj(v) && exactKeys(v, ['v', 'canary'], ['v', 'canary']) && v.v === 1 && v.canary === CANARY ? true : null);
  type DueMap = Record<string, { id: string; at: number }>;
  const parseShard = (expect: number) => (v: unknown): DueMap | null => {
    if (!isObj(v) || !exactKeys(v, ['v', 'shard', 'due'], ['v', 'shard', 'due']) || v.v !== 1 || v.shard !== expect || !isObj(v.due)) return null;
    for (const [k, e] of Object.entries(v.due)) {
      if (!ENTRY_KEY.test(k) || !isObj(e) || !exactKeys(e, ['id', 'at'], ['id', 'at']) || typeof e.id !== 'string' || !isTime(e.at)) return null;
    }
    return v.due as DueMap;
  };

  /**
   * Writes the canary only into a store with no carrier rows (the first row writes it first). Returns whether a canary now opens. A store that has rows
   * but no canary stays without one: canaryOpens then answers false, and no reset is ever decided in it.
   */
  async function ensureCanary(): Promise<boolean> {
    const P = await L();
    const raw = await kv.get(P.canary);
    if (raw !== undefined) return (await openRaw(P.canary, raw, parseCanary)) === true;
    if (!unlocked() || (await kv.keys(P.row)).length > 0) return false;
    await kv.swap(P.canary, undefined, await sealer.seal(aadOf(P.canary), { v: 1, canary: CANARY }));
    const now = await kv.get(P.canary);
    return now !== undefined && (await openRaw(P.canary, now, parseCanary)) === true;
  }

  const store: CarrierStore = {
    async getRow(row) {
      return (await readAt(await rowKey(row), parseRowValue(row), () => new CarrierRowUnreadableError(row))).value;
    },
    async putRow(row, state, dueAt) {
      if (!parseState(JSON.parse(JSON.stringify(state)))) throw new Error('carrier store: refusing to store a malformed row');
      if (dueAt !== undefined && !(typeof dueAt === 'number' && !Number.isNaN(dueAt))) throw new Error('carrier store: a malformed due time');
      const key = await rowKey(row); // a malformed id is refused before anything is written
      await ensureCanary(); // before the first row exists, so a later absent canary can be told from a fresh store
      if (dueAt === undefined) return write(key, parseRowValue(row), () => new CarrierRowUnreadableError(row), { v: ROW_VALUE_VERSION, id: row, state });
      // The row and its entry in ONE swapAll on the exact bytes of both: an entry is never later than the row it describes.
      const { ek, shard, sk } = await entryOf(row);
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const { raw } = await readAt(key, parseRowValue(row), () => new CarrierRowUnreadableError(row));
        const sh = await readShard(shard, sk);
        const next = { ...sh.map };
        if (Number.isFinite(dueAt)) next[ek] = { id: row, at: dueAt };
        else delete next[ek];
        const rowBlob = await sealer.seal(aadOf(key), { v: ROW_VALUE_VERSION, id: row, state });
        if (await kv.swapAll([{ key, expected: raw, next: rowBlob }, { key: sk, expected: sh.raw, next: await sealShard(shard, sk, next) }])) return;
      }
      throw new Error('carrier store: the row kept changing');
    },
    async putRows(rows, oneStep = false) {
      for (const r of rows) {
        if (!parseState(JSON.parse(JSON.stringify(r.state)))) throw new Error('carrier store: refusing to store a malformed row');
        if (typeof r.dueAt !== 'number' || Number.isNaN(r.dueAt)) throw new Error('carrier store: a malformed due time');
      }
      if (rows.length === 0) return;
      await ensureCanary();
      // Grouped by shard: each group's rows and its ONE shard entry map in one swapAll on the exact bytes of all of them.
      const groups = new Map<number, { sk: string; items: { row: string; key: string; ek: string; state: PeerState; dueAt: number }[] }>();
      for (const r of rows) {
        const key = await rowKey(r.row);
        const { ek, shard, sk } = await entryOf(r.row);
        const g = groups.get(shard) ?? { sk, items: [] };
        g.items.push({ row: r.row, key, ek, state: r.state, dueAt: r.dueAt });
        groups.set(shard, g);
      }
      if (oneStep) {
        // Every row and every shard entry map of the whole list in ONE swapAll: all of it is stored, or none.
        let done = false;
        for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS && !done; attempt++) {
          const ops: { key: string; expected: string | undefined; next: string | undefined }[] = [];
          for (const [shard, g] of groups) {
            for (const it of g.items) {
              const { raw } = await readAt(it.key, parseRowValue(it.row), () => new CarrierRowUnreadableError(it.row));
              ops.push({ key: it.key, expected: raw, next: await sealer.seal(aadOf(it.key), { v: ROW_VALUE_VERSION, id: it.row, state: it.state }) });
            }
            const sh = await readShard(shard, g.sk);
            const next = { ...sh.map };
            for (const it of g.items) {
              if (Number.isFinite(it.dueAt)) next[it.ek] = { id: it.row, at: it.dueAt };
              else delete next[it.ek];
            }
            ops.push({ key: g.sk, expected: sh.raw, next: await sealShard(shard, g.sk, next) });
          }
          done = await kv.swapAll(ops);
        }
        if (!done) throw new Error('carrier store: the rows kept changing');
        return;
      }
      for (const [shard, g] of groups) {
        let done = false;
        for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS && !done; attempt++) {
          const ops: { key: string; expected: string | undefined; next: string | undefined }[] = [];
          for (const it of g.items) {
            const { raw } = await readAt(it.key, parseRowValue(it.row), () => new CarrierRowUnreadableError(it.row));
            ops.push({ key: it.key, expected: raw, next: await sealer.seal(aadOf(it.key), { v: ROW_VALUE_VERSION, id: it.row, state: it.state }) });
          }
          const sh = await readShard(shard, g.sk);
          const next = { ...sh.map };
          for (const it of g.items) {
            if (Number.isFinite(it.dueAt)) next[it.ek] = { id: it.row, at: it.dueAt };
            else delete next[it.ek];
          }
          ops.push({ key: g.sk, expected: sh.raw, next: await sealShard(shard, g.sk, next) });
          done = await kv.swapAll(ops);
        }
        if (!done) throw new Error('carrier store: the rows kept changing');
      }
    },
    async deleteRow(row) {
      await write(await rowKey(row), parseRowValue(row), () => new CarrierRowUnreadableError(row), undefined);
    },
    async rows() {
      // Only rows that open: an unreadable one can't name its contact here; it is found (and reset) where its peer is known.
      const out: string[] = [];
      for (const key of await kv.keys((await L()).row)) {
        const raw = await kv.get(key);
        if (raw === undefined) continue;
        const v = await openRaw(key, raw, parseRowAny);
        if (v && (await rowKey(v.id).catch(() => null)) === key) out.push(v.id);
      }
      return out;
    },
    async rowsOf(peer) {
      // Only this contact's keys (they share its tag): nothing else is opened.
      const prefix = `${(await L()).row}${await tagOf(peer)}:`;
      const out: string[] = [];
      for (const key of await kv.keys(prefix)) {
        const raw = await kv.get(key);
        if (raw === undefined) continue;
        const v = await openRaw(key, raw, parseRowAny);
        if (v && (await rowKey(v.id).catch(() => null)) === key) out.push(v.id);
      }
      return out;
    },
    async getSent() {
      return (await readAt((await L()).sent, parseSent, plain('the send record'))).value ?? [];
    },
    async putSent(sent) {
      if (!Array.isArray(sent) || !sent.every((e) => isTime(e.at) && Number.isSafeInteger(e.bytes) && e.bytes >= 0)) throw new Error('carrier store: a malformed send record');
      await write((await L()).sent, parseSent, plain('the send record'), { v: 1, sent: sent.slice(-SENT_KEPT).map((e) => (e.id === undefined ? { at: e.at, bytes: e.bytes } : { at: e.at, bytes: e.bytes, id: e.id })) });
    },
    async getParting() {
      return (await readAt((await L()).parting, parseParting, plain('the parting cells'))).value ?? [];
    },
    async putParting(cells) {
      if (!Array.isArray(cells) || !cells.every(isParting)) throw new Error('carrier store: malformed parting cells');
      await write((await L()).parting, parseParting, plain('the parting cells'), { v: 1, cells: cells.slice(-MAX_PARTING).map((c) => ({ peer: c.peer, sealed: c.sealed, at: c.at, tries: c.tries, nextAt: c.nextAt })) });
    },
    async getLastPhoneAckAt() {
      return (await readAt((await L()).owner, parseTimeValue('lastPhoneAckAt'), plain('the owner row'))).value ?? null;
    },
    async setLastPhoneAckAt(t) {
      if (!isTime(t)) throw new Error('carrier store: a malformed time');
      await write((await L()).owner, parseTimeValue('lastPhoneAckAt'), plain('the owner row'), { v: 1, lastPhoneAckAt: t });
    },
    async getRelink(peer) {
      return (await readAt(await relinkKey(peer), parseRelink(peer), plain('a relink row'))).value ?? null;
    },
    async setRelink(peer, passId) {
      if (passId !== null && (typeof passId !== 'string' || passId.length === 0)) throw new Error('carrier store: a malformed pass id');
      await write(await relinkKey(peer), parseRelink(peer), plain('a relink row'), passId === null ? undefined : { v: 1, peer, passId });
    },
    async getEraFloor(peer) {
      return (await readAt(await eraKey(peer), parseEra(peer), floorUnreadable)).value ?? 0;
    },
    async setEraFloor(peer, era) {
      if (!Number.isSafeInteger(era) || era <= 0) throw new Error('carrier store: a malformed era');
      // Only ever raised, decided again on each swap attempt (another tab may have raised it meanwhile).
      await write(await eraKey(peer), parseEra(peer), floorUnreadable, (now: number | undefined) => ({ v: 1, peer, era: Math.max(now ?? 0, era) }));
    },
  };

  const device: SealedCarrierDeviceStore = {
    async get(keyId) {
      // Unreadable = exhausted, never 0: the carrier re-keys an update key, and no seal is ever undercounted.
      const key = await countKey(keyId);
      try {
        return (await readAt(key, parseCount(keyId), plain('a seal count'))).value ?? BigInt(0);
      } catch {
        throw new RekeyRequiredError();
      }
    },
    async set(keyId, n) {
      if (typeof n !== 'bigint' || n < BigInt(0)) throw new Error('carrier store: a malformed count');
      await write(await countKey(keyId), parseCount(keyId), plain('a seal count'), { v: 1, keyId, n: n.toString() });
    },
    async getRestoredAt() {
      return (await readAt((await L()).restored, parseTimeValue('at'), plain('the restore mark'))).value ?? null;
    },
    async setRestoredAt(t) {
      if (t !== null && !isTime(t)) throw new Error('carrier store: a malformed time');
      await write((await L()).restored, parseTimeValue('at'), plain('the restore mark'), t === null ? undefined : { v: 1, at: t });
    },
  };

  async function resetRow(row: string): Promise<'reset' | 'absent' | 'raced' | 'locked'> {
    if (!unlocked()) return 'locked';
    const rk = await rowKey(row);
    const rowRaw = await kv.get(rk);
    if (rowRaw === undefined) return 'absent';
    if (!unlocked()) return 'locked'; // decided on a locked read: every row would look unreadable
    // The exact bytes read, so a row written since is never erased. Its epoch and secret go with it.
    return (await kv.swapAll([{ key: rk, expected: rowRaw, next: undefined }])) ? 'reset' : 'raced';
  }
  async function canaryOpens(): Promise<boolean> {
    const P = await L();
    const raw = await kv.get(P.canary);
    if (raw !== undefined) return (await openRaw(P.canary, raw, parseCanary)) === true;
    // Absent while carrier rows exist = in doubt (someone deleted it, or this is not the store it was written in): never rewritten then.
    return ensureCanary();
  }

  const repairs: CarrierRepairPorts = {
    canaryOpens,
    resetRow,
    async resetsAt(row) {
      return (await readAt(await resetsKey(row), parseResets(row), plain('a reset log'))).value ?? [];
    },
    async noteReset(row, t) {
      if (!isTime(t)) throw new Error('carrier store: a malformed time');
      await write(await resetsKey(row), parseResets(row), plain('a reset log'), (now: number[] | undefined) => ({ v: 1, id: row, at: [...(now ?? []).map((x) => Math.min(x, t)), t].slice(-RESETS_KEPT) }));
    },
    async rebaseResets(row, now) {
      if (!isTime(now)) throw new Error('carrier store: a malformed time');
      await write(await resetsKey(row), parseResets(row), plain('a reset log'), (at: number[] | undefined) => ({ v: 1, id: row, at: (at ?? []).map((x) => Math.min(x, now)) }));
    },
    restoredAt: () => device.getRestoredAt(),
    async resetEraFloor(peer) {
      if (!unlocked()) return;
      const key = await eraKey(peer);
      const raw = await kv.get(key);
      if (raw === undefined || !unlocked()) return; // a locked read would make every floor look unreadable
      if ((await openRaw(key, raw, parseEra(peer))) !== null) return; // a floor that opens is only ever raised
      await kv.swapAll([{ key, expected: raw, next: undefined }]);
    },
  };

  const dueIndex: CarrierDueIndex = {
    async due(now) {
      const P = await L();
      const rows: string[] = [];
      const unreadable: number[] = [];
      for (let shard = 0; shard < SHARDS; shard++) {
        try {
          const { map } = await readShard(shard, `${P.due}${shard.toString(16)}`);
          for (const e of Object.values(map)) if (e.at <= now) rows.push(e.id);
        } catch (e) {
          if (!(e instanceof CarrierDueIndexUnreadableError)) throw e;
          unreadable.push(shard);
        }
      }
      return { rows, unreadable };
    },
    async shardOf(row) {
      return (await entryOf(row)).shard;
    },
    async touch(ids) {
      const byShard = new Map<number, { sk: string; entries: [string, string][] }>();
      for (const id of ids) {
        const { ek, shard, sk } = await entryOf(id);
        const g = byShard.get(shard) ?? { sk, entries: [] };
        g.entries.push([ek, id]);
        byShard.set(shard, g);
      }
      for (const [shard, g] of byShard) {
        await editShard(shard, g.sk, (map) => {
          for (const [ek, id] of g.entries) map[ek] = { id, at: 0 };
          return map;
        });
      }
    },
    async clear(id) {
      const { ek, shard, sk } = await entryOf(id);
      await editShard(shard, sk, (map) => {
        if (!(ek in map)) return null;
        delete map[ek];
        return map;
      });
    },
    async rebuild(shard, entries) {
      if (!unlocked()) return 'locked';
      if (!Number.isInteger(shard) || shard < 0 || shard >= SHARDS) throw new Error('carrier store: a malformed shard');
      const sk = `${(await L()).due}${shard.toString(16)}`;
      const raw = await kv.get(sk);
      if (raw === undefined || (await openRaw(sk, raw, parseShard(shard))) !== null) return 'raced'; // not unreadable (any more): never rebuilt
      const map: DueMap = {};
      for (const e of entries) {
        const at = await entryOf(e.row);
        if (at.shard !== shard) throw new Error('carrier store: an entry for another shard');
        if (Number.isFinite(e.dueAt)) map[at.ek] = { id: e.row, at: e.dueAt };
      }
      if (!unlocked()) return 'locked'; // decided on a locked read: every shard would look unreadable
      return (await kv.swap(sk, raw, await sealShard(shard, sk, map))) ? 'rebuilt' : 'raced';
    },
  };
  store.dueIndex = dueIndex;

  return { store, device, repairs, resetRow, canaryOpens, layout: L };
}
