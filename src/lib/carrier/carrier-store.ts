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
//    gone" (the case the carrier's restore tests prove); an epoch must never come back from anywhere, or a (key, nonce) pair could repeat.
//  - KEYS never name the peer: a contact's rows are keyed by tag = hex(HMAC-SHA256(k, peer)) with k the owner's own row-id key (the caller's peerTag),
//    plus the pair key's id (already a labelled hash). The carrier's own row id (peer:keyId) lives INSIDE the sealed value, which is how rows() answers.
//    BOUND: the NUMBER of rows is visible, and so is how many key sets each contact has (rows share the contact's tag).
//  - AAD = the row's kind, the owner and its key suffix, sealed under the owner as well, so a row moved to another key, kind or owner does not open; the
//    opened value must also name the id its key was made from.
//  - FAIL-CLOSED reads: a row that is there but cannot be opened THROWS (CarrierRowUnreadableError for a carrier row). It is never read as absent, because
//    a write decided on "absent" would replace it. A seal count that cannot be read throws RekeyRequiredError: read as exhausted, never as 0, so no seal is
//    ever undercounted (the carrier re-keys an update key on that error). Nothing here deletes a count: the restore key's count spans every reset.
//  - Every change is ONE swap (or one swapAll); a lost swap re-reads and decides again. A row is never written over bytes that cannot be opened.
//  - CANARY: one sealed constant per owner, written before the first carrier row. If it does not open, or is ABSENT while rows exist, the key (not a row)
//    is in doubt and no reset may be decided (canaryOpens = false).
//  - resetRow deletes a carrier row AND its device epoch in one swapAll on the exact bytes read, only while unlocked. Never the row alone: an old epoch
//    with a fresh row would restart numbering under a key the contact already used.
//  - GENERATIONS: every key carries a generation, gen = 16 hex of HMAC(the tag key, NUL || "carrier-generation"), so a store sees only the rows of its own
//    key (a passphrase change makes another). A peer containing NUL is refused, so no contact's tag can equal it. copyGeneration re-seals one generation
//    into another WITHOUT deleting anything, the new canary last (so a half copy has rows and no canary: in doubt); dropOtherGenerations deletes the
//    others only once this store's own canary is there and opens. Nothing calls either yet (the passphrase change is off until every collection re-seals).
//  - FREEZE: a plaintext key carrier_freeze:<owner>:<gen> holding the TARGET generation of a copy. Every write here is a swapAll whose compare set says the
//    freeze key is absent, so once a copy has frozen a generation no write lands in it, from any tab or instance, until it is thawed (CarrierFrozenError).
//    BOUND: whoever can write this browser's storage can set it (a stall, surfaced as a held notice) or remove it; that person already holds the device.
import { RekeyRequiredError } from './update-seal';
import { CarrierFrozenError, CarrierRowUnreadableError, type CarrierDeviceStore, type CarrierRepairPorts, type CarrierStore, type PeerState } from './update-carrier';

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

export { CarrierFrozenError, CarrierRowUnreadableError };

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
  /** Delete one carrier row and its device epoch together, on the exact bytes read. 'absent' = nothing stored; 'locked' = nothing decided. */
  resetRow(row: string): Promise<'reset' | 'absent' | 'raced' | 'locked'>;
  /** Whether the owner's canary row opens (written before the first row). A false answer means the key, not a row, is in doubt. */
  canaryOpens(): Promise<boolean>;
  /** This store's generation and key prefixes. */
  layout(): Promise<CarrierStoreLayout>;
  /** The target generation this store is frozen for, or null. */
  freezeState(): Promise<string | null>;
  /** Freeze this generation for a copy to `target` (idempotent for the same target; another target is refused). */
  freeze(target: string): Promise<void>;
  /** Lift a freeze (an aborted copy). */
  thaw(): Promise<void>;
  /** INTERNAL to copyGeneration: every entry of this generation, opened; THROWS on any that can't be opened. */
  _entries(): Promise<CarrierEntry[]>;
  /** INTERNAL to copyGeneration: write one entry into this generation (never the canary). */
  _putEntry(e: CarrierEntry): Promise<void>;
  /** INTERNAL to copyGeneration: write the canary, whatever rows exist (the copy's last step). */
  _writeCanary(): Promise<void>;
  /** INTERNAL to dropOtherGenerations: whether the canary is there and opens, never writing one. */
  _canaryStrict(): Promise<boolean>;
  /** INTERNAL: the injected KV (dropOtherGenerations deletes through it). */
  _kv: CarrierKV;
}

export interface CarrierStoreLayout {
  gen: string;
  row: string; relink: string; epoch: string; count: string; resets: string; owner: string; canary: string; restored: string; freeze: string;
}

/** One opened entry of a generation (the canary is not one: a copy writes it fresh). */
export type CarrierEntry =
  | { kind: 'row'; id: string; state: PeerState }
  | { kind: 'epoch'; id: string; epoch: Uint8Array }
  | { kind: 'relink'; peer: string; passId: string }
  | { kind: 'count'; keyId: string; n: bigint }
  | { kind: 'resets'; id: string; at: number[] }
  | { kind: 'owner'; lastPhoneAckAt: number }
  | { kind: 'restored'; at: number };

const CANONICAL = /^[0-9a-f]{64}$/;
const TAG = /^[0-9a-f]{64}$/;
const KEY_ID = /^[0-9a-f]{32}$/;
const HEX = /^(?:[0-9a-f]{2})*$/;
const MAX_SWAP_ATTEMPTS = 8;
const EPOCH_BYTES = 16;
const CANARY = 'svrnty:carrier:canary:v1';
/** Reset times kept per row (newest last); the carrier's cap reads a rolling day of them. */
const RESETS_KEPT = 16;
const GEN = /^[0-9a-f]{16}$/;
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
    epoch: `carrier_epoch:${owner}:${gen}:`,
    count: `carrier_count:${owner}:${gen}:`,
    resets: `carrier_resets:${owner}:${gen}:`,
    owner: `carrier_owner:${owner}:${gen}`,
    canary: `carrier_canary:${owner}:${gen}`,
    restored: `carrier_restored:${owner}:${gen}`,
    freeze: `carrier_freeze:${owner}:${gen}`,
  };
}

/** Every settings-key family this module writes (for the allow-list pins). */
export const CARRIER_STORE_KEY_FAMILIES = ['carrier_row:', 'carrier_relink:', 'carrier_epoch:', 'carrier_count:', 'carrier_resets:', 'carrier_owner:', 'carrier_canary:', 'carrier_restored:', 'carrier_freeze:'] as const;

// ── strict parsing: anything not recognised is unreadable, never repaired ─────────────────────────────────────────────────────────────────────────────────
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o: object, allowed: string[], required: string[]): boolean => Object.keys(o).every((k) => allowed.includes(k)) && required.every((k) => k in o);
const isTime = (x: unknown): x is number => typeof x === 'number' && Number.isFinite(x);
const isDec = (x: unknown): x is string => typeof x === 'string' && /^(?:0|[1-9][0-9]*)$/.test(x);
const isHexStr = (x: unknown): x is string => typeof x === 'string' && HEX.test(x);
const isBool = (x: unknown): x is boolean => typeof x === 'boolean';

function parseOut(e: unknown): boolean {
  if (!isObj(e) || !exactKeys(e, ['seq', 'marker', 'inner', 'breakKind', 'sentAt', 'lastDepositAt', 'mailboxAck', 'holdUntil', 'phoneAcked'],
    ['seq', 'inner', 'breakKind', 'sentAt', 'lastDepositAt', 'mailboxAck', 'phoneAcked'])) return false;
  if ('marker' in e && e.marker !== 'fresh' && e.marker !== 'rekey' && e.marker !== 'answer') return false;
  const seqOk = 'marker' in e ? typeof e.seq === 'string' && isDec(e.seq.replace(/^marker:/, '')) && e.seq.startsWith('marker:') : isDec(e.seq);
  if (!seqOk || !isHexStr(e.inner) || !isBool(e.breakKind) || !isTime(e.sentAt) || !isTime(e.lastDepositAt) || !isBool(e.mailboxAck) || !isBool(e.phoneAcked)) return false;
  return !('holdUntil' in e) || e.holdUntil === undefined || isTime(e.holdUntil);
}

function parseHeld(h: unknown): boolean {
  return isObj(h) && exactKeys(h, ['seq', 'g', 'feature', 'body'], ['seq', 'g', 'feature', 'body'])
    && isDec(h.seq) && Number.isInteger(h.g) && typeof h.feature === 'string' && isHexStr(h.body);
}

function parseState(x: unknown): PeerState | null {
  if (!isObj(x) || !exactKeys(x, ['nextSeq', 'recvEpoch', 'seenEpochs', 'out', 'recvHighest', 'held', 'ackOwedAt', 'ended', 'answerOwed', 'answersAt', 'relinkOwed', 'proved'],
    ['nextSeq', 'recvEpoch', 'seenEpochs', 'out', 'recvHighest', 'held', 'ackOwedAt', 'ended'])) return null;
  if (!isDec(x.nextSeq) || !isDec(x.recvHighest) || !isBool(x.ended)) return null;
  if (x.recvEpoch !== null && !(isHexStr(x.recvEpoch) && x.recvEpoch.length === 2 * EPOCH_BYTES)) return null;
  if (!Array.isArray(x.seenEpochs) || !x.seenEpochs.every((s) => isHexStr(s) && s.length === 2 * EPOCH_BYTES)) return null;
  if (!Array.isArray(x.out) || !x.out.every(parseOut) || !Array.isArray(x.held) || !x.held.every(parseHeld)) return null;
  if (x.ackOwedAt !== null && !isTime(x.ackOwedAt)) return null;
  if ('answersAt' in x && !(Array.isArray(x.answersAt) && x.answersAt.every(isTime))) return null;
  for (const k of ['answerOwed', 'relinkOwed', 'proved'] as const) if (k in x && !isBool(x[k])) return null;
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
  const epochKey = async (row: string) => { const { peer, keyId } = splitRow(row); return `${(await L()).epoch}${await tagOf(peer)}:${keyId}`; };
  const resetsKey = async (row: string) => { const { peer, keyId } = splitRow(row); return `${(await L()).resets}${await tagOf(peer)}:${keyId}`; };
  const relinkKey = async (peer: string) => `${(await L()).relink}${await tagOf(peer)}`;
  const countKey = async (keyId: string) => {
    if (typeof keyId !== 'string' || !KEY_ID.test(keyId)) throw new Error('carrier store: a malformed count id');
    return `${(await L()).count}${keyId}`;
  };
  /** The compare every write carries: this generation is not frozen. */
  const unfrozen = async () => ({ key: (await L()).freeze, expected: undefined, next: undefined });
  /** After a lost swap: if this generation is frozen, say so (no retry can land). */
  async function throwIfFrozen(): Promise<void> {
    const target = await kv.get((await L()).freeze);
    if (target !== undefined) throw new CarrierFrozenError(target);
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
      if (await kv.swapAll([{ key, expected: raw, next: blob }, await unfrozen()])) return;
      await throwIfFrozen();
    }
    throw new Error('carrier store: the row kept changing');
  }

  const plain = (msg: string) => () => new Error(`carrier store: ${msg} cannot be read`);

  // value shapes
  const parseRowValue = (expectId: string) => (v: unknown): PeerState | null =>
    isObj(v) && exactKeys(v, ['v', 'id', 'state'], ['v', 'id', 'state']) && v.v === 1 && v.id === expectId ? parseState(v.state) : null;
  const parseRowAny = (v: unknown): { id: string; state: PeerState } | null => {
    if (!isObj(v) || !exactKeys(v, ['v', 'id', 'state'], ['v', 'id', 'state']) || v.v !== 1 || typeof v.id !== 'string') return null;
    const state = parseState(v.state);
    return state ? { id: v.id, state } : null;
  };
  const parseRelink = (expectPeer: string) => (v: unknown): string | null =>
    isObj(v) && exactKeys(v, ['v', 'peer', 'passId'], ['v', 'peer', 'passId']) && v.v === 1 && v.peer === expectPeer && typeof v.passId === 'string' && v.passId.length > 0 ? v.passId : null;
  const parseEpoch = (expectId: string) => (v: unknown): Uint8Array | null => {
    if (!isObj(v) || !exactKeys(v, ['v', 'id', 'epoch'], ['v', 'id', 'epoch']) || v.v !== 1 || v.id !== expectId || !isHexStr(v.epoch) || v.epoch.length !== 2 * EPOCH_BYTES) return null;
    return Uint8Array.from(v.epoch.match(/../g)!.map((b) => parseInt(b, 16)));
  };
  const parseCount = (expectId: string) => (v: unknown): bigint | null =>
    isObj(v) && exactKeys(v, ['v', 'keyId', 'n'], ['v', 'keyId', 'n']) && v.v === 1 && v.keyId === expectId && isDec(v.n) ? BigInt(v.n) : null;
  const parseTimeValue = (field: string) => (v: unknown): number | null =>
    isObj(v) && exactKeys(v, ['v', field], ['v', field]) && v.v === 1 && isTime(v[field]) ? (v[field] as number) : null;
  const parseResets = (expectId: string) => (v: unknown): number[] | null =>
    isObj(v) && exactKeys(v, ['v', 'id', 'at'], ['v', 'id', 'at']) && v.v === 1 && v.id === expectId && Array.isArray(v.at) && v.at.length <= RESETS_KEPT && v.at.every(isTime) ? (v.at as number[]) : null;
  const parseCanary = (v: unknown): true | null => (isObj(v) && exactKeys(v, ['v', 'canary'], ['v', 'canary']) && v.v === 1 && v.canary === CANARY ? true : null);
  const toHex = (u: Uint8Array) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');

  /**
   * Writes the canary only into a store with no carrier rows (the first row writes it first). Returns whether a canary now opens. A store that has rows
   * but no canary stays without one: canaryOpens then answers false, and no reset is ever decided in it.
   */
  async function ensureCanary(): Promise<boolean> {
    const P = await L();
    const raw = await kv.get(P.canary);
    if (raw !== undefined) return (await openRaw(P.canary, raw, parseCanary)) === true;
    if (!unlocked() || (await kv.keys(P.row)).length > 0) return false;
    if (!(await kv.swapAll([{ key: P.canary, expected: undefined, next: await sealer.seal(aadOf(P.canary), { v: 1, canary: CANARY }) }, await unfrozen()]))) await throwIfFrozen();
    const now = await kv.get(P.canary);
    return now !== undefined && (await openRaw(P.canary, now, parseCanary)) === true;
  }

  const store: CarrierStore = {
    async getRow(row) {
      return (await readAt(await rowKey(row), parseRowValue(row), () => new CarrierRowUnreadableError(row))).value;
    },
    async putRow(row, state) {
      if (!parseState(JSON.parse(JSON.stringify(state)))) throw new Error('carrier store: refusing to store a malformed row');
      const key = await rowKey(row); // a malformed id is refused before anything is written
      await ensureCanary(); // before the first row exists, so a later absent canary can be told from a fresh store
      await write(key, parseRowValue(row), () => new CarrierRowUnreadableError(row), { v: 1, id: row, state });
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
  };

  const device: SealedCarrierDeviceStore = {
    async getEpoch(row) {
      return (await readAt(await epochKey(row), parseEpoch(row), plain('an epoch'))).value;
    },
    async setEpoch(row, epoch) {
      if (!(epoch instanceof Uint8Array) || epoch.length !== EPOCH_BYTES) throw new Error('carrier store: a malformed epoch');
      await write(await epochKey(row), parseEpoch(row), plain('an epoch'), { v: 1, id: row, epoch: toHex(epoch) });
    },
    async deleteEpoch(row) {
      await write(await epochKey(row), parseEpoch(row), plain('an epoch'), undefined);
    },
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
    const rk = await rowKey(row), ek = await epochKey(row);
    const [rowRaw, epochRaw] = [await kv.get(rk), await kv.get(ek)];
    if (rowRaw === undefined && epochRaw === undefined) return 'absent';
    if (!unlocked()) return 'locked'; // decided on a locked read: every row would look unreadable
    // The exact bytes read, so a row written since is never erased; row and epoch go together or not at all.
    if (await kv.swapAll([{ key: rk, expected: rowRaw, next: undefined }, { key: ek, expected: epochRaw, next: undefined }, await unfrozen()])) return 'reset';
    await throwIfFrozen();
    return 'raced';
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
      await write(await resetsKey(row), parseResets(row), plain('a reset log'), (now: number[] | undefined) => ({ v: 1, id: row, at: [...(now ?? []), t].slice(-RESETS_KEPT) }));
    },
    restoredAt: () => device.getRestoredAt(),
  };

  /** Every key of one family in this generation, opened by `parse`; THROWS (naming the family) on any that can't be opened or sits under the wrong key. */
  async function family<T>(prefix: string, what: string, parse: (v: unknown) => T | null, keyOf: (v: T) => Promise<string>): Promise<T[]> {
    const out: T[] = [];
    for (const key of await kv.keys(prefix)) {
      const raw = await kv.get(key);
      if (raw === undefined) continue;
      const v = await openRaw(key, raw, parse);
      if (v === null || (await keyOf(v).catch(() => null)) !== key) throw new Error(`carrier store: cannot copy an unreadable ${what}`);
      out.push(v);
    }
    return out;
  }
  const parseEpochAny = (v: unknown): { id: string; epoch: Uint8Array } | null => {
    if (!isObj(v) || typeof v.id !== 'string') return null;
    const epoch = parseEpoch(v.id)(v);
    return epoch ? { id: v.id, epoch } : null;
  };
  const parseRelinkAny = (v: unknown): { peer: string; passId: string } | null => {
    if (!isObj(v) || typeof v.peer !== 'string') return null;
    const passId = parseRelink(v.peer)(v);
    return passId ? { peer: v.peer, passId } : null;
  };
  const parseCountAny = (v: unknown): { keyId: string; n: bigint } | null => {
    if (!isObj(v) || typeof v.keyId !== 'string') return null;
    const n = parseCount(v.keyId)(v);
    return n === null ? null : { keyId: v.keyId, n };
  };
  const parseResetsAny = (v: unknown): { id: string; at: number[] } | null => {
    if (!isObj(v) || typeof v.id !== 'string') return null;
    const at = parseResets(v.id)(v);
    return at ? { id: v.id, at } : null;
  };

  return {
    store,
    device,
    repairs,
    resetRow,
    canaryOpens,
    layout: L,
    async freezeState() {
      return (await kv.get((await L()).freeze)) ?? null;
    },
    async freeze(target) {
      if (typeof target !== 'string' || !GEN.test(target)) throw new Error('carrier store: a malformed generation');
      const key = (await L()).freeze;
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const now = await kv.get(key);
        if (now === target) return;
        if (now !== undefined) throw new CarrierFrozenError(now); // frozen for another copy
        if (await kv.swap(key, undefined, target)) return;
      }
      throw new Error('carrier store: the freeze kept changing');
    },
    async thaw() {
      const key = (await L()).freeze;
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const now = await kv.get(key);
        if (now === undefined || (await kv.swap(key, now, undefined))) return;
      }
      throw new Error('carrier store: the freeze kept changing');
    },
    async _entries() {
      const P = await L();
      const out: CarrierEntry[] = [];
      for (const r of await family(P.row, 'row', parseRowAny, (v) => rowKey(v.id))) out.push({ kind: 'row', id: r.id, state: r.state });
      for (const e of await family(P.epoch, 'epoch', parseEpochAny, (v) => epochKey(v.id))) out.push({ kind: 'epoch', ...e });
      for (const r of await family(P.relink, 'relink row', parseRelinkAny, (v) => relinkKey(v.peer))) out.push({ kind: 'relink', ...r });
      for (const c of await family(P.count, 'seal count', parseCountAny, (v) => countKey(v.keyId))) out.push({ kind: 'count', ...c });
      for (const r of await family(P.resets, 'reset log', parseResetsAny, (v) => resetsKey(v.id))) out.push({ kind: 'resets', ...r });
      const ack = await readAt(P.owner, parseTimeValue('lastPhoneAckAt'), () => new Error('carrier store: cannot copy an unreadable owner row'));
      if (ack.value !== undefined) out.push({ kind: 'owner', lastPhoneAckAt: ack.value });
      const mark = await readAt(P.restored, parseTimeValue('at'), () => new Error('carrier store: cannot copy an unreadable restore mark'));
      if (mark.value !== undefined) out.push({ kind: 'restored', at: mark.value });
      return out;
    },
    async _putEntry(e) {
      switch (e.kind) {
        case 'row': return write(await rowKey(e.id), parseRowValue(e.id), () => new CarrierRowUnreadableError(e.id), { v: 1, id: e.id, state: e.state });
        case 'epoch': return device.setEpoch(e.id, e.epoch);
        case 'relink': return store.setRelink(e.peer, e.passId);
        case 'count': return device.set(e.keyId, e.n);
        case 'resets': return write(await resetsKey(e.id), parseResets(e.id), plain('a reset log'), { v: 1, id: e.id, at: e.at });
        case 'owner': return store.setLastPhoneAckAt(e.lastPhoneAckAt);
        case 'restored': return device.setRestoredAt(e.at);
      }
    },
    async _writeCanary() {
      const P = await L();
      await write(P.canary, parseCanary, plain('the canary'), { v: 1, canary: CANARY });
    },
    async _canaryStrict() {
      const P = await L();
      const raw = await kv.get(P.canary);
      return raw !== undefined && (await openRaw(P.canary, raw, parseCanary)) === true;
    },
    _kv: kv,
  };
}

/**
 * Re-seal every entry of `from`'s generation into `to`'s (a passphrase change: `to` is the same owner under the new key). FREEZES `from` first (for `to`'s
 * generation), so nothing can land in it during or after the copy until it is thawed: run it over a stopped carrier and switch keys before starting one.
 * NEVER deletes anything. A rerun finishes a copy that stopped part way. A target whose canary is already there is REFUSED: a complete copy already equals
 * the source (frozen since the copy began), and once the switch is made the target is live, so copying over it again would roll it back (numbers reused,
 * counts dropped). An entry that can't be opened STOPS the copy (thrown; never skipped: a skipped relink would show a stranded contact as linked). The new
 * canary is written LAST, so a copy that stopped part way has rows and no canary, which every guard reads as in doubt.
 */
export async function copyGeneration(from: SealedCarrierStores, to: SealedCarrierStores): Promise<{ copied: number }> {
  const [a, b] = [await from.layout(), await to.layout()];
  if (a.gen === b.gen) throw new Error('carrier store: copying a generation onto itself');
  if (await to._canaryStrict()) throw new Error('carrier store: refusing to copy over a complete generation (it may be live)');
  await from.freeze(b.gen);
  const entries = await from._entries();
  for (const e of entries) await to._putEntry(e);
  await to._writeCanary();
  return { copied: entries.length };
}

/**
 * Delete the generations of this owner that were COPIED INTO this one: those whose freeze key names this store's generation as its target. ONLY after the
 * key switch has committed: refused unless this store's own canary is there and opens (a complete copy, under the key in use) and this generation is not
 * itself frozen (a copy away from it in flight). Any other generation (unfrozen, as after an aborted copy that thawed its source, or frozen for another
 * target) may be live and is LEFT, and reported. Each generation's freeze key is deleted last, so a drop that stops part way can be run again.
 */
export async function dropOtherGenerations(s: SealedCarrierStores, owner: string): Promise<{ dropped: number; kept: string[] }> {
  const mine = await s.layout();
  if (!(await s._canaryStrict())) throw new Error('carrier store: refusing to drop other generations: this generation\'s canary is not there or does not open');
  if ((await s.freezeState()) !== null) throw new Error('carrier store: refusing to drop other generations: this generation is frozen');
  const gens = new Set<string>();
  for (const fam of CARRIER_STORE_KEY_FAMILIES) {
    const prefix = `${fam}${owner}:`;
    for (const key of await s._kv.keys(prefix)) gens.add(key.slice(prefix.length, prefix.length + 16));
  }
  gens.delete(mine.gen);
  let dropped = 0;
  const kept: string[] = [];
  for (const gen of [...gens].sort()) {
    const freezeKey = `carrier_freeze:${owner}:${gen}`;
    if ((await s._kv.get(freezeKey)) !== mine.gen) { kept.push(gen); continue; } // not copied into me: it may be live
    for (const fam of CARRIER_STORE_KEY_FAMILIES) {
      for (const key of await s._kv.keys(`${fam}${owner}:${gen}`)) {
        if (key === freezeKey) continue;
        const raw = await s._kv.get(key);
        if (raw !== undefined && (await s._kv.swap(key, raw, undefined))) dropped++;
      }
    }
    if (await s._kv.swap(freezeKey, mine.gen, undefined)) dropped++; // last: it is what marks this generation as copied into me
  }
  return { dropped, kept };
}
