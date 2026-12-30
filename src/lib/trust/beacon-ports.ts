// src/lib/trust/beacon-ports.ts — #822 (a) S1a: the persistence ports the beacon client needs (the pair-record store with compare-and-swap, and the latch).
/**
 * DARK: only client-store.ts imports this module (createBeaconPorts, which nothing calls yet). It adapts two ports of createBeaconClient (BeaconStorePort, LatchPort) over two INJECTED things, so the logic is
 * unit-tested without IndexedDB and the real implementations (a settings-row KV over the app's IndexedDB, a sealer over the session key) are glue:
 *  - BeaconKV: get / swap / keys over opaque strings. `swap` is the one atomic write (compare the stored string with what was read, then replace or delete).
 *  - Sealer: encrypts a value under an AAD, opens it again, and THROWS on any doubt (tag, shape, wrong AAD).
 *
 * Rules (the client's own contract, beacon-client.ts):
 *  - A pair record says WHO I tapped to trust, so it is sealed at rest like the lens grant book, with an AAD that binds owner AND pairId: a blob
 *    moved onto another pair's key, or another owner's, does not open.
 *  - Every write is a compare-and-swap on the record's version (absent = 0; next.version must be expected + 1). `put` is NOT supported: there is no
 *    plain-overwrite path, and the client never calls it.
 *  - FAIL-CLOSED reads. An unreadable record (open fails, wrong shape, wrong pairId) makes get / cas / pairs THROW: it is never read as "absent",
 *    because the caller would then write a fresh record over it. The latch is the opposite direction: ANY doubt reads as 'removed', the most
 *    restrictive answer, so a broken latch can only stop requests, never allow one.
 *  - 'frozen' has no writer in this port (LatchPort.setLatched means Remove/Block); it is readable so a future freeze feature can use the same rows.
 */
import type { BeaconStorePort, LatchPort, PairRecord } from '../crypto/beacon-client';

/** A row that is there but isn't text at all: damage of that one row, never a store fault. */
export class BeaconRowShapeError extends Error {
  constructor() { super('beacon kv: a stored row is not readable'); this.name = 'BeaconRowShapeError'; }
}

export interface BeaconKV {
  /** undefined = absent. A read FAILURE throws; it is never reported as absent. */
  get(key: string): Promise<string | undefined>;
  /** Atomically: if the stored value still equals `expected` (undefined = the key must be absent), replace it with `next` (undefined = delete). Returns whether it wrote. */
  swap(key: string, expected: string | undefined, next: string | undefined): Promise<boolean>;
  /** Keys that start with `prefix`. */
  keys(prefix: string): Promise<string[]>;
}

export interface Sealer {
  seal(aad: string, value: unknown): Promise<string>;
  /** Throws on a bad tag, a wrong AAD or a malformed blob. Never returns a partial value. */
  open(aad: string, blob: string): Promise<unknown>;
}

const ID = /^[A-Za-z0-9._-]{1,128}$/; // no ':' so a key prefix can never be confused with another owner's
const need = (what: string, v: string): string => {
  if (typeof v !== 'string' || !ID.test(v)) throw new Error(`beacon ports: bad ${what}`);
  return v;
};

const PAIR_PREFIX = 'beacon_pair:';
const LATCH_PREFIX = 'beacon_latch:';

// The ONE definition of the AAD each row is sealed under. The store, the latch and the restore's passphrase check (via beaconRowAad) all use these, so a row the
// ports can open is a row the check can open, and the two cannot drift.
const pairAad = (owner: string, pairId: string) => `beacon-pair:${owner}:${pairId}`;
const latchAad = (owner: string, source: string, pairId: string) => `beacon-latch:${owner}:${source}:${pairId}`;

/** The settings-key prefixes under which ONE owner's beacon rows live: the pair rows, then the latch rows. Empty for an owner this module would refuse to write for. */
export function beaconRowPrefixes(owner: string): string[] {
  return typeof owner === 'string' && ID.test(owner) ? [`${PAIR_PREFIX}${owner}:`, `${LATCH_PREFIX}${owner}:`] : [];
}

/**
 * The AAD a stored row is sealed under, from its settings key, or null when the key is not one of THIS owner's pair or latch rows in the shape this module writes
 * (another owner's key, an unknown source, an id outside the allowed set). The restore's passphrase check opens EVERY row under beaconRowPrefixes with this and
 * refuses when one cannot be opened OR cannot be mapped: a row left under another passphrase would be orphaned by a restore that changes the keys (the pair id is
 * derived from the passphrase), and a Block would silently stop applying.
 */
export function beaconRowAad(owner: string, key: string): string | null {
  const [pair, latch] = beaconRowPrefixes(owner);
  if (!pair || typeof key !== 'string') return null;
  if (key.startsWith(pair)) {
    const pairId = key.slice(pair.length);
    return ID.test(pairId) ? pairAad(owner, pairId) : null;
  }
  if (key.startsWith(latch)) {
    const rest = key.slice(latch.length);
    const cut = rest.indexOf(':');
    if (cut < 0) return null;
    const source = rest.slice(0, cut);
    const pairId = rest.slice(cut + 1);
    return (source === 'local' || source === 'remote') && ID.test(pairId) ? latchAad(owner, source, pairId) : null;
  }
  return null;
}
const MAX_SWAP_ATTEMPTS = 8;

const strs = (v: unknown): boolean => Array.isArray(v) && v.every((x) => typeof x === 'string');

/** A deliberately light shape check: enough that a record which is not ours never reaches the client, without freezing the record's inner format. */
export function isPairRecord(v: unknown, pairId?: string): v is PairRecord {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const r = v as Record<string, unknown>;
  if (typeof r.pairId !== 'string' || (pairId !== undefined && r.pairId !== pairId)) return false;
  if (typeof r.observedMatch !== 'boolean') return false;
  if (!strs(r.spentEpochs) || !strs(r.refusedEpochs)) return false;
  if (!Array.isArray(r.rows) || !Array.isArray(r.pendingWithdraws)) return false;
  if (r.version !== undefined && !(Number.isSafeInteger(r.version) && (r.version as number) >= 0)) return false;
  if (r.tap !== undefined) {
    const t = r.tap as Record<string, unknown> | null;
    if (t === null || typeof t !== 'object' || !Number.isSafeInteger(t.gen) || (t.gen as number) < 0 || typeof t.trust !== 'boolean') return false;
  }
  return true;
}

/** The pair-record store. `owner` scopes every key; two owners on one device never see each other. */
export function createBeaconStore(kv: BeaconKV, sealer: Sealer, owner: string): BeaconStorePort {
  need('owner', owner);
  const prefix = `${PAIR_PREFIX}${owner}:`;
  const keyOf = (pairId: string) => prefix + need('pairId', pairId);
  const aadOf = (pairId: string) => pairAad(owner, pairId);

  /** The stored raw string and its opened record, or both undefined when absent. THROWS when something is there but cannot be read. */
  async function read(pairId: string): Promise<{ raw?: string; rec?: PairRecord }> {
    const raw = await kv.get(keyOf(pairId));
    if (raw === undefined) return {};
    let opened: unknown;
    try { opened = await sealer.open(aadOf(pairId), raw); } catch { throw new Error('beacon store: a stored record cannot be read'); }
    if (!isPairRecord(opened, pairId)) throw new Error('beacon store: a stored record cannot be read');
    return { raw, rec: opened };
  }

  return {
    async get(pairId) {
      return (await read(pairId)).rec;
    },
    async put() {
      throw new Error('beacon store: plain put is not supported; every write is a compare-and-swap');
    },
    async cas(pairId, expectedVersion, next) {
      keyOf(pairId);
      if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 0) throw new Error('beacon store: bad expected version');
      if (!isPairRecord(next, pairId)) throw new Error('beacon store: the record to write is not a record for this pair');
      if (next.version !== expectedVersion + 1) throw new Error('beacon store: next.version must be expected + 1');
      const { raw, rec } = await read(pairId);
      if ((rec?.version ?? 0) !== expectedVersion) return false;
      const sealed = await sealer.seal(aadOf(pairId), next);
      return kv.swap(keyOf(pairId), raw, sealed);
    },
    // BOUND (availability, not a leak): ONE pair row that cannot be opened makes pairs() throw, so the renewal pass stops for ALL pairs until it is dealt with.
    // That is fail-closed (no request is made); it is never read as absent and never skipped.
    async pairs() {
      const keys = (await kv.keys(prefix)).filter((k) => k.startsWith(prefix)).sort();
      const out: PairRecord[] = [];
      for (const k of keys) {
        const { rec } = await read(k.slice(prefix.length));
        if (rec) out.push(rec);
      }
      return out;
    },
  };
}

type Kind = 'removed' | 'frozen';
type Source = 'local' | 'remote';

/** The kind for whoever wants to LIFT a latch: a row that is there but doesn't open or isn't understood says so, instead of reading as 'removed' (kindOf's answer, right for a refusal and wrong for a lift). */
export interface ExactLatch { exactKindOf(pairId: string, source: 'local' | 'remote'): Promise<'removed' | 'frozen' | 'unreadable' | null> }

/**
 * The latch: one sealed row per (owner, source, pair). ANY doubt reads as 'removed'.
 * `onChange` is told the owner AFTER a write has landed (a set that wrote, a clear that removed a row), never for a write that did not (already removed, nothing to clear,
 * a failure). It is REQUIRED: whoever mirrors "who is latched" (the trust mirror) must hear of every latch write, so no writer can be built that stays silent.
 */
export function createBeaconLatch(kv: BeaconKV, sealer: Sealer, owner: string, onChange: (owner: string) => void): LatchPort & ExactLatch {
  need('owner', owner);
  if (typeof onChange !== 'function') throw new Error('beacon latch: onChange is required (every latch write must be told to the trust mirror)');
  /** A notice must never fail a write that already landed (a Block that wrote its latch is not a failed Block). */
  const notify = (): void => {
    try { onChange(owner); } catch { /* the write is done */ }
  };
  const keyOf = (source: Source, pairId: string) => `${LATCH_PREFIX}${owner}:${source}:${need('pairId', pairId)}`;
  const aadOf = (source: Source, pairId: string) => latchAad(owner, source, pairId);
  const row = (kind: Kind) => ({ v: 1, kind });

  /** What an OPENED row says, or null when it cannot be opened or understood (locked session, garbage, unknown kind or version, wrong binding). Unlike kindFor, a failed
   * open is NOT 'removed' here: setLatched must never take "I could not open it" for "it is already removed". */
  async function openedKind(raw: string, pairId: string, source: Source): Promise<Kind | null> {
    try {
      const v = (await sealer.open(aadOf(source, pairId), raw)) as { v?: unknown; kind?: unknown } | null;
      return v && typeof v === 'object' && v.v === 1 && (v.kind === 'removed' || v.kind === 'frozen') ? v.kind : null;
    } catch {
      return null;
    }
  }

  /** null = no latch. 'removed' also for anything unreadable, unknown or failing: the most restrictive answer (for READS; setLatched uses openedKind). */
  async function kindFor(pairId: string, source: Source): Promise<Kind | null> {
    try {
      const raw = await kv.get(keyOf(source, pairId));
      if (raw === undefined) return null;
      return (await openedKind(raw, pairId, source)) ?? 'removed';
    } catch {
      return 'removed';
    }
  }

  const kindOf: LatchPort['kindOf'] = async (pairId, source) => {
    if (source === 'local' || source === 'remote') return kindFor(pairId, source);
    const [l, r] = [await kindFor(pairId, 'local'), await kindFor(pairId, 'remote')];
    return l === 'removed' || r === 'removed' ? 'removed' : l === 'frozen' || r === 'frozen' ? 'frozen' : null;
  };

  return {
    kindOf,
    async exactKindOf(pairId, source) {
      let raw: string | undefined;
      try {
        raw = await kv.get(keyOf(source, pairId));
      } catch (e) {
        if (e instanceof BeaconRowShapeError) return 'unreadable'; // that row's own damage; a store fault still throws
        throw e;
      }
      return raw === undefined ? null : ((await openedKind(raw, pairId, source)) ?? 'unreadable');
    },
    async isLatched(pairId) {
      return (await kindOf(pairId)) !== null;
    },
    async setLatched(pairId, source) {
      const key = keyOf(source, pairId);
      for (let i = 0; i < MAX_SWAP_ATTEMPTS; i++) {
        const cur = await kv.get(key);
        // "Already removed" is decided on the OPENED value of the very row the swap below compares against, never on a doubt: a row that cannot be opened (a locked
        // session sees a 'frozen' row as unopenable) is NOT known to be removed. It falls through to the write, which throws while locked (never a success that wrote
        // nothing, which would leave a Block as a Freeze after unlock) and replaces a garbage row with a fresh 'removed' (overwriting is restrictive-safe).
        if (cur !== undefined && (await openedKind(cur, pairId, source)) === 'removed') return; // already removed: idempotent, and 'frozen' is upgraded below
        if (await kv.swap(key, cur, await sealer.seal(aadOf(source, pairId), row('removed')))) {
          notify();
          return;
        }
      }
      throw new Error('beacon latch: could not write the latch');
    },
    async clearLatched(pairId, source) {
      const key = keyOf(source, pairId);
      for (let i = 0; i < MAX_SWAP_ATTEMPTS; i++) {
        const cur = await kv.get(key);
        if (cur === undefined) return;
        if (await kv.swap(key, cur, undefined)) {
          notify();
          return;
        }
      }
      throw new Error('beacon latch: could not clear the latch');
    },
  };
}
