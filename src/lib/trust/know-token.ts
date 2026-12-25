// src/lib/trust/know-token.ts
// The owner's Know token: the GENERATION RECORD (one secret token, a random generation id and the kind each contact was given, or the mark that
// a new generation is owed) and the 33-byte CELL that tells one contact either the token or "none". DARK: nothing ships that calls it.
//
// Storage (KnowKV), sealing (KnowSealer) and the random source are INJECTED, as in know-run-store.ts, so the rules are tested without a browser store.
//  - ONE sealed record per owner, DEVICE ONLY: key `know_token:<owner>`, AAD `know-token:<owner>`. It belongs in no export, vault or backup; a record
//    that is gone is a new generation (a new random id), issued to every contact.
//  - TOKEN: 32 bytes from the injected random source, never 32 zero bytes (such a draw is drawn again). One token = one GENERATION. Each generation
//    has a random 16-byte id, drawn with it and never equal to the one it replaces; it is never sent. A count would start at 1 again after a lost
//    record, and a cell or mark named under an old generation could then pass for the new one; a random id cannot.
//  - FAIL-CLOSED: a record that is stored but does not open, or is not a v1 record, makes every call THROW KnowTokenUnreadableError. It is never read
//    as "no token"; while it does not open, no cell is built. ONE write may replace it: oweOp, once a fresh seal works (the store is unlocked), so a
//    changed answer (a withdrawal) still lands and owes a new generation; while locked, oweOp throws too.
//  - OWED: a change of any stored answer makes a new generation owed. The caller puts oweOp() into the SAME atomic write as its answer, so a stop
//    between the two cannot leave a new answer beside the old token. An owed record holds NO token: until drawIfOwed has stored the next one, cells()
//    builds nothing, "none" included. drawIfOwed runs at every start and before anything is sent or sent again.
//  - KIND: token or "none" for one contact is decided ONCE per generation and RECORDED in the generation record, in the write that comes before
//    that contact's first cell is handed out. The caller reads the kind from the contact's STORED answer, after that write committed, and names the
//    generation id it read under; cells() refuses when the stored generation is not that one, so a kind read under one generation is never put beside
//    another generation's token. A later ask with the other kind is refused, in the same session or after a restart: a change of kind is a change
//    of a stored answer, and that owes a new generation. The kinds are gone with the generation they were given in.
//  - GUARD: what the carrier records for a generation's cells, it records in ONE write with guardOp(id): that write holds only while the stored
//    generation is still `id`, so cells built under a generation that has since been owed or replaced are never recorded. (Ids are random, so a
//    generation that moved on cannot come back under the same id.)
//  - ISSUED: a drawn generation is stored with issued = false. Only markIssued sets it, after the carrier has RECORDED every contact's cell, so a stop
//    between the draw and the hand-off is seen at the next start (drawIfOwed says issueOwed) and every contact is issued again; the cells are the
//    same bytes. A changed answer owes a new generation whatever issued says.
//  - A CELL is a pure function of the generation record (knowCellFor): the recorded kind and the token. No build draws anything, so every cell
//    built for one contact inside one generation is byte-equal.
//  - BOUND: the sealed record names the contacts that were given a cell in this generation and their kinds; its length grows with their number.
//  - "NONE" IS A MARK, never a value: a cell read as "none" carries no bytes, and 32 zero bytes are refused wherever a token is taken.
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import type { KnowKV, KnowSealer } from './know-session-store';
import type { Rng } from './psi-section';

export const KNOW_TOKEN_BYTES = 32;
/** A generation id: 16 random bytes, lowercase hex in the record. */
export const GENERATION_ID_BYTES = 16;
export const KNOW_TOKEN_CELL_FORMAT = 0x01;
/** One format byte, then 32 bytes: the token, or zero bytes for "none". */
export const KNOW_TOKEN_CELL_BYTES = 1 + KNOW_TOKEN_BYTES;
/** The settings-key family this module writes (for the device-only lists and the restore wipe). */
export const KNOW_TOKEN_KEY_FAMILY = 'know_token:';

const AAD_PREFIX = 'know-token:';
const CANONICAL = /^[0-9a-f]{64}$/;
const TOKEN_HEX = /^[0-9a-f]{64}$/;
const ID_HEX = /^[0-9a-f]{32}$/;
const MAX_SWAP_ATTEMPTS = 8;
/** Draws tried before the random source is called broken (an honest source returns 32 zero bytes once in 2^256 draws). */
const MAX_DRAWS = 8;

export type KnowCellKind = 'token' | 'none';
/** What a cell says. "None" has no bytes at all, so nothing can turn a read "none" into a token. */
export type KnowCell = { kind: 'token'; token: Uint8Array } | { kind: 'none' };

/**
 * The generation record. Only a drawn generation has a token; while one is owed there is nothing to issue. `given` is the kind recorded for each
 * contact that was handed a cell in this generation.
 */
export type KnowGeneration =
  | { state: 'drawn'; id: string; token: Uint8Array; given: ReadonlyMap<string, KnowCellKind>; issued: boolean }
  | { state: 'owed' };
export type DrawnKnowGeneration = Extract<KnowGeneration, { state: 'drawn' }>;
export type OwedKnowGeneration = Extract<KnowGeneration, { state: 'owed' }>;

/** The generation record is stored but cannot be opened, or is not a v1 record. Never read as absent. */
export class KnowTokenUnreadableError extends Error {
  constructor() {
    super('know token: the stored generation cannot be read');
    this.name = 'KnowTokenUnreadableError';
  }
}

/** No generation is drawn (one is owed, or none was ever stored): nothing is issued before drawIfOwed. */
export class KnowGenerationOwedError extends Error {
  constructor() {
    super('know token: a new generation is owed and not drawn yet');
    this.name = 'KnowGenerationOwedError';
  }
}

/** The stored generation is not the one the caller read its kinds under. */
export class KnowGenerationChangedError extends Error {
  constructor() {
    super('know token: the generation changed since the kinds were read');
    this.name = 'KnowGenerationChangedError';
  }
}

/** A contact was given one kind of cell in this generation and the other kind is now asked for it. */
export class KnowKindChangedError extends Error {
  constructor() {
    super('know token: a contact\'s kind changed inside one generation');
    this.name = 'KnowKindChangedError';
  }
}

const isZero = (b: Uint8Array): boolean => b.every((x) => x === 0);
const isToken = (t: unknown): t is Uint8Array => t instanceof Uint8Array && t.length === KNOW_TOKEN_BYTES && !isZero(t);
const isKind = (k: unknown): k is KnowCellKind => k === 'token' || k === 'none';

// ── the cell ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
/** The 33 bytes for one contact: the format byte, then the token, or 32 zero bytes for "none". Both kinds have one length and one format byte. */
export function buildTokenCell(what: KnowCell): Uint8Array {
  const cell = new Uint8Array(KNOW_TOKEN_CELL_BYTES);
  cell[0] = KNOW_TOKEN_CELL_FORMAT;
  if (what.kind === 'none') return cell;
  if (what.kind !== 'token') throw new Error('know token: an unknown kind of cell');
  if (!isToken(what.token)) throw new Error('know token: a token is 32 bytes and never all zero');
  cell.set(what.token, 1);
  return cell;
}

/** Reads a cell's body. Anything that is not 33 bytes under the format byte is null and changes nothing at the reader. */
export function readTokenCell(body: Uint8Array): KnowCell | null {
  if (!(body instanceof Uint8Array) || body.length !== KNOW_TOKEN_CELL_BYTES || body[0] !== KNOW_TOKEN_CELL_FORMAT) return null;
  const rest = body.slice(1);
  return isZero(rest) ? { kind: 'none' } : { kind: 'token', token: rest };
}

// ── the generation ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
/** The record to store beside a changed answer: a new generation is owed; the old token, its id and the kinds given under it are gone from the record. */
export function oweGeneration(): OwedKnowGeneration {
  return { state: 'owed' };
}

/**
 * The next generation: a fresh random id (never the id of `current`), a fresh token and no kind recorded yet. A draw of 32 zero bytes is drawn
 * again, and so is an id equal to the one it replaces.
 */
export function drawGeneration(current: KnowGeneration | null, rng: Rng): DrawnKnowGeneration {
  const old = current && current.state === 'drawn' ? current.id : null;
  let id: string | null = null;
  for (let i = 0; i < MAX_DRAWS && id === null; i++) {
    const drawn = rng(GENERATION_ID_BYTES);
    if (!(drawn instanceof Uint8Array) || drawn.length !== GENERATION_ID_BYTES) throw new Error('know token: the random source did not return 16 bytes');
    const h = bytesToHex(drawn);
    if (h !== old) id = h;
  }
  if (id === null) throw new Error('know token: the random source keeps returning the old generation id');
  for (let i = 0; i < MAX_DRAWS; i++) {
    const drawn = rng(KNOW_TOKEN_BYTES);
    if (!(drawn instanceof Uint8Array) || drawn.length !== KNOW_TOKEN_BYTES) throw new Error('know token: the random source did not return 32 bytes');
    if (!isZero(drawn)) return { state: 'drawn', id, token: Uint8Array.from(drawn), given: new Map(), issued: false };
  }
  throw new Error('know token: the random source keeps returning zero bytes');
}

/**
 * The generation with a kind recorded for every contact in `wants`. A contact's first kind in a generation is recorded; the same kind again changes
 * nothing; the other kind throws KnowKindChangedError and nothing of the batch is recorded. Returns `generation` itself when there is nothing new.
 */
export function recordKinds(generation: DrawnKnowGeneration, wants: readonly KnowCellWant[]): DrawnKnowGeneration {
  if (!generation || generation.state !== 'drawn') throw new KnowGenerationOwedError();
  const given = new Map(generation.given);
  for (const w of wants) {
    if (!w || typeof w.contact !== 'string' || !CANONICAL.test(w.contact)) throw new Error('know token: the contact is not a canonical durable id');
    if (!isKind(w.kind)) throw new Error('know token: an unknown kind of cell');
    if ((given.get(w.contact) ?? w.kind) !== w.kind) throw new KnowKindChangedError();
    given.set(w.contact, w.kind);
  }
  return given.size === generation.given.size ? generation : { ...generation, given };
}

/** The cell for one contact: a pure function of the generation record, which holds the token and the kind recorded for that contact. */
export function knowCellFor(generation: DrawnKnowGeneration, contact: string): Uint8Array {
  if (!generation || generation.state !== 'drawn') throw new KnowGenerationOwedError();
  const kind = generation.given.get(contact);
  if (kind === 'none') return buildTokenCell({ kind: 'none' });
  if (kind !== 'token') throw new Error('know token: no kind is recorded for this contact in this generation');
  return buildTokenCell({ kind: 'token', token: generation.token });
}

// ── strict parsing: anything not recognised is unreadable, never repaired ─────────────────────────────────────────────────────────────────────────────
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === 'object' && !Array.isArray(x);
const exactKeys = (o: object, keys: string[]): boolean => Object.keys(o).length === keys.length && keys.every((k) => k in o);

function parseGiven(x: unknown): Map<string, KnowCellKind> | null {
  if (!isObj(x)) return null;
  const given = new Map<string, KnowCellKind>();
  for (const [contact, kind] of Object.entries(x)) {
    if (!CANONICAL.test(contact) || !isKind(kind)) return null; // no other key and no other kind is repaired or skipped
    given.set(contact, kind);
  }
  return given;
}

function parseGeneration(v: unknown): KnowGeneration | null {
  if (!isObj(v) || v.v !== 1) return null;
  if (exactKeys(v, ['v', 'id', 'token', 'given', 'issued'])) {
    if (typeof v.id !== 'string' || !ID_HEX.test(v.id) || typeof v.token !== 'string' || !TOKEN_HEX.test(v.token) || typeof v.issued !== 'boolean') return null;
    const id = v.id;
    const token = hexToBytes(v.token), given = parseGiven(v.given);
    return isZero(token) || !given ? null : { state: 'drawn', id, token, given, issued: v.issued };
  }
  if (exactKeys(v, ['v', 'owed'])) return v.owed === true ? { state: 'owed' } : null;
  return null;
}

const toStored = (g: KnowGeneration): unknown =>
  g.state === 'drawn' ? { v: 1, id: g.id, token: bytesToHex(g.token), given: Object.fromEntries(g.given), issued: g.issued } : { v: 1, owed: true };

// ── the sealed store ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
export interface SealedKnowTokenStoreDeps {
  kv: KnowKV;
  sealer: KnowSealer;
  owner: string;
  /** The platform's secure random source. There is no default. */
  rng: Rng;
}

/** One compare-and-write for the caller's own atomic write: `key` must still hold `expected` (undefined = absent) and then holds `next`. */
export interface KnowTokenWrite {
  key: string;
  expected: string | undefined;
  next: string;
}

export interface KnowCellWant {
  contact: string;
  /** Read from this contact's STORED answer, after the write that stored it committed. Never from what a screen shows. */
  kind: KnowCellKind;
}

export interface KnowTokenStore {
  /**
   * Draws the next generation when one is owed or none is stored, in one swap that also clears the mark. Call it at every start and before anything
   * is sent or sent again. `drew` = a new generation now exists. `issueOwed` = the stored generation was never marked issued: every contact is
   * owed its cell (true whenever `drew` is).
   */
  drawIfOwed(): Promise<{ id: string; drew: boolean; issueOwed: boolean }>;
  /**
   * Marks generation `id` issued, in one swap. Call it only after the carrier has RECORDED every contact's cell of that generation, never after
   * a deposit ack. Throws KnowGenerationOwedError while no generation is drawn and KnowGenerationChangedError when the stored one is not `id`.
   */
  markIssued(id: string): Promise<void>;
  /**
   * The cells of generation `id`, in the order asked. A contact's first kind in the generation is recorded in the record BEFORE any cell of the
   * batch is handed out; a build that repeats recorded kinds writes nothing. Throws KnowGenerationOwedError while no generation is drawn,
   * KnowGenerationChangedError when the stored one is not `id`, KnowKindChangedError when the other kind than the recorded one is asked for a
   * contact (then no cell of the batch is built and nothing is recorded). Nothing is drawn here.
   */
  cells(id: string, wants: readonly KnowCellWant[]): Promise<Uint8Array[]>;
  /**
   * The write the carrier commits TOGETHER with what it records for generation `id`'s cells (one atomic write): it holds only while the stored
   * generation is still `id`. Throws KnowGenerationOwedError / KnowGenerationChangedError when it is not, now. If the write loses, nothing of it is
   * recorded: read again and decide again (a lost write can also mean only that new kinds were recorded meanwhile).
   */
  guardOp(id: string): Promise<KnowTokenWrite>;
  /**
   * The write that marks a new generation owed, for the caller to commit TOGETHER with its changed answer (one atomic write, both or neither). If
   * that write loses (the record moved), the answer is not stored either: read again and decide again.
   */
  oweOp(): Promise<KnowTokenWrite>;
}

export function createSealedKnowTokenStore(d: SealedKnowTokenStoreDeps): KnowTokenStore {
  if (typeof d.owner !== 'string' || !CANONICAL.test(d.owner)) throw new Error('know token: the owner is not a canonical durable id');
  if (!d.kv || !d.sealer || typeof d.rng !== 'function') throw new Error('know token: every dependency is required; there are no defaults');
  const key = `${KNOW_TOKEN_KEY_FAMILY}${d.owner}`;
  const aad = `${AAD_PREFIX}${d.owner}`;

  async function read(): Promise<{ raw: string | undefined; generation: KnowGeneration | null }> {
    const raw = await d.kv.get(key);
    if (raw === undefined) return { raw, generation: null };
    let opened: unknown;
    try {
      opened = await d.sealer.open(aad, raw); // throws on any doubt
    } catch {
      throw new KnowTokenUnreadableError();
    }
    const generation = parseGeneration(opened);
    if (!generation) throw new KnowTokenUnreadableError();
    return { raw, generation };
  }

  return {
    async drawIfOwed() {
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const { raw, generation } = await read();
        if (generation && generation.state === 'drawn') return { id: generation.id, drew: false, issueOwed: !generation.issued };
        const next = drawGeneration(generation, d.rng);
        if (await d.kv.swap(key, raw, await d.sealer.seal(aad, toStored(next)))) return { id: next.id, drew: true, issueOwed: true };
      }
      throw new Error('know token: the generation record kept changing');
    },
    async cells(id, wants) {
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const { raw, generation } = await read();
        if (!generation || generation.state !== 'drawn') throw new KnowGenerationOwedError();
        if (generation.id !== id) throw new KnowGenerationChangedError();
        const recorded = recordKinds(generation, wants);
        // New kinds are stored first, on the exact record read; a lost swap reads again and decides again on what is recorded there.
        if (recorded !== generation && !(await d.kv.swap(key, raw, await d.sealer.seal(aad, toStored(recorded))))) continue;
        return wants.map((w) => knowCellFor(recorded, w.contact));
      }
      throw new Error('know token: the generation record kept changing');
    },
    async markIssued(id) {
      for (let attempt = 0; attempt < MAX_SWAP_ATTEMPTS; attempt++) {
        const { raw, generation } = await read();
        if (!generation || generation.state !== 'drawn') throw new KnowGenerationOwedError();
        if (generation.id !== id) throw new KnowGenerationChangedError();
        if (generation.issued) return;
        if (await d.kv.swap(key, raw, await d.sealer.seal(aad, toStored({ ...generation, issued: true })))) return;
      }
      throw new Error('know token: the generation record kept changing');
    },
    async guardOp(id) {
      const { raw, generation } = await read();
      if (!generation || generation.state !== 'drawn') throw new KnowGenerationOwedError();
      if (generation.id !== id) throw new KnowGenerationChangedError();
      return { key, expected: raw, next: raw as string };
    },
    async oweOp() {
      let got: { raw: string | undefined; generation: KnowGeneration | null };
      try {
        got = await read();
      } catch (e) {
        if (!(e instanceof KnowTokenUnreadableError)) throw e;
        // The one write over a record that does not open: only with a fresh seal that works (unlocked), and only on the exact bytes read.
        const raw = await d.kv.get(key);
        let next: string;
        try {
          next = await d.sealer.seal(aad, toStored(oweGeneration()));
        } catch {
          throw new KnowTokenUnreadableError();
        }
        return { key, expected: raw, next };
      }
      const { raw, generation } = got;
      if (raw !== undefined && generation && generation.state === 'owed') return { key, expected: raw, next: raw };
      return { key, expected: raw, next: await d.sealer.seal(aad, toStored(oweGeneration())) };
    },
  };
}
