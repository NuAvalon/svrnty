// src/lib/carrier/update-carrier.ts
/**
 * Update carrier — SEQUENCING, ACKS and RESENDS for small Know/Trust updates between admitted contacts.
 *
 * Every update to a contact gets the next number in that pair-direction, is sealed (update-seal.ts) and
 * deposited. The receiving phone delivers updates to their feature strictly in number order and once,
 * holds a bounded number past a gap, and owes ONE sealed ack: "I have everything up to N, and I'm missing
 * these". Acks are never acked.
 *
 * HOP TRACKING (two hops per update): the mailbox's deposit ack means "stored" and PAUSES resends; only
 * the phone's sealed ack ENDS tracking. A tracked update is deposited again (the same inner payload, sealed
 * afresh under a new random nonce, so the relay can't tell a resend from a new update) when: the mailbox never acked it; or the mailbox's hold ran out with no phone
 * ack (the relay's hold-until is a hint: we resend at the EARLIER of it and our own default, so a relay can
 * only make us resend sooner); or the receiver asks for it as missing. Break-kind updates (break, remove,
 * block, hide) also go again after BREAK_ACK_TIMEOUT_MS without a phone ack, even if the mailbox acked.
 *
 * EPOCHS: each phone's sending key for a contact is bound to a 16-byte epoch kept on the device only (never
 * in a backup). A missing epoch (first contact, or a restore) draws a fresh one and sends a RESTORE MARKER
 * first, under the separate restore key: it carries the new epoch and the number the next update will
 * have ("skip to"); the receiver switches to the new key and jumps its numbering there, and updates still
 * waiting for a phone ack are renumbered after the marker so nothing pending (a break, say) is lost. Across
 * a restore an update that was never phone-acked may therefore arrive twice; features apply updates as
 * newest-state, so that is harmless. At a key's seal limit a RE-KEY marker changes the key but the numbering
 * continues, so delivered-once holds. Updates that reached the receiver before its marker can't be opened
 * and are refused; when the marker's ack comes back, everything still unacked goes again at once.
 *
 * ANSWERING A RESTORE: the vault keeps the pair keys but never these rows, so a contact's restored phone can open
 * nothing sent under my epoch, and my marker was acked by the phone it lost. When a contact's fresh marker replaces an
 * epoch I already held from it (a RESTORE; a first contact, a re-key, a re-delivery and an answer are not), the next
 * tick answers with a marker of my own: a new epoch, mode ANSWER (handled like fresh, never answered back), and
 * everything not yet phone-acked renumbered after it. At most RESTORE_ANSWERS_PER_DAY answers per row per rolling
 * day; past that the answer waits. Each answer is also reported once to onPeerRestored, so every feature can resend
 * its current state: updates the lost phone acked are never resent by the carrier. It is reported with the answer,
 * never on arrival, so it is under the same cap: a contact sending fresh markers at will can't make every feature
 * resend everything each time, and restores that arrive while an answer waits count once. A restore that lands on
 * a WAITING set is answered once that set is current. One that lands on a LEAVING set (the contact's backup predates
 * our latest pass exchange, so it holds only the key I am leaving) can't be answered usefully: it is reported once to
 * onRelinkNeeded, because only a new pass exchange repairs that pair. The answer is NOT authentication:
 * whoever holds a backup holds the pair keys and gets answered; the defence against a stolen backup is key rotation.
 * The restored phone itself calls announce(peer) for each contact once its keys are back, so its own fresh marker
 * goes out at once (it has no rows, so no tick would send it). Named bound: a relay operator watching timing sees one
 * sender reach every contact's mailbox after a silence, which reads as a restore; the same as any change after a long
 * time offline, and the contents stay sealed.
 *
 * KEY SETS: carrier state lives per (contact, pair key), keyed by a labelled hash of the key. Sending always
 * uses the CURRENT key's row; a new current key (a fresh pass exchange) starts a new row with a fresh epoch and
 * marker, and updates still waiting for a phone ack under the old key move into it, renumbered. Receiving tries
 * the current key, then the contact's second key set while one exists, each row with its own epoch, numbering,
 * hold and replay memory, so a frame is judged with the key of the set it came in on and the two numberings
 * never mix. A row whose key this phone no longer holds (an owner restore, or a set that ended) is deleted.
 *
 * UNREADABLE ROWS (a sealed store whose row no longer opens): every public call is one PASS. A row found
 * unreadable is held in doubt, never read as absent. At the end of the pass ONE serialized guard decides: exactly one
 * row in doubt, the owner's canary opens, and that row is under RESETS_PER_DAY -> the row and its epoch are reset
 * (as lost: a fresh epoch and marker follow, the contact answers it) and onRowReset tells this phone's features to
 * resend their current state to that contact; the call then runs once more. Two or more rows in doubt (a key problem
 * looks like that), a canary in doubt, or the cap -> nothing is reset and onResetHeld is told once. The tick catches
 * per row, so one bad row never stalls the other contacts. repair(peers) looks at every contact's rows once (the
 * wiring calls it at unlock), so a contact that is idle is found too. A restore key whose seal count can't be used
 * (unreadable, or at its limit) can seal no marker again: that pair needs a new pass exchange, so it sets the relink flag.
 *
 * LINK STATE: 'relink' (the relink flag, or it can't be read), 'reconnecting' (this phone was restored and the
 * contact's CURRENT set has authenticated nothing since; a proof on a leaving set never counts), else 'ok'.
 * relinkNeeded is true unless 'ok'.
 *
 * Nothing here talks to a mailbox directly: deposits go through the injected transport (relay now, a radio
 * link later), keys through the injected provider, state through the injected store.
 */
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { frameBody, unframeBody, type SizeClass } from './body-frame';
import {
  RESTORE_EPOCH_LEN,
  RekeyRequiredError,
  createSealCounter,
  decodeInner,
  deriveRestoreKey,
  deriveUpdateKey,
  encodeInner,
  newRestoreEpoch,
  openBlob,
  pairKeyId,
  sealCounted,
  type SealCountStore,
} from './update-seal';

/** Payload class: the small update class, or the larger class (Know batches, line item sets). */
export type CarrierKind = 'update' | 'bulk';

export interface CarrierOutgoing {
  peer: string;
  kind: CarrierKind;
  feature: string;
  /** Break, remove, block and hide: resent after the break timeout without a phone ack. */
  breakKind?: boolean;
  body: Uint8Array;
}

export interface CarrierIncoming {
  peer: string;
  seq: bigint;
  g: number;
  feature: string;
  body: Uint8Array;
}

export type ReceiveResult = 'delivered' | 'held' | 'duplicate' | 'ack' | 'marker' | 'refused';
export type Hop = 'queued' | 'mailbox-acked' | 'phone-acked' | 'stopped';

/** A carrier row is stored but cannot be opened (a sealed store). `row` is the carrier row id it was asked for. Never read as absent. */
export class CarrierRowUnreadableError extends Error {
  constructor(readonly row: string) {
    super('carrier store: a stored row cannot be read');
    this.name = 'CarrierRowUnreadableError';
  }
}

/**
 * The store is FROZEN: a copy to another generation (a passphrase change) is in flight or was left half done. Every write is refused until it is
 * resumed or thawed; `target` is the generation the copy is going to.
 */
export class CarrierFrozenError extends Error {
  constructor(readonly target: string) {
    super('carrier store: frozen for a copy to another generation');
    this.name = 'CarrierFrozenError';
  }
}

/** What the carrier needs to repair an unreadable row and to read the restore mark (a sealed store gives it; without it nothing is ever reset). */
export interface CarrierRepairPorts {
  /** Whether the owner's canary opens: false = the key, not a row, is in doubt. */
  canaryOpens(): Promise<boolean>;
  /** Deletes a row and its device epoch together, on the exact bytes read. */
  resetRow(row: string): Promise<'reset' | 'absent' | 'raced' | 'locked'>;
  /** When this row was reset (newest last). Throws when that can't be read. */
  resetsAt(row: string): Promise<number[]>;
  noteReset(row: string, t: number): Promise<void>;
  /** When this phone was last restored; null = never. Throws when that can't be read (read as SET). */
  restoredAt(): Promise<number | null>;
}

export type LinkState = 'ok' | 'reconnecting' | 'relink';
export type ResetHeld = 'many' | 'canary' | 'cap' | 'no-repair' | 'unreadable-log' | 'raced' | 'frozen';

/** Device-only carrier state: this phone's sending epoch per row and its seal counts. Never in a backup. */
export interface CarrierDeviceStore extends SealCountStore {
  getEpoch(row: string): Promise<Uint8Array | undefined>;
  setEpoch(row: string, epoch: Uint8Array): Promise<void>;
  deleteEpoch(row: string): Promise<void>;
}

/**
 * A contact's key sets. The current one sends and receives. A second one only receives: 'leaving' (an older set the
 * other side hasn't moved off yet) also acks what arrives on it; 'waiting' (made at this phone's own Accept, not yet
 * proved) sends nothing at all, not even an ack, until it becomes current. On a first contact the joiner holds only
 * a waiting set, so current may be null.
 */
export interface CarrierKeySets {
  current: { key: Uint8Array; passId: string } | null;
  second: { key: Uint8Array; state: 'waiting' | 'leaving'; passId: string } | null;
}

export interface CarrierTransport {
  /** One upload carrying one already-sealed cell per recipient. */
  depositBatch(
    cells: { peer: string; sealed: Uint8Array }[],
  ): Promise<{ peer: string; mailboxAck: boolean; holdUntil?: number }[]>;
}

interface OutEntry {
  seq: string; // bigint as decimal; a marker's is 'marker:' + its skip-to number
  /**
   * A restore or re-key marker: sealed under the restore key, acked once the receiver's ack reaches skip-to - 1.
   * Its bytes are rebuilt from the device-only epoch at every seal, so the epoch never enters this backed-up row.
   */
  marker?: 'fresh' | 'rekey' | 'answer';
  inner: string; // empty for a marker // hex of the inner payload; every deposit seals it afresh, so no two deposits share bytes
  breakKind: boolean;
  sentAt: number;
  lastDepositAt: number;
  mailboxAck: boolean;
  holdUntil?: number;
  phoneAcked: boolean;
}

interface HeldEntry {
  seq: string;
  g: number;
  feature: string;
  body: string; // hex
}

export interface PeerState {
  nextSeq: string;
  /** The contact's sending epoch, from their latest marker (hex); null until one arrives. */
  recvEpoch: string | null;
  /** The contact's earlier epochs (hex, newest last, bounded): a marker carrying one of them is a replay. */
  seenEpochs: string[];
  out: OutEntry[];
  recvHighest: string;
  held: HeldEntry[];
  ackOwedAt: number | null;
  ended: boolean;
  /** The contact restored (a fresh marker replaced an epoch I held): the next tick answers it (see ANSWERING A RESTORE). */
  answerOwed?: boolean;
  /** When this row's answers were sent (rolling day, newest last). */
  answersAt?: number[];
  /** A restore landed on this LEAVING set: the relink report is due (the standing fact is stored per contact: getRelink). */
  relinkOwed?: boolean;
  /** A frame from the contact has been authenticated under this row's key (reported once). */
  proved?: boolean;
}

/** The carrier's per-row state, one row per (contact, pair key). Device only: never in a backup or an export (a restore = keys kept, rows gone). */
export interface CarrierStore {
  getRow(row: string): Promise<PeerState | undefined>;
  putRow(row: string, state: PeerState): Promise<void>;
  deleteRow(row: string): Promise<void>;
  rows(): Promise<string[]>;
  /** One contact's row ids, when the store can find them without opening every row (a sealed store can; optional). */
  rowsOf?(peer: string): Promise<string[]>;
  getLastPhoneAckAt(): Promise<number | null>;
  setLastPhoneAckAt(t: number): Promise<void>;
  /** Per contact, not per row: the pass id a contact's restore was stranded on (it holds only the key I am leaving); null = none. */
  getRelink(peer: string): Promise<string | null>;
  setRelink(peer: string, passId: string | null): Promise<void>;
}

export interface CarrierDeps {
  me: string;
  /** The contact's key sets; null when this phone holds no pair key for them. Throws when unreadable. */
  keys(peer: string): Promise<CarrierKeySets | null>;
  transport: CarrierTransport;
  /** Backed up with the owner's data. */
  store: CarrierStore;
  /** Device only, never backed up. */
  device: CarrierDeviceStore;
  /** The pair's current break counter. */
  gOf(peer: string): Promise<number>;
  /** The clock (injected so resend timing is testable). */
  now(): number;
  /** Optional ack delay (the owner's 1-15 s setting); 0 = ack at the next tick. */
  ackDelayMs?: number;
  /**
   * The first frame a contact authenticates under a key set (once per set), named by that set's pass: the proof the
   * pass exchange uses to promote a waiting set, or to end a leaving one when it lands on the new set. The carrier
   * reports; it writes no key rows.
   */
  onSetProved?(peer: string, passId: string): Promise<void>;
  /** The sealed store's repair side. Without it an unreadable row is never reset (held) and no restore mark is read. */
  repairs?: CarrierRepairPorts;
}

export interface UpdateCarrier {
  send(out: CarrierOutgoing): Promise<{ seq: bigint }>;
  sendBatch(outs: CarrierOutgoing[]): Promise<{ peer: string; seq: bigint }[]>;
  receive(peer: string, sealed: Uint8Array, now: number): Promise<ReceiveResult>;
  onDeliver(feature: string, handler: (msg: CarrierIncoming) => Promise<void>): void;
  tick(now: number): Promise<void>;
  hop(peer: string, seq: bigint): Promise<Hop>;
  relayHealthNotice(now: number): Promise<boolean>;
  endPeer(peer: string): Promise<void>;
  /** A second key set ended (its row and device epoch are deleted); never the current one. */
  endSet(peer: string, keyId: string): Promise<void>;
  /**
   * After an owner restore: if this phone holds the contact's current key but no epoch, send the fresh marker now
   * (else the contact keeps sending under an epoch this phone lost until something here happens to send). The restore
   * flow calls it once per contact; true = a marker went out.
   */
  announce(peer: string, now: number): Promise<boolean>;
  /** Called once when a contact restored onto the key set I am leaving: only a new pass exchange (re-linking) repairs that pair. */
  onRelinkNeeded(handler: (peer: string) => Promise<void>): void;
  /** Standing: true unless linkState is 'ok' (never show it as linked); a read that fails = true. */
  relinkNeeded(peer: string): Promise<boolean>;
  /** 'relink' (only a new pass exchange repairs it) / 'reconnecting' (restored, the current set not proved since) / 'ok'. A read that fails is never 'ok'. */
  linkState(peer: string): Promise<LinkState>;
  /** Called after a contact's row was reset: this phone's features resend their current state to that contact (an unacked block still arrives). */
  onRowReset(handler: (peer: string) => Promise<void>): void;
  /**
   * Called once per HELD EPISODE: when rows can't be read and none is reset, or the store is frozen. Not again until the episode ends (a pass with nothing in
   * doubt or a reset, or a write that lands again). The carrier gives a reason code only; the words are the screen's.
   */
  onResetHeld(handler: (why: ResetHeld) => Promise<void>): void;
  /** Reads every row of these contacts once and runs the reset guard (the wiring calls it at unlock with the contact list). */
  repair(peers: string[], now: number): Promise<'none' | 'reset' | 'held'>;
  /** Called when a contact's restore is answered (so at most RESTORE_ANSWERS_PER_DAY a day per contact; restores waiting for one answer count once). */
  onPeerRestored(handler: (peer: string) => Promise<void>): void;
}

/** Own default hold: we resend at the earlier of this and the relay's hold-until. */
export const DEFAULT_HOLD_MS = 30 * 24 * 3_600_000;
/** A deposit the mailbox didn't ack is tried again after this. */
export const RETRY_MS = 60_000;
/** Break-kind updates go again after this without a phone ack (placeholder, the owner's number). */
export const BREAK_ACK_TIMEOUT_MS = 24 * 3_600_000;
/** Ordinary updates: no phone ack from anyone for this long raises the relay notice (placeholder). */
export const ORDINARY_NOTICE_MS = 72 * 3_600_000;
/** The relay notice speaks only when at least this many contacts were sent to (else silence = offline). */
export const RELAY_NOTICE_MIN_RECIPIENTS = 3;
/** Updates held past a gap, per contact (count and bytes). */
export const MAX_HELD_PER_PEER = 64;
export const MAX_HELD_BYTES = 64 * 1024;
/** A sequence number further than this past what we hold is refused. */
export const SEQ_WINDOW = BigInt(1024);
/** At most this many missing numbers asked for in one ack. */
export const MAX_MISSING_PER_ACK = 16;
/** After a fresh epoch, numbering jumps this far past the last number this phone knows it used. */
export const RESTORE_SKIP = SEQ_WINDOW;
/** How many of a contact's earlier epochs are remembered to refuse replayed markers. */
export const SEEN_EPOCHS = 16;
/** Restore answers per row per rolling day; past it the answer waits (a contact can make this phone draw at most this many epochs a day). */
export const RESTORE_ANSWERS_PER_DAY = 2;
/** Automatic resets of an unreadable row, per row per rolling day; past it the row is held. */
export const RESETS_PER_DAY = 2;
const DAY_MS = 86_400_000;

/** The store key of a carrier row: the contact's fingerprint and the pair key's id. */
export function carrierRowId(peer: string, keyId: string): string {
  return `${peer}:${keyId}`;
}

const peerOfRow = (row: string) => row.slice(0, row.lastIndexOf(':'));

const ZERO = BigInt(0);
const ONE = BigInt(1);
const CARRIER_FEATURE = 'carrier';
const U63 = BigInt(2) ** BigInt(63);
const MARKER_REKEY = 0;
const MARKER_FRESH = 1;
const MARKER_ANSWER = 2;
const MARKER_MODE: Record<'fresh' | 'rekey' | 'answer', number> = { rekey: MARKER_REKEY, fresh: MARKER_FRESH, answer: MARKER_ANSWER };

function freshState(): PeerState {
  return {
    nextSeq: '1',
    recvEpoch: null,
    seenEpochs: [],
    out: [],
    recvHighest: '0',
    held: [],
    ackOwedAt: null,
    ended: false,
  };
}

/** Marker payload: the new epoch (16 bytes) || 0 = re-key (numbering continues) / 1 = fresh (numbering jumps) / 2 = answer (as fresh, never answered). */
function markerPayload(epoch: Uint8Array, mode: number): Uint8Array {
  const p = new Uint8Array(RESTORE_EPOCH_LEN + 1);
  p.set(epoch);
  p[RESTORE_EPOCH_LEN] = mode;
  return p;
}

/** Ack body: cumulative highest-contiguous (u64) || count (u8) || missing seqs (u64 each). */
function encodeAck(cumulative: bigint, missing: bigint[]): Uint8Array {
  return frameBody(ackPayload(cumulative, missing), 'update');
}

function ackPayload(cumulative: bigint, missing: bigint[]): Uint8Array {
  const out = new Uint8Array(9 + 8 * missing.length);
  const v = new DataView(out.buffer);
  v.setBigUint64(0, cumulative);
  out[8] = missing.length;
  missing.forEach((m, i) => v.setBigUint64(9 + 8 * i, m));
  return out;
}

function decodeAck(framed: Uint8Array): { cumulative: bigint; missing: bigint[] } | null {
  const body = unframeBody(framed);
  if (!body || body.length < 9) return null;
  const n = body[8];
  if (n > MAX_MISSING_PER_ACK || body.length !== 9 + 8 * n) return null;
  const v = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const missing: bigint[] = [];
  for (let i = 0; i < n; i++) missing.push(v.getBigUint64(9 + 8 * i));
  return { cumulative: v.getBigUint64(0), missing };
}

export function createUpdateCarrier(deps: CarrierDeps): UpdateCarrier {
  const handlers = new Map<string, (msg: CarrierIncoming) => Promise<void>>();
  const restoredHandlers: ((peer: string) => Promise<void>)[] = [];
  const relinkHandlers: ((peer: string) => Promise<void>)[] = [];
  /** Reports are best effort: a subscriber that throws must not stop the tick (every contact's sending) or the others. */
  async function notify(list: ((peer: string) => Promise<void>)[], peer: string) {
    for (const h of list) {
      try {
        await h(peer);
      } catch {
        // the stored facts (answersAt, the relink flag) stand; only this report is lost
      }
    }
  }
  const counter = createSealCounter(deps.device);

  // ── unreadable rows: held in doubt, one serialized guard decides (see UNREADABLE ROWS) ──
  const resetHandlers: ((peer: string) => Promise<void>)[] = [];
  const heldHandlers: ((why: ResetHeld) => Promise<void>)[] = [];
  /** Rows found unreadable and not yet reset or read again. Added the moment a read fails, before any decision. */
  const doubt = new Set<string>();
  /** Contacts this carrier has touched since it started (send, receive, announce, repair): the tick visits their current rows even when no stored row opens. */
  const known = new Set<string>();
  let guardChain: Promise<unknown> = Promise.resolve();

  /** Whether a held episode's notice was given already (the guard's, and the freeze's): once per episode, re-armed when it ends. */
  let guardHeld = false;
  let frozenHeld = false;
  async function heldNotice(why: ResetHeld) {
    for (const h of heldHandlers) {
      try {
        await h(why);
      } catch {
        // only the notice is lost
      }
    }
  }
  /** A pass hit a frozen store: one notice per episode. */
  async function frozen() {
    if (frozenHeld) return;
    frozenHeld = true;
    await heldNotice('frozen');
  }

  /** Every row read goes through here: a row that can't be opened is put in doubt (and still throws). */
  async function getRow(id: string): Promise<PeerState | undefined> {
    try {
      const st = await deps.store.getRow(id);
      doubt.delete(id);
      return st;
    } catch (e) {
      if (e instanceof CarrierRowUnreadableError) doubt.add(id);
      throw e;
    }
  }

  /**
   * The one guard, serialized across every path: reset only when exactly one row is in doubt, the canary opens, and that row is under the cap. The
   * reset's subscribers are told AFTER the guard is released: a feature that resends through a row in doubt would otherwise wait on its own guard.
   */
  async function decide(now: number): Promise<'none' | 'reset' | 'held'> {
    let resetPeer: string | null = null;
    let heldWhy: ResetHeld | null = null;
    const held = (why: ResetHeld): 'held' => {
      heldWhy = why;
      return 'held';
    };
    const run = guardChain.then(async (): Promise<'none' | 'reset' | 'held'> => {
      if (doubt.size === 0) return 'none';
      if (!deps.repairs) return held('no-repair');
      if (doubt.size > 1) return held('many');
      if (!(await deps.repairs.canaryOpens())) return held('canary');
      if (doubt.size !== 1) return held('many'); // another path found one while the canary was read
      const [row] = doubt;
      try {
        const recent = (await deps.repairs.resetsAt(row)).filter((t) => now - t < DAY_MS);
        if (recent.length >= RESETS_PER_DAY) return held('cap');
        await deps.repairs.noteReset(row, now); // counted before the reset: a crash between the two over-counts, never under
      } catch {
        return held('unreadable-log');
      }
      const r = await deps.repairs.resetRow(row);
      if (r !== 'reset' && r !== 'absent') return held('raced');
      doubt.delete(row);
      resetPeer = peerOfRow(row);
      return 'reset';
    });
    guardChain = run.catch(() => undefined);
    const result = await run;
    if (resetPeer !== null) await notify(resetHandlers, resetPeer);
    if (heldWhy !== null && !guardHeld) {
      guardHeld = true;
      await heldNotice(heldWhy);
    } else if (result !== 'held') guardHeld = false; // the episode ended: nothing in doubt, or a reset
    return result;
  }

  /** One pass of a single-path call: an unreadable row is decided on, and after a reset the call runs once more on the fresh row. */
  async function pass<T>(now: number, body: () => Promise<T>): Promise<T> {
    try {
      const r = await body();
      frozenHeld = false; // it got through: a freeze episode, if any, is over
      return r;
    } catch (e) {
      if (e instanceof CarrierFrozenError) await frozen();
      if (!(e instanceof CarrierRowUnreadableError) || (await decide(now)) !== 'reset') throw e;
      return body();
    }
  }

  /** A restore key that can seal no marker again (count unreadable or at its limit): only a new pass exchange repairs the pair. */
  async function strand(r: { peer: string; passId: string }) {
    if ((await deps.store.getRelink(r.peer)) !== null) return;
    await deps.store.setRelink(r.peer, r.passId);
    await notify(relinkHandlers, r.peer);
  }

  /** One carrier row: a contact under one pair key, and what that set may do. */
  type Row = { peer: string; id: string; key: Uint8Array; passId: string; role: 'current' | 'waiting' | 'leaving' };

  /** The rows this phone can use for a contact: the current key first (if any), then the second set while one exists. */
  async function heldRows(peer: string): Promise<Row[]> {
    known.add(peer);
    const ks = await deps.keys(peer);
    if (!ks) return [];
    const rows: Row[] = [];
    if (ks.current) rows.push({ peer, id: carrierRowId(peer, pairKeyId(ks.current.key)), key: ks.current.key, passId: ks.current.passId, role: 'current' });
    if (ks.second) {
      const id = carrierRowId(peer, pairKeyId(ks.second.key));
      if (!rows.some((r) => r.id === id)) rows.push({ peer, id, key: ks.second.key, passId: ks.second.passId, role: ks.second.state });
    }
    return rows;
  }

  /** Only the current set ever sends updates. */
  async function currentRow(peer: string): Promise<Row> {
    const r = (await heldRows(peer)).find((x) => x.role === 'current');
    if (!r) throw new Error('no pair key for this contact');
    return r;
  }

  /** The first authenticated frame under a set is reported once. */
  async function noteProved(r: Row, st: PeerState) {
    if (st.proved) return;
    // Before the proof is stored: if this read throws, the proof is noted again on the next frame, never lost.
    const stranded = await deps.store.getRelink(r.peer);
    if (stranded !== null && stranded !== r.passId) await deps.store.setRelink(r.peer, null); // the contact holds another key: linked again
    st.proved = true;
    await deps.store.putRow(r.id, st);
    await deps.onSetProved?.(r.peer, r.passId);
  }

  const load = async (r: Row) => (await getRow(r.id)) ?? freshState();
  const peerRows = async (peer: string) =>
    deps.store.rowsOf ? deps.store.rowsOf(peer) : (await deps.store.rows()).filter((id) => peerOfRow(id) === peer);

  /**
   * The current row takes over the updates still waiting for a phone ack under the contact's other rows, so a pending
   * break survives a new pass exchange on either side (a joiner's set is current only after it was waiting, so its row
   * already exists). Runs whenever the current row is about to send (send and tick); idempotent, since the other
   * row's queue is emptied. Adopted updates are renumbered into this row's numbering and go in this upload: a row that
   * never sent draws its epoch first, and its fresh marker renumbers and sends everything unacked.
   */
  async function adoptPending(r: Row, st: PeerState, cells: Cell[], now: number) {
    const adopted: OutEntry[] = [];
    for (const id of await peerRows(r.peer)) {
      if (id === r.id) continue;
      const old = await getRow(id);
      if (!old || old.ended || old.out.length === 0) continue;
      for (const e of old.out) if (!e.marker && !e.phoneAcked) adopted.push(e);
      old.out = [];
      await deps.store.putRow(id, old);
    }
    if (adopted.length === 0) return;
    let pushed = 0;
    for (const e of adopted) {
      const inner = decodeInner(hexToBytes(e.inner));
      if (!inner) continue;
      pushed++;
      const n = BigInt(st.nextSeq);
      st.out.push({ ...e, seq: n.toString(), inner: bytesToHex(encodeInner({ ...inner, seq: n })), mailboxAck: false, holdUntil: undefined, lastDepositAt: now });
      st.nextSeq = (n + ONE).toString();
    }
    const hadEpoch = !!(await deps.device.getEpoch(r.id));
    await ensureEpoch(r, st, cells, now);
    if (hadEpoch) {
      for (const e of pushed > 0 ? st.out.slice(-pushed) : []) cells.push({ row: r.id, peer: r.peer, sealed: await sealEntry(r, st, cells, e, now), seq: e.seq });
    }
    await deps.store.putRow(r.id, st);
  }

  /**
   * Draws a fresh epoch, persists it, and queues its marker (tracked like an update) ahead of anything else
   * in this upload. 'fresh' jumps the numbering and renumbers every update still waiting for a phone ack.
   */
  async function rotate(r: Row, st: PeerState, cells: Cell[], mode: 'fresh' | 'rekey' | 'answer', now: number) {
    const epoch = newRestoreEpoch();
    let skipTo = BigInt(st.nextSeq);
    if (mode !== 'rekey') {
      skipTo += RESTORE_SKIP;
      let n = skipTo;
      st.out = st.out.filter((e) => !e.marker);
      for (const e of st.out) {
        if (e.phoneAcked) continue;
        const old = decodeInner(hexToBytes(e.inner));
        if (!old) continue;
        e.inner = bytesToHex(encodeInner({ ...old, seq: n }));
        e.seq = n.toString();
        n += ONE;
      }
      st.nextSeq = n.toString();
    }
    await deps.device.setEpoch(r.id, epoch); // persisted before the marker can leave
    const entry: OutEntry = { seq: `marker:${skipTo}`, marker: mode, inner: '', breakKind: true, sentAt: now, lastDepositAt: now, mailboxAck: false, phoneAcked: false };
    st.out.push(entry);
    cells.push({ row: r.id, peer: r.peer, sealed: await sealMarker(r, entry), seq: entry.seq });
    if (mode !== 'rekey') {
      for (const e of st.out) {
        if (e.marker || e.phoneAcked) continue;
        e.lastDepositAt = now; // goes in this upload: a resend pass in the same tick must not send it twice
        cells.push({ row: r.id, peer: r.peer, sealed: await sealUpdate(r, st, cells, hexToBytes(e.inner), now), seq: e.seq });
      }
    }
  }

  /** Builds a marker from the device-only epoch and seals it under the restore key. */
  async function sealMarker(r: Row, e: OutEntry): Promise<Uint8Array> {
    const epoch = await deps.device.getEpoch(r.id);
    if (!epoch) throw new Error('marker without a device epoch');
    const inner = encodeInner({
      type: 'restore',
      g: await deps.gOf(r.peer),
      seq: BigInt(e.seq.slice(7)),
      feature: CARRIER_FEATURE,
      body: frameBody(markerPayload(epoch, MARKER_MODE[e.marker ?? 'rekey']), 'update'),
    });
    try {
      return await sealCounted(counter, deriveRestoreKey(r.key, deps.me, r.peer), inner);
    } catch (e) {
      if (e instanceof RekeyRequiredError) await strand(r);
      throw e;
    }
  }

  /** This phone's epoch for a row; a missing one (first contact, a restore, a new key) starts a fresh epoch. */
  async function ensureEpoch(r: Row, st: PeerState, cells: Cell[], now: number): Promise<Uint8Array> {
    let epoch = await deps.device.getEpoch(r.id);
    if (!epoch) {
      await rotate(r, st, cells, 'fresh', now);
      epoch = (await deps.device.getEpoch(r.id))!;
    }
    return epoch;
  }

  /** Seals under the row's sending key; at the key's limit, re-keys (numbering continues) and seals again. */
  async function sealUpdate(r: Row, st: PeerState, cells: Cell[], inner: Uint8Array, now: number): Promise<Uint8Array> {
    const key = async () => deriveUpdateKey(r.key, deps.me, r.peer, await ensureEpoch(r, st, cells, now));
    try {
      return await sealCounted(counter, await key(), inner);
    } catch (e) {
      if (!(e instanceof RekeyRequiredError)) throw e;
      await rotate(r, st, cells, 'rekey', now);
      return sealCounted(counter, await key(), inner);
    }
  }

  /** Re-seals a tracked entry for a resend: markers under the restore key, updates under the current key. */
  async function sealEntry(r: Row, st: PeerState, cells: Cell[], e: OutEntry, now: number): Promise<Uint8Array> {
    return e.marker ? sealMarker(r, e) : sealUpdate(r, st, cells, hexToBytes(e.inner), now);
  }

  /** Seals and records each update BEFORE anything leaves, then deposits them in one upload. */
  async function sendAll(outs: CarrierOutgoing[], now: number): Promise<{ peer: string; seq: bigint }[]> {
    const cells: Cell[] = [];
    const result: { peer: string; seq: bigint }[] = [];
    for (const o of outs) {
      const r = await currentRow(o.peer);
      const st = await load(r);
      if (st.ended) throw new Error('contact ended');
      await adoptPending(r, st, cells, now);
      await ensureEpoch(r, st, cells, now); // before numbering: a fresh epoch moves the numbering
      const seq = BigInt(st.nextSeq);
      const g = await deps.gOf(o.peer);
      const inner = encodeInner({ type: 'update', g, seq, feature: o.feature, body: frameBody(o.body, o.kind as SizeClass) });
      const blob = await sealUpdate(r, st, cells, inner, now);
      st.nextSeq = (seq + ONE).toString();
      st.out.push({
        seq: seq.toString(),
        inner: bytesToHex(inner),
        breakKind: !!o.breakKind,
        sentAt: now,
        lastDepositAt: now,
        mailboxAck: false,
        phoneAcked: false,
      });
      await deps.store.putRow(r.id, st);
      cells.push({ row: r.id, peer: o.peer, sealed: blob, seq: seq.toString() });
      result.push({ peer: o.peer, seq });
    }
    await deposit(cells, now);
    return result;
  }

  /** A cell with a seq is a tracked update; one without is an ack (never tracked). */
  type Cell = { row: string; peer: string; sealed: Uint8Array; seq?: string };

  async function deposit(cells: Cell[], now: number): Promise<void> {
    if (cells.length === 0) return;
    const replies = await deps.transport.depositBatch(cells.map(({ peer, sealed }) => ({ peer, sealed })));
    for (let i = 0; i < cells.length; i++) {
      if (cells[i].seq === undefined) continue;
      const st = await getRow(cells[i].row);
      const e = st?.out.find((x) => x.seq === cells[i].seq);
      if (!st || !e) continue;
      e.lastDepositAt = now;
      e.mailboxAck = !!replies[i]?.mailboxAck;
      e.holdUntil = replies[i]?.holdUntil;
      await deps.store.putRow(cells[i].row, st);
    }
  }

  function missingOf(st: PeerState): bigint[] {
    const have = new Set(st.held.map((h) => h.seq));
    const top = st.held.reduce((m, h) => (BigInt(h.seq) > m ? BigInt(h.seq) : m), ZERO);
    const missing: bigint[] = [];
    for (let s = BigInt(st.recvHighest) + ONE; s < top && missing.length < MAX_MISSING_PER_ACK; s++) {
      if (!have.has(s.toString())) missing.push(s);
    }
    return missing;
  }

  /** An update from before the pair's latest break uses up its number but delivers nothing. */
  async function deliver(peer: string, seq: bigint, g: number, feature: string, body: Uint8Array) {
    if (g < (await deps.gOf(peer))) return;
    const h = handlers.get(feature);
    const payload = unframeBody(body);
    if (h && payload) await h({ peer, seq, g, feature, body: payload });
  }

  /**
   * A contact's marker: switch to its epoch; a fresh one also jumps the numbering. A marker for the epoch already
   * in use is a re-delivery (acked again, nothing changes); one for an earlier epoch is a replay and is refused.
   * Replays are judged by epoch, never by number: two restores of one backup carry the same number, different epochs.
   */
  async function applyMarker(r: Row, st: PeerState, m: { g: number; seq: bigint; body: Uint8Array }, now: number): Promise<ReceiveResult> {
    const p = unframeBody(m.body);
    const mode = p?.[RESTORE_EPOCH_LEN];
    if (!p || p.length !== RESTORE_EPOCH_LEN + 1 || (mode !== MARKER_FRESH && mode !== MARKER_REKEY && mode !== MARKER_ANSWER)) return 'refused';
    if (m.seq < ONE || m.seq >= U63) return 'refused';
    if (m.g < (await deps.gOf(r.peer))) return 'refused';
    const epoch = bytesToHex(p.subarray(0, RESTORE_EPOCH_LEN));
    if (epoch === st.recvEpoch) {
      st.ackOwedAt = st.ackOwedAt ?? now;
      await deps.store.putRow(r.id, st);
      return 'duplicate';
    }
    if (st.seenEpochs.includes(epoch)) return 'refused';
    const restore = mode === MARKER_FRESH && st.recvEpoch !== null; // a fresh epoch replacing one I held: the contact restored
    if (restore && r.role === 'leaving') {
      // Nothing I send under my current key can reach it: never answered. Stored per contact (this row is deleted when
      // the set ends), reported once, and cleared only when a pass exchange other than this one proves.
      if ((await deps.store.getRelink(r.peer)) === null) {
        await deps.store.setRelink(r.peer, r.passId);
        st.relinkOwed = true;
      }
    } else if (restore) st.answerOwed = true; // a waiting set's flag waits until that set is current
    if (st.recvEpoch) st.seenEpochs = [...st.seenEpochs, st.recvEpoch].slice(-SEEN_EPOCHS);
    st.recvEpoch = epoch;
    if (mode !== MARKER_REKEY) {
      st.recvHighest = (m.seq - ONE).toString();
      st.held = [];
    }
    st.ackOwedAt = st.ackOwedAt ?? now;
    await deps.store.putRow(r.id, st);
    return 'marker';
  }

  /** Opens a deposit under one row: an update/ack under the contact's epoch key, else a marker under the restore key. */
  async function openOn(r: Row, st: PeerState, sealed: Uint8Array) {
    if (st.recvEpoch) {
      const pt = await openBlob(deriveUpdateKey(r.key, r.peer, deps.me, hexToBytes(st.recvEpoch)), sealed);
      const inner = pt && decodeInner(pt);
      if (inner) return { inner };
    }
    const pt = await openBlob(deriveRestoreKey(r.key, r.peer, deps.me), sealed);
    if (!pt) return null;
    return { marker: decodeInner(pt) };
  }

  async function receiveOn(r: Row, st: PeerState, inner: NonNullable<ReturnType<typeof decodeInner>>, now: number): Promise<ReceiveResult> {
    const peer = r.peer;
    if (inner.type === 'ack') {
      const ack = decodeAck(inner.body);
      if (!ack) return 'refused';
      const missing = new Set(ack.missing.map((m) => m.toString()));
      const resend: Cell[] = [];
      let markerAcked = false;
      for (const e of st.out) {
        if (e.phoneAcked || !e.marker) continue;
        if (BigInt(e.seq.slice(7)) - ONE <= ack.cumulative) {
          e.phoneAcked = true;
          markerAcked = true;
        }
      }
      for (const e of st.out) {
        if (e.phoneAcked || e.marker) continue;
        if (BigInt(e.seq) <= ack.cumulative) e.phoneAcked = true;
        else if (markerAcked || missing.has(e.seq)) resend.push({ row: r.id, peer, sealed: await sealEntry(r, st, resend, e, now), seq: e.seq });
      }
      await deps.store.putRow(r.id, st);
      await deps.store.setLastPhoneAckAt(now);
      await deposit(resend, now);
      return 'ack';
    }
    if (inner.type !== 'update') return 'refused'; // restore markers are handled by the epoch layer

    const highest = BigInt(st.recvHighest);
    if (inner.seq <= highest || st.held.some((h) => h.seq === inner.seq.toString())) {
      st.ackOwedAt = st.ackOwedAt ?? now;
      await deps.store.putRow(r.id, st);
      return 'duplicate';
    }
    if (inner.seq > highest + SEQ_WINDOW) return 'refused';

    if (inner.seq === highest + ONE) {
      await deliver(peer, inner.seq, inner.g, inner.feature, inner.body);
      let next = inner.seq;
      for (;;) {
        const h = st.held.find((x) => BigInt(x.seq) === next + ONE);
        if (!h) break;
        await deliver(peer, BigInt(h.seq), h.g, h.feature, hexToBytes(h.body));
        st.held = st.held.filter((x) => x !== h);
        next = BigInt(h.seq);
      }
      st.recvHighest = next.toString();
      st.ackOwedAt = st.ackOwedAt ?? now;
      await deps.store.putRow(r.id, st);
      return 'delivered';
    }

    const heldBytes = st.held.reduce((n, h) => n + h.body.length / 2, 0);
    if (st.held.length >= MAX_HELD_PER_PEER || heldBytes + inner.body.length > MAX_HELD_BYTES) return 'refused';
    st.held.push({ seq: inner.seq.toString(), g: inner.g, feature: inner.feature, body: bytesToHex(inner.body) });
    st.ackOwedAt = st.ackOwedAt ?? now;
    await deps.store.putRow(r.id, st);
    return 'held';
  }

  async function announceOnce(peer: string, now: number): Promise<boolean> {
    let r: Row | undefined;
    try {
      r = (await heldRows(peer)).find((x) => x.role === 'current');
    } catch {
      return false; // the keys can't be read yet (the vault restore isn't done): nothing is sent
    }
    // Announced already = an epoch AND its stored row. An epoch with no row is a crash between drawing the epoch and
    // saving the row: the marker never left and no tick would find it, so it is drawn again.
    if (!r || ((await deps.device.getEpoch(r.id)) && (await getRow(r.id)) !== undefined)) return false;
    const st = await load(r);
    if (st.ended) return false;
    const cells: Cell[] = [];
    await rotate(r, st, cells, 'fresh', now);
    await deps.store.putRow(r.id, st);
    await deposit(cells, now);
    return true;
  }

  async function receiveOnce(peer: string, sealed: Uint8Array, now: number): Promise<ReceiveResult> {
    for (const r of await heldRows(peer)) {
      const st = await load(r);
      if (st.ended) return 'refused';
      const opened = await openOn(r, st, sealed);
      if (!opened) continue;
      let result: ReceiveResult;
      if ('inner' in opened && opened.inner) result = await receiveOn(r, st, opened.inner, now);
      else {
        const m = opened.marker;
        if (!m || m.type !== 'restore') return 'refused'; // the restore key carries markers only
        result = await applyMarker(r, st, m, now);
      }
      if (result !== 'refused') await noteProved(r, (await getRow(r.id)) ?? st);
      return result;
    }
    return 'refused';
  }

  /** One row of a tick: acks owed, adoption, a restore answer, resends. Its cells are kept only if it finishes. */
  async function tickRow(id: string, cells: Cell[], now: number, delay: number): Promise<void> {
    const peer = peerOfRow(id);
    let held: Row[];
    try {
      held = await heldRows(peer);
    } catch {
      return; // the keys can't be read right now: leave the row as it is
    }
    const r = held.find((x) => x.id === id);
    if (!r) {
      // This phone no longer holds the row's key (an owner restore, or a set that ended): its state can't be used.
      await deps.store.deleteRow(id);
      await deps.device.deleteEpoch(id);
      return;
    }
    const existed = (await getRow(id)) !== undefined;
    const st = await load(r);
    if (st.ended) return;
    if (st.relinkOwed) {
      st.relinkOwed = false;
      await deps.store.putRow(id, st);
      await notify(relinkHandlers, peer);
    }
    if (st.ackOwedAt !== null && now >= st.ackOwedAt + delay && r.role !== 'waiting') {
      const body = encodeAck(BigInt(st.recvHighest), missingOf(st));
      const g = await deps.gOf(peer);
      const ack = encodeInner({ type: 'ack', g, seq: ZERO, feature: CARRIER_FEATURE, body });
      cells.push({ row: id, peer, sealed: await sealUpdate(r, st, cells, ack, now) });
      st.ackOwedAt = null;
      await deps.store.putRow(id, st);
    }
    if (r.role === 'current') {
      // Only the current key sends: a leaving set's row acks what arrives on it, a waiting set's sends nothing.
      await adoptPending(r, st, cells, now);
      if (st.answerOwed) {
        const recent = (st.answersAt ?? []).filter((t) => now - t < DAY_MS);
        if (recent.length < RESTORE_ANSWERS_PER_DAY) {
          await rotate(r, st, cells, 'answer', now); // its own epoch: the resend pass below sees nothing newly due
          st.answersAt = [...recent, now];
          st.answerOwed = false;
          // Reported with its answer, never on arrival: under the same daily cap, and restores that waited count once.
          await notify(restoredHandlers, peer);
        }
      }
      // A row without its epoch (a restore) draws it before resending: the fresh marker then sends each unacked update once.
      if (st.out.some((e) => !e.phoneAcked)) await ensureEpoch(r, st, cells, now);
      for (const e of st.out) {
        if (e.phoneAcked) continue;
        let due: number;
        if (!e.mailboxAck) due = e.lastDepositAt + RETRY_MS;
        else {
          due = Math.min(e.holdUntil ?? Infinity, e.lastDepositAt + DEFAULT_HOLD_MS);
          if (e.breakKind) due = Math.min(due, e.lastDepositAt + BREAK_ACK_TIMEOUT_MS);
        }
        if (now >= due) cells.push({ row: id, peer, sealed: await sealEntry(r, st, cells, e, now), seq: e.seq });
      }
    }
    // a resend may have rotated the epoch: keep its marker and numbering (a current row that had nothing to do stays unstored)
    if (existed || st.out.length > 0) await deps.store.putRow(id, st);
  }

  async function hopOnce(peer: string, seq: bigint): Promise<Hop> {
    const r = (await heldRows(peer)).find((x) => x.role === 'current');
    if (!r) return 'stopped';
    const st = await load(r);
    if (st.ended) return 'stopped';
    const e = st.out.find((x) => x.seq === seq.toString());
    if (!e) return 'queued';
    if (e.phoneAcked) return 'phone-acked';
    return e.mailboxAck ? 'mailbox-acked' : 'queued';
  }

  async function endPeerOnce(peer: string): Promise<void> {
    const ids = new Set([...(await peerRows(peer)), ...(await heldRows(peer)).map((r) => r.id)]);
    for (const id of ids) {
      const st = (await getRow(id)) ?? freshState();
      st.ended = true;
      st.out = [];
      st.held = [];
      st.ackOwedAt = null;
      await deps.store.putRow(id, st);
    }
    await deps.store.setRelink(peer, null); // an ended contact leaves no relink flag behind (a later re-add starts clean)
  }

  async function linkStateOf(peer: string): Promise<LinkState> {
    try {
      if ((await deps.store.getRelink(peer)) !== null) return 'relink';
    } catch {
      return 'relink'; // can't tell: never "linked"
    }
    let restored: number | null;
    try {
      restored = deps.repairs ? await deps.repairs.restoredAt() : null;
    } catch {
      return 'reconnecting'; // an unreadable restore mark counts as set
    }
    if (restored === null) return 'ok';
    try {
      // Only the CURRENT set's proof counts: a frame on a leaving set says nothing about the key I send under.
      const r = (await heldRows(peer)).find((x) => x.role === 'current');
      return r && (await getRow(r.id))?.proved ? 'ok' : 'reconnecting';
    } catch {
      return 'reconnecting';
    }
  }

  return {
    async send(out) {
      const now = deps.now();
      const [r] = await pass(now, () => sendAll([out], now));
      return { seq: r.seq };
    },

    async sendBatch(outs) {
      const now = deps.now();
      return pass(now, () => sendAll(outs, now));
    },

    announce(peer, now) {
      return pass(now, () => announceOnce(peer, now));
    },

    linkState: linkStateOf,

    async relinkNeeded(peer) {
      return (await linkStateOf(peer)) !== 'ok';
    },

    onRowReset(handler) {
      resetHandlers.push(handler);
    },

    onResetHeld(handler) {
      heldHandlers.push(handler);
    },

    async repair(peers, now) {
      for (const peer of peers) {
        let rows: Row[];
        try {
          rows = await heldRows(peer);
        } catch {
          continue; // the keys can't be read right now
        }
        for (const r of rows) {
          try {
            await getRow(r.id);
          } catch {
            // an unreadable row is now in doubt; anything else is left as it is
          }
        }
      }
      return decide(now);
    },

    onRelinkNeeded(handler) {
      relinkHandlers.push(handler);
    },

    onPeerRestored(handler) {
      restoredHandlers.push(handler);
    },

    onDeliver(feature, handler) {
      handlers.set(feature, handler);
    },

    receive(peer, sealed, now) {
      return pass(now, () => receiveOnce(peer, sealed, now));
    },

    async tick(now) {
      const delay = deps.ackDelayMs ?? 0;
      const cells: Cell[] = [];
      // Every stored row, plus each of those contacts' current row even before it is stored: a new current set with
      // nothing sent yet still has to take over what its older set left unacked.
      const stored = await deps.store.rows();
      const visit = new Set(stored);
      for (const peer of new Set([...stored.map(peerOfRow), ...known])) {
        try {
          const c = (await heldRows(peer)).find((x) => x.role === 'current');
          if (c) visit.add(c.id);
        } catch {
          // the keys can't be read right now: that contact's rows are left alone below
        }
      }
      let firstError: unknown = null;
      let sawFrozen = false;
      for (const id of visit) {
        // One row at a time: an unreadable row is put in doubt and the others still run; its cells go out only if it finished.
        const rowCells: Cell[] = [];
        try {
          await tickRow(id, rowCells, now, delay);
          cells.push(...rowCells);
        } catch (e) {
          if (e instanceof CarrierFrozenError) sawFrozen = true;
          else if (!(e instanceof CarrierRowUnreadableError)) firstError ??= e;
        }
      }
      await deposit(cells, now);
      await decide(now);
      if (sawFrozen) await frozen();
      else if (cells.length > 0) frozenHeld = false; // something was written and sent: the freeze episode is over
      if (firstError !== null) throw firstError;
    },

    hop(peer, seq) {
      return pass(deps.now(), () => hopOnce(peer, seq));
    },

    async relayHealthNotice(now) {
      const lastAck = (await deps.store.getLastPhoneAckAt()) ?? -Infinity;
      const breakPeers = new Set<string>();
      const ordinaryPeers = new Set<string>();
      for (const id of await deps.store.rows()) {
        const st = await getRow(id);
        if (!st || st.ended) continue;
        const peer = peerOfRow(id);
        for (const e of st.out) {
          if (e.phoneAcked || e.marker || e.sentAt <= lastAck) continue;
          if (e.breakKind && now - e.sentAt >= BREAK_ACK_TIMEOUT_MS) breakPeers.add(peer);
          if (now - e.sentAt >= ORDINARY_NOTICE_MS) ordinaryPeers.add(peer);
        }
      }
      return breakPeers.size >= RELAY_NOTICE_MIN_RECIPIENTS || ordinaryPeers.size >= RELAY_NOTICE_MIN_RECIPIENTS;
    },

    endPeer(peer) {
      return pass(deps.now(), () => endPeerOnce(peer));
    },

    async endSet(peer, keyId) {
      const id = carrierRowId(peer, keyId);
      const current = (await heldRows(peer)).find((x) => x.role === 'current');
      if (current && current.id === id) throw new Error('endSet is for a key set that is no longer current');
      await deps.store.deleteRow(id);
      await deps.device.deleteEpoch(id);
    },
  };
}

/** In-memory backed-up store, for tests and as the shape a persistent store must match. */
export function memoryCarrierStore(): CarrierStore {
  const rows = new Map<string, PeerState>();
  const relink = new Map<string, string>();
  let lastAck: number | null = null;
  const clone = (s: PeerState): PeerState => JSON.parse(JSON.stringify(s));
  return {
    async getRow(r) {
      const s = rows.get(r);
      return s && clone(s);
    },
    async putRow(r, s) {
      rows.set(r, clone(s));
    },
    async deleteRow(r) {
      rows.delete(r);
    },
    async rows() {
      return [...rows.keys()];
    },
    async getLastPhoneAckAt() {
      return lastAck;
    },
    async setLastPhoneAckAt(t) {
      lastAck = t;
    },
    async getRelink(peer) {
      return relink.get(peer) ?? null;
    },
    async setRelink(peer, passId) {
      if (passId === null) relink.delete(peer);
      else relink.set(peer, passId);
    },
  };
}

/** In-memory device-only store, for tests and as the shape a persistent one must match. */
export function memoryDeviceStore(): CarrierDeviceStore {
  const epochs = new Map<string, Uint8Array>();
  const counts = new Map<string, bigint>();
  return {
    async getEpoch(p) {
      const e = epochs.get(p);
      return e && e.slice();
    },
    async setEpoch(p, e) {
      epochs.set(p, e.slice());
    },
    async deleteEpoch(p) {
      epochs.delete(p);
    },
    async get(id) {
      return counts.get(id) ?? ZERO;
    },
    async set(id, n) {
      counts.set(id, n);
    },
  };
}
