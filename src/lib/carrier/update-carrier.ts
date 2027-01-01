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
 * EPOCHS: each phone's sending key for a contact is bound to a 16-byte epoch drawn on this device and kept in the
 * carrier row with a 16-byte row secret (device only, never in a backup). Whatever loses the row loses both, and the
 * next send draws new ones; an epoch never changes while its row lives. An epoch is announced by a MARKER, sealed under
 * the separate restore key: my epoch; an ECHO (the contact epoch the marker is addressed to, or zero when I hold none: a
 * hello); a PROOF (the challenge that epoch put to me, or zero); a CHALLENGE (zero when the addressed epoch is the one I
 * took, else a value only this row can compute for that epoch now); and, in the number field, my position: the lowest
 * update still waiting for a phone ack, else the next number.
 *
 * A contact's epoch is TAKEN (it becomes the one this phone opens cells under) in exactly two cases, each of which shows
 * the marker was made after something this phone drew fresh: its proof is the challenge I issue for that epoch NOW; or I
 * hold no taken epoch and it echoes my own. Nothing else takes an epoch. A marker for any other epoch is a CANDIDATE:
 * nothing is taken, opened or delivered under it and the epoch I took keeps working. A candidate is sent one small marker
 * carrying my challenge for it, at most ANSWERS_PER_EPOCH_PER_DAY a day per candidate and ANSWERS_PER_ROW_PER_DAY a day
 * per row; the answer is not tracked, a candidate that missed it says hello again. The challenge is computed from the row
 * secret, the candidate and the number of epochs this row has taken, so every take makes every earlier challenge
 * worthless and nothing kept from before a take can be used after it. A marker that echoes an epoch which is not my
 * current one is refused. A take is ONE write (the epoch, the count, the order era, the contact's numbering from its
 * position, its ack counter), at most TAKES_PER_DAY a day per row; past that a candidate waits.
 *
 * A first contact: my hello; the contact's answer (it echoes my epoch, so I take its epoch, and it carries a challenge);
 * my marker again, now with the proof (the contact takes mine). NO UPDATE LEAVES before this phone has taken the contact's
 * epoch and addressed a marker to it: until then the contact could not open it, and this phone has seen nothing fresh from
 * the contact (its break counter least of all). Updates recorded meanwhile wait in the row and go with the marker that
 * carries the proof, or as soon as the proof arrives; their break counter and slot are set when they first leave. The break
 * counter of a marker that is TAKEN is told to onPeerG before anything waiting is sealed (a taken marker is fresh by the rule
 * above); no other marker's ever is. A row that becomes current and has no epoch yet says hello when a tick next visits it,
 * so a pair's epochs are set up when the pair links, whoever sends first. A marker from the epoch I took changes nothing,
 * except that one echoing my epoch may move the contact's numbering FORWARD (never back), and a challenge in it is returned
 * in my next marker.
 * Named bound: a first contact and a restore need the round trip (hello, answer, proof) before either side's updates leave.
 * Named bound: one key seals at most 2^32 cells. At that limit nothing more is sealed under it and the pair is flagged
 * for a new pass exchange; no epoch changes under a living row.
 *
 * ACKS name the epoch they acknowledge (the acked side's own) and carry a counter that starts with the acker's epoch. An
 * ack is accepted only under the epoch I took, for my current epoch, with a counter above the last one seen since that
 * take; only an ack that newly acknowledges something moves the relay notice's clock. An accepted ack also acknowledges
 * my marker, and everything still unacked then goes again at once. Acked updates leave the row, which keeps the highest
 * number the contact's phone has. The ack a take owes waits for the next tick (not the pass that took it), so it covers
 * what arrived in the same upload as the marker and those updates are not all sent twice.
 *
 * A CONTACT'S RESTORE: a take that replaces an epoch I held. Everything not yet phone-acked goes again, and it is
 * reported to onPeerRestored so every feature can resend its current state: updates the lost phone acked are never
 * resent by the carrier. The report is owed until the handlers have run; a stop in between gives it again. One that
 * lands on a LEAVING set (the contact's backup predates our latest pass exchange, so it holds only the key I am leaving)
 * is reported once to onRelinkNeeded, because only a new pass exchange repairs that pair (owed in the row by the same
 * write as the take; the standing flag is written by the row's next tick). Taking a marker is NOT
 * authentication of a person: whoever holds a backup holds the pair keys; the defence against a stolen backup is key
 * rotation. The restored phone itself calls announce(peer) for each contact once its keys are back, so its hello goes
 * out at once (it has no rows, so no tick would send it). Named bound: a relay operator watching timing sees one sender
 * reach every contact's mailbox after a silence, which reads as a restore; the same as any change after a long time
 * offline, and the contents stay sealed.
 *
 * ORDER FOR FEATURES: every delivered update carries (era, seq). The era is counted by the receiver, +1 at every take,
 * and a contact's new row starts above its other rows and above every era a row of that contact has taken (the era floor,
 * kept per contact after its rows go: a key set that ends, a Block or a Remove), so the pair (era, seq) never goes back
 * for a contact. After this phone's own restore or a row reset the order starts over; onRowReset and the restore tell
 * features to forget what they kept. The floor is not in the backup, so a restore stays the one forget a set change has.
 *
 * THE SLOT: every cell carries a fixed 80-byte slot inside the seal. For an update or an ack on the CURRENT key set the
 * slotFor hook fills it. A marker, a cell on a leaving set, no hook, or a hook that throws or returns the wrong length
 * gets the carrier's own filler (two fresh points and a random tag): a hook's failure is counted (slotFaults) and never
 * stops a cell; one that passes its bound is not asked again in that call (the rest of the call gets the filler). An
 * update's slot is asked for once, when the update is first sealed, stored with it and repeated on every
 * resend. A received update's break counter and slot are handed up (onPeerG, then onSlot) when its number is USED in order,
 * before its feature handler, never while it is only held (a held update keeps its slot in the row); an accepted ack's
 * too; a marker's slot never, and nothing from a key set that is not current (the set's role is read at the moment of the
 * hand-up). The first 32
 * bytes of the newest update used since my last ack are kept in the row (for every contact alike) and handed to slotFor
 * when the ack is built.
 *
 * ONE WRITER: ONE carrier per owner and device (a condition of the wiring, which must hold a lock for it: putRow writes the caller's state over
 * what is stored, so a second carrier, in another tab say, would lose updates and use a number twice). Inside it, every read-modify-write of
 * carrier state runs in one chain; uploads, feature handlers and reports run
 * outside it, after the row is stored, ONE AT A TIME in the order their rows were stored (one runner for the whole
 * carrier: for one cell the hooks run before its feature handler). A USED UPDATE STAYS IN THE ROW until its feature
 * handler has returned: it is stored by the write that uses its number and removed after the handler ran, so an ack
 * means "this phone holds it". TWO ORDERS hold for a contact's updates. The HOOKS run strictly in number order for
 * every update whatever its tag: a hook that throws or passes its bound stops the row there, and it is asked again at
 * a later visit (an update whose hooks finished is marked in the row and they are not asked again for it). The HANDLERS
 * run in number order PER FEATURE TAG, each after its own update's hooks: a handler that throws, or is not registered
 * yet, keeps its update and holds back only later updates of the same tag, so one feature's fault never holds another
 * feature's update (a Block least of all). A stop in between loses nothing: it is handed over again (at least once:
 * hooks and handlers must be safe to run twice). A CUT (an update that ends the pair) is the exception: it is used at
 * once, past a gap or a full row (on a leaving set only while the newer set's row has used nothing), and every update
 * of the contact not yet handed to its feature is dropped first, so nothing with a lower number reaches a feature after
 * it. PARTING CELLS: when a contact ends (endPeer: a Block or a Remove), its cut, if the mailbox has not accepted it
 * yet, is sealed one last time and kept as bytes with its address (no key, no row); nothing else of mine goes to an
 * ended contact. Every tick deposits each ended contact's kept cells, oldest first, the next one only after the mailbox
 * accepted the one before, with a growing wait after a refusal, until the mailbox accepted it or the hold
 * (DEFAULT_HOLD_MS) has passed. Nothing is kept for a row that never exchanged epochs: the contact could not open it.
 * The carrier never judges a body by its break counter: every body is
 * delivered with its counter, and what a counter means is each feature's rule. A send inside a
 * handler is safe. Named bound: a handler that never returns stops later deliveries until the next start. A public call made
 * while the runner is busy returns once its rows are stored; the runner delivers what it queued. Hooks that run inside
 * the chain (slotFor) must not call the carrier.
 *
 * KEY SETS: carrier state lives per (contact, pair key), keyed by a labelled hash of the key. Sending always
 * uses the CURRENT key's row; a new current key (a fresh pass exchange) starts a new row with a fresh epoch and
 * marker, and updates still waiting for a phone ack under the old key move into it, renumbered. Receiving tries
 * the current key, then each of the contact's other key sets (waiting or leaving, several of each), each row with its
 * own epoch, numbering, hold and replay memory, so a frame is judged with the key of the set it came in on and no two
 * numberings ever mix. A row whose key this phone no longer holds (an owner restore, or a set that ended) is deleted, after
 * what it still owes this phone's features (kept updates, phone-ack reports) has been handed over: nothing more is
 * sealed or opened under it meanwhile. endPeer is different: an ended contact's rows deliver and report nothing more.
 * A set is PROVED (onSetProved, once) by the first cell that authenticates under its key and is not refused, a hello
 * included: only the two phones hold that key and cells are bound to their direction, so even a replayed cell shows
 * the contact held the set's key. That is all it shows; it takes no epoch.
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
 * LINK STATE: 'relink' (the relink flag, a relink report still owed, or it can't be read), 'reconnecting' (this phone
 * was restored and has taken no epoch on the contact's CURRENT set since; a take is fresh by the rule above, a proved
 * set is not, and a leaving set never counts), else 'ok'.
 * relinkNeeded is true unless 'ok'.
 *
 * NAMED BOUNDS, not built here:
 *  - Retry and resend times are read on the wall clock (`now`), not on `mono`: a clock moved forward makes due cells go early, one moved back
 *    makes them wait (a step back costs one full pass of the rows, not more).
 *  - Resends asked for by acks are not capped: each new ack may name up to MAX_MISSING_PER_ACK missing numbers, and all of them go again.
 *  - The send-side slot breaker is one flag for the whole carrier: one slow slotFor call stops the hook for every contact until the next
 *    public call.
 *  - The hooks run only while the update's key set is current when it is handed over: an update used on a set that is leaving by then, or
 *    whose key is gone, reaches its handler without its hooks, so its slot is not handed up.
 *
 * Nothing here talks to a mailbox directly: deposits go through the injected transport (relay now, a radio
 * link later), keys through the injected provider, state through the injected store.
 */
import { x25519 } from '@noble/curves/ed25519.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ctEqual } from '../crypto/ct-equal';
import { CLASS_BODY_SIZE, frameBody, unframeBody, type SizeClass } from './body-frame';
import {
  RESTORE_EPOCH_LEN,
  RekeyRequiredError,
  SEAL_OVERHEAD_BYTES,
  SLOT_BYTES,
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

/** Payload size class for updates, letters and bulk batches. */
export type CarrierKind = SizeClass;

export interface CarrierOutgoing {
  peer: string;
  kind: CarrierKind;
  feature: string;
  /** Break, remove, block and hide: resent after the break timeout without a phone ack. */
  breakKind?: boolean;
  /** An update that ends the pair: the receiver hands it to its feature whatever its break counter. */
  cut?: boolean;
  /**
   * This update says everything anew: what still waits for this contact under the same tag, never left and is replaceable (CarrierDeps) goes
   * out of the way. Several with it in one call are one set, in order. The new ones take the waiting ones' places and wait as those did.
   */
  replaces?: boolean;
  /** The sender's own tag for this update (at most MAX_REF_LEN characters): onPhoneAcked reports it (again if a listener threw or the app stopped first), across renumbering and a new key set. */
  ref?: string;
  body: Uint8Array;
}

export interface CarrierIncoming {
  peer: string;
  /** With seq, an order that never goes back for a contact (see ORDER FOR FEATURES). */
  era: number;
  seq: bigint;
  g: number;
  cut: boolean;
  feature: string;
  body: Uint8Array;
}

/** 'pending' = a marker for an epoch that was not taken: a candidate (it is answered, under the caps), or a take past the day's cap. */
export type ReceiveResult = 'delivered' | 'held' | 'duplicate' | 'ack' | 'marker' | 'pending' | 'refused';

/** What a slot hook is told about the cell: its kind, the contact, the key and the key set it travels under (the carrier asks and tells for the current set only) and the break counter. */
export interface SlotContext {
  kind: 'update' | 'ack';
  peer: string;
  keyId: string;
  keySet: 'current' | 'leaving' | 'waiting';
  g: number;
}
export type Hop = 'queued' | 'mailbox-acked' | 'phone-acked' | 'stopped';

/** A carrier row is stored but cannot be opened (a sealed store). `row` is the carrier row id it was asked for. Never read as absent. */
export class CarrierRowUnreadableError extends Error {
  constructor(readonly row: string) {
    super('carrier store: a stored row cannot be read');
    this.name = 'CarrierRowUnreadableError';
  }
}

/** A contact's era floor is stored but cannot be opened (a sealed store). Never read as 0. Only this puts the contact's row in doubt; any other failure of a floor read or write only stops that take. */
export class CarrierEraFloorUnreadableError extends Error {
  constructor() {
    super('carrier store: an era floor cannot be read');
    this.name = 'CarrierEraFloorUnreadableError';
  }
}

/** What the carrier needs to repair an unreadable row and to read the restore mark (a sealed store gives it; without it nothing is ever reset). */
export interface CarrierRepairPorts {
  /** Whether the owner's canary opens: false = the key, not a row, is in doubt. */
  canaryOpens(): Promise<boolean>;
  /** Deletes a row (its epoch and secret go with it), on the exact bytes read. */
  resetRow(row: string): Promise<'reset' | 'absent' | 'raced' | 'locked'>;
  /** When this row was reset (newest last). Throws when that can't be read. */
  resetsAt(row: string): Promise<number[]>;
  noteReset(row: string, t: number): Promise<void>;
  /** Pulls this row's reset times later than `now` back to `now` (the wall clock moved back): they keep counting, and free a real day later. */
  rebaseResets(row: string, now: number): Promise<void>;
  /** When this phone was last restored; null = never. Throws when that can't be read (read as SET). */
  restoredAt(): Promise<number | null>;
  /** Deletes the contact's era floor on the exact bytes read, only when they cannot be opened (a readable floor stays). Optional. */
  resetEraFloor?(peer: string): Promise<void>;
}

export type LinkState = 'ok' | 'reconnecting' | 'relink';
export type ResetHeld = 'many' | 'canary' | 'cap' | 'no-repair' | 'unreadable-log' | 'raced' | 'index' | 'floor';

/** A contact's take that failed this many times in a row on a floor read or write (not an unreadable floor) is told once through onResetHeld ('floor'). */
export const FLOOR_FAILS_BEFORE_NOTICE = 3;

/** Device-only carrier state: the seal count of every key this phone seals under. Never in a backup. */
export type CarrierDeviceStore = SealCountStore;

/** At most this many waiting sets and this many leaving sets per contact, the bound the store keeps. */
export const CARRIER_SETS_PER_STATE = 4;

/**
 * A contact's key sets. The current one sends and receives. The others only receive: 'leaving' (an older set the
 * other side hasn't moved off yet) also acks what arrives on it; 'waiting' (made at this phone's own Accept, not yet
 * proved) sends nothing at all, not even an ack, until it becomes current. Every other set receives, not just the
 * newest. On a first contact the joiner holds only waiting sets, so current may be null.
 */
export interface CarrierKeySets {
  current: { key: Uint8Array; passId: string } | null;
  /** Newest first. At most CARRIER_SETS_PER_STATE of each state; a longer list is refused, never cut. */
  others: Array<{ key: Uint8Array; state: 'waiting' | 'leaving'; passId: string }>;
}

export interface CarrierTransport {
  /**
   * One upload of already-sealed cells; a recipient may have several. The replies are matched to the cells BY POSITION: reply i answers
   * cell i. A reply whose peer is not cell i's counts as not accepted.
   */
  depositBatch(
    cells: { peer: string; sealed: Uint8Array; rank?: number }[],
  ): Promise<{ peer: string; mailboxAck: boolean; holdUntil?: number; remaining?: number; deferred?: boolean; neverLeft?: boolean }[]>;
  /**
   * What the relay stores for a cell of this sealed length (the envelope as posted): the carrier counts its hourly headroom in it. Told
   * only the length. Anything but a whole number at least that length, or a throw, holds the cell for a retry (sizeFaults); no fallback.
   */
  storedSize(sealedLength: number): number;
  // `rank`: which contact's cells leave when not all can (never the order of those that do: the relay sees that): 0 a cut, 1 anything else (also without one), 2 what a newer update may replace.
  // `deferred: true` = the transport held the cell back, for its own window or because the relay said "too many requests"; holdUntil is
  // the time the transport gives. Never accepted, never counted as a refusal: like a cell held for our own headroom, the wait does not grow.
  // `neverLeft: true` = NO request went out for this cell in this call, so nobody can have stored it. Not the same as deferred: a cell that was
  // answered "too many requests" is deferred, but it did leave, and an answer can also be lost after the relay stored the cell.
}

/** One deposit, as the relay counts it (stored, encoded bytes), for the client's rolling-hour headroom. */
export interface SentEntry {
  at: number;
  bytes: number;
  /** 8 random bytes (hex), set when the entry is written: the upload's own handle, so a later correction never finds an entry by time. */
  id?: string;
}

/**
 * A cell for a contact that has ENDED, kept as bytes: the address and the sealed cell, no key and no row. Deposited until the
 * mailbox has accepted it or the hold has passed (see PARTING CELLS).
 */
export interface PartingCell {
  peer: string;
  /** The sealed cell (hex). */
  sealed: string;
  /** When it was kept. */
  at: number;
  /** Deposits the mailbox did not accept so far. */
  tries: number;
  /** Not deposited again before this time. */
  nextAt: number;
}
/** Parting cells kept at most (oldest dropped first). */
export const MAX_PARTING = 256;

interface OutEntry {
  seq: string; // bigint as decimal; my marker's is 'marker'
  /** My one marker: sealed under the restore key and rebuilt from the row at every seal, so a resend says what is true then. Any ack I accept acknowledges it. */
  marker?: true;
  /** The sender's tag (CarrierOutgoing.ref). */
  ref?: string;
  /** Due at the next tick, whatever its times say (an epoch was taken, or the contact asked for this number). Cleared by the deposit. */
  dueNow?: boolean;
  inner: string; // hex of the inner payload (empty for the marker); every deposit seals it afresh, so no two deposits share bytes
  breakKind: boolean;
  sentAt: number;
  lastDepositAt: number;
  mailboxAck: boolean;
  holdUntil?: number;
  /** Deposits refused in a row since this entry's row was last acked (mailbox or phone): drives the backoff. */
  refusals?: number;
  /** Has never left this phone under this row's key: its break counter and slot are set when it first leaves. Back on after an upload in which it certainly did not leave. */
  waited?: true;
}

interface HeldEntry {
  seq: string;
  g: number;
  feature: string;
  body: string; // hex
  slot: string; // hex
  cut?: boolean;
}

/** An update whose number is used and whose feature handler has not returned yet: kept in the row, so a stop or a missing handler loses nothing. */
interface InboxEntry extends HeldEntry {
  /** The order era it was used under. */
  era: number;
  /** Both hooks finished for it: they are not asked again, and no later update's hooks ran before these. */
  hooked?: boolean;
}

export interface PeerState {
  nextSeq: string;
  /** My sending epoch for this row (hex), drawn when the row first seals anything. It lives and dies with the row and never changes in between. */
  myEpoch?: string;
  /** 16 random bytes drawn with the epoch (hex), never sent: my challenges are computed from it. */
  rowSecret?: string;
  /** I have addressed a marker to a contact epoch (an answer, or my marker after a take): a live contact phone may hold my epoch, so my updates no longer wait behind a hello. */
  opened?: boolean;
  /** The contact's sending epoch I took (hex); null until one is. */
  recvEpoch: string | null;
  /** How many epochs this row has taken. Part of every challenge: a take makes every earlier challenge worthless. */
  takes?: number;
  /** When this row took an epoch (rolling day, newest last). */
  takesAt?: number[];
  /** The challenge the contact last put to my epoch (hex): returned as the proof in my marker until the contact holds my epoch. */
  proofOwed?: string;
  /** Markers sent because a marker arrived (rolling day, newest last): what the answer caps count. */
  answered?: { epoch: string; at: number }[];
  /** Contact epochs this row has answered at some time (newest last, at most ANSWERED_EPOCHS_KEPT): part of each day's answers is kept for epochs not in it. */
  answeredOnce?: string[];
  /** Updates used in order and not yet handed to their feature (oldest first, at most MAX_INBOX_PER_ROW). */
  inbox?: InboxEntry[];
  /** Refs of my updates the contact's phone has acked, not yet reported to every onPhoneAcked listener (oldest first, at most MAX_ACKED_OWED). */
  ackedOwed?: string[];
  /** Ids of the batches recorded in this row (newest last, at most MAX_BATCHES_PER_ROW): the same id again records nothing. */
  batches?: string[];
  /** The order era handed to features with each update; set at the first take. */
  era?: number;
  /** My acks sealed under my epoch (decimal). */
  ackSeq?: string;
  /** The highest ack counter seen since the contact's epoch was taken (decimal). */
  peerAckSeq?: string;
  /** The highest number of mine the contact's phone has acked (decimal). Acked updates leave the row. */
  peerHas?: string;
  /** The first 32 bytes of the slot of the newest update used since my last ack (hex); handed to slotFor for the ack. */
  ackAnswer?: string;
  out: OutEntry[];
  recvHighest: string;
  held: HeldEntry[];
  ackOwedAt: number | null;
  ended: boolean;
  /** The contact restored (a take replaced an epoch I held): the report to features is owed until their handlers have run. Holds `takes` as it was at that take. */
  restoredOwed?: number;
  /** The contact asked for a number this row will never send again: one marker with my position is due. */
  posOwed?: boolean;
  /** A restore landed on this LEAVING set: the standing flag (per contact: getRelink) and the relink report are due, owed until the handlers have run. */
  relinkOwed?: boolean;
  /** The break counter of the marker this row took last: owed to onPeerG until it has returned; nothing waiting is sealed meanwhile. */
  gOwed?: number;
  /** A take on the current set ends a relink flag another key set raised: owed until that write has landed. */
  relinkEndOwed?: boolean;
  /**
   * This row replaced one that was reset: the report to onRowReset is owed until every listener has returned. The value marks THAT reset, so
   * a second reset while the first report is still owed is a report of its own (every listener is told again) and is never cleared by the first.
   */
  resetOwed?: number;
  /** A cell from the contact has authenticated under this row's key (reported once). It shows the contact held the key, nothing about when. */
  proved?: boolean;
}

/** The carrier's per-row state, one row per (contact, pair key). Device only: never in a backup or an export (a restore = keys kept, rows gone). */
/**
 * A store's due index (optional): when each row next needs a tick. A row and its entry are written in ONE step (putRow with
 * dueAt), so an entry is never later than its row; it may be early. A store without one gets a full pass on every tick.
 */
export interface CarrierDueIndex {
  /** Rows whose entry is due at or before `now`, and the shards that could not be read (each forces a full pass). */
  due(now: number): Promise<{ rows: string[]; unreadable: number[] }>;
  /** The shard a row's entry lives in. */
  shardOf(row: string): Promise<number>;
  /** Mark rows due now, without their state (a key change); an entry may exist before its row. */
  touch(rows: string[]): Promise<void>;
  /** Remove a row's entry (its row is absent). */
  clear(row: string): Promise<void>;
  /** Replace one shard that cannot be read with these entries, on its exact bytes. 'locked' = nothing decided. */
  rebuild(shard: number, entries: { row: string; dueAt: number }[]): Promise<'rebuilt' | 'raced' | 'locked'>;
}

/** A row cannot be written because its due-index shard cannot be read: the row is left as it was until the shard is rebuilt. */
export class CarrierDueIndexUnreadableError extends Error {
  constructor(readonly shard: number) {
    super('carrier store: a due-index shard cannot be read');
    this.name = 'CarrierDueIndexUnreadableError';
  }
}

export interface CarrierStore {
  getRow(row: string): Promise<PeerState | undefined>;
  /** `dueAt` (from dueOf) is written in the same step as the row when the store keeps a due index; Infinity = nothing due. */
  putRow(row: string, state: PeerState, dueAt?: number): Promise<void>;
  /**
   * Several rows at once (a batch): each row with its entry, grouped so each index shard is written once per group. Optional.
   * `oneStep`: ALL the rows are written in one step or none is (updates moving from one row to another must never be in neither).
   */
  putRows?(rows: { row: string; state: PeerState; dueAt: number }[], oneStep?: boolean): Promise<void>;
  deleteRow(row: string): Promise<void>;
  rows(): Promise<string[]>;
  /** One contact's row ids, when the store can find them without opening every row (a sealed store can; optional). */
  rowsOf?(peer: string): Promise<string[]>;
  getLastPhoneAckAt(): Promise<number | null>;
  setLastPhoneAckAt(t: number): Promise<void>;
  /** Per contact, not per row: the pass id a contact's restore was stranded on (it holds only the key I am leaving); null = none. */
  getRelink(peer: string): Promise<string | null>;
  setRelink(peer: string, passId: string | null): Promise<void>;
  /**
   * Per contact, not per row: the highest era any of the contact's rows has taken (see ORDER FOR FEATURES), kept after the rows go;
   * 0 when none. Only raised. Throws when unreadable (never read as 0). Optional: a store without it orders by the rows it still holds.
   */
  getEraFloor?(peer: string): Promise<number>;
  setEraFloor?(peer: string, era: number): Promise<void>;
  dueIndex?: CarrierDueIndex;
  /** The rolling hour of this owner's deposits (newest last), for the headroom. Optional: a store without it gives no local count. */
  getSent?(): Promise<SentEntry[]>;
  putSent?(sent: SentEntry[]): Promise<void>;
  /** The parting cells of ended contacts (oldest first). Optional: a store without it keeps none (an ended contact's unaccepted cells are dropped). */
  getParting?(): Promise<PartingCell[]>;
  putParting?(cells: PartingCell[]): Promise<void>;
}

export interface CarrierDeps {
  me: string;
  /** The contact's key sets; null when this phone holds no pair key for them. Throws when unreadable. */
  keys(peer: string): Promise<CarrierKeySets | null>;
  transport: CarrierTransport;
  /** Device only, like `device`: never in a backup (a row restored onto a second phone would put one epoch on two phones). */
  store: CarrierStore;
  /** Device only, never backed up. */
  device: CarrierDeviceStore;
  /** The pair's current break counter. */
  gOf(peer: string): Promise<number>;
  /** The clock (injected so resend timing is testable). */
  now(): number;
  /** A monotonic clock (ms) for the once-a-day full pass, so moving the wall clock never delays it. Default: performance.now. */
  mono?(): number;
  /** Optional ack delay (the owner's 1-15 s setting); 0 = ack at the next tick. */
  ackDelayMs?: number;
  /** The relay's per-sender budget for one window, in stored bytes (default HOURLY_BUDGET_BYTES). */
  hourlyBudgetBytes?: number;
  /** How long a hook (slotFor, onSlot, onPeerG) may take before the carrier goes on without it (default HOOK_WAIT_MS). */
  hookWaitMs?: number;
  /**
   * Every feature tag this app version handles. With it, a used update whose tag is NOT in the list is dropped and counted (a newer
   * version must not send it here); one whose tag is in the list waits in the row until its handler is registered. Without it every
   * tag waits.
   */
  features?: string[];
  /**
   * The feature tags whose unacked updates END with their key set: when a new set takes over, or a set ends, such an update is
   * dropped, not moved. Every other tag's unacked updates move to the current set and are stamped anew there (break counter and
   * slot as they are when the update first leaves under the new key). The wiring's list; without it every tag moves.
   */
  diesWithSet?: string[];
  /**
   * May a newer update that `replaces` take this one's place while it has not left? Null = no. Else the body that stands in when there is
   * no newer one for its number: a number can't be skipped. Pure; asked of a stored body and never of a cut. Without it, or when it throws: no.
   */
  replaceable?(feature: string, body: Uint8Array): Uint8Array | null;
  /**
   * The first cell that authenticates under a key set and is not refused (once per set; a hello counts), named by that
   * set's pass: the proof the pass exchange uses to promote a waiting set, or to end a leaving one when it lands on the
   * new set. It shows the contact held that set's key, not when. The carrier reports; it writes no key rows.
   */
  onSetProved?(peer: string, passId: string): Promise<void>;
  /** The sealed store's repair side. Without it an unreadable row is never reset (held) and no restore mark is read. */
  repairs?: CarrierRepairPorts;
  /**
   * The slot for an update or an ack about to be sealed on the current key set: exactly SLOT_BYTES. `answers` (acks only) is the first 32
   * bytes of the slot of the newest update used since the last ack, or null. Called once per update, when it is first sealed (a resend
   * repeats its slot; an update that waited is asked when it first leaves, and again only if that pass failed before its row was stored),
   * and once per ack. Absent, throwing or the wrong length: the carrier's own filler, and the failure is counted (slotFaults); it never
   * stops a cell. Runs inside the carrier's write chain: it must not call the carrier.
   */
  slotFor?(ctx: SlotContext & { answers: Uint8Array | null }): Promise<Uint8Array>;
  /** A received slot on the current key set: an update's when its number is used (after onPeerG, before its feature handler), an accepted ack's; never a marker's. Errors are dropped. */
  onSlot?(ctx: SlotContext, slot: Uint8Array): Promise<void>;
  /**
   * The break counter of an update whose number is used, of an accepted ack, or of a marker that is TAKEN, on the current key set, before
   * its slot and before anything is delivered or anything waiting is sealed. It is told, it cannot refuse: what a feature does with a
   * counter is the feature's rule (the carrier itself never drops a body by its counter). Never called
   * for a marker that is not taken. Runs after the row is stored, outside the write chain. A taken marker's counter is owed in its row
   * until this has returned (asked again after a throw or a stop), and nothing waiting in that row is sealed meanwhile.
   */
  onPeerG?(peer: string, g: number): Promise<void>;
}

/** Why sendEach skipped one contact: no current key; the contact was ended; its row cannot be read; its key is at the seal limit (a new pass exchange is needed); anything else. */
export type SendSkip = 'no-key' | 'ended' | 'unreadable' | 'relink' | 'failed';
/**
 * `behind`: a replaceable update that doesn't replace was recorded after one that still waits; one that `replaces` would clear both.
 * `waits`: when the call ended this update had not left this phone. A number can't be taken back, so while something waits the next update
 * should be one that `replaces`: anything else makes the queue longer.
 */
export type SendOutcome = { peer: string; seq: bigint; behind?: true; waits?: true } | { peer: string; recorded: true } | { peer: string; skipped: SendSkip };
const NO_PAIR_KEY = 'no pair key for this contact';
const CONTACT_ENDED = 'contact ended';
function skipOf(e: unknown): SendSkip {
  if (e instanceof RekeyRequiredError) return 'relink';
  if (e instanceof CarrierRowUnreadableError) return 'unreadable';
  if (e instanceof Error && e.message === NO_PAIR_KEY) return 'no-key';
  if (e instanceof Error && e.message === CONTACT_ENDED) return 'ended';
  return 'failed';
}

export interface UpdateCarrier {
  send(out: CarrierOutgoing): Promise<{ seq: bigint }>;
  /**
   * All or nothing in the RECORD: one contact that cannot be sent to, or a record write that fails, fails the call, and nothing is
   * recorded or sent. Once every row is recorded the updates are kept: a failure after that (the upload, or the write that marks what
   * the mailbox accepted) still rejects the call, but the updates go again on later ticks, so the caller must not send them again.
   */
  sendBatch(outs: CarrierOutgoing[]): Promise<{ peer: string; seq: bigint }[]>;
  /**
   * Like sendBatch, but one contact that cannot be sent to is SKIPPED and reported in its place, and the rest go. One answer per item,
   * in order. A malformed ref still throws (a caller's bug), and so does a store that cannot record the batch. Resolves after the
   * batch's ONE upload; a failed upload is tried again on the usual rule, except for a contact ended meanwhile. `onRecorded` is
   * called once, with the same answers, when the batch is SEALED AND RECORDED and before its upload starts (a caller that must not
   * wait for a relay acts from there); what it throws is ignored. `batch` is the caller's id for this batch (at most MAX_REF_LEN
   * characters; it may name each contact once): a contact whose rows already recorded that id gets nothing sealed and answers
   * { recorded: true }, so the same call made again after a stop records only what the first did not (what was recorded goes by the
   * resend rule). Named bound: a row that is reset forgets its ids. `first` names contacts whose cells go in their OWN upload before
   * everyone else's; `onDeposited` is called once after that upload with, per named contact that had a cell, whether the mailbox
   * acked all of them (false too when that upload failed or a cell was held back); what it throws is ignored.
   */
  sendEach(
    outs: CarrierOutgoing[],
    onRecorded?: (answers: SendOutcome[]) => void,
    batch?: string,
    first?: { peers: string[]; onDeposited?: (said: { peer: string; mailboxAck: boolean }[]) => void },
  ): Promise<SendOutcome[]>;
  /** Whether one of that contact's rows has recorded this batch id. Throws when a row cannot be read. */
  batchRecorded(peer: string, batch: string): Promise<boolean>;
  receive(peer: string, sealed: Uint8Array, now: number): Promise<ReceiveResult>;
  /**
   * The handler for one feature tag. Updates of that tag arrive in number order, each at least once (again after a throw or a stop):
   * a handler must be safe to run twice. A handler that throws holds back only its own tag.
   */
  onDeliver(feature: string, handler: (msg: CarrierIncoming) => Promise<void>): void;
  tick(now: number): Promise<void>;
  /** A contact's key sets changed (a pass exchange promoted, added or ended one): its rows are visited on the next tick. */
  keysChanged(peer: string): Promise<void>;
  hop(peer: string, seq: bigint): Promise<Hop>;
  relayHealthNotice(now: number): Promise<boolean>;
  endPeer(peer: string): Promise<void>;
  /** A second key set ended (its row is deleted); never the current one. */
  endSet(peer: string, keyId: string): Promise<void>;
  /**
   * After an owner restore: if this phone holds the contact's current key but its row has no epoch yet, say hello now (else the
   * contact keeps sending under an epoch this phone lost until a tick visits that contact). The restore flow calls it once
   * per contact; true = a marker went out. False when nothing can be sealed for that pair (it is flagged for a new pass exchange).
   */
  announce(peer: string, now: number): Promise<boolean>;
  /** Called once when a contact restored onto the key set I am leaving: only a new pass exchange (re-linking) repairs that pair. */
  onRelinkNeeded(handler: (peer: string) => Promise<void>): void;
  /** Standing: true unless linkState is 'ok' (never show it as linked); a read that fails = true. */
  relinkNeeded(peer: string): Promise<boolean>;
  /** The ids of the rows of the key sets this phone's keys name for the contact now. It only reads the keys: asking it does not register the contact or change what the carrier visits. Throws when the keys cannot be read. */
  heldRowIds(peer: string): Promise<string[]>;
  /** 'relink' (only a new pass exchange repairs it) / 'reconnecting' (restored, the current set not proved since) / 'ok'. A read that fails is never 'ok'. */
  linkState(peer: string): Promise<LinkState>;
  /** Does only a new pass exchange repair this pair? The same reading as linkState's 'relink', but a read that fails THROWS: for a sentence that needs a real yes. */
  relinkReading(peer: string): Promise<boolean>;
  /** Called after a contact's row was reset: this phone's features resend their current state to that contact (an unacked block still arrives). */
  onRowReset(handler: (peer: string) => Promise<void>): void;
  /**
   * Called once per HELD EPISODE: when rows can't be read and none is reset. Not again until the episode ends (a pass with nothing in doubt, or a reset).
   * The carrier gives a reason code only; the words are the screen's.
   */
  onResetHeld(handler: (why: ResetHeld) => Promise<void>): void;
  /** Reads every row of these contacts once and runs the reset guard (the wiring calls it at unlock with the contact list). */
  repair(peers: string[], now: number): Promise<'none' | 'reset' | 'held'>;
  /** Called when a contact's restore is taken (a take that replaced an epoch this phone held; at most TAKES_PER_DAY takes a day per row). Owed until the handlers have run. */
  onPeerRestored(handler: (peer: string) => Promise<void>): void;
  /**
   * Called when the contact's phone acks an update that was sent with a `ref`. The report is owed until every listener returned: a
   * listener that throws, or a stop before it ran, is called again, so a listener must be safe to run twice.
   */
  onPhoneAcked(handler: (peer: string, ref: string) => Promise<void>): void;
  /** How often a slotFor hook threw, took too long or returned the wrong length since this carrier started (each time the carrier's filler went out). */
  slotFaults(): number;
  /** How often the transport's storedSize threw or gave a size that is not a whole number at least the cell's length (each time that cell waited a minute). */
  sizeFaults(): number;
  /** Since this carrier started: feature handlers that threw (the update stays in the row and is handed over again), and used updates dropped because this app version does not know their tag. */
  deliveryFaults(): { thrown: number; unknownTag: number; hooks: number };
  /** Times a parting cell could not be sealed, kept, read or written (see PARTING CELLS): counted, never thrown. */
  partingFaults(): number;
  /** Times a contact's era floor could not be read or raised at a take: that contact's take waits (its row is put in doubt), no other's. */
  eraFloorFaults(): number;
}

/** Own default hold: we resend at the earlier of this and the relay's hold-until. */
export const DEFAULT_HOLD_MS = 30 * 24 * 3_600_000;
/** A deposit the mailbox didn't ack is tried again after this. */
export const RETRY_MS = 60_000;
/** Break-kind updates go again after this without a phone ack (placeholder, the owner's number). */
export const BREAK_ACK_TIMEOUT_MS = 24 * 3_600_000;
/** The longest wait between deposits the mailbox refused (60 s, 2, 4, 8, then 15 min). Any ack for the row starts it over. */
export const BACKOFF_CAP_MS = 15 * 60_000;
/** Parting cells: how many of one ended contact's cells a single tick deposits at most (each after the one before was accepted). */
export const PARTING_ROUNDS = 8;
/** The relay's sender-budget window: a come-back time on a refusal is honoured only up to this long after the deposit. */
export const BUDGET_WINDOW_MS = 3_600_000;
/** The relay's per-sender budget for one window, as it counts bytes (stored, encoded). PROPOSAL: the owner's number. */
export const HOURLY_BUDGET_BYTES = 128 * 1024 * 1024;
/** Share of the hourly budget a bulk batch never uses, so a small update (a Block) still goes out that hour. PROPOSAL: the owner's number. */
export const HEADROOM_FRACTION = 0.1;
/** The byte budget never holds back a sealed cell up to the size of a full letter. */
const UPDATE_SEALED_MAX = CLASS_BODY_SIZE.letter + SEAL_OVERHEAD_BYTES;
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
/** Markers sent to one candidate epoch because a marker arrived, per rolling day; past it that epoch waits. */
export const ANSWERS_PER_EPOCH_PER_DAY = 2;
/** Markers sent because a marker arrived, per row per rolling day, whatever the epoch. */
export const ANSWERS_PER_ROW_PER_DAY = 32;
/** Epochs one row takes per rolling day; past it a candidate waits (its proof stays good until something else is taken). PROPOSAL: the owner's number. */
export const TAKES_PER_DAY = 4;
/** Of a row's answers per day, how many are kept for contact epochs it has never answered: replayed old hellos cannot use them up. */
export const ANSWERS_KEPT_FOR_NEW = 16;
/** How many answered contact epochs a row remembers. */
export const ANSWERED_EPOCHS_KEPT = 128;
/** Used updates a row keeps for handlers that have not returned; at this many a new update is refused (not used, not acked: its sender sends it again). */
export const MAX_INBOX_PER_ROW = 64;
/** Batch ids a row remembers. */
export const MAX_BATCHES_PER_ROW = 16;
/** Phone-ack reports a row keeps for listeners that have not returned; an ack that would pass this is refused (the contact acks again). */
export const MAX_ACKED_OWED = 256;
/** How long a hook may take before the carrier goes on without it. */
export const HOOK_WAIT_MS = 2_000;
/** The longest tag a sender may attach to an update. */
export const MAX_REF_LEN = 64;
/** Automatic resets of an unreadable row, per row per rolling day; past it the row is held. */
export const RESETS_PER_DAY = 2;
const DAY_MS = 86_400_000;

/**
 * When a row next needs a tick: the earliest of its resends, the ack it owes, and its flags. The ONE rule: tickRow's resend loop
 * uses resendDueOf for each entry, so the index and the sends cannot drift. `role` narrows it (only the current key sends; a
 * waiting set acks nothing); without it the answer is the earliest any role could need, which is only ever early.
 */
export function dueOf(st: PeerState, role?: 'current' | 'waiting' | 'leaving'): number {
  if (st.ended) return Infinity;
  let due = Infinity;
  if (st.relinkOwed || st.relinkEndOwed || st.resetOwed || st.gOwed !== undefined) due = 0; // owed: settled (again) at the next visit
  if (st.inbox && st.inbox.length > 0) due = 0; // handed over (again) at the next visit
  if (st.ackedOwed && st.ackedOwed.length > 0) due = 0; // reported (again) at the next visit
  if (role !== 'waiting' && st.ackOwedAt !== null) due = Math.min(due, st.ackOwedAt);
  if (role === undefined || role === 'current') {
    if (st.restoredOwed !== undefined) due = 0;
    if (st.posOwed && st.recvEpoch) due = Math.min(due, answerFreeAt(st, st.recvEpoch));
    const waiting = holdsBack(st);
    for (const e of st.out) if (!(waiting && !e.marker)) due = Math.min(due, resendDueOf(e));
  }
  return due;
}

/** When the answer caps next allow one more marker to this contact epoch: 0 while under both, else a day after the entry that must leave the window. */
function answerFreeAt(st: PeerState, epoch: string): number {
  const free = (times: number[], cap: number) => (times.length < cap ? 0 : [...times].sort((a, b) => a - b)[times.length - cap] + DAY_MS);
  const all = (st.answered ?? []).map((a) => a.at);
  const toEpoch = (st.answered ?? []).filter((a) => a.epoch === epoch).map((a) => a.at);
  return Math.max(free(all, ANSWERS_PER_ROW_PER_DAY), free(toEpoch, ANSWERS_PER_EPOCH_PER_DAY));
}

/** Counts one marker sent because a marker arrived, if the caps allow it now. An age check at this event: nothing here runs on a timer. */
function spendAnswer(st: PeerState, epoch: string, now: number): boolean {
  st.answered = (st.answered ?? []).filter((a) => now - a.at < DAY_MS);
  if (now < answerFreeAt(st, epoch)) return false;
  // An epoch this row has answered before (a replayed hello is one) may not use the part of the day kept for epochs it never answered.
  const before = (st.answeredOnce ?? []).includes(epoch);
  if (before && st.answered.length >= ANSWERS_PER_ROW_PER_DAY - ANSWERS_KEPT_FOR_NEW) return false;
  st.answered.push({ epoch, at: now });
  if (!before) st.answeredOnce = [...(st.answeredOnce ?? []), epoch].slice(-ANSWERED_EPOCHS_KEPT);
  return true;
}

/**
 * No update leaves yet: I have taken no contact epoch (nothing fresh from the contact has reached this row), or I have addressed no
 * marker to one (no contact phone can hold my epoch). Updates wait in the row.
 */
const behindHello = (st: PeerState) => !st.opened || st.recvEpoch === null;
/** Nothing waiting may be sealed yet: the row has not exchanged epochs, or the break counter of the marker it took has not been told. */
const holdsBack = (st: PeerState) => behindHello(st) || st.gOwed !== undefined;

/** Pull every time in a row that is later than `now` back to `now` (after the wall clock moved back). Returns whether anything moved. */
function rebaseTimes(st: PeerState, now: number): boolean {
  let moved = false;
  for (const e of st.out) {
    if (e.sentAt > now) { e.sentAt = now; moved = true; }
    if (e.lastDepositAt > now) {
      // The relay's hold time was a wait counted from that deposit: it moves back by the same amount, never before now.
      if (e.holdUntil !== undefined) e.holdUntil = Math.max(now, e.holdUntil - (e.lastDepositAt - now));
      e.lastDepositAt = now;
      moved = true;
    }
    if (e.holdUntil !== undefined && e.holdUntil > now + DEFAULT_HOLD_MS) { e.holdUntil = now + DEFAULT_HOLD_MS; moved = true; }
  }
  if (st.ackOwedAt !== null && st.ackOwedAt > now) { st.ackOwedAt = now; moved = true; }
  if (st.takesAt?.some((t) => t > now)) { st.takesAt = st.takesAt.map((t) => Math.min(t, now)); moved = true; }
  if (st.answered?.some((a) => a.at > now)) { st.answered = st.answered.map((a) => ({ epoch: a.epoch, at: Math.min(a.at, now) })); moved = true; }
  return moved;
}

/**
 * When one unacked update is due again (the hop rules in the header). Not acked by the mailbox: RETRY_MS, doubling with each
 * refusal up to BACKOFF_CAP_MS; a come-back time the relay named is honoured, but never past BUDGET_WINDOW_MS after the deposit,
 * so a relay can't park a Block for longer than its own budget window. One that never left was not refused: it is due at the named time
 * itself. With the minute on top it would come after each new sending window had been used up by what is sent every second.
 */
export function resendDueOf(e: { mailboxAck: boolean; lastDepositAt: number; holdUntil?: number; breakKind: boolean; refusals?: number; dueNow?: boolean; waited?: boolean }): number {
  if (e.dueNow) return 0;
  if (!e.mailboxAck && e.waited && e.holdUntil !== undefined) return Math.min(e.holdUntil, e.lastDepositAt + BUDGET_WINDOW_MS);
  if (!e.mailboxAck) {
    const n = Math.min(Math.max(e.refusals ?? 0, 1), 16);
    const due = e.lastDepositAt + Math.min(RETRY_MS * 2 ** (n - 1), BACKOFF_CAP_MS);
    return e.holdUntil === undefined ? due : Math.max(due, Math.min(e.holdUntil, e.lastDepositAt + BUDGET_WINDOW_MS));
  }
  let due = Math.min(e.holdUntil ?? Infinity, e.lastDepositAt + DEFAULT_HOLD_MS);
  if (e.breakKind) due = Math.min(due, e.lastDepositAt + BREAK_ACK_TIMEOUT_MS);
  return due;
}

/** The store key of a carrier row: the contact's fingerprint and the pair key's id. */
export function carrierRowId(peer: string, keyId: string): string {
  return `${peer}:${keyId}`;
}

const peerOfRow = (row: string) => row.slice(0, row.lastIndexOf(':'));

const ZERO = BigInt(0);
const ONE = BigInt(1);
const CARRIER_FEATURE = 'carrier';
const U63 = BigInt(2) ** BigInt(63);
const ZERO_EPOCH = '0'.repeat(2 * RESTORE_EPOCH_LEN);
const keyIdOfRow = (row: string) => row.slice(row.lastIndexOf(':') + 1);
/** The number field of my one tracked marker in a row's queue. */
const MARKER_SEQ = 'marker';
const MARKER_LEN = 4 * RESTORE_EPOCH_LEN;
const CHALLENGE_LABEL = utf8ToBytes('svrnty:carrier:challenge:v1');

/** The carrier's own slot: two fresh points and a random tag, the shape a feature's cover has. Never constant, never all zero. */
export function fillerSlot(): Uint8Array {
  const point = () => x25519.getPublicKey(crypto.getRandomValues(new Uint8Array(32)));
  return concatBytes(point(), point(), crypto.getRandomValues(new Uint8Array(SLOT_BYTES - 64)));
}

function freshState(): PeerState {
  return {
    nextSeq: '1',
    recvEpoch: null,
    out: [],
    recvHighest: '0',
    held: [],
    ackOwedAt: null,
    ended: false,
  };
}

/**
 * The pair's relink reading and nothing else: yes when the contact's standing relink row is present or one of the pair's held rows owes that report.
 * A row that cannot be opened, or any other read failure, THROWS here; the caller decides what its own fail-closed answer is.
 */
export async function carrierRelinkReading(
  peer: string,
  store: CarrierStore,
  rowsOf: (peer: string) => Promise<string[]>,
  readRow: (row: string) => Promise<PeerState | undefined> = (row) => store.getRow(row),
): Promise<boolean> {
  if ((await store.getRelink(peer)) !== null) return true;
  for (const row of await rowsOf(peer)) {
    if ((await readRow(row))?.relinkOwed) return true;
  }
  return false;
}

/** Marker payload: my epoch (16) || the contact epoch it is addressed to, zero = none (16) || the proof (16) || the challenge (16). */
function markerPayload(epoch: string, echo: string, proof: string, challenge: string): Uint8Array {
  return hexToBytes(epoch + echo + proof + challenge);
}

/** This row's epoch and secret, drawn together the first time the row seals anything. */
function drawEpoch(st: PeerState): void {
  if (st.myEpoch !== undefined && st.rowSecret !== undefined) return;
  st.myEpoch = bytesToHex(newRestoreEpoch());
  st.rowSecret = bytesToHex(crypto.getRandomValues(new Uint8Array(RESTORE_EPOCH_LEN)));
  st.ackSeq = '0';
}

/**
 * The challenge this row puts to a contact epoch NOW: bound to the row secret, the epoch, how many epochs the row has taken, and whether
 * the set is being left. So a proof kept from while the set was current is worthless once it is being left; a contact that really
 * restored onto it answers a challenge made since. No set goes from being left back to current; a road that ever did that would have to
 * draw a new row secret, or proofs from its first time as current would count again.
 */
function challengeFor(st: PeerState, epoch: string, role: 'current' | 'waiting' | 'leaving'): string {
  const takes = new Uint8Array(5);
  takes[4] = role === 'leaving' ? 1 : 0;
  new DataView(takes.buffer).setUint32(0, st.takes ?? 0);
  const mac = hmac(sha256, hexToBytes(st.rowSecret!), concatBytes(CHALLENGE_LABEL, hexToBytes(epoch), takes));
  return bytesToHex(mac.subarray(0, RESTORE_EPOCH_LEN));
}

const ACK_HEAD = RESTORE_EPOCH_LEN + 17;

/** Ack body: the epoch it acknowledges (16) || the acker's counter (u64) || cumulative highest-contiguous (u64) || count (u8) || missing seqs (u64 each). */
function encodeAck(epoch: Uint8Array, counter: bigint, cumulative: bigint, missing: bigint[]): Uint8Array {
  const out = new Uint8Array(ACK_HEAD + 8 * missing.length);
  const v = new DataView(out.buffer);
  out.set(epoch);
  v.setBigUint64(RESTORE_EPOCH_LEN, counter);
  v.setBigUint64(RESTORE_EPOCH_LEN + 8, cumulative);
  out[ACK_HEAD - 1] = missing.length;
  missing.forEach((m, i) => v.setBigUint64(ACK_HEAD + 8 * i, m));
  return frameBody(out, 'update');
}

function decodeAck(framed: Uint8Array): { epoch: string; counter: bigint; cumulative: bigint; missing: bigint[] } | null {
  const body = unframeBody(framed);
  if (!body || body.length < ACK_HEAD) return null;
  const n = body[ACK_HEAD - 1];
  if (n > MAX_MISSING_PER_ACK || body.length !== ACK_HEAD + 8 * n) return null;
  const v = new DataView(body.buffer, body.byteOffset, body.byteLength);
  const missing: bigint[] = [];
  for (let i = 0; i < n; i++) missing.push(v.getBigUint64(ACK_HEAD + 8 * i));
  return { epoch: bytesToHex(body.subarray(0, RESTORE_EPOCH_LEN)), counter: v.getBigUint64(RESTORE_EPOCH_LEN), cumulative: v.getBigUint64(RESTORE_EPOCH_LEN + 8), missing };
}

export function createUpdateCarrier(deps: CarrierDeps): UpdateCarrier {
  const handlers = new Map<string, (msg: CarrierIncoming) => Promise<void>>();
  const restoredHandlers: ((peer: string) => Promise<void>)[] = [];
  const relinkHandlers: ((peer: string) => Promise<void>)[] = [];
  const phoneAckHandlers: ((peer: string, ref: string) => Promise<void>)[] = [];
  /** Reports are best effort: a subscriber that throws must not stop the tick (every contact's sending) or the others. */
  async function notify(list: ((peer: string) => Promise<void>)[], peer: string) {
    for (const h of list) {
      try {
        await h(peer);
      } catch {
        // the stored facts stand; only this handler's report is lost
      }
    }
  }
  // Listeners that have returned for a report still owed (in memory: after a stop every listener is told again).
  const toldOk = new Map<string, Set<unknown>>();
  const reportRetryAt = new Map<string, number>();
  /**
   * An owed report (a contact's restore, a relink, a row reset): every listener is told; true only when each has RETURNED. One that
   * throws is told again at a later visit (those that returned are not, while this instance lives); the report stays owed in its row.
   */
  async function tell(key: string, list: ((peer: string) => Promise<void>)[], peer: string): Promise<boolean> {
    const ok = toldOk.get(key) ?? new Set<unknown>();
    toldOk.set(key, ok);
    let all = true;
    for (const h of list) {
      if (ok.has(h)) continue;
      try {
        await h(peer);
        ok.add(h);
      } catch {
        all = false;
      }
    }
    if (all) {
      toldOk.delete(key);
      reportRetryAt.delete(key);
    } else reportRetryAt.set(key, deps.now() + RETRY_MS);
    return all;
  }
  const counter = createSealCounter(deps.device);

  // ── one writer (see ONE WRITER): state changes run in this chain; what they owe the outside runs after it ──
  let chain: Promise<unknown> = Promise.resolve();
  function locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = chain.then(fn);
    chain = run.catch(() => undefined);
    return run;
  }
  /** Deliveries and reports queued inside the chain, in order; run by settle() once the rows they describe are stored. */
  let after: (() => Promise<void>)[] = [];
  /** Rows a receive left with something to send at once (an answer, my marker after a take, a number asked for). */
  const kick = new Set<string>();
  /** Answers a receive owes a candidate epoch, per row: counted against the caps when queued, sealed at the next tick, never stored or resent. */
  const answersDue = new Map<string, { to: string; proof?: string }[]>();
  /** Rows whose ack is owed by a take in this pass: sealed by the next tick, not by the pass that took (see ACKS). */
  const ackLater = new Set<string>();
  /** slotFor failures since this carrier started. */
  let slotFaultCount = 0;
  /** storedSize failures since this carrier started. */
  let sizeFaultCount = 0;
  let eraFloorFaultCount = 0;
  /** Rows whose contact's era floor could not be read or raised: they stay in doubt although the row itself reads. */
  const floorDoubt = new Set<string>();
  let handlerThrowCount = 0;
  let hookFaultCount = 0;
  let unknownTagCount = 0;
  /** Rows whose inbox is queued for handing over; rows whose hooks did not finish, and (row, tag) pairs whose handler threw: not tried again before that time. */
  const inboxQueued = new Set<string>();
  const hookRetryAt = new Map<string, number>();
  const tagRetryAt = new Map<string, number>();
  /** A slotFor hook passed its bound in this call: the rest of the call gets the carrier's filler without asking (one bound a call, not one a cell). */
  let slotTripped = false;
  /** Reports being given right now ('restored:<row>', 'relink:<row>'): a tick meanwhile does not queue the same one again. */
  const reporting = new Set<string>();
  const TIMED_OUT = Symbol('timed out');
  /** A hook gets a bounded wait: one that never returns must not stop the write chain (every contact's sending) or the deliveries. */
  function bounded<T>(work: Promise<T>): Promise<T | typeof TIMED_OUT> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const limit = new Promise<typeof TIMED_OUT>((resolve) => {
      timer = setTimeout(() => resolve(TIMED_OUT), deps.hookWaitMs ?? HOOK_WAIT_MS);
    });
    return Promise.race([work, limit]).finally(() => clearTimeout(timer));
  }

  // ── unreadable rows: held in doubt, one serialized guard decides (see UNREADABLE ROWS) ──
  const resetHandlers: ((peer: string) => Promise<void>)[] = [];
  const heldHandlers: ((why: ResetHeld) => Promise<void>)[] = [];
  /** Rows found unreadable and not yet reset or read again. Added the moment a read fails, before any decision. */
  const doubt = new Set<string>();
  /** Contacts this carrier has touched since it started (send, receive, announce, repair): the tick visits their current rows even when no stored row opens. */
  const known = new Set<string>();
  /** Contacts whose key sets changed since the last tick (keysChanged): their rows are visited on the next one. */
  const keyChanged = new Set<string>();
  /** The full pass: on the first tick, once a MONOTONIC day, and whenever the wall clock is seen to go back. */
  const mono = deps.mono ?? (() => performance.now());
  let lastFullAt: number | null = null;
  let lastNow = -Infinity;
  /** Whether the index's held notice was given (once per episode, like the guard's). */
  let indexHeld = false;
  let guardChain: Promise<unknown> = Promise.resolve();

  /** Whether a held episode's notice was given already: once per episode, re-armed when it ends. */
  let guardHeld = false;
  /** Failed takes in a row per row, on a floor read or write that was not an unreadable floor; and whether their notice was given (re-armed when none is left). */
  const floorFails = new Map<string, number>();
  let floorHeld = false;
  async function heldNotice(why: ResetHeld) {
    for (const h of heldHandlers) {
      try {
        await h(why);
      } catch {
        // only the notice is lost
      }
    }
  }
  /** Every row read goes through here: a row that can't be opened is put in doubt (and still throws). */
  async function getRow(id: string): Promise<PeerState | undefined> {
    try {
      const st = await deps.store.getRow(id);
      if (!floorDoubt.has(id)) doubt.delete(id);
      return st;
    } catch (e) {
      if (e instanceof CarrierRowUnreadableError) doubt.add(id);
      throw e;
    }
  }

  /** A mark for a reset, above every one this carrier gave (a clock that stands still or moves back still gives a new one). */
  let lastResetMark = 0;
  function nextResetMark(): number {
    lastResetMark = Math.max(lastResetMark + 1, Math.floor(deps.now()));
    return lastResetMark;
  }

  /** The reset report of a row, owed in it (resetOwed) until every listener has returned; with no row left it is made once, best effort. */
  async function reportReset(id: string, peer: string, mark?: number): Promise<void> {
    const key = `reset:${id}:${mark ?? 'gone'}`;
    if (resetHandlers.length === 0 || reporting.has(key) || (reportRetryAt.get(key) ?? -Infinity) > deps.now()) return;
    reporting.add(key);
    try {
      if (!(await tell(key, resetHandlers, peer))) return;
      await locked(async () => {
        const cur = await getRow(id);
        if (cur?.resetOwed !== undefined && cur.resetOwed === mark) {
          delete cur.resetOwed;
          await save(id, cur);
        }
      });
    } finally {
      reporting.delete(key);
    }
  }

  /**
   * The one guard, serialized across every path: reset only when exactly one row is in doubt, the canary opens, and that row is under the cap. The
   * reset's subscribers are told AFTER the guard is released: a feature that resends through a row in doubt would otherwise wait on its own guard.
   */
  async function decide(now: number): Promise<'none' | 'reset' | 'held'> {
    let resetPeer: string | null = null;
    let resetRowId: string | null = null;
    let resetMark = 0;
    let heldWhy: ResetHeld | null = null;
    const held = (why: ResetHeld): 'held' => {
      heldWhy = why;
      return 'held';
    };
    const run = guardChain.then(() => locked(async (): Promise<'none' | 'reset' | 'held'> => {
      if (doubt.size === 0) return 'none';
      if (!deps.repairs) return held('no-repair');
      if (doubt.size > 1) return held('many');
      if (!(await deps.repairs.canaryOpens())) return held('canary');
      if (doubt.size !== 1) return held('many'); // another path found one while the canary was read
      const [row] = doubt;
      try {
        const log = await deps.repairs.resetsAt(row);
        // A backward clock: a future-dated reset would count for as long as the jump. Pulled to now it still counts, and frees after a real day.
        if (log.some((t) => t > now)) await deps.repairs.rebaseResets(row, now);
        const recent = log.map((t) => Math.min(t, now)).filter((t) => now - t < DAY_MS);
        if (recent.length >= RESETS_PER_DAY) return held('cap');
        await deps.repairs.noteReset(row, now); // counted before the reset: a crash between the two over-counts, never under
      } catch {
        return held('unreadable-log');
      }
      const r = await deps.repairs.resetRow(row);
      if (r !== 'reset' && r !== 'absent') return held('raced');
      if (floorDoubt.has(row)) {
        // The row went first, so the reset below is told; a floor that still can't be opened is put in doubt again at the next take.
        await deps.repairs.resetEraFloor?.(peerOfRow(row)).catch(() => undefined);
        floorDoubt.delete(row);
      }
      // The report to the features is owed in the fresh row, written here: a stop before the listeners ran loses nothing.
      try {
        const fresh = freshState();
        resetMark = nextResetMark();
        fresh.resetOwed = resetMark;
        await save(row, fresh);
      } catch {
        // not stored: the report below is still made once, best effort
      }
      doubt.delete(row);
      resetPeer = peerOfRow(row);
      resetRowId = row;
      return 'reset';
    }));
    guardChain = run.catch(() => undefined);
    const result = await run;
    if (resetPeer !== null && resetRowId !== null) await reportReset(resetRowId, resetPeer, resetMark);
    if (heldWhy !== null && !guardHeld) {
      guardHeld = true;
      await heldNotice(heldWhy);
    } else if (result !== 'held') guardHeld = false; // the episode ended: nothing in doubt, or a reset
    return result;
  }

  /** One pass of a single-path call: an unreadable row is decided on, and after a reset the call runs once more on the fresh row. */
  async function pass<T>(now: number, body: () => Promise<T>): Promise<T> {
    try {
      return await body();
    } catch (e) {
      if (!(e instanceof CarrierRowUnreadableError) || (await decide(now)) !== 'reset') throw e;
      return body();
    }
  }

  /** A key that can seal nothing more (its count is unreadable or at its limit): only a new pass exchange repairs the pair. */
  async function strand(r: { peer: string; passId: string }) {
    if ((await deps.store.getRelink(r.peer)) !== null) return;
    await deps.store.setRelink(r.peer, r.passId);
    after.push(() => notify(relinkHandlers, r.peer));
  }

  /** One carrier row: a contact under one pair key, and what that set may do. */
  type Row = { peer: string; id: string; key: Uint8Array; passId: string; role: 'current' | 'waiting' | 'leaving' };

  /**
   * The rows this phone can use for a contact: the current key first (if any), then every other set, newest first.
   * More sets of one state than a contact may hold throws: the provider is wrong, and no set is silently left out.
   */
  async function keyRows(peer: string): Promise<Row[]> {
    const ks = await deps.keys(peer);
    if (!ks) return [];
    for (const state of ['waiting', 'leaving'] as const) {
      if (ks.others.filter((o) => o.state === state).length > CARRIER_SETS_PER_STATE) throw new Error('more key sets than a contact may hold');
    }
    const rows: Row[] = [];
    if (ks.current) rows.push({ peer, id: carrierRowId(peer, pairKeyId(ks.current.key)), key: ks.current.key, passId: ks.current.passId, role: 'current' });
    for (const o of ks.others) {
      const id = carrierRowId(peer, pairKeyId(o.key));
      if (!rows.some((r) => r.id === id)) rows.push({ peer, id, key: o.key, passId: o.passId, role: o.state });
    }
    return rows;
  }

  async function heldRows(peer: string): Promise<Row[]> {
    known.add(peer);
    return keyRows(peer);
  }

  /** The exported read-only form: the same rows heldRows names, without touching the set of contacts the carrier visits. */
  async function heldRowIdsOf(peer: string): Promise<string[]> {
    return (await keyRows(peer)).map((r) => r.id);
  }

  /** Only the current set ever sends updates. */
  async function currentRow(peer: string): Promise<Row> {
    const r = (await heldRows(peer)).find((x) => x.role === 'current');
    if (!r) throw new Error(NO_PAIR_KEY);
    return r;
  }

  /**
   * The first cell that authenticates under a set and is not refused is reported once (see KEY SETS): a hello counts. It ends no relink flag:
   * a relay can hold a hello back and hand it over late, so only a take on the current set ends one (relinkEndOwed).
   */
  async function noteProved(r: Row, st: PeerState) {
    if (st.proved) return;
    st.proved = true;
    await save(r.id, st);
    if (deps.onSetProved) after.push(() => deps.onSetProved!(r.peer, r.passId));
  }

  const load = async (r: Row) => (await getRow(r.id)) ?? freshState();
  /** Every row write: the row and its due time together (the store writes both in one step when it keeps an index). */
  const save = (id: string, st: PeerState, role?: Row['role']) => deps.store.putRow(id, st, dueOf(st, role));
  /** Many row writes as one grouped step when the store can (a batch to every contact writes each index shard once, not once per row). */
  async function saveMany(rows: Map<string, PeerState>, oneStep = false): Promise<void> {
    if (rows.size === 0) return;
    if (!deps.store.putRows) {
      for (const [id, st] of rows) await save(id, st);
      return;
    }
    await deps.store.putRows([...rows].map(([row, state]) => ({ row, state, dueAt: dueOf(state) })), oneStep);
  }
  const peerRows = async (peer: string) =>
    deps.store.rowsOf ? deps.store.rowsOf(peer) : (await deps.store.rows()).filter((id) => peerOfRow(id) === peer);

  /** Where a row's order starts: above every other row this contact has, so (era, seq) never goes back when a new key set takes over. */
  /**
   * A read or raise of the contact's era floor. One that fails is never taken as 0 (the order would go back): the take waits, this row is
   * put in doubt for the one guard, and only this contact waits. The guard's reset of the row also clears a floor that can't be opened,
   * and the reset is reported to the features, so the order starts over as a told forget.
   */
  async function floorOf(r: Row, op: () => Promise<number | void> | undefined, raises = false): Promise<number> {
    try {
      const v = await op();
      if (floorDoubt.delete(r.id)) doubt.delete(r.id);
      // Only the raise ends a run of failed takes: the read before it succeeds on every one of them.
      if (raises && floorFails.delete(r.id) && floorFails.size === 0) floorHeld = false;
      return typeof v === 'number' ? v : 0;
    } catch (e) {
      eraFloorFaultCount += 1;
      // Only a floor that is there and cannot be opened goes to the guard (whose reset costs the row). A failed read or write stops
      // this take with the row as it was; the take runs again when the contact's marker is handed over again.
      if (!(e instanceof CarrierEraFloorUnreadableError)) {
        // Never only a counter: a take that keeps failing is told once, through the same notice as a guard that cannot act.
        const n = (floorFails.get(r.id) ?? 0) + 1;
        floorFails.set(r.id, n);
        if (n >= FLOOR_FAILS_BEFORE_NOTICE && !floorHeld) {
          floorHeld = true;
          after.push(() => heldNotice('floor'));
        }
        throw e;
      }
      floorDoubt.add(r.id);
      doubt.add(r.id);
      throw new CarrierRowUnreadableError(r.id);
    }
  }

  async function baseEra(r: Row): Promise<number> {
    let era = 0;
    for (const id of await peerRows(r.peer)) {
      if (id === r.id) continue;
      try {
        era = Math.max(era, ((await deps.store.getRow(id))?.era ?? 0) + 1);
      } catch (e) {
        if (!(e instanceof CarrierRowUnreadableError)) throw e; // a sibling that can't be read gives no order; its own reads decide what happens to it
      }
    }
    return era;
  }

  /** A cell with a seq is a tracked update or marker; one without is an ack (never tracked). */
  /** An ack cell carries the ackAnswer it was sealed with, so an ack owed again (its upload failed) is sealed with it again. */
  type Cell = {
    row: string; peer: string; sealed: Uint8Array; seq?: string; ack?: true; answer?: string;
    rank?: number;
    /** Only when this upload is the entry's first leaving: what the row stored with it. Kept in memory: after a stop nobody can say that it never left. */
    first?: { stamp: number; inner: string };
  };

  /**
   * The slot for an update or an ack this phone seals. On the current key set the hook fills it; a hook that throws or returns the
   * wrong length is counted and the carrier's filler goes out in its place, so no hook can stop a cell. Any other key set: the filler.
   */
  async function slotOf(kind: SlotContext['kind'], r: Row, g: number, answers: Uint8Array | null): Promise<Uint8Array> {
    if (deps.slotFor && r.role === 'current') {
      if (slotTripped) {
        slotFaultCount += 1;
        return fillerSlot();
      }
      try {
        const s = await bounded(deps.slotFor({ kind, peer: r.peer, keyId: keyIdOfRow(r.id), keySet: r.role, g, answers }));
        if (s instanceof Uint8Array && s.length === SLOT_BYTES) return s;
        if (s === TIMED_OUT) slotTripped = true;
        slotFaultCount += 1;
      } catch {
        slotFaultCount += 1;
      }
    }
    return fillerSlot();
  }

  /**
   * What a used update or an accepted ack hands up, in this order: its break counter, then its slot. True when both hooks FINISHED
   * (neither threw, neither passed the bound). For a used update the caller stops the hand-over on false and the update stays in its
   * row (`stopAtFirst`: the slot hook is not asked after the counter hook failed). For an ack there is no row entry to stay in: best effort.
   */
  async function handUp(ctx: SlotContext, slot: Uint8Array, stopAtFirst = false): Promise<boolean> {
    let finished = true;
    if (deps.onPeerG) {
      try {
        if ((await bounded(deps.onPeerG(ctx.peer, ctx.g))) === TIMED_OUT) finished = false;
      } catch {
        finished = false; // the counter hook did not finish
      }
    }
    if (deps.onSlot && (finished || !stopAtFirst)) {
      try {
        if ((await bounded(deps.onSlot(ctx, slot))) === TIMED_OUT) finished = false;
      } catch {
        finished = false; // the slot hook did not finish
      }
    }
    return finished;
  }

  const SIZES = Object.keys(CLASS_BODY_SIZE) as SizeClass[];
  /** The framed body that may stand in for this update, or null: it must go as it is. Anything unreadable is null. */
  function standIn(inner: ReturnType<typeof decodeInner>): Uint8Array | null {
    if (!inner || inner.cut || !deps.replaceable) return null;
    try {
      const body = unframeBody(inner.body);
      const filler = body && deps.replaceable(inner.feature, body);
      const size = SIZES.find((k) => CLASS_BODY_SIZE[k] === inner.body.length);
      return filler instanceof Uint8Array && size ? frameBody(filler, size) : null;
    } catch {
      return null;
    }
  }

  type Waiting = { e: OutEntry; seq: bigint; clear(): void };
  /** What waits in this row, never left and may be replaced, by number; `clear` puts the stand-in into its place. */
  function waitingOf(st: PeerState, feature?: string): Waiting[] {
    const found: Waiting[] = [];
    for (const e of st.out) {
      if (e.marker || !e.waited || e.mailboxAck || e.ref !== undefined) continue;
      const inner = decodeInner(hexToBytes(e.inner));
      const body = standIn(inner);
      if (!inner || !body || (feature !== undefined && inner.feature !== feature)) continue;
      found.push({ e, seq: BigInt(e.seq), clear: () => { e.inner = bytesToHex(encodeInner({ ...inner, body })); } });
    }
    return found.sort((a, b) => (a.seq < b.seq ? -1 : 1));
  }

  /**
   * The highest number from which on a new set may NOT go into waiting places: an update of this tag with that number has left, or may have
   * (it is no longer in the row). The contact would use it after the new set, and the old state would win.
   */
  function lastLeft(st: PeerState, feature: string): bigint {
    const by = new Map(st.out.map((e) => [e.seq, e]));
    let n = BigInt(st.nextSeq) - ONE;
    for (; n >= ONE; n--) {
      const e = by.get(n.toString());
      if (!e || (!e.waited && (decodeInner(hexToBytes(e.inner))?.feature ?? feature) === feature)) break;
    }
    return n;
  }

  /** Makes room for a contact's new set of `count` updates: the LAST usable waiting places are for the set, every other waiting one becomes a stand-in. */
  function makeRoom(st: PeerState, feature: string, count: number) {
    const waiting = waitingOf(st, feature);
    const left = lastLeft(st, feature);
    const places = waiting.filter((w) => w.seq > left).slice(-count);
    for (const w of waiting) if (!places.includes(w)) w.clear();
    return { places: places.map((w) => w.e), like: waiting[waiting.length - 1]?.e, breakKind: waiting.some((w) => w.e.breakKind) };
  }

  /**
   * The time stored with a seal: up to a second before `now` and never a whole millisecond, which every other writer of it writes. So an
   * upload's answer can tell whether the entry was sealed again meanwhile, by this tab or another.
   */
  const sealStamp = (now: number) => now - ((crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000) * 2 + 1) / 2048;

  /** Seals one update for an upload. `fresh`: recorded by this very call, so it leaves for the first time too. */
  async function sealEntry(r: Row, st: PeerState, e: OutEntry, now: number, fresh = false): Promise<Cell> {
    const first = fresh || e.waited === true;
    if (e.waited) await stampAnew(r, e);
    const sealed = await sealUpdate(r, st, hexToBytes(e.inner));
    e.lastDepositAt = sealStamp(now);
    const inner = decodeInner(hexToBytes(e.inner));
    const rank = inner?.cut ? 0 : standIn(inner) ? 2 : 1;
    return { row: r.id, peer: r.peer, sealed, seq: e.seq, rank, ...(first ? { first: { stamp: e.lastDepositAt, inner: e.inner } } : {}) };
  }

  /** Stamps an update that has not left under this row's key yet: its break counter is read and its slot asked for now. */
  async function stampAnew(r: Row, e: OutEntry): Promise<void> {
    const inner = decodeInner(hexToBytes(e.inner));
    if (inner) {
      const g = await deps.gOf(r.peer);
      e.inner = bytesToHex(encodeInner({ ...inner, g, slot: await slotOf('update', r, g, null) }));
    }
    delete e.waited;
  }

  /**
   * Moves the updates still waiting for a phone ack under the contact's other rows into the current row's state `st`. Nothing is
   * stored here: the caller writes `st` and the returned rows in ONE step, so a stop never leaves a pending update (a Block) in
   * neither queue. A moved update is renumbered and marked as not having left yet: it is stamped anew (break counter, slot) when it
   * first leaves under this row's key. An update whose tag ends with its key set (diesWithSet) is dropped, not moved. Null when no
   * other row held anything.
   */
  async function moveOuts(r: Row, st: PeerState, now: number): Promise<{ emptied: Map<string, PeerState>; moved: OutEntry[] } | null> {
    const emptied = new Map<string, PeerState>();
    const moved: OutEntry[] = [];
    let idsMoved = false;
    for (const id of await peerRows(r.peer)) {
      if (id === r.id) continue;
      const old = await getRow(id);
      if (!old || old.ended) continue;
      // The ids of batches recorded there come along (also when their updates were acked long ago), so the same batch called again
      // after the pair linked anew, or after that row is gone, records nothing.
      if (old.batches?.some((b) => !st.batches?.includes(b))) {
        st.batches = [...new Set([...old.batches, ...(st.batches ?? [])])].slice(-MAX_BATCHES_PER_ROW);
        idsMoved = true;
      }
      if (!old.out.some((e) => !e.marker)) continue;
      for (const e of old.out) {
        if (e.marker) continue;
        const inner = decodeInner(hexToBytes(e.inner));
        if (!inner || deps.diesWithSet?.includes(inner.feature)) continue;
        const n = BigInt(st.nextSeq);
        const entry: OutEntry = { ...e, seq: n.toString(), inner: bytesToHex(encodeInner({ ...inner, seq: n })), mailboxAck: false, lastDepositAt: now, waited: true };
        delete entry.holdUntil;
        delete entry.dueNow;
        delete entry.refusals;
        st.out.push(entry);
        moved.push(entry);
        st.nextSeq = (n + ONE).toString();
      }
      old.out = []; // only the current set sends: its own marker, if one was waiting, has no use left
      emptied.set(id, old);
    }
    return emptied.size === 0 && !idsMoved ? null : { emptied, moved };
  }

  /**
   * The current row takes over what the contact's other rows still hold unacked (see moveOuts), so a pending break survives a new
   * pass exchange on either side. Runs whenever the current row is about to send (send and tick); idempotent, since the other row's
   * queue is emptied. What moved goes in this upload, or waits in this row like any other update until it may send.
   */
  async function adoptPending(r: Row, st: PeerState, cells: Cell[], now: number) {
    const got = await moveOuts(r, st, now);
    if (!got) return;
    await helloIfSilent(r, st, cells, now);
    if (!holdsBack(st)) {
      for (const e of got.moved) cells.push(await sealEntry(r, st, e, now));
    }
    await saveMany(new Map([[r.id, st], ...got.emptied]), true);
  }

  /**
   * Before a row is deleted: what it still holds unacked moves to the contact's current row in one step, so a pending update outlives
   * its key set whichever comes first, the set's end or the current row's next send. True when the row may go. False when its updates
   * must wait: the contact's new set is still waiting (it takes them over once it is current). With no other set at all nothing can
   * carry them, and the row goes. Runs inside the write chain.
   */
  async function rescueOuts(id: string, peer: string, now: number): Promise<boolean> {
    let old: PeerState | undefined;
    try {
      old = await deps.store.getRow(id);
    } catch (e) {
      if (e instanceof CarrierRowUnreadableError) return true; // a row that cannot be opened holds nothing that can be moved
      throw e; // any other failed read may hide a pending update: the row stays
    }
    const unacked = old !== undefined && !old.ended && old.out.some((e) => !e.marker);
    if (!old || old.ended || (!unacked && !old.batches)) return true;
    const others = (await heldRows(peer)).filter((x) => x.id !== id);
    const cur = others.find((x) => x.role === 'current');
    if (!cur) return !unacked || !others.some((x) => x.role === 'waiting');
    const st = await load(cur);
    if (st.ended) return true;
    const got = await moveOuts(cur, st, now);
    if (got) {
      await saveMany(new Map([[cur.id, st], ...got.emptied]), true);
      if (got.moved.length > 0) kick.add(cur.id); // the current row sends what it took over
    }
    return true;
  }

  /** My one marker's entry in the row's queue (made if absent), tracked like a break-kind update: it goes again until a phone ack arrives. */
  function markerEntry(st: PeerState, now: number): OutEntry {
    let e = st.out.find((x) => x.marker);
    if (!e) {
      e = { seq: MARKER_SEQ, marker: true, inner: '', breakKind: true, sentAt: now, lastDepositAt: now, mailboxAck: false };
      st.out.unshift(e);
    }
    return e;
  }

  /** A row that has addressed no marker to a contact epoch says hello before it records an update: its epoch is drawn and its marker goes in this upload, once. */
  async function helloIfSilent(r: Row, st: PeerState, cells: Cell[], now: number) {
    drawEpoch(st);
    if (st.opened || st.out.some((e) => e.marker)) return;
    const e = markerEntry(st, now);
    cells.push({ row: r.id, peer: r.peer, sealed: await sealMarker(r, st), seq: e.seq });
  }

  /**
   * Builds a marker from the row and seals it under the restore key. Without `to` it is MY marker: addressed to the epoch I took (a
   * hello when I hold none), carrying the proof I owe. With `to` it is an answer to that candidate epoch, carrying my challenge for it
   * and `proof` (its own challenge back, when it put one to my epoch). Everything is read from the row at every seal. Marks the row
   * as opened only when the marker is addressed to the epoch this row TOOK: an answer to a candidate opens nothing, because the
   * candidate may be a dead epoch replayed by the relay, and a row marked opened by it would never say its own hello. The caller
   * stores the row.
   */
  async function sealMarker(r: Row, st: PeerState, to?: string, proof?: string): Promise<Uint8Array> {
    if (st.myEpoch === undefined || st.rowSecret === undefined) throw new Error('marker without an epoch');
    const addressed = to ?? st.recvEpoch ?? ZERO_EPOCH;
    const returned = to === undefined ? st.proofOwed ?? ZERO_EPOCH : proof ?? ZERO_EPOCH;
    const challenge = addressed === ZERO_EPOCH || addressed === st.recvEpoch ? ZERO_EPOCH : challengeFor(st, addressed, r.role);
    const position = st.out.filter((x) => !x.marker).reduce((m, x) => (BigInt(x.seq) < m ? BigInt(x.seq) : m), BigInt(st.nextSeq));
    const inner = encodeInner({
      type: 'restore',
      g: await deps.gOf(r.peer),
      seq: position,
      feature: CARRIER_FEATURE,
      slot: fillerSlot(),
      body: frameBody(markerPayload(st.myEpoch, addressed, returned, challenge), 'update'),
    });
    let sealed: Uint8Array;
    try {
      sealed = await sealCounted(counter, deriveRestoreKey(r.key, deps.me, r.peer), inner);
    } catch (err) {
      if (err instanceof RekeyRequiredError) await strand(r);
      throw err;
    }
    if (addressed !== ZERO_EPOCH && addressed === st.recvEpoch) st.opened = true;
    return sealed;
  }

  /** Seals under the row's sending key. At the key's seal limit nothing more is sealed under it: the pair is flagged for a new pass exchange. */
  async function sealUpdate(r: Row, st: PeerState, inner: Uint8Array): Promise<Uint8Array> {
    drawEpoch(st);
    try {
      return await sealCounted(counter, deriveUpdateKey(r.key, deps.me, r.peer, hexToBytes(st.myEpoch!)), inner);
    } catch (err) {
      if (err instanceof RekeyRequiredError) await strand(r);
      throw err;
    }
  }

  /**
   * Seals and records each update; nothing leaves until every row is stored (the caller uploads the cells after). `tolerant`: one
   * contact that cannot be sent to (no current key, an ended or unreadable row, a key at its seal limit, a body that cannot be
   * encoded) is skipped and reported, and the rest go. Otherwise the first such contact fails the whole call and nothing is recorded.
   */
  async function sendAll(outs: CarrierOutgoing[], now: number, tolerant = false, batch?: string): Promise<{ result: SendOutcome[]; cells: Cell[] }> {
    const cells: Cell[] = [];
    const result: SendOutcome[] = [];
    if (batch !== undefined) {
      if (typeof batch !== 'string' || batch.length === 0 || batch.length > MAX_REF_LEN) throw new Error('bad batch');
      if (new Set(outs.map((o) => o.peer)).size !== outs.length) throw new Error('bad batch'); // the id names (batch, contact): one item a contact
    }
    // Rows recorded in ONE grouped write before the deposit (still before anything leaves); a contact named twice reads its pending state.
    const pending = new Map<string, PeerState>();
    const rooms = new Map<string, ReturnType<typeof makeRoom>>(); // one per contact and tag: a set of several updates replaces once
    for (const o of outs) {
      if (o.ref !== undefined && (typeof o.ref !== 'string' || o.ref.length === 0 || o.ref.length > MAX_REF_LEN)) throw new Error('bad ref');
      const mark = cells.length;
      let fresh = true;
      try {
        const r = await currentRow(o.peer);
        const kept = pending.get(r.id);
        fresh = kept === undefined;
        const st = kept ?? (await load(r));
        if (st.ended) throw new Error(CONTACT_ENDED);
        if (batch !== undefined && (await batchKnown(o.peer, r.id, st, batch))) {
          result.push({ peer: o.peer, recorded: true }); // recorded by an earlier call: nothing is sealed for it again
          continue;
        }
        await adoptPending(r, st, cells, now);
        await helloIfSilent(r, st, cells, now);
        const seq = BigInt(st.nextSeq);
        const g = await deps.gOf(o.peer);
        // While the row may not send, the update is only recorded: its break counter and slot are set when it first leaves (stampAnew),
        // so the slot here is a placeholder that never leaves the phone and slotFor is asked once, then.
        const mine = (x: CarrierOutgoing) => x.peer === o.peer && x.feature === o.feature && x.replaces === true && !x.cut;
        const key = JSON.stringify([r.id, o.feature]);
        if (mine(o) && !rooms.has(key)) {
          const set = outs.filter(mine);
          for (const x of set) frameBody(x.body, x.kind); // a body that doesn't fit fails here, before a waiting one is touched
          rooms.set(key, makeRoom(st, o.feature, set.length));
        }
        const room = mine(o) ? rooms.get(key) : undefined;
        const place = room?.places.shift();
        const waits = holdsBack(st) || room?.like !== undefined; // a set that replaced something waits as that did, all of it: in part it would be out of order
        const slot = waits ? new Uint8Array(SLOT_BYTES) : await slotOf('update', r, g, null);
        const at = place ? BigInt(place.seq) : seq;
        const inner = encodeInner({ type: 'update', g, seq: at, feature: o.feature, cut: !!o.cut, slot, body: frameBody(o.body, o.kind) });
        const entry: OutEntry = place ?? { seq: seq.toString(), inner: '', breakKind: false, sentAt: now, lastDepositAt: now, mailboxAck: false };
        if (!place && room?.like) {
          entry.lastDepositAt = room.like.lastDepositAt;
          if (room.like.holdUntil !== undefined) entry.holdUntil = room.like.holdUntil;
          if (room.like.refusals !== undefined) entry.refusals = room.like.refusals;
          if (room.like.dueNow) entry.dueNow = true;
        }
        const old = o.cut || (!o.replaces && standIn(decodeInner(inner))) ? waitingOf(st, o.cut ? undefined : o.feature) : [];
        entry.inner = bytesToHex(inner);
        entry.breakKind = !!o.breakKind || room?.breakKind === true;
        entry.sentAt = now;
        if (waits) entry.waited = true;
        if (o.ref !== undefined) entry.ref = o.ref;
        const cell = waits ? null : await sealEntry(r, st, entry, now, true);
        if (o.cut) for (const w of old) w.clear(); // the contact uses a cut past every gap; what waits before it says nothing any more
        if (!place) {
          st.nextSeq = (seq + ONE).toString();
          st.out.push(entry);
        }
        if (batch !== undefined) st.batches = [...(st.batches ?? []), batch].slice(-MAX_BATCHES_PER_ROW);
        pending.set(r.id, st);
        if (cell) cells.push(cell);
        result.push({ peer: o.peer, seq: at, ...(!o.cut && old.length > 0 ? { behind: true as const } : {}), ...(waits ? { waits: true as const } : {}) });
      } catch (e) {
        if (!tolerant) throw e;
        // Nothing of a row this call does not record may leave (a row already recorded for an earlier item keeps its cells).
        if (fresh) cells.length = mark;
        result.push({ peer: o.peer, skipped: skipOf(e) });
      }
    }
    await saveMany(pending, !tolerant); // all or nothing unless tolerant: a write that fails half way records no contact
    return { result, cells };
  }

  /** Whether one of the contact's rows remembers the batch id: `st` is the state of row `id` as this call holds it; its other rows are read. */
  async function batchKnown(peer: string, id: string | null, st: PeerState | null, batch: string): Promise<boolean> {
    if (st?.batches?.includes(batch)) return true;
    for (const other of await peerRows(peer)) {
      if (other === id) continue;
      if ((await getRow(other))?.batches?.includes(batch)) return true;
    }
    return false;
  }

  // The relay's own word on this owner's remaining budget (from the last ack that carried one): it wins over the local count, which
  // only sees this device. Bound: a relay that reports 0 remaining holds back bulk cells, never update-class ones, which is no more
  // than it could do by refusing.
  let relayRemaining: { at: number; bytes: number } | null = null;
  const budget = deps.hourlyBudgetBytes ?? HOURLY_BUDGET_BYTES;
  // The send record could not be written last time: until a write lands, this hour counts as FULL for bulk (fail closed).
  let sentWriteFailed = false;
  // Update-class bytes sent while the record was in doubt (never written then): added to the record when it heals, so it is not left low.
  let unrecorded: SentEntry[] = [];

  /**
   * One upload. Update-class cells (acks, markers, a Block) always go; a bulk cell waits once it would pass (1 - HEADROOM_FRACTION)
   * of the hour's budget, so a person mid-sync can still Block someone at once. A bulk cell that waits is due again when the local
   * hour frees (never past BUDGET_WINDOW_MS). The send record is written BEFORE the upload: a failed upload over-counts, which only
   * makes bulk wait longer. Called outside the write chain: the record and the rows are written inside it, the upload runs between.
   */
  async function deposit(all: Cell[], now: number, onStayed?: (peer: string, seq: string) => void): Promise<{ peer: string; mailboxAck: boolean }[]> {
    if (all.length === 0) return [];
    // Markers and acks first (what follows is opened with them), then the cuts, then the rest as it came. A cut keeps its own last number.
    const turn = (c: Cell) => (c.seq === undefined || c.seq === MARKER_SEQ ? 0 : c.rank === 0 ? 1 : 2);
    const cells = [...all].sort((a, b) => turn(a) - turn(b));
    const go: Cell[] = [];
    const wait: Cell[] = [];
    /** Cells whose size the transport could not give: held a minute, not a refusal; an ack among them is owed again. */
    const sizeless: Cell[] = [];
    /** One size per cell per look, asked once (the transport is told only the length). */
    const sizes = new Map<Cell, number>();
    const sizeOf = (c: Cell) => sizes.get(c)!;
    for (const c of cells) {
      let n: number;
      try {
        n = deps.transport.storedSize(c.sealed.length);
      } catch {
        n = NaN;
      }
      if (Number.isInteger(n) && n >= c.sealed.length) sizes.set(c, n);
      else {
        sizeFaultCount += 1;
        sizeless.push(c);
      }
    }
    let sent: SentEntry[] = [];
    let full = false;
    // This upload's entry: corrected by its id after the replies (deferred cells were charged but never stored by the relay).
    let mine = null as SentEntry | null; // set inside locked(): `as` keeps TypeScript from narrowing it to null
    await locked(async () => {
      // An unreadable send record, or one we failed to write, never reads as "nothing sent": bulk waits (the safe direction), updates go.
      if (deps.store.getSent) {
        try {
          sent = (await deps.store.getSent()).filter((e) => now - e.at < BUDGET_WINDOW_MS);
        } catch {
          full = true;
        }
      }
      if ((sentWriteFailed || unrecorded.length > 0) && !full && deps.store.putSent) {
        // heal the record first, whatever is waiting (a held bulk cell must not keep it from healing), with what went while it was in doubt
        const healed = [...sent, ...unrecorded.filter((e) => now - e.at < BUDGET_WINDOW_MS)];
        try {
          await deps.store.putSent(healed);
          sent = healed;
          sentWriteFailed = false;
          unrecorded = [];
        } catch {
          sentWriteFailed = true;
          full = true;
        }
      } else if (sentWriteFailed) full = true;
      const fresh = relayRemaining !== null && now - relayRemaining.at < BUDGET_WINDOW_MS ? relayRemaining : null;
      let left = full
        ? -Infinity
        : fresh
          ? fresh.bytes - sent.filter((e) => e.at > fresh.at).reduce((n, e) => n + e.bytes, 0) // the relay's figure already counts the batch it answered
          : budget - sent.reduce((n, e) => n + e.bytes, 0);
      const floor = budget * HEADROOM_FRACTION;
      for (const c of cells) {
        if (!sizes.has(c)) continue;
        const b = sizeOf(c);
        if (c.sealed.length <= UPDATE_SEALED_MAX || left - b >= floor) {
          go.push(c);
          left -= b;
        } else wait.push(c);
      }
      if (go.length > 0) mine = { at: now, bytes: go.reduce((n, c) => n + sizeOf(c), 0), id: bytesToHex(crypto.getRandomValues(new Uint8Array(8))) };
      if (mine && deps.store.putSent && !full) {
        try {
          await deps.store.putSent([...sent, mine]);
          sentWriteFailed = false;
        } catch {
          // not counted: no bulk leaves on an uncounted upload, and the next batches wait until a write lands
          sentWriteFailed = true;
          full = true;
          for (let i = go.length - 1; i >= 0; i--) if (go[i].sealed.length > UPDATE_SEALED_MAX) wait.unshift(...go.splice(i, 1));
          mine = go.length > 0 ? { ...mine, bytes: go.reduce((n, c) => n + sizeOf(c), 0) } : null;
        }
      }
      if (mine && full && deps.store.putSent) {
        unrecorded = unrecorded.filter((e) => now - e.at < BUDGET_WINDOW_MS); // bounded by the hour while the record stays broken
        unrecorded.push(mine); // the same object: a correction finds it here until the record heals
      }
    });
    let replies: Awaited<ReturnType<CarrierTransport['depositBatch']>> = [];
    /** An ack that did not reach the mailbox is owed again (its row cleared the mark when it was sealed), a minute on or at the relay's hold time. */
    const oweAcksAgain = async (lost: { c: Cell; hold?: unknown }[]) => {
      if (lost.length === 0) return;
      await locked(async () => {
        const touched = new Map<string, PeerState>();
        for (const { c, hold } of lost) {
          const st = touched.get(c.row) ?? (await getRow(c.row));
          if (!st || st.ended) continue;
          const at = typeof hold === 'number' && Number.isFinite(hold) && hold > now ? hold : now + RETRY_MS;
          st.ackOwedAt = st.ackOwedAt === null ? at : Math.min(st.ackOwedAt, at);
          if (c.answer !== undefined && st.ackAnswer === undefined) st.ackAnswer = c.answer; // a newer update's answer, if one was used since, stays
          touched.set(c.row, st);
        }
        await saveMany(touched);
      });
    };
    if (go.length > 0) {
      try {
        replies = await deps.transport.depositBatch(go.map(({ peer, sealed, rank }) => ({ peer, sealed, ...(rank === undefined ? {} : { rank }) })));
      } catch (e) {
        await oweAcksAgain(go.filter((c) => c.ack).map((c) => ({ c })));
        throw e;
      }
      const rem = replies.map((r) => r?.remaining).filter((x): x is number => typeof x === 'number' && Number.isFinite(x) && x >= 0);
      if (rem.length > 0) relayRemaining = { at: now, bytes: Math.min(...rem) };
    }
    /** Reply i answers cell i: it accepts that cell only when it names that cell's recipient and says the mailbox acked it. */
    const accepted = (i: number) => replies[i]?.peer === go[i].peer && !!replies[i]?.mailboxAck && replies[i]?.deferred !== true;
    /** The transport kept cell i back for its own window: not a refusal (a reply naming another recipient still is one). */
    const deferred = (i: number) => replies[i]?.peer === go[i].peer && replies[i]?.deferred === true;
    // Deferred cells were charged before the upload but never stored by the relay (not posted, or answered "too many requests", which the relay does not charge): take their bytes back off THIS upload's entry (by id, never by time).
    // Refused and accepted cells stay charged. A failed correction leaves the charge (too much counted is the safe side).
    const unsent = go.reduce((n, c, i) => (deferred(i) ? n + sizeOf(c) : n), 0);
    if (mine && unsent > 0) {
      const id = mine.id;
      await locked(async () => {
        const held = unrecorded.find((e) => e.id === id);
        if (held) {
          held.bytes = Math.max(0, held.bytes - unsent);
          unrecorded = unrecorded.filter((e) => e.bytes > 0);
          return;
        }
        if (!deps.store.getSent || !deps.store.putSent) return; // recorded now, or healed in by a later upload: the id finds it either way
        try {
          const all = await deps.store.getSent();
          const at = all.findIndex((e) => e.id === id);
          if (at < 0) return; // aged out or healed away: nothing to correct
          const left = all[at].bytes - unsent;
          await deps.store.putSent(left > 0 ? all.map((e, k) => (k === at ? { ...e, bytes: left } : e)) : all.filter((_, k) => k !== at));
        } catch {
          // leave the charge
        }
      });
    }
    await locked(async () => {
      const oldest = sent.length > 0 ? Math.min(...sent.map((e) => e.at)) : now;
      const freesAt = full ? now + RETRY_MS : Math.max(oldest + BUDGET_WINDOW_MS, now + RETRY_MS); // a record in doubt is retried soon
      const touched = new Map<string, PeerState>();
      const acked = new Set<string>();
      /** `stayed`: no request went out for the cell. If that was its first leaving and nothing sealed it since, nobody can have it. */
      const track = async (c: Cell, stayed: boolean, apply: (e: OutEntry) => void) => {
        if (c.seq === undefined) return;
        const st = touched.get(c.row) ?? (await getRow(c.row));
        const e = st?.out.find((x) => x.seq === c.seq);
        if (!st || !e) return;
        if (stayed && c.first && e.lastDepositAt === c.first.stamp && e.inner === c.first.inner) {
          e.waited = true;
          onStayed?.(c.peer, c.seq);
        }
        // Also set for a deferred cell that never left: it is only the base of the next try (resendDueOf).
        e.lastDepositAt = now;
        delete e.dueNow;
        apply(e);
        touched.set(c.row, st);
      };
      for (let i = 0; i < go.length; i++) {
        await track(go[i], replies[i]?.peer === go[i].peer && replies[i]?.neverLeft === true && !accepted(i), (e) => {
          e.mailboxAck = accepted(i);
          // The relay's hold time is a hint from outside: only a finite time is kept (anything else would make the row unwritable).
          const hold = replies[i]?.holdUntil;
          if (typeof hold === 'number' && Number.isFinite(hold) && hold > now) e.holdUntil = hold; // a time already past holds nothing
          else delete e.holdUntil;
          if (e.mailboxAck) {
            acked.add(go[i].row);
            delete e.refusals;
          } else if (!deferred(i)) e.refusals = (e.refusals ?? 0) + 1;
        });
      }
      for (const c of wait) {
        await track(c, true, (e) => {
          e.mailboxAck = false;
          e.holdUntil = freesAt; // waited for our own headroom: not a refusal, so the backoff doesn't grow
        });
      }
      for (const c of sizeless) {
        await track(c, true, (e) => {
          e.mailboxAck = false;
          e.holdUntil = now + RETRY_MS; // no size to count it at: tried again in a minute, not a refusal
        });
      }
      // The mailbox answered for these rows: every entry's backoff starts over.
      for (const row of acked) for (const e of touched.get(row)?.out ?? []) delete e.refusals;
      await saveMany(touched);
    });
    await oweAcksAgain([
      ...go.flatMap((c, i) => (c.ack && !accepted(i) ? [{ c, hold: replies[i]?.holdUntil }] : [])),
      ...sizeless.filter((c) => c.ack).map((c) => ({ c })),
    ]);
    // Per contact: true only when the mailbox acked every cell of this upload for it (a cell held back for headroom counts as not).
    const said = new Map<string, boolean>();
    go.forEach((c, i) => said.set(c.peer, (said.get(c.peer) ?? true) && accepted(i)));
    for (const c of [...wait, ...sizeless]) said.set(c.peer, false);
    return [...said].map(([peer, mailboxAck]) => ({ peer, mailboxAck }));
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

  /**
   * One update's number is used. Its slot's start is kept for my next ack, and the update is kept in the row (stored by the caller in
   * the write that uses the number) until it has been handed over: see handOverInbox.
   */
  async function consume(r: { id: string; peer: string }, st: PeerState, u: { seq: bigint; g: number; feature: string; body: Uint8Array; slot: Uint8Array; cut: boolean }) {
    st.ackAnswer = bytesToHex(u.slot.subarray(0, 32));
    const entry: InboxEntry = { seq: u.seq.toString(), g: u.g, feature: u.feature, body: bytesToHex(u.body), slot: bytesToHex(u.slot), era: st.era ?? 0 };
    if (u.cut) entry.cut = true;
    st.inbox = [...(st.inbox ?? []), entry]; // stored by the caller in the same write that uses the number
    queueInbox(r);
  }

  /** Rows whose phone-ack reports are being given, and rows whose listener threw (not tried again before this time). */
  const ackReporting = new Set<string>();
  const ackedRetryAt = new Map<string, number>();

  /**
   * Reports a row's phone-acked refs to the listeners, oldest first. A ref leaves the row only after EVERY listener returned for it: a
   * listener that throws, or a stop before it ran, means the listeners are called again at a later visit (so a listener must be safe
   * to run twice). With no listener registered the refs wait.
   */
  async function reportAcked(id: string, peer: string): Promise<void> {
    if (ackReporting.has(id) || phoneAckHandlers.length === 0) return;
    if ((ackedRetryAt.get(id) ?? -Infinity) > deps.now()) return;
    ackReporting.add(id);
    try {
      for (;;) {
        const st = await locked(() => getRow(id)).catch(() => undefined);
        const ref = st?.ackedOwed?.[0];
        if (!st) return;
        if (ref === undefined) return dropIfSpent(id, peer);
        try {
          for (const h of phoneAckHandlers) if ((await bounded(h(peer, ref))) === TIMED_OUT) throw new Error('a listener passed its bound');
        } catch {
          ackedRetryAt.set(id, deps.now() + RETRY_MS);
          return;
        }
        await locked(async () => {
          const cur = await getRow(id);
          if (!cur?.ackedOwed || cur.ackedOwed[0] !== ref) return;
          cur.ackedOwed = cur.ackedOwed.slice(1);
          if (cur.ackedOwed.length === 0) delete cur.ackedOwed;
          await save(id, cur);
        });
      }
    } finally {
      ackReporting.delete(id);
    }
  }

  /** Queues a row's inbox for handing over, once. */
  function queueInbox(r: { id: string; peer: string }) {
    if (inboxQueued.has(r.id)) return;
    inboxQueued.add(r.id);
    after.push(() => handOverInbox(r.id, r.peer));
  }

  /** The role a row's key set has NOW; null when this phone no longer holds its key. Read at every hand-up, never kept from when the row was queued. */
  async function roleNow(id: string, peer: string): Promise<Row['role'] | null> {
    return (await heldRows(peer)).find((x) => x.id === id)?.role ?? null;
  }

  const owesFeatures = (st: PeerState | undefined) => !!st && !st.ended && ((st.inbox?.length ?? 0) > 0 || (st.ackedOwed?.length ?? 0) > 0);

  /** A row whose key this phone no longer holds lives only for what it still owes this phone's features: with nothing left it is deleted. */
  async function dropIfSpent(id: string, peer: string): Promise<void> {
    try {
      if ((await roleNow(id, peer)) !== null) return;
    } catch {
      return; // the keys can't be read right now
    }
    await locked(async () => {
      let st: PeerState | undefined;
      try {
        st = await deps.store.getRow(id);
      } catch {
        return; // the tick's own rule decides about a row that cannot be opened
      }
      if (owesFeatures(st)) return;
      if (!(await rescueOuts(id, peer, deps.now()))) return;
      await deps.store.deleteRow(id);
      await deps.store.dueIndex?.clear(id);
    });
  }

  /** Whether another row of this contact from an earlier key set (a lower era) still holds an update of this tag for its handler. */
  async function olderRowHolds(id: string, peer: string, feature: string, era: number): Promise<boolean> {
    for (const other of await peerRows(peer)) {
      if (other === id) continue;
      let st: PeerState | undefined;
      try {
        st = await deps.store.getRow(other);
      } catch {
        continue; // a row that cannot be opened holds nothing that can be handed over
      }
      if (st && !st.ended && st.inbox?.some((x) => x.feature === feature && x.era < era)) return true;
    }
    return false;
  }

  /**
   * Whether a leaving row must use nothing more: the contact's current or waiting row has used an update, or a leaving set that
   * comes before it in the provider's list (newest first) has. The eras don't decide it: an era counts takes, not the age of a set,
   * so a set this phone never used would take last and look newest. A row that cannot be read counts as used, and so does an ended
   * row that had used one: an end that stopped halfway (one row ended, the leaving one not yet) leaves the leaving set closed.
   */
  async function newerRowUsed(id: string, peer: string): Promise<boolean> {
    const held = await heldRows(peer);
    const at = held.findIndex((r) => r.id === id);
    for (const [i, other] of held.entries()) {
      if (other.id === id) continue;
      if (other.role === 'leaving' && at >= 0 && i > at) continue; // an older leaving set never closes a newer one
      let st: PeerState | undefined;
      try {
        st = await deps.store.getRow(other.id);
      } catch {
        return true;
      }
      if (st && BigInt(st.recvHighest) > BigInt(0)) return true;
    }
    return false;
  }

  /** Before a cut is used: the contact's other rows drop every update not yet handed to its feature. A failed write throws (the cut is not used). */
  async function dropOthersBehindCut(id: string, peer: string): Promise<void> {
    for (const other of await peerRows(peer)) {
      if (other === id) continue;
      const st = await getRow(other);
      if (!st || (!st.inbox?.length && st.held.length === 0)) continue;
      st.held = [];
      delete st.inbox;
      await save(other, st);
    }
  }

  /** Marks a kept update as hooked (see handOverInbox): written only when the update stays in the row after its hooks. */
  async function markHooked(id: string, e: InboxEntry): Promise<void> {
    await locked(async () => {
      const cur = await getRow(id);
      const x = cur?.inbox?.find((i) => i.seq === e.seq && i.era === e.era);
      if (!cur || !x || x.hooked) return;
      x.hooked = true;
      await save(id, cur);
    });
  }

  /**
   * Hands a row's kept updates over, oldest first. Two orders hold (see ONE WRITER):
   *  - HOOKS, strictly in number order for every update whatever its tag, on the current key set only: its break counter, then its
   *    slot. A hook that throws or passes its bound stops the row there: no later update's hooks run before it, and it is asked again
   *    at a later visit. An update that stays in the row after its hooks is marked, so they are not asked again for it.
   *  - HANDLERS, in number order per tag, each after its own update's hooks. A handler that throws, or one not registered yet, keeps
   *    that update and holds back only later updates of the SAME tag.
   * An update leaves the row only after its handler returned. A tag this app version has declared it does not handle is dropped and
   * counted, after its hooks. Every body is delivered with its break counter; the carrier never judges by it. The key set's role is
   * read for every update at the moment it is handed over; a set that is not current gets no hook. An update waits while another row
   * of the same contact with a lower era still holds one of its tag, so a tag's order holds across a key-set change. A row whose key
   * is gone is deleted once nothing is left in it.
   */
  async function handOverInbox(id: string, peer: string): Promise<void> {
    inboxQueued.delete(id);
    const hasHooks = !!(deps.onPeerG || deps.onSlot);
    for (;;) {
      const st = await locked(() => getRow(id)).catch(() => undefined);
      if (!st || st.ended) return;
      if (!st.inbox || st.inbox.length === 0) return dropIfSpent(id, peer);
      let removed = false;
      // A tag one of whose updates stayed in this pass: every later update of it stays too, whatever changed meanwhile (a handler
      // registered between two of them must not get the second one first). Each pass starts again from the oldest entry.
      const heldTags = new Set<string>();
      for (const e of st.inbox) {
        let role: Row['role'] | null;
        try {
          role = await roleNow(id, peer);
        } catch {
          return; // the keys can't be read right now: a later visit
        }
        let justHooked = false;
        if (hasHooks && role === 'current' && !e.hooked) {
          if ((hookRetryAt.get(id) ?? -Infinity) > deps.now()) return;
          if (!(await handUp({ kind: 'update', peer, keyId: keyIdOfRow(id), keySet: role, g: e.g }, hexToBytes(e.slot), true))) {
            // A hook that threw or passed its bound: this update and everything behind it wait; the hooks are asked again at a later visit.
            hookFaultCount += 1;
            hookRetryAt.set(id, deps.now() + RETRY_MS);
            return;
          }
          justHooked = true;
        }
        // An update that stays keeps its hook mark. A later update of the same tag stays too: it meets the same missing handler, or the
        // same wait after a throw.
        const stays = async () => {
          heldTags.add(e.feature);
          if (justHooked) await markHooked(id, e);
        };
        if (heldTags.has(e.feature)) {
          await stays();
          continue;
        }
        const h = handlers.get(e.feature);
        if (!h) {
          if (!deps.features || deps.features.includes(e.feature)) {
            await stays(); // its handler is not registered yet
            continue;
          }
          unknownTagCount += 1;
        } else {
          const tagKey = `${id}\n${e.feature}`;
          if ((tagRetryAt.get(tagKey) ?? -Infinity) > deps.now()) {
            await stays();
            continue;
          }
          if (await olderRowHolds(id, peer, e.feature, e.era)) {
            await stays(); // an earlier key set's row still holds this tag: its updates are handed over first
            continue;
          }
          try {
            const payload = unframeBody(hexToBytes(e.body));
            if (payload) await h({ peer, era: e.era, seq: BigInt(e.seq), g: e.g, cut: !!e.cut, feature: e.feature, body: payload });
          } catch {
            handlerThrowCount += 1;
            tagRetryAt.set(tagKey, deps.now() + RETRY_MS);
            await stays();
            continue;
          }
        }
        // Set only when THIS removal took the update out and the row, after drain and its save, is not ended and holds nothing: then the
        // next pass would only read it to find it empty. A row gone, an update already gone (another tab) or an ended row goes round
        // the loop as before, which stops at ended and never deletes an ended row.
        let emptied = false;
        try {
          await locked(async () => {
            const cur = await getRow(id);
            const at = cur?.inbox?.findIndex((x) => x.seq === e.seq && x.era === e.era) ?? -1;
            if (!cur || at < 0) return;
            cur.inbox = cur.inbox!.filter((_, i) => i !== at);
            if (cur.inbox.length === 0) delete cur.inbox;
            // Room again: a held update the full row could not use is used now (it does not wait for its sender to send it again).
            const highest = cur.recvHighest;
            if (!(role === 'leaving' && (await newerRowUsed(id, peer)))) await drain({ id, peer }, cur);
            if (cur.recvHighest !== highest) cur.ackOwedAt = cur.ackOwedAt ?? deps.now();
            await save(id, cur, role ?? undefined);
            emptied = !cur.ended && (cur.inbox?.length ?? 0) === 0;
          });
        } catch {
          // The update was handed over but could not be taken out of the row: it is handed over again, after a wait, not in a loop.
          tagRetryAt.set(`${id}\n${e.feature}`, deps.now() + RETRY_MS);
          return;
        }
        if (emptied) return dropIfSpent(id, peer);
        removed = true;
        break; // the row changed: read it again
      }
      if (!removed) return;
    }
  }

  /** Uses up every held update that now follows the highest number in order. */
  async function drain(r: { id: string; peer: string }, st: PeerState) {
    for (;;) {
      const next = BigInt(st.recvHighest) + ONE;
      const h = st.held.find((x) => BigInt(x.seq) === next);
      if (!h || (st.inbox?.length ?? 0) >= MAX_INBOX_PER_ROW) break;
      await consume(r, st, { seq: next, g: h.g, feature: h.feature, body: hexToBytes(h.body), slot: hexToBytes(h.slot), cut: !!h.cut });
      st.held = st.held.filter((x) => x !== h);
      st.recvHighest = next.toString();
    }
  }

  /**
   * A contact's marker (see EPOCHS). Judged by its epoch, echo and proof only: never by its number, never by its break counter (a
   * phone that restored comes back with a lower one and must still be taken), and nothing of it is handed up.
   */
  async function applyMarker(r: Row, st: PeerState, m: { seq: bigint; g: number; body: Uint8Array }, now: number): Promise<ReceiveResult> {
    const p = unframeBody(m.body);
    if (!p || p.length !== MARKER_LEN) return 'refused';
    if (m.seq < ONE || m.seq >= U63) return 'refused';
    const [epoch, echo, proof, challenge] = [0, 1, 2, 3].map((i) => bytesToHex(p.subarray(i * RESTORE_EPOCH_LEN, (i + 1) * RESTORE_EPOCH_LEN)));
    if (epoch === ZERO_EPOCH) return 'refused';
    const echoesMine = st.myEpoch !== undefined && echo === st.myEpoch;
    if (echo !== ZERO_EPOCH && !echoesMine) return 'refused'; // made for an epoch that is not my current one

    if (epoch === st.recvEpoch) {
      // From the epoch I took: nothing is taken.
      if (!echoesMine) return 'duplicate';
      if (m.seq - ONE > BigInt(st.recvHighest)) {
        // Its position: the numbering moves forward, never back.
        st.recvHighest = (m.seq - ONE).toString();
        st.held = st.held.filter((h) => BigInt(h.seq) >= m.seq);
        await drain(r, st);
      }
      let again = false;
      if (challenge === ZERO_EPOCH) delete st.proofOwed; // it holds my epoch
      else {
        // It does not hold my epoch yet and asks for proof: my marker goes again with it, under the same caps as any answer.
        st.proofOwed = challenge;
        if (r.role === 'current' && spendAnswer(st, epoch, now)) {
          markerEntry(st, now).dueNow = true;
          again = true;
        }
      }
      st.ackOwedAt = st.ackOwedAt ?? now;
      await save(r.id, st, r.role);
      ackLater.add(r.id);
      if (again) kick.add(r.id);
      return 'duplicate';
    }

    const proved = st.rowSecret !== undefined && proof !== ZERO_EPOCH && ctEqual(hexToBytes(proof), hexToBytes(challengeFor(st, epoch, r.role)));
    if (!proved && !(st.recvEpoch === null && echoesMine)) {
      // A candidate: nothing is taken. One answer, if the caps allow it; a waiting set sends nothing at all.
      if (r.role !== 'waiting' && spendAnswer(st, epoch, now)) {
        drawEpoch(st);
        await save(r.id, st, r.role);
        const due = answersDue.get(r.id) ?? [];
        due.push(echoesMine && challenge !== ZERO_EPOCH ? { to: epoch, proof: challenge } : { to: epoch });
        answersDue.set(r.id, due);
        kick.add(r.id);
      }
      return 'pending';
    }

    const recent = (st.takesAt ?? []).filter((t) => now - t < DAY_MS);
    if (recent.length >= TAKES_PER_DAY) return 'pending'; // it waits: its proof stays good until something else is taken

    // The era first, before anything of the row changes: a floor that can't be read or raised stops the take here, with the row as it was.
    const era = (st.era ?? Math.max(await baseEra(r), await floorOf(r, () => deps.store.getEraFloor?.(r.peer)))) + 1;
    // Raised before the row is written: the floor covers every era any row of the contact has taken, also after that row is gone.
    await floorOf(r, () => deps.store.setEraFloor?.(r.peer, era), true);

    // TAKE. Everything below is stored in ONE write.
    const had = st.recvEpoch !== null;
    st.recvEpoch = epoch;
    st.takes = (st.takes ?? 0) + 1;
    st.takesAt = [...recent, now];
    st.era = era;
    st.recvHighest = (m.seq - ONE).toString();
    st.held = [];
    st.peerAckSeq = '0';
    delete st.ackAnswer;
    if (echoesMine && challenge !== ZERO_EPOCH) st.proofOwed = challenge;
    else delete st.proofOwed;
    if (had) {
      // The contact restored.
      if (r.role === 'leaving') {
        // Nothing I send under my current key can reach it. Owed in the row by this one write; the row's next tick (due at once)
        // writes the standing flag per contact (this row is deleted when the set ends) and reports once. The flag is cleared only
        // when a pass exchange other than this one proves. Nothing is owed while a flag already stands.
        if ((await deps.store.getRelink(r.peer)) === null) st.relinkOwed = true;
      } else st.restoredOwed = st.takes; // a waiting set's report waits until that set is current
    }
    // Everything not yet phone-acked goes again, my marker included if one is waiting (it is now addressed to this epoch). When I owe
    // this epoch a proof, my marker goes whether one was waiting or not. A leaving set sends neither.
    for (const e of st.out) e.dueNow = true;
    if (st.proofOwed !== undefined && r.role !== 'leaving') markerEntry(st, now).dueNow = true;
    st.ackOwedAt = st.ackOwedAt ?? now;
    if (r.role === 'current') {
      // Owed in the row by this ONE write, so a stop right after it loses neither. The marker's break counter is told to the feature
      // before anything waiting in this row is sealed. And a relink flag another key set raised ends with this take: a take is a round
      // trip under this key, so it cannot be a replay (a late or replayed update or ack proves nothing and ends no flag).
      if (deps.onPeerG) st.gOwed = m.g;
      st.relinkEndOwed = true;
    }
    await save(r.id, st, r.role);
    ackLater.add(r.id);
    if (st.gOwed !== undefined) after.push(() => settleG(r.id, r.peer));
    if (st.relinkEndOwed) after.push(() => endRelink(r.id, r.peer));
    kick.add(r.id);
    return 'marker';
  }

  const gRetryAt = new Map<string, number>();
  const gSettling = new Set<string>();
  /**
   * Tells the feature the break counter of the marker this row TOOK (owed in the row since the take's write). Nothing waiting in the
   * row is sealed until this hook has returned; a throw, a pass of its bound or a stop leaves it owed, and it is asked again at a later
   * visit. A set that is no longer current owes nothing: the counter is the current set's.
   */
  async function settleG(id: string, peer: string): Promise<void> {
    if (gSettling.has(id) || (gRetryAt.get(id) ?? -Infinity) > deps.now()) return;
    gSettling.add(id);
    try {
      const st = await locked(() => getRow(id)).catch(() => undefined);
      if (!st || st.ended || st.gOwed === undefined) return;
      const g = st.gOwed;
      let role: Row['role'] | null;
      try {
        role = await roleNow(id, peer);
      } catch {
        return; // the keys can't be read right now: a later visit
      }
      if (role === 'current' && deps.onPeerG) {
        let finished = true;
        try {
          if ((await bounded(deps.onPeerG(peer, g))) === TIMED_OUT) finished = false;
        } catch {
          finished = false;
        }
        if (!finished) {
          hookFaultCount += 1;
          gRetryAt.set(id, deps.now() + RETRY_MS);
          return;
        }
      }
      await locked(async () => {
        const cur = await getRow(id);
        if (!cur || cur.gOwed !== g) return; // a later take owes its own counter
        delete cur.gOwed;
        for (const e of cur.out) if (e.waited) e.dueNow = true; // what was recorded behind the hook leaves now, not a retry time later
        await save(id, cur, role ?? undefined);
      });
      kick.add(id); // what waited behind it may be sealed now
    } finally {
      gSettling.delete(id);
    }
  }

  /** Ends a relink flag another key set raised: owed by a take on the current set (relinkEndOwed) until the flag's write has landed. */
  async function endRelink(id: string, peer: string): Promise<void> {
    await locked(async () => {
      const st = await getRow(id);
      if (!st || !st.relinkEndOwed) return;
      const r = (await heldRows(peer)).find((x) => x.id === id);
      if (r && r.role === 'current' && !(await relinkEndsOn(r))) return; // nothing decided: asked again at the row's next visit
      delete st.relinkEndOwed;
      await save(id, st, r?.role);
    });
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
      if (!st.myEpoch || ack.epoch !== st.myEpoch) return 'refused'; // for an epoch that is not my current one (an earlier row's, another device's)
      if (ack.counter <= BigInt(st.peerAckSeq ?? '0')) return 'duplicate'; // seen already: nothing moves
      st.peerAckSeq = ack.counter.toString();
      delete st.proofOwed; // it opened this under my epoch: it holds it
      // It cannot ack a number I never sent.
      const top = BigInt(st.nextSeq) - ONE;
      const acked = ack.cumulative > top ? top : ack.cumulative;
      // The reports owed to onPhoneAcked have a bound: the ack is taken up to the last number whose report still fits, never refused
      // whole. What is past that stays in the row, goes again at once, and is acked again when the earlier reports are through.
      let has = acked;
      let room = MAX_ACKED_OWED - (st.ackedOwed?.length ?? 0);
      for (const e of st.out) {
        if (e.marker || e.ref === undefined || BigInt(e.seq) > acked) continue;
        if (room > 0) room -= 1;
        else {
          has = BigInt(e.seq) - ONE;
          break;
        }
      }
      if (has > BigInt(st.peerHas ?? '0')) st.peerHas = has.toString();
      const missing = new Set(ack.missing.map((m) => m.toString()));
      const refs: string[] = [];
      let newly = false;
      let markerAcked = false;
      st.out = st.out.filter((e) => {
        if (e.marker) {
          markerAcked = true; // the ack names the epoch my marker announced
          return false;
        }
        if (BigInt(e.seq) > has) return true;
        newly = true;
        if (e.ref !== undefined) refs.push(e.ref);
        return false; // acked: it leaves the row
      });
      let again = false;
      for (const e of st.out) {
        if (markerAcked || missing.has(e.seq) || (!e.marker && BigInt(e.seq) <= acked)) {
          e.dueNow = true;
          again = true;
        }
        delete e.refusals; // the contact's phone answered: every backoff on this row starts over
      }
      // It asks for a number this row will never send again (acked by another of its phones, or gone): my position is due.
      for (const m of missing) if (!st.out.some((e) => e.seq === m)) st.posOwed = true;
      // Owed in the row by the write that drops the acked entries: a listener that throws, or a stop before it ran, loses no report.
      if (refs.length > 0) st.ackedOwed = [...(st.ackedOwed ?? []), ...refs];
      await save(r.id, st, r.role);
      // Only an update of mine that a phone newly acked moves the relay-notice clock: an acked marker is a hello, not a delivery.
      if (newly) await deps.store.setLastPhoneAckAt(now);
      if (again || st.posOwed) kick.add(r.id);
      after.push(async () => {
        const role = await roleNow(r.id, peer).catch(() => null);
        if (role === 'current') await handUp({ kind: 'ack', peer, keyId: keyIdOfRow(r.id), keySet: role, g: inner.g }, inner.slot);
        await reportAcked(r.id, peer);
      });
      return 'ack';
    }
    if (inner.type !== 'update') return 'refused'; // markers travel under the restore key only

    const highest = BigInt(st.recvHighest);
    if (inner.seq <= highest || st.held.some((h) => h.seq === inner.seq.toString())) {
      if (inner.seq === highest) st.ackAnswer = bytesToHex(inner.slot.subarray(0, 32)); // the newest number again: its slot is answered again
      st.ackOwedAt = st.ackOwedAt ?? now;
      await save(r.id, st, r.role);
      return 'duplicate';
    }
    if (inner.seq > highest + SEQ_WINDOW) return 'refused';

    // ORDER ACROSS SETS: once the current or a waiting row of this contact, or a newer leaving set, has used an update, a leaving row
    // uses nothing more. It is refused, not acked: its sender moves it to the current set when the leaving set ends.
    if (r.role === 'leaving' && (await newerRowUsed(r.id, peer))) return 'refused';

    // THE CUT ROAD: a cut opened under the epoch this row took ends the pair, so it is used at once, also past a gap or at a full row,
    // with its own (era, seq). Every update of this contact not yet handed to its feature is dropped first (on every row), so nothing
    // with a lower number reaches a feature after the cut. A replayed cut never gets here: its number is at or below the highest used,
    // or held. On a LEAVING set the order guard above stands first: once the newer set's row has used anything, a cut on the old set
    // ends nothing (a holder of the old key could end the pair with the next number on the ordinary road anyway, so the road itself
    // adds no power; what guards against an old key is that check).
    if (inner.cut) {
      await dropOthersBehindCut(r.id, peer);
      st.held = [];
      delete st.inbox;
      await consume(r, st, { seq: inner.seq, g: inner.g, feature: inner.feature, body: inner.body, slot: inner.slot, cut: true });
      st.recvHighest = inner.seq.toString();
      st.ackOwedAt = st.ackOwedAt ?? now;
      await save(r.id, st, r.role);
      return 'delivered';
    }

    // The row keeps no more used updates than MAX_INBOX_PER_ROW: the next in order then meets a full row and is held like one past a gap,
    // and drain() uses it as soon as a hand-over makes room (it does not wait for its sender to send it again).
    if (inner.seq === highest + ONE && (st.inbox?.length ?? 0) < MAX_INBOX_PER_ROW) {
      await consume(r, st, { seq: inner.seq, g: inner.g, feature: inner.feature, body: inner.body, slot: inner.slot, cut: !!inner.cut });
      st.recvHighest = inner.seq.toString();
      await drain(r, st);
      st.ackOwedAt = st.ackOwedAt ?? now;
      await save(r.id, st, r.role);
      return 'delivered';
    }

    // Past a gap, or the next in order meeting a full row: held, and nothing of it is handed up until its number is used.
    const heldBytes = st.held.reduce((n, h) => n + h.body.length / 2, 0);
    if (st.held.length >= MAX_HELD_PER_PEER || heldBytes + inner.body.length > MAX_HELD_BYTES) return 'refused';
    const held: HeldEntry = { seq: inner.seq.toString(), g: inner.g, feature: inner.feature, body: bytesToHex(inner.body), slot: bytesToHex(inner.slot) };
    if (inner.cut) held.cut = true;
    st.held.push(held);
    st.ackOwedAt = st.ackOwedAt ?? now;
    await save(r.id, st, r.role);
    return 'held';
  }

  /**
   * An epoch was TAKEN on the current set (a round trip under its key: it cannot be a replay), so the contact holds this key now: a
   * relink flag another set raised is over, and a report still owed for it is dropped. False when a read or write failed: nothing is
   * decided and the flag stands (the take's row keeps owing this).
   */
  async function relinkEndsOn(r: Row): Promise<boolean> {
    if (r.role !== 'current') return true;
    try {
      const stranded = await deps.store.getRelink(r.peer);
      if (stranded === null || stranded === r.passId) return true;
      for (const id of await peerRows(r.peer)) {
        if (id === r.id) continue;
        const other = await getRow(id);
        if (other?.relinkOwed) {
          other.relinkOwed = false;
          await save(id, other);
        }
      }
      await deps.store.setRelink(r.peer, null);
      return true;
    } catch {
      return false; // nothing decided
    }
  }

  async function announceOnce(peer: string, now: number): Promise<Cell[] | null> {
    let r: Row | undefined;
    try {
      r = (await heldRows(peer)).find((x) => x.role === 'current');
    } catch {
      return null; // the keys can't be read yet (the vault restore isn't done): nothing is sent
    }
    if (!r) return null;
    // A stored row that names an epoch has said hello (or more) already: its own resends carry on from there.
    const stored = await getRow(r.id);
    if (stored?.myEpoch !== undefined) return null;
    const st = stored ?? freshState();
    if (st.ended) return null;
    const cells: Cell[] = [];
    await helloIfSilent(r, st, cells, now);
    await save(r.id, st);
    return cells;
  }

  async function receiveOnce(peer: string, sealed: Uint8Array, now: number): Promise<ReceiveResult> {
    for (const r of await heldRows(peer)) {
      const st = await load(r);
      if (st.ended) return 'refused';
      const opened = await openOn(r, st, sealed);
      if (!opened) continue;
      // Taken before receiveOn, which changes this same object. The mark is only ever set (noteProved), never cleared, and nothing in
      // a receive replaces the row under this lock: once it is set, the re-read below for an update or an ack (both open as `inner`)
      // would only find it set again. A marker (it announces a new key epoch: rare) keeps its re-read as before.
      const wasProved = !!st.proved;
      let isUpdate = false;
      let result: ReceiveResult;
      if ('inner' in opened && opened.inner) {
        isUpdate = true;
        result = await receiveOn(r, st, opened.inner, now);
      } else {
        const m = opened.marker;
        if (!m || m.type !== 'restore') return 'refused'; // the restore key carries markers only
        result = await applyMarker(r, st, m, now);
      }
      if (result !== 'refused' && !(isUpdate && wasProved)) await noteProved(r, (await getRow(r.id)) ?? st);
      return result;
    }
    return 'refused';
  }

  /** One row of a tick: answers a receive queued, adoption, what it owes the features, my marker, the ack owed, resends. Its cells are kept only if it finishes. */
  async function tickRow(id: string, cells: Cell[], now: number, delay: number, fromKick = false): Promise<void> {
    const peer = peerOfRow(id);
    let held: Row[];
    try {
      held = await heldRows(peer);
    } catch {
      return; // the keys can't be read right now: leave the row as it is
    }
    const r = held.find((x) => x.id === id);
    const answers = answersDue.get(id) ?? [];
    answersDue.delete(id);
    if (!r) {
      // This phone no longer holds the row's key (an owner restore, or a set that ended): nothing more is sealed or opened under it.
      // What it still owes this phone's features is handed over first; the row goes when nothing is left (dropIfSpent).
      // A row that cannot be read is left alone here (the read throws: the row is put in doubt and the one guard decides about it);
      // a read that failed once must never be taken as "nothing owed" and delete a row that still holds something.
      const left = await getRow(id);
      // What it still holds unacked for the contact moves to the current row first (a Block must not go with the row).
      const mayGo = await rescueOuts(id, peer, now);
      if (owesFeatures(left)) {
        if (left!.inbox && left!.inbox.length > 0) queueInbox({ id, peer });
        if (left!.ackedOwed && left!.ackedOwed.length > 0) after.push(() => reportAcked(id, peer));
        return;
      }
      if (!mayGo) return;
      await deps.store.deleteRow(id);
      await deps.store.dueIndex?.clear(id);
      return;
    }
    const existed = (await getRow(id)) !== undefined;
    const st = await load(r);
    if (st.ended) return;
    // The wall clock went back (seen by this instance or not: the app may have been closed): a time this row holds from the old
    // clock (later than now) is pulled back to now, so no resend, owed ack or cap waits out the jump. Checked on every visit, from
    // the row alone. Only ever earlier: a rebase can make something due sooner, never later.
    if (rebaseTimes(st, now)) await save(id, st, r.role);
    if (st.inbox && st.inbox.length > 0) queueInbox(r);
    if (st.ackedOwed && st.ackedOwed.length > 0) after.push(() => reportAcked(id, r.peer));
    if (st.gOwed !== undefined) after.push(() => settleG(id, peer));
    if (st.relinkEndOwed) after.push(() => endRelink(id, peer));
    if (st.resetOwed !== undefined) {
      const mark = st.resetOwed;
      after.push(() => reportReset(id, peer, mark));
    }
    if (st.relinkOwed) {
      // The standing flag first, then the report; the row keeps owing both until the handlers have run, so a stop or a failed
      // write in between gives them again. A flag another pass exchange's stranding already set is left alone, unreported.
      const stranded = await deps.store.getRelink(peer);
      if (stranded === null) await deps.store.setRelink(peer, r.passId);
      if (stranded !== null && stranded !== r.passId) {
        st.relinkOwed = false;
        await save(id, st, r.role);
      } else if (relinkHandlers.length > 0 && !reporting.has(`relink:${id}`) && (reportRetryAt.get(`relink:${id}`) ?? -Infinity) <= deps.now()) {
        reporting.add(`relink:${id}`);
        after.push(async () => {
          try {
            if (!(await tell(`relink:${id}`, relinkHandlers, peer))) return; // owed until every listener has returned
            await locked(async () => {
              const cur = await getRow(id);
              if (cur?.relinkOwed) {
                cur.relinkOwed = false;
                await save(id, cur);
              }
            });
          } finally {
            reporting.delete(`relink:${id}`);
          }
        });
      }
    }
    const resend = async (e: OutEntry) => {
      cells.push(e.marker ? { row: id, peer, sealed: await sealMarker(r, st), seq: e.seq } : await sealEntry(r, st, e, now));
    };
    // Answers to candidates (counted when they were queued). A leaving set answers too: its key is all a contact restored onto it
    // holds. A waiting set sends nothing at all.
    if (r.role !== 'waiting' && st.myEpoch !== undefined) {
      for (const a of answers) cells.push({ row: id, peer, sealed: await sealMarker(r, st, a.to, a.proof) });
    }
    if (r.role === 'current') {
      // Only the current key sends updates: a leaving set's row acks and answers what arrives on it, a waiting set's sends nothing.
      await adoptPending(r, st, cells, now);
      // A current row with no epoch yet says hello, so the pair's epochs are set up when it links (a promoted set, a restored phone).
      await helloIfSilent(r, st, cells, now);
      if (st.posOwed && st.recvEpoch && spendAnswer(st, st.recvEpoch, now)) {
        cells.push({ row: id, peer, sealed: await sealMarker(r, st) }); // my position, once; not tracked
        st.posOwed = false;
      }
      if (st.restoredOwed !== undefined && restoredHandlers.length > 0 && !reporting.has(`restored:${id}`) && (reportRetryAt.get(`restored:${id}:${st.restoredOwed}`) ?? -Infinity) <= deps.now()) {
        const mark = st.restoredOwed;
        reporting.add(`restored:${id}`);
        after.push(async () => {
          try {
            if (!(await tell(`restored:${id}:${mark}`, restoredHandlers, peer))) return;
            // Owed until every handler has RETURNED: cleared only now, and only if no later restore was taken meanwhile.
            await locked(async () => {
              const cur = await getRow(id);
              if (cur && cur.restoredOwed === mark) {
                delete cur.restoredOwed;
                await save(id, cur);
              }
            });
          } finally {
            reporting.delete(`restored:${id}`);
          }
        });
      }
      // My marker first, so the contact can open what follows it in this upload.
      for (const e of st.out) if (e.marker && now >= resendDueOf(e)) await resend(e);
    }
    if (st.ackOwedAt !== null && now >= st.ackOwedAt + delay && r.role !== 'waiting' && st.recvEpoch && st.gOwed === undefined && !(fromKick && ackLater.has(id))) {
      drawEpoch(st); // a row that never sent draws its epoch first: the ack counter belongs to it
      const n = BigInt(st.ackSeq ?? '0') + ONE;
      const g = await deps.gOf(peer);
      const slot = await slotOf('ack', r, g, st.ackAnswer ? hexToBytes(st.ackAnswer) : null);
      const ack = encodeInner({ type: 'ack', g, seq: ZERO, feature: CARRIER_FEATURE, slot, body: encodeAck(hexToBytes(st.recvEpoch), n, BigInt(st.recvHighest), missingOf(st)) });
      cells.push({ row: id, peer, sealed: await sealUpdate(r, st, ack), ack: true, answer: st.ackAnswer });
      st.ackSeq = n.toString();
      st.ackOwedAt = null;
      delete st.ackAnswer;
      // Stored by the row's one write below, before anything is deposited: a visit that throws later leaves no cell, so the ack stays owed.
    }
    if (r.role === 'current' && !holdsBack(st)) {
      for (const e of st.out) if (!e.marker && now >= resendDueOf(e)) await resend(e);
    }
    if (existed || st.out.length > 0 || st.myEpoch !== undefined) await save(id, st, r.role);
    else await deps.store.dueIndex?.clear(id); // nothing stored for it: an entry left for it (a key change, a reset) is spent
  }

  async function hopOnce(peer: string, seq: bigint): Promise<Hop> {
    const r = (await heldRows(peer)).find((x) => x.role === 'current');
    if (!r) return 'stopped';
    const st = await load(r);
    if (st.ended) return 'stopped';
    const e = st.out.find((x) => !x.marker && x.seq === seq.toString());
    if (e) return e.mailboxAck ? 'mailbox-acked' : 'queued';
    return seq >= ONE && seq <= BigInt(st.peerHas ?? '0') ? 'phone-acked' : 'queued'; // an acked update has left the row
  }

  /** False once a read found no parting cell; set again whenever a contact ends. Unknown, so true, at start. */
  let partingMaybe = true;
  let partingFaultCount = 0;

  /**
   * The ended contact's CUT, if the mailbox has not accepted it, sealed one last time (see PARTING CELLS). Nothing else goes: a blocked
   * person gets no update of mine (a card change or a token queued before the Block included), and their phone uses the cut past the gap.
   */
  async function partingOf(peer: string, now: number): Promise<PartingCell[]> {
    const kept: PartingCell[] = [];
    try {
      const r = (await heldRows(peer)).find((x) => x.role === 'current');
      const st = r ? await getRow(r.id) : undefined;
      if (!r || !st || st.ended || behindHello(st)) return kept;
      for (const e of st.out) {
        if (e.marker || e.mailboxAck || !decodeInner(hexToBytes(e.inner))?.cut) continue;
        if (e.waited) await stampAnew(r, e);
        kept.push({ peer, sealed: bytesToHex(await sealUpdate(r, st, hexToBytes(e.inner))), at: now, tries: 0, nextAt: now });
      }
    } catch {
      partingFaultCount += 1; // what could not be sealed is not kept (what was, in order, is): the end itself never fails on it
    }
    return kept;
  }

  /**
   * Deposits the parting cells that are due: per ended contact its OLDEST first, and the next only after the mailbox accepted the
   * one before. A refusal waits longer each time (the backoff's cap); a cell older than the hold is dropped. Runs outside the write
   * chain; the record is changed inside it, against what is stored then (a contact may have ended meanwhile).
   */
  async function depositParting(now: number): Promise<void> {
    const store = deps.store;
    if (!partingMaybe || !store.getParting || !store.putParting) return;
    const getP = store.getParting.bind(store);
    const putP = store.putParting.bind(store);
    const fresh = (c: PartingCell) => now - Math.min(c.at, now) < DEFAULT_HOLD_MS;
    for (let round = 0; round < PARTING_ROUNDS; round++) {
      const list = await locked(() => getP());
      if (list.length === 0) {
        partingMaybe = false;
        return;
      }
      const heads = new Map<string, PartingCell>();
      for (const c of list) if (fresh(c) && !heads.has(c.peer)) heads.set(c.peer, c);
      const go = [...heads.values()].filter((c) => Math.min(c.nextAt, now + BACKOFF_CAP_MS) <= now);
      let accepted = new Set<string>();
      if (go.length > 0) {
        try {
          const said = await deposit(go.map((c) => ({ row: '', peer: c.peer, sealed: hexToBytes(c.sealed), rank: 0 })), now);
          accepted = new Set(said.filter((s) => s.mailboxAck).map((s) => s.peer));
        } catch {
          // not uploaded: every one of them is tried again after its wait
        }
      }
      const tried = new Set(go.map((c) => c.sealed));
      const expired = list.some((c) => !fresh(c));
      if (go.length === 0 && !expired) return;
      await locked(async () => {
        const cur = await getP();
        const next: PartingCell[] = [];
        for (const c of cur) {
          if (!fresh(c)) continue; // the mailbox would no longer hold it for the contact
          if (tried.has(c.sealed)) {
            if (accepted.has(c.peer)) continue; // the mailbox has it
            const tries = c.tries + 1;
            next.push({ ...c, tries, nextAt: now + Math.min(RETRY_MS * 2 ** Math.min(tries - 1, 10), BACKOFF_CAP_MS) });
          } else next.push(c);
        }
        await putP(next);
        if (next.length === 0) partingMaybe = false;
      });
      if (accepted.size === 0) return;
    }
  }

  async function endPeerOnce(peer: string): Promise<void> {
    // Kept BEFORE the rows are ended: a stop in between keeps the cells and leaves the end to be called again (which keeps them
    // again: the contact's phone drops the second copy as a duplicate).
    if (deps.store.getParting && deps.store.putParting) {
      const kept = await partingOf(peer, deps.now());
      if (kept.length > 0) {
        try {
          await deps.store.putParting([...(await deps.store.getParting()), ...kept].slice(-MAX_PARTING));
          partingMaybe = true;
        } catch {
          partingFaultCount += 1; // not kept: the end still happens
        }
      }
    }
    const ids = new Set([...(await peerRows(peer)), ...(await heldRows(peer)).map((r) => r.id)]);
    for (const id of ids) {
      const st = (await getRow(id)) ?? freshState();
      st.ended = true;
      st.out = [];
      st.held = [];
      delete st.inbox;
      delete st.ackedOwed;
      st.ackOwedAt = null;
      // an ended contact owes no report
      delete st.restoredOwed;
      delete st.relinkOwed;
      delete st.posOwed;
      delete st.gOwed;
      delete st.relinkEndOwed;
      delete st.resetOwed;
      await save(id, st);
    }
    await deps.store.setRelink(peer, null); // an ended contact leaves no relink flag behind (a later re-add starts clean)
  }

  // A restore taken on a leaving set whose flag the row's next tick has not written yet is read inside the same one reading.
  const relinkReadingOf = (peer: string): Promise<boolean> => carrierRelinkReading(peer, deps.store, async (p) => (await heldRows(p)).map((r) => r.id), getRow);

  async function linkStateOf(peer: string): Promise<LinkState> {
    try {
      if (await relinkReadingOf(peer)) return 'relink';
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
      // Only an epoch taken on the CURRENT set counts: a take is fresh, and a leaving set says nothing about the key I send under.
      const r = (await heldRows(peer)).find((x) => x.role === 'current');
      return r && (await getRow(r.id))?.recvEpoch ? 'ok' : 'reconnecting';
    } catch {
      return 'reconnecting';
    }
  }

  /**
   * A full pass found due-index shards that can't be read. The index is derived data, so ONE such shard is rebuilt from the rows,
   * gated like a reset: only if the canary opens and it is the only shard in doubt. Otherwise nothing is rebuilt and the carrier
   * holds, with one notice per episode; the rows in those shards are left as they are (their writes refuse until it heals).
   */
  async function rebuildIndex(index: CarrierDueIndex, unreadable: number[], stored: string[]) {
    let ok = unreadable.length === 1 && !!deps.repairs && (await deps.repairs.canaryOpens().catch(() => false));
    if (ok) {
      const entries: { row: string; dueAt: number }[] = [];
      try {
        for (const id of stored) {
          if ((await index.shardOf(id)) !== unreadable[0]) continue;
          const st = await getRow(id);
          if (st) entries.push({ row: id, dueAt: dueOf(st) });
        }
        ok = (await index.rebuild(unreadable[0], entries)) === 'rebuilt';
      } catch {
        ok = false;
      }
    }
    if (ok) {
      indexHeld = false;
      return;
    }
    if (indexHeld) return;
    indexHeld = true;
    after.push(() => heldNotice('index'));
  }

  /**
   * After the chain: rows a receive left with something to send at once are ticked and uploaded, then what the stored rows owe the
   * outside (deliveries, reports) runs, in order. A handler may call the carrier; one that throws loses only its own update or report.
   */
  let settling = false;
  async function settle(now: number): Promise<void> {
    // One runner: a call made from inside a handler, or beside one, leaves its work to the runner, which loops until nothing is left.
    if (settling) return;
    settling = true;
    try {
      while (after.length > 0 || kick.size > 0) {
        const run = after;
        after = [];
        for (const fn of run) {
          try {
            await fn();
          } catch {
            // see ONE WRITER
          }
        }
        if (kick.size === 0) continue;
        const ids = [...kick];
        kick.clear();
        const cells: Cell[] = [];
        for (const id of ids) {
          const rowCells: Cell[] = [];
          try {
            await locked(() => tickRow(id, rowCells, now, deps.ackDelayMs ?? 0, true));
            cells.push(...rowCells);
          } catch (e) {
            // the next tick tries this row again
            if (e instanceof RekeyRequiredError) await locked(() => backOffStranded(id, now)).catch(() => undefined);
          }
        }
        try {
          await deposit(cells, now);
        } catch {
          // not uploaded: every tracked entry is still due
        }
      }
    } finally {
      settling = false;
    }
  }

  /**
   * A row whose key can seal nothing more (the pair is flagged for a new pass exchange): everything it would send waits out the
   * longest backoff, so a tick does not fail on it every time. Nothing is dropped; a new pass exchange moves it to the new row.
   */
  async function backOffStranded(id: string, now: number): Promise<void> {
    const st = await getRow(id);
    if (!st || st.ended) return;
    for (const e of st.out) {
      e.lastDepositAt = now;
      e.mailboxAck = false;
      e.refusals = 16;
      delete e.dueNow;
      delete e.holdUntil;
    }
    if (st.ackOwedAt !== null) st.ackOwedAt = now + BACKOFF_CAP_MS;
    st.posOwed = false;
    await save(id, st);
  }

  return {
    async send(out) {
      const now = deps.now();
      slotTripped = false;
      try {
        const { result, cells } = await pass(now, () => locked(() => sendAll([out], now)));
        await deposit(cells, now);
        return { seq: (result[0] as { peer: string; seq: bigint }).seq };
      } finally {
        await settle(now); // also when the send is refused: what it found (a pair that needs a new pass exchange) is reported by this call
      }
    },

    async sendBatch(outs) {
      const now = deps.now();
      slotTripped = false;
      try {
        const { result, cells } = await pass(now, () => locked(() => sendAll(outs, now)));
        await deposit(cells, now);
        return result as { peer: string; seq: bigint }[];
      } finally {
        await settle(now);
      }
    },

    async sendEach(outs, onRecorded, batch, first) {
      const now = deps.now();
      slotTripped = false;
      try {
        const { result, cells } = await pass(now, () => locked(() => sendAll(outs, now, true, batch)));
        try {
          const told: unknown = onRecorded?.(result); // sealed and recorded; the upload has not started
          if (told instanceof Promise) told.catch(() => undefined);
        } catch {
          // told, not asked
        }
        const firstPeers = new Set(first?.peers ?? []);
        const stayed = (peer: string, seq: string) => {
          for (const x of result) if (x.peer === peer && 'seq' in x && x.seq.toString() === seq) x.waits = true;
        };
        if (firstPeers.size === 0) await deposit(cells, now, stayed);
        else {
          // The named contacts' cells go in their own upload, before the rest, and what the mailbox said for them is reported at once.
          const head = cells.filter((c) => firstPeers.has(c.peer));
          let said = [...new Set(head.map((c) => c.peer))].map((peer) => ({ peer, mailboxAck: false }));
          let failed: unknown;
          let threw = false;
          try {
            said = await deposit(head, now, stayed);
          } catch (e) {
            threw = true;
            failed = e;
          }
          try {
            const told: unknown = first?.onDeposited?.(said);
            if (told instanceof Promise) told.catch(() => undefined);
          } catch {
            // told, not asked
          }
          await deposit(cells.filter((c) => !firstPeers.has(c.peer)), now, stayed);
          if (threw) throw failed;
        }
        return result;
      } finally {
        await settle(now);
      }
    },

    batchRecorded(peer, batch) {
      return pass(deps.now(), () => locked(() => batchKnown(peer, null, null, batch)));
    },

    async announce(peer, now) {
      slotTripped = false;
      try {
        const cells = await pass(now, () => locked(() => announceOnce(peer, now)));
        if (cells) await deposit(cells, now);
        return cells !== null;
      } catch (e) {
        if (e instanceof RekeyRequiredError) return false; // nothing can be sealed for this pair: it is flagged, and reported below
        throw e;
      } finally {
        await settle(now);
      }
    },

    linkState: linkStateOf,
    relinkReading: relinkReadingOf,

    heldRowIds: heldRowIdsOf,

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

    onPhoneAcked(handler) {
      phoneAckHandlers.push(handler);
    },

    slotFaults: () => slotFaultCount,
    sizeFaults: () => sizeFaultCount,

    deliveryFaults: () => ({ thrown: handlerThrowCount, unknownTag: unknownTagCount, hooks: hookFaultCount }),
    partingFaults: () => partingFaultCount,
    eraFloorFaults: () => eraFloorFaultCount,

    onDeliver(feature, handler) {
      handlers.set(feature, handler);
    },

    async receive(peer, sealed, now) {
      slotTripped = false;
      try {
        return await pass(now, () => locked(() => receiveOnce(peer, sealed, now)));
      } finally {
        await settle(now); // also when a late read failed: what was stored before it (an answer owed, a take) still goes out
      }
    },

    async tick(now) {
      slotTripped = false;
      const delay = deps.ackDelayMs ?? 0;
      const cells: Cell[] = [];
      const index = deps.store.dueIndex;
      const backward = now < lastNow;
      lastNow = now; // one step back costs one full pass, not one per tick until the clock catches up
      const visit = await locked(async () => {
        let ids: Set<string> = new Set();
        let full = !index || lastFullAt === null || backward || mono() - lastFullAt >= DAY_MS;
        let unreadable: number[] = [];
        if (!full) {
          const d = await index!.due(now);
          unreadable = d.unreadable;
          if (unreadable.length > 0) full = true;
          ids = new Set(d.rows);
        }
        if (full) {
          // The send record holds deposit times: one later than now (the clock moved back) is pulled to now, so it still counts and
          // frees a real hour later. Bulk waits a little longer; update-class cells never wait on it.
          if (deps.store.getSent && deps.store.putSent) {
            const sent = await deps.store.getSent().catch(() => null);
            if (sent && sent.some((e) => e.at > now)) await deps.store.putSent(sent.map((e) => ({ ...e, at: Math.min(e.at, now) }))).catch(() => undefined);
          }
          // Every stored row, plus each of those contacts' current row even before it is stored: a new current set with
          // nothing sent yet still has to take over what its older set left unacked.
          const stored = await deps.store.rows();
          ids = new Set(stored);
          for (const peer of new Set([...stored.map(peerOfRow), ...known])) {
            try {
              const c = (await heldRows(peer)).find((x) => x.role === 'current');
              if (c) ids.add(c.id);
            } catch {
              // the keys can't be read right now: that contact's rows are left alone below
            }
          }
          if (index && unreadable.length === 0) unreadable = (await index.due(now)).unreadable;
          if (index && unreadable.length > 0) await rebuildIndex(index, unreadable, stored);
          else indexHeld = false; // every shard reads: an index episode, if any, is over
          lastFullAt = mono();
        }
        for (const peer of keyChanged) {
          try {
            for (const r of await heldRows(peer)) ids.add(r.id);
          } catch {
            // the keys can't be read right now: tried again on the next tick
            continue;
          }
          keyChanged.delete(peer);
        }
        return ids;
      });
      let firstError: unknown = null;
      for (const id of visit) {
        // One row at a time: an unreadable row is put in doubt and the others still run; its cells go out only if it finished.
        const rowCells: Cell[] = [];
        ackLater.delete(id); // an ack a take left for "the next tick" is due in this one
        try {
          await locked(() => tickRow(id, rowCells, now, delay));
          cells.push(...rowCells);
        } catch (e) {
          // A pair that can seal nothing more is flagged, not an error of the tick: its row backs off and the others run.
          if (e instanceof RekeyRequiredError) await locked(() => backOffStranded(id, now)).catch(() => undefined);
          else if (!(e instanceof CarrierRowUnreadableError) && !(e instanceof CarrierDueIndexUnreadableError)) firstError ??= e;
        }
      }
      try {
        await deposit(cells, now);
        await depositParting(now).catch(() => {
          partingFaultCount += 1; // the record could not be read or written: tried again on the next tick
        });
        await decide(now);
      } finally {
        await settle(now);
      }
      if (firstError !== null) throw firstError;
    },

    async keysChanged(peer) {
      keyChanged.add(peer);
      const index = deps.store.dueIndex;
      if (!index) return;
      try {
        const rows = (await heldRows(peer)).map((r) => r.id);
        await locked(() => index.touch(rows));
      } catch {
        // the keys or a shard can't be read now: the in-memory mark above still visits it on this run's next tick
      }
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
          if (e.marker || e.sentAt <= lastAck) continue;
          if (e.breakKind && now - e.sentAt >= BREAK_ACK_TIMEOUT_MS) breakPeers.add(peer);
          if (now - e.sentAt >= ORDINARY_NOTICE_MS) ordinaryPeers.add(peer);
        }
      }
      return breakPeers.size >= RELAY_NOTICE_MIN_RECIPIENTS || ordinaryPeers.size >= RELAY_NOTICE_MIN_RECIPIENTS;
    },

    endPeer(peer) {
      return pass(deps.now(), () => locked(() => endPeerOnce(peer)));
    },

    async endSet(peer, keyId) {
      const id = carrierRowId(peer, keyId);
      const stored = async (): Promise<PeerState | undefined> => {
        try {
          return await deps.store.getRow(id);
        } catch (e) {
          if (e instanceof CarrierRowUnreadableError) return undefined; // a row that cannot be opened holds nothing that can be handed over
          throw e; // any other failed read may hide a pending update: nothing is deleted
        }
      };
      const owes = await locked(async () => {
        const current = (await heldRows(peer)).find((x) => x.role === 'current');
        if (current && current.id === id) throw new Error('endSet is for a key set that is no longer current');
        // What the ended set still holds unacked for the contact moves to the current row first, in one step.
        const mayGo = await rescueOuts(id, peer, deps.now());
        const st = await stored();
        if (!owesFeatures(st)) {
          if (mayGo) await deps.store.deleteRow(id);
          return false;
        }
        // Kept updates and owed phone-ack reports are handed over first: an acked Block must not go with the row unseen.
        if (st!.inbox && st!.inbox.length > 0) queueInbox({ id, peer });
        if (st!.ackedOwed && st!.ackedOwed.length > 0) after.push(() => reportAcked(id, peer));
        return true;
      });
      await settle(deps.now()); // also sends what the current row took over
      if (!owes) return;
      // Whatever a handler or listener has still not taken keeps the row; the tick hands it over again and deletes the row after.
      await locked(async () => {
        if (!owesFeatures(await stored()) && (await rescueOuts(id, peer, deps.now()))) await deps.store.deleteRow(id);
      });
    },
  };
}

/** In-memory carrier store, for tests and as the shape a persistent store must match (device only, never in a backup). */
export function memoryCarrierStore(): CarrierStore {
  const rows = new Map<string, PeerState>();
  const relink = new Map<string, string>();
  const eraFloor = new Map<string, number>();
  let lastAck: number | null = null;
  let sent: SentEntry[] = [];
  let parting: PartingCell[] = [];
  const clone = (s: PeerState): PeerState => JSON.parse(JSON.stringify(s));
  return {
    async getRow(r) {
      const s = rows.get(r);
      return s && clone(s);
    },
    async putRow(r, s) {
      rows.set(r, clone(s));
    },
    async putRows(list) {
      const next = list.map((x) => [x.row, clone(x.state)] as const);
      for (const [row, state] of next) rows.set(row, state);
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
    async getEraFloor(peer) {
      return eraFloor.get(peer) ?? 0;
    },
    async setEraFloor(peer, era) {
      eraFloor.set(peer, Math.max(eraFloor.get(peer) ?? 0, era));
    },
    async getSent() {
      return sent.map((e) => ({ ...e }));
    },
    async putSent(s) {
      sent = s.map((e) => ({ ...e }));
    },
    async getParting() {
      return parting.map((e) => ({ ...e }));
    },
    async putParting(p) {
      parting = p.map((e) => ({ ...e }));
    },
  };
}

/** In-memory device-only store, for tests and as the shape a persistent one must match. */
export function memoryDeviceStore(): CarrierDeviceStore {
  const counts = new Map<string, bigint>();
  return {
    async get(id) {
      return counts.get(id) ?? ZERO;
    },
    async set(id, n) {
      counts.set(id, n);
    },
  };
}
