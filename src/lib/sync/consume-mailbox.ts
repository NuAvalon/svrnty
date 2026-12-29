// src/lib/sync/consume-mailbox.ts
// The RETURN-CHANNEL CONSUME→APPLY CALLER — the client half of the living address book (demo Step-4).
// Alice polls her mailbox as owner, and for each pending envelope runs the one legitimate consume
// path: decrypt → verify → apply → persist → ack. A delivered contact.update, once verified, flows
// into the SAME living-wins apply as import/cluster dedup (applyVerifiedContactUpdate refreshes the
// local decay clock → a DIM contact re-ignites to LIVING = the bloom). This is §9.1's merge on the
// consume side (joint design §3). Nothing here is smart about the social graph — the relay never was.
//
// SEAMS (deliberately injected, not hardcoded):
//   • decrypt — the E2E crypto is its own lane. The relay stores an OPAQUE blob; only the recipient
//     decrypts it to a SignedContactUpdate. Injected so the pipeline is crypto-agnostic + testable,
//     and so the classical↔hybrid-PQ choice swaps with ZERO caller change (see contact-update-envelope.ts).
//   • store — lookup(fingerprint) + persist(id, updates). Injected so the pipeline is IndexedDB-free
//     and unit-testable; the demo passes a client-store adapter.
//   • emit — the live-beat seam (contact-events.ts). Called after a
//     successful apply so the open book repaints live (source:'broadcast' honesty). Injected so this
//     module never hard-depends on the (unmerged) emitter.
//
// CUSTODY (whitelist-on-fetch, I-2): an update whose sender fingerprint is NOT in Alice's book is
// DROPPED unread. REJECTIONS ARE SILENT (I-1/I-2): reject reasons are local diagnostics, NEVER echoed
// to the sender or relay — so the return channel can't be turned into a "are you my contact?" oracle.

import type { CarrierLetter, CarrierSeam } from '@/lib/carrier/carrier-seam';
import type { UnlockCycle } from '@/lib/crypto/unlock-cycle';
import { deriveMailboxId, signMailboxPollRequest, signMailboxAckRequest } from '@/lib/relay/mailbox-auth';
import {
  verifyIncomingContactUpdate,
  ContactUpdateRejected,
  type SignedContactUpdate,
  type KnownContactIdentity,
} from '@/lib/trust/contact-update';
import {
  applyVerifiedContactUpdate,
  ContactUpdateApplyRejected,
  type StoredContact,
  placesWritten,
} from '@/lib/contacts/apply-contact-update';
import { JoinerOracleUnavailableError, type PendingJoiner, type JoinerReplay } from '@/lib/trust/joiner-response';
import type { JoinerReplayCounts } from '@/lib/identity/client-store';
import type { NoteWireV0 } from '@/lib/messaging/types';
import { asMailboxEnvelopePackage, asGatedEnvelopePackage } from './hybrid-dual-read';
import type { ReceiptWireV1 } from '@/lib/messaging/receipt-wire-v1';
import type { OpenLegCounter } from './open-leg-counter';
import type { AdoptCounter } from '@/lib/messaging/session-adopt-policy';
import type { HoldBackoff } from './hold-backoff';
import { LONG_WALK_WAITS } from '@/lib/messaging/direct-session';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { classifyBlob, makeDeadLetterRow, planBound, recordKeyFor, type BenignTerminal, type DeadLetterReason, type DeadLetterRow } from './dead-letter';
import { isFutureWireType } from './future-type';
import type { AttributionBook } from './attribution-book';
import { admitContact } from '@/lib/trust/admit-contact';
import type { GiverSetWire } from '@/lib/trust/giver-set-wire';
import { monotonicMs, PAGE_COST, WALK_BUDGET_MS, WALK_MAX_BYTES, type CarriedLetter, type MisdatedLetter, type WalkControl, FULL_ROUND_EVERY_MS, OFFER_AGAIN_MS, RESTART_PAUSE_MS, type RestPlace, type StayingLetter } from './mailbox-walk';

/** The mailbox owner's identity — needed to sign poll/ack requests (owner-auth). */
export interface OwnerIdentity {
  fingerprint: string;
  publicKeyArmored: string;
  privateKeyArmored: string;
  passphrase: string;
  /** One unlock per poll cycle, shared by the decryptors and the poll/ack signers; the caller drops it at cycle end. */
  cycle?: UnlockCycle;
  // §5 canonical-id: the identity's PQ public keys, threaded into the owner-auth bundle so the relay
  // can recompute the 64-hex canonical fingerprint. Absent for a classical identity (40-hex fp).
  kemPublicKey?: string;
  sigPublicKey?: string;
  // HNDL receive (custody ①, Peter #168173): the owner's ML-KEM-1024 SECRET (base64). The FE path
  // (buildConsumeDeps) instead sources this from loadPQKeys(fp) because the browser vault holds it;
  // a HEADLESS agent has no IndexedDB, so its custody→HeadlessOwner adapter MUST carry the secret
  // HERE (from MintSecret.mlkem1024Sec, uint8ToBase64) so buildHeadlessConsumeDeps can derive the
  // hybrid open-material (deriveOwnerHybridSecrets) and open inbound PQ-hybrid mail. Absent for a
  // classical identity → classical-only openers (per the loud-not-silent invariant: advertising a
  // kem PUB while this is absent must error LOUD, never silently ack+drop a hybrid blob).
  kemSecretKey?: string;
}


/** The store layer's typed accept refusal, read structurally here so consume-mailbox stays free of the IndexedDB module. */
function isIssuedCodeAcceptRefused(err: unknown): err is { reason: 'missing' | 'full' } {
  if (!err || typeof err !== 'object') return false;
  const e = err as { name?: unknown; reason?: unknown };
  return e.name === 'IssuedCodeAcceptRefusedError' && (e.reason === 'missing' || e.reason === 'full');
}

/** Decrypt an opaque relay blob to a SignedContactUpdate, or null if it isn't for us / is corrupt. */
export type EnvelopeDecryptor = (blob: string) => Promise<SignedContactUpdate | null>;

/** What the store returns for a known contact: the verify seam + the record to apply onto. */
export interface KnownContact {
  known: KnownContactIdentity;
  current: StoredContact;
}

/** The store operations the caller needs — injected so the pipeline stays IndexedDB-free + testable. */
export interface ContactStore {
  /** The receiver's last-verified identity + current record for `fingerprint`, or null if not in the book. */
  lookup(fingerprint: string): Promise<KnownContact | null>;
  /**
   * Persist an applied update. `changes` holds ONLY the keys the update changed (a removed key is present as undefined); the store merges it into
   * the record it holds NOW. It is not a replacement record: a full copy read at lookup would write back anything that changed since.
   * A store that decides on the record it holds when the write runs returns `{ applied: false }` when that record is blocked: nothing was
   * written and the update is dropped for good (see consumeOne). A store that returns nothing is taken to have written.
   */
  persist(id: string, changes: StoredContact): Promise<void | { applied: boolean }>;
  /**
   * Optional. Run a write unless a write that protects the owner holds the book. `deferred: true` means `run` was NOT run: the update
   * is left on the relay and applied on a later poll (not dropped). Omit = always write, as before.
   */
  guard?<T>(run: () => Promise<T>): Promise<{ deferred: true } | { deferred: false; value: T }>;
  /**
   * is the PERSON this stored row belongs to admitted (no row of theirs blocked, admit-person.ts admitsPersonOfRow)? Both production stores
   * (live-book-poll buildContactStore, headless asContactStore) implement it, pinned by a test. Omit (test fakes) = the row's own flag only.
   */
  admitsPerson?(current: StoredContact): Promise<boolean>;
}

/** Emitted after a successful apply so the live book repaints (reason:'live-apply' seam). */
export interface LiveApplyEvent {
  id: string;
  fingerprint: string;
  ignited: boolean;
}

/**
 * R1 RETURN-CHANNEL (KNOWN tier) — the pending-joiner routing seam (pinned by
 * joiner-response.e2e.test.ts). The mailbox is shared by TWO inbound message types encrypted to the
 * owner with the SAME openpgp envelope: contact.updates AND joiner-responses. They CANNOT be told apart
 * by "which decrypt returned non-null" — the contact-update decryptor DECRYPTS a joiner-response fine
 * (returns non-null) and would then drop it on its missing `envelope.fingerprint`, LOSING the joiner.
 * The only correct discriminator is WHICH VERIFY SUCCEEDS. This optional seam supplies the joiner-side
 * verify+accept so consumeOne can try it FIRST:
 *   • verify — try the RAW blob as a joiner-response (it decrypts internally + checks giver-binding,
 *     the solicited-gate oracle, Invariant-1, and the signature). Returns the KNOWN PendingJoiner, or
 *     null for anything that is not a solicited, well-signed joiner-response (→ fall through to the
 *     contact-update path). Injected pre-bound to the owner identity + a per-poll accept-oracle snapshot.
 *   • accept — surface a VERIFIED joiner as KNOWN (idempotent add) and record the (code, verified-fp)
 *     accept. Returns {ignited} for a fresh add, or null if the joiner is already in the book (a no-op
 *     that still acks/records). Kept crypto/IndexedDB-free here — the caller (live-book-poll) wires it.
 * Optional: a caller with no return channel (unit tests, legacy) omits it and behaves exactly as before.
 */
/** The tab's bounded memory of counted replies: a digest in, a yes or no out. */
export interface ReplayDigestMemory {
  has(digest: string): boolean;
  add(digest: string): void;
}

export interface JoinerResponseSeam {
  /** A PendingJoiner (a new, verified joiner), a JoinerReplay (the reply opened and was joiner-shaped but is not a new joiner: an AUTHENTICATED duplicate, or a classed failure) or null (anything else). */
  verify: (blob: string) => Promise<PendingJoiner | JoinerReplay | null>;
  accept: (pj: PendingJoiner) => Promise<{ ignited: boolean } | null>;
  /** A repeat of an answer already taken, with a set in it: it counts only while the person still waits at the Gate, and never brings anybody there. */
  acceptAgain?: (pj: PendingJoiner) => Promise<void>;
  /** Is this PROVEN sender on the block list? Asked before a genuine reply to a full or past link is counted: the count becomes a notice, and a blocked person must cause none. "Can't tell" is false: counted, as for
   *  anybody. A throw (a locked phone) leaves the reply on the relay. */
  onBlockList?: (fingerprint: string) => Promise<boolean>;
  /** Persist the replies of ONE ack chunk, per code (nonce) and class, in one write. Called BEFORE that chunk is acked; if it throws, the chunk's counted replies are not acked and come back at the next poll. Omit it and nothing is counted. */
  saveReplayCounts?: (counts: Record<string, JoinerReplayCounts>) => Promise<void>;
  /** What this tab has already counted (a digest of each reply's blob, never the relay's id, which the relay chooses), bounded. A reply is marked only AFTER its save succeeded, so a refused ack cannot count it twice. */
  countedDigests?: ReplayDigestMemory;
}

/**
 * OVER-WIRE NOTE routing seam (svrnty-note-v0) — the mailbox's THIRD inbound type. A note is sealed
 * to the owner with the SAME openpgp envelope as contact.updates + joiner-responses (seal.ts →
 * contact-update-envelope.ts pattern), so — exactly like a joiner-response — it DECRYPTS NON-NULL via
 * the contact-update decryptor below and would then be dropped on its missing `envelope.fingerprint`
 * → silently ack-DELETED. The always-on living-book poll would therefore EAT every over-wire note
 * before any inbox consumer saw it (the silent-loss). This seam routes notes FIRST, by their own
 * type-checked decryptor, so over-wire RECEIVE actually delivers.
 *   • verify — decrypt + type-check the blob as a note (noteOpenpgpDecryptor returns null for a
 *     non-note, incl. a contact.update/joiner → fall through to the contact-update path). Returns the
 *     NoteWireV0, or null. Does NOT authenticate — that's accept's job (the note can be forged until
 *     verifyNoteSender runs), mirroring sign-before-admit.
 *   • accept — authenticate (verifyNoteSender: public_key↔from_fingerprint + signature) THEN admit
 *     (in-book) THEN persist to the notes store (= acceptInboundNote). Returns the persisted note's
 *     ids for the inbox repaint, or null if DROPPED (unsigned / forged / stranger — silent I-1/I-2,
 *     the SAME custody as a stranger contact-update: terminal + acked, never echoed). THROWS only on
 *     a store I/O failure → retryable (putNote is idempotent on note_id, so redelivery re-persists
 *     harmlessly). Kept crypto/IndexedDB-free here — the caller (live-book-poll) wires it.
 * Optional: a caller that omits it keeps the exact prior behaviour (notes, if any, fall to the
 * contact-update path — i.e. the silent-loss; so the runtime binding MUST wire this once over-wire ships).
 */
export interface NoteResponseSeam {
  verify: (blob: string) => Promise<NoteWireV0 | null>;
  /** null = dropped for an unspecified reason (legacy; recorded as verify-failed). A DroppedNote says WHY, so the record is honest. */
  accept: (wire: NoteWireV0) => Promise<AcceptedNote | DroppedNote | ResendRequestTaken | null>;
}

/**
 * Why an opened note was not stored (#720 R1/R9). 'unverified' = the sender could not be authenticated (so no fingerprint is carried: F3);
 * 'not-in-book', 'ratchet-unopenable' (the frame's fault) and 'ratchet-local' (this device's fault: HELD, not acked) happen only AFTER
 * authentication, so `fp` is trustworthy there.
 */
export interface DroppedNote {
  dropped: 'unverified' | 'not-in-book' | 'ratchet-unopenable' | 'ratchet-local' | 'ratchet-desync';
  fp?: string;
  /** Why a ratchet frame did not open (a fixed token from DEAD_LETTER_CAUSES; the record keeps it only if it is on that list). */
  cause?: string;
}

/** The note was a restored phone's request (send-again.ts): dealt with or passed over, never stored, and no message is lost with it. */
export interface ResendRequestTaken {
  resendRequest: true;
}

/** The persisted note's handles, returned by the note seam's accept for the inbox live-repaint. */
export interface AcceptedNote {
  note_id: string;
  thread_id: string;
  from_fingerprint: string;
  /** Present (and true) when the sender was FROZEN (in the book and blocked) and the note was staged HELD: kept as evidence, shown nowhere. */
  held?: true;
}

/** Emitted after a note is persisted so the inbox repaints live (separate from the contact-book beat). */
export interface NoteLiveEvent {
  note_id: string;
  thread_id: string;
  from_fingerprint: string;
}

/**
 * DELIVERY-RECEIPT routing seam (svrnty-receipt-v1, the designated-verifier MAC receipt) — the mailbox's FOURTH inbound type, the SENDER
 * half of S62 (receipt-emit.ts is the recipient half). A receipt is a hybrid-sealed envelope like the others, so it would otherwise decrypt
 * NON-NULL via the contact-update decryptor and be dropped on its missing `envelope.fingerprint` → silently ack-DELETED. This seam routes a
 * receipt FIRST, by its own type-checked opener, so "Sent · unconfirmed." can actually resolve to "Delivered".
 *   • verify — open + type-check the blob as a v1 receipt (null for a non-receipt → fall through). Does NOT authenticate: the receipt names
 *     no sender and carries no signature, so nothing in it means anything until accept checks the MAC against the stored outbound note.
 *   • accept — recover the OUTBOUND note (getNote), take the per-note receipt key we stored, and verifyReceiptTag(rk, note_id, code, tag).
 *     ★ delivered=true is written ON EXACTLY ONE LINE (inside accept, only after the tag verified) — NEVER from a bare ack, a relay flag, or
 *     a signature. The key is deleted from the row in the same write. Returns the note's ids for the inbox repaint, or null if DROPPED
 *     (unknown note, inbound note, no stored key, wrong code, bad tag: silent, floor 'Sent' holds, NO false Delivered). THROWS only on store
 *     I/O → retryable (putNote is idempotent, so a redelivered receipt re-sets delivered harmlessly).
 * Optional: a caller that omits it keeps the exact prior behaviour (a receipt, if any, falls to the contact-update path).
 */
export interface ReceiptResponseSeam {
  verify: (blob: string) => Promise<ReceiptWireV1 | null>;
  accept: (wire: ReceiptWireV1) => Promise<AcceptedReceipt | null>;
}

/** The confirmed note's handles, returned by the receipt seam's accept for the inbox delivered-repaint. */
export interface AcceptedReceipt {
  note_id: string;
  thread_id: string;
  from_fingerprint: string; // the delivering recipient's fingerprint (for the repaint)
}

/**
 * GIVER'S SET routing seam: the giver's message that completes a link on the joiner's side (trust/giver-set-accept.ts). Asked ONLY on the v2 mailbox, and applied only when the gate
 * cleared the blob; on the v1 mailbox the type stays what it is to an older build, a quiet non-message.
 *   • verify: the parsed body, or null for anything else.
 *   • accept: 'taken' = committed, or nothing new in it; 'refused' = refused for what it is (consumed, never answered); 'undecided' = this device could not decide (it stays on the relay).
 */
export interface GiverSetSeam {
  verify: (blob: string) => Promise<GiverSetWire | null>;
  accept: (wire: GiverSetWire) => Promise<'taken' | 'refused' | 'undecided'>;
}

/**
 * LENS-PAYLOAD routing seam (lenses-v1.3, contract R7) — the mailbox's FIFTH inbound type. A lens
 * payload is sealed to the owner with the SAME hybrid envelope, so it would otherwise decrypt
 * NON-NULL via the contact-update decryptor (to a 2048-byte non-JSON cell) and be dropped on its
 * missing `envelope.fingerprint` → silently ack-DELETED. This seam routes it FIRST, by its own
 * type-checked opener (uniform 'lens' cell + payload header).
 *   • verify — open + type-check the blob as a lens payload. Returns the raw UNVERIFIED payload
 *     bytes, or null for a non-lens blob (a signed update is JSON, not a uniform cell — it can
 *     never eat one). Does NOT authenticate — the fp inside is attacker-chosen until the MAC verifies.
 *   • accept — custody whitelist + the directional pair-MAC, then apply (hello → capability record;
 *     methods → contact record). Returns which lens outcome it reached, or null if DROPPED
 *     (unverified / stranger / blocked — silent, the SAME custody as a stranger contact-update).
 *     THROWS only on store I/O → retryable.
 * Optional: a client that omits it (an OLD CLIENT) keeps the exact prior behaviour — a lens blob
 * falls to the contact-update path, fails the JSON parse, and is dropped: it does not crash and it
 * never shows a partial card as complete (R7).
 */
export interface LensResponseSeam {
  verify: (blob: string) => Promise<Uint8Array | null>;
  accept: (wire: Uint8Array) => Promise<
    | { applied: true; id: string; fingerprint: string; ignited: boolean }
    | { hello: true }
    | { stale: true }
    | { held: true } // R2b (v1.10): receiver-side hold — NOT acknowledged; the relay keeps the envelope and the next poll re-runs it
    | { refused: 'method-cap' | 'shared-slot'; fingerprint: string } // R8a: MAC-verified refusals, own reasons
    | null
  >;
}

/** Emitted after a receipt is verified + the note marked delivered, so the inbox repaints the status. */
export interface ReceiptLiveEvent {
  note_id: string;
  thread_id: string;
  from_fingerprint: string;
}

/**
 * THE ONE ACK DOOR (#720 R1). consume never asks the relay to delete an envelope that did not become a stored message unless a
 * metadata-only record of it was committed FIRST. `record` THROWS if it cannot commit (store locked, write failed): the envelope then
 * stays on the relay. `clear` removes the record of an envelope that has since opened (R5), and also throws on failure.
 * Omit the sink and consume behaves as before (no records): the headless agent path, which has no IndexedDB.
 */
export interface DeadLetterSink {
  record(row: DeadLetterRow): Promise<DeadLetterRow>;
  clear(envelopeId: string): Promise<void>;
  /** Once per poll, after records were written (retention pruning). Best effort: a failure here never affects what is acked. */
  settle?(): Promise<void>;
  /** R2: envelopes a user's session reset released (record key -> contact fp). Read once per poll; each is recorded as session-reset and acked WITHOUT being opened. Best effort: if it throws, the frames just stay held. */
  releasedByReset?(): Promise<ReadonlyMap<string, string>>;
  /** Optional STAGING: when present, record()/clear() may only buffer, and flush() commits them. consume-mailbox calls it before every
   *  ack chunk and acks the chunk only if it resolved. */
  flush?(): Promise<void>;
}

/**
 * #712: one store write per ack chunk (headless). Mutations the seams make after enter(key) belong to that envelope; commit() writes
 * everything since the last commit in ONE write and only then may that chunk be acked. commit() THROWS when the write fails: none of
 * the chunk is acked. A commit returns the keys whose note a re-apply refused (sender blocked meanwhile, C2). isStored is the C1
 * dedupe: an envelope a previous commit already holds is acked without being opened again. Omit it and consume is unchanged (FE).
 */
export interface ChunkTxn {
  enter(key: string | null): void;
  isStored(key: string): boolean;
  stored(key: string): void;
  acked(keys: string[]): void;
  commit(live?: ListingScope): { refused: string[] };
  /** After a COMPLETE walk: `keys` are all letters it saw; forget every other entry of its scope. Its own step, because by then there is usually nothing left to commit. */
  prune?(live: ListingScope): void;
  abort(): void;
}

/**
 * A clean poll's WHOLE listing (#712 C1 bound, Flint #2417): the keys of every envelope it returned, and the relay + mailbox they belong
 * to. Only built from a 2xx array reply, so a refused or unreadable poll can never prune.
 */
export interface ListingScope {
  scope: string;
  /** null = the walk has not seen the whole mailbox (yet): nothing of this scope may be forgotten, whatever its age. */
  keys: ReadonlySet<string> | null;
}

/** Which relay + mailbox a dedupe key belongs to: a dedupe key is `<scope>.<id hash>`, so a listing prunes only its own scope. */
export function envelopeDedupeScope(relayBase: string, mailboxId: string): string {
  return bytesToHex(sha256(utf8ToBytes(`svrnty:applied-envelope-scope:v1|${relayBase}|${mailboxId}`)));
}

/**
 * The C1 dedupe key: which relay, which mailbox, which relay-assigned id (#2312: stable across redelivery) AND which blob (#737). Hashed,
 * so an attacker-chosen id is never stored as-is (E1). null for an id or blob that is not a string: such an envelope is never deduped, it
 * takes the normal path. Trusting the relay's id here adds nothing a relay can't already do: it can withhold or delete any envelope.
 * #737 (Archie lane:svrnty #3222, Flint #3224): the blob's hash is in the key, so a REUSED id (sequential ids, a wiped DB that reissues,
 * a buggy satellite or peer relay) with a different blob gets a different key and is OPENED, never acked unopened: id reuse now fails
 * LOUD (an extra open, logged) instead of SILENT. The new dependency, the mirror image: a relay must return a stored blob byte-identical
 * until ack or expiry (ours does: INSERT once, SELECT as stored, no UPDATE; mailbox-store.ts), or a true redelivery is opened again.
 * v2 preimage: entries written under v1 (id only) can't match a v2 key. Under G-RO-5 an own-scope v1 entry is then absent from every
 * listing's keys, so the next commit prunes it; other scopes' v1 entries age out at APPLIED_TTL_MS.
 */
export function envelopeDedupeKey(relayBase: string, mailboxId: string, envelopeId: unknown, blob: unknown): string | null {
  if (typeof envelopeId !== 'string' || typeof blob !== 'string') return null;
  const blobHash = bytesToHex(sha256(utf8ToBytes(blob)));
  const id = bytesToHex(sha256(utf8ToBytes(`svrnty:applied-envelope:v2|${relayBase}|${mailboxId}|${envelopeId}|${blobHash}`)));
  return `${envelopeDedupeScope(relayBase, mailboxId)}.${id}`;
}

export interface ConsumeDeps {
  owner: OwnerIdentity;
  decrypt: EnvelopeDecryptor;
  store: ContactStore;
  joiner?: JoinerResponseSeam; // R1 return-channel (KNOWN tier); omit to disable joiner routing
  note?: NoteResponseSeam; // over-wire note routing; omit → notes fall to contact-update path (silent-loss)
  receipt?: ReceiptResponseSeam; // delivery-receipt routing; omit → receipts fall to contact-update path (silent-loss)
  carrier?: CarrierSeam; // the update carrier's letters; v2 mailbox only (never asked without deps.v2); omit → a quiet non-message
  giverSet?: GiverSetSeam; // the giver's set; v2 mailbox only (never asked without deps.v2); omit → a quiet non-message
  lens?: LensResponseSeam; // lenses-v1.3 routing (flag-off draft); omit → lens cells drop via the contact-update path (the safe old-client behaviour, R7)
  relayBase?: string; // default '/api/relay'
  fetchImpl?: typeof fetch; // default global fetch (inject for tests)
  openLegs?: OpenLegCounter; // #720: the counter the openers bump; consume reads it per poll (omit = opened_* stay 0)
  /** Layer 3 hop trail (headless only): told, by the RELAY's envelope id, which envelopes were listed, dropped (recorded + acked: told only
   *  after that envelope's ack returned 2xx) or held (told once its held row is durable). Omit = no-op (FE). It can never change what is
   *  consumed or acked: a throw from it is swallowed. */
  onHop?: (hop: 'polled' | 'dropped' | 'held', envelopeId: string, reason?: DeadLetterReason) => void;
  adoptCounts?: AdoptCounter; // #720 R5: stored notes the session-adopt replay guard ignored for being future-dated (omit = adopt_future_ignored is absent)
  emit?: (event: LiveApplyEvent) => void; // live-beat seam (contact book)
  emitNote?: (event: NoteLiveEvent) => void; // inbox-repaint seam (over-wire notes)
  emitReceipt?: (event: ReceiptLiveEvent) => void; // inbox delivered-repaint seam (delivery receipts)
  now?: () => string; // ISO timestamp source (inject for determinism)
  // ③ HNDL receive gate (Flint): true iff the owner ADVERTISES a kem pub but NO ML-KEM secret could be
  // derived (OwnerIdentity.kemPublicKey present && deriveOwnerHybridSecrets → undefined). Set by the deps
  // builders (buildConsumeDeps / buildHeadlessConsumeDeps). When true, consumeOne treats a hybrid-package
  // blob it cannot open as RETRYABLE (loud), never terminal — so inbound hybrid is never silently lost
  // while the secret is transiently missing (locked session / Athena-① pending). Undefined ⇒ status quo.
  // May be a lazy check (FE: the secret is only derived once a hybrid blob arrives); consumeOne awaits it per hybrid blob.
  hybridSecretMissing?: boolean | (() => Promise<boolean>);
  // #720: called once per CLEAN poll with the number of blobs kept because this device cannot open them yet (0 clears the notice).
  // Counts only that case; a terminal drop is not "held". Never called for a refused poll or an ended unlock cycle.
  // `expiresAt` (ISO) is the EARLIEST relay deadline among the held envelopes, present only when EVERY held envelope carried a valid one:
  // one "kept until" date has to be true for every message the count includes, and a missing or malformed date proves nothing.
  // `atLeast`: this poll did not see the whole mailbox, so the count may raise a notice but never lower or clear one.
  emitHeld?: (count: number, info?: { expiresAt?: string; atLeast?: true }) => void;
  deadLetter?: DeadLetterSink; // #720: record-before-ack for everything that did not become a stored message
  // When a held ratchet-DESYNC envelope is retried (the wait doubles with each failed try, up to an hour). Omit = retried every poll.
  holdBackoff?: HoldBackoff;
  chunk?: ChunkTxn; // #712: one store write per ack chunk, written before the chunk is acked; omit = a write per mutation (as before)
  outOfTime?: () => boolean; // #712: checked before each envelope of the main pass and once per heal round (L-318b); true = stop, commit + ack what was consumed, leave the rest (`deferred`)
  walk?: WalkControl; // the limits of this round and what the poller keeps between rounds; omit = the 20 s budget only
  v2?: ConsumeV2; // the v2 mailbox of this cycle (2B-4b-2); absent = the v1 mailbox, byte-for-byte as before
}

/**
 * What the v2 gate decided about one blob (the transport's verdict, by shape: consume never imports the transport). POLICY: refused for what it is
 * (acked, counted, no record) except the reasons 'epoch-window' and 'pass-full', which are counted and NOT acked up to MISDATED_MAX letters of one pass, both kinds together (`passId`: whose it is). FAULT: this device could not decide (never acked, retried).
 * LEFT: another tab of this device takes letters of this type (never acked; no refusal and no fault, so it is held against nobody).
 */
export type ConsumeV2Verdict = { kind: 'accepted' } | { kind: 'policy'; reason: string; passId?: string } | { kind: 'fault'; cause: 'book' | 'dedupe' | 'opener' | 'gate' | 'clock' } | { kind: 'left' };

/** The v2 mailbox seam of one poll cycle: its id, its two signers, and the gate's verdict per blob. Absent = the v1 mailbox exactly as before. */
export interface ConsumeV2 {
  readonly mailboxId: string;
  signPoll(now: number): Promise<Record<string, string>>;
  signAck(envelopeIds: string[], now: number): Promise<Record<string, string>>;
  /**
   * The gate's verdict for this blob. { kind: 'accepted' } = the gate CLEARED it (a live, unblocked pass holder). null = UNSEEN: the gate never decided this blob (e.g. the open
   * died before the gate, or a path that never reaches the session); an unseen blob is never treated as cleared. Called EXACTLY ONCE per consumeOne call (the session counts on every call).
   */
  /** One string for the passes this book has now and its restore mark; null = they can't be read. A changed one voids every "unknown pass" said before. */
  passKey?: () => Promise<string | null>;
  verdictOf(blob: string): ConsumeV2Verdict | null;
  /** Policy drops by reason since the last call (numbers only), then cleared. */
  takeCounts(): Record<string, number>;
  /** Created ONCE per poller, outlives a cycle (the session does not). */
  readonly attribution: AttributionBook;
  /**
   * True for a while after a restore (identity/client-store.ts readRestoreMark): a letter under a pass this book does not have is HELD, not acked. The backup may be older than the
   * link it came through, and a newer backup restored on top brings the pass. Bounded by HELD_UNKNOWN_MAX / HELD_UNKNOWN_MAX_BYTES, oldest first.
   */
  readonly holdUnknownPass?: boolean;
  /** The epoch a letter's date is judged by, now. Absent = letters outside the window simply wait for the next full round. */
  epoch?(): number;
  /** True when this tab can take letters it left for another one: they are asked for again at once, not at the next full round. It is the gate session's own answer, never a second question. Absent or a throw = no. */
  takesLeft?(): boolean;
  /**
   * The persisted replay claim (optional: absent = the in-memory store, nothing to bind or settle). bind tells the session which APPLIED-ENVELOPE id (relay, mailbox, relay envelope id, blob hash) a blob
   * has, BEFORE the verdict is asked: the claim's env. settle turns the claim pending -> done for a blob, called AFTER the envelope's apply is durable and BEFORE its ack; it REJECTS on failure, and
   * then the id is not acked (it stays on the relay and is retried). A blob the session did not claim is a no-op.
   */
  bind?(blob: string, env: string): void;
  settle?(blob: string): Promise<void>;
}

/** At most half of the smallest mailbox a relay gives (an older one: 1000 letters, 16 MiB) may be letters held under an unknown pass, so letters under a known pass always have room. */
export const HELD_UNKNOWN_MAX = 500;
export const HELD_UNKNOWN_MAX_BYTES = 8 * 1024 * 1024;

/**
 * So many letters of ONE pass may wait at the relay because their date is outside the window, or because that pass holds its share of a replay store under pressure ('pass-full'); every later one of that pass is acked unread. Without it one
 * linked person could fill the mailbox with letters dated ahead, and nobody else's would get in. The FIRST ones stay, in the relay's order: a letter that
 * was kept is not let go later for a newer one, and a round from the start finds the same ones again. A letter this device could not judge for a while gets
 * room beside those, for as many again: whoever came in meanwhile stays, too, and a fault that hit the whole mailbox does not switch the bound off.
 */
export const MISDATED_MAX = 20;

/** Which held letters are over the bound: the oldest first (the relay lists a mailbox oldest first), until the rest fits. Pure. */
export function heldUnknownOverflow<T extends { bytes: number }>(oldestFirst: readonly T[], max: number = HELD_UNKNOWN_MAX, maxBytes: number = HELD_UNKNOWN_MAX_BYTES): T[] {
  let count = oldestFirst.length;
  let bytes = oldestFirst.reduce((n, e) => n + e.bytes, 0);
  const out: T[] = [];
  for (const e of oldestFirst) {
    if (count <= max && bytes <= maxBytes) break;
    out.push(e);
    count -= 1;
    bytes -= e.bytes;
  }
  return out;
}

export interface ConsumeSummary {
  polled: number;
  applied: number;
  ignited: number;
  notes: number; // over-wire notes persisted to the inbox (distinct from contact-book applies)
  delivered: number; // delivery receipts verified → outbound notes marked delivered (the "Delivered" graduation)
  dropped: number; // rejected/undecryptable/not-in-book — silently
  held: number; // #720: hybrid packages KEPT on the relay because no kem secret is derivable yet (also counted in `dropped`, as before)
  deadLettered: number; // #720: terminal envelopes whose metadata record was committed, then acked
  unrecorded: number; // #720: terminal/opened envelopes NOT acked because their record could not be committed (or cleared): left on the relay
  /**
   * #720 ruling (c): how many envelopes THIS poll consumed as a LOSS (not a message, not benign), per reason. Counted when the envelope enters
   * the ack list, so it is exactly once per envelope even if its record failed on an earlier poll, and it counts WITHOUT a sink: headless
   * pollers (no IndexedDB, no records) still see their losses. Counts only, never an id. Held envelopes count as 'missing-key' only when released.
   */
  lost: Partial<Record<DeadLetterReason, number>>;
  /**
   * #720 (Archie #2032, Flint #2031): how many opens this poll succeeded on each LEG of the dual-read opener. The classical leg is a
   * compatibility fallback that may only be removed once every active sender shows 0 here over 7 days. Counts only, snake_case on purpose
   * (the ward allowlist in devin_quarantine names exactly these keys). Always present; 0 when no counter was wired.
   */
  opened_hybrid: number;
  opened_classical: number;
  /** #720 R5: stored notes the session-adopt replay guard ignored this poll because they were dated beyond now + 5 min. Counts only; absent when no counter was wired. */
  adopt_future_ignored?: number;
  released: number; // #720: held envelopes past the keep bound (50 / 7 days): their record was committed, then they were acked
  acked: number;
  deduped?: number; // #712 C1: redelivered envelopes a previous commit already holds, acked WITHOUT opening (present when chunk is wired)
  incomplete?: true; // this poll did not see the whole mailbox (more is waiting, or a later page was refused): never "Caught up."
  deferred?: number; // #712: envelopes left on the relay because the pass ran out of time (present when outOfTime is wired)
  gateRefused?: Record<string, number>; // v2 only: envelopes the gate refused this poll, by reason (numbers only; 'epoch-window' is counted but NOT acked, 'window-full' = those of them that were acked, over MISDATED_MAX, 'undecodable' = dropped after K attributed throws)
  gateFaults?: Record<string, number>; // v2 only: envelopes this device could not decide this poll, by cause (numbers only; never acked)
  heldUnknownPass?: number; // v2 only, after a restore: letters left on the relay because this backup has no pass for them (a number only)
  rejected?: number; // HTTP status when the poll request itself was refused (e.g. 401 owner-auth), or a 2xx whose body was not a list; absent on a clean poll — a rejected poll is NOT an empty mailbox
}

/**
 * What a terminal outcome IS. `benign` = the content is already stored or it was never a message (named, test-pinned list in
 * dead-letter.ts): acked with no record. Anything else is a LOSS and gets a record committed before the ack.
 */
export type TerminalClass = { benign: BenignTerminal } | { reason: DeadLetterReason; fp?: string; cause?: string };

/**
 * Lenses dispatch: a MAC-VERIFIED refusal maps to its own dead-letter reason — and the fingerprint
 * is dropped HERE, at dispatch, not left to the dead-letter row gate downstream: the pair-MAC is
 * classical-only, so a stored fp would be an attacker-placed name on a loss record (the visible
 * stopped state names the contact through the seam instead). Named + exported so a test can pin
 * the DISPATCH — the row gate is a second wall, not the only one (review-4 T1).
 */
export function lensTerminalClass(res: { refused: 'method-cap' | 'shared-slot'; fingerprint: string }): TerminalClass {
  return { reason: res.refused === 'method-cap' ? 'lens-method-cap' : 'lens-shared-slot' };
}

type Outcome =
  | { kind: 'applied'; event: LiveApplyEvent }
  | { kind: 'note'; event: NoteLiveEvent } // over-wire note persisted → ack + inbox repaint (NOT a book beat)
  | { kind: 'receipt'; event: ReceiptLiveEvent } // delivery receipt verified → note marked delivered → ack + inbox repaint
  | { kind: 'terminal'; cls: TerminalClass; replay?: { code: string; key: 'spent' | 'forged' | 'failed' } } // permanently invalid (bad sig, stale, not-for-me, not-in-book) → ack, after its record if it is a loss
  | { kind: 'retryable'; future?: { fp: string; version: number; places: string[] } /* a contact update numbered ahead of this device's clock */; left?: true /* for another tab: moves no counter */; unknownPass?: true; misdatedOf?: string /* outside the date window, or over its share of the replay store, under this pass */; needsKey?: true; v2fault?: 'book' | 'dedupe' | 'opener' | 'gate' | 'clock' } // e.g. epoch-ahead-needs-lineage; v2fault = this device could not decide a v2 envelope → leave for a later poll after lineage catch-up
  | { kind: 'held'; reason?: 'missing-key' | 'ratchet-local' | 'ratchet-desync'; fp?: string; cause?: string }; // #720: a hybrid package this owner cannot open YET (no derivable kem secret): retryable AND counted, so the UI can say so

/** Layer 3: tell the optional hop-trail hook. Fail-open: it can never affect consume. */
function hop(deps: ConsumeDeps, kind: 'polled' | 'dropped' | 'held', id: unknown, reason?: DeadLetterReason): void {
  if (!deps.onHop || typeof id !== 'string') return;
  try {
    deps.onHop(kind, id, reason);
  } catch {
    /* the trail is fail-open */
  }
}

/**
 * Poll the owner's mailbox once, consume every pending envelope through verify→apply→persist, ack the
 * ones that reached a terminal state (applied or permanently-invalid — silently), and leave retryable
 * ones for a later poll. Returns a summary. Never throws on a single bad envelope — one poisoned
 * message cannot wedge the channel.
 */
/** The relay's page size in letters (mailbox-store.ts POLL_PAGE_ROWS). A longer first answer comes from a relay that does not know pages: it is the whole mailbox. */
export const MAILBOX_PAGE_ROWS = 48;
const PLACE_ID_MAX = 200;

/** `id` as the place to go on from (`after=`), or null when it can't be one: not a string, empty, too long, or not encodable. Relay-chosen, so checked. */
export function placeParam(id: unknown): string | null {
  if (typeof id !== 'string' || id.length === 0 || id.length > PLACE_ID_MAX) return null;
  try {
    return encodeURIComponent(id);
  } catch {
    return null; // half a surrogate pair
  }
}

export async function consumeInboundContactUpdates(deps: ConsumeDeps): Promise<ConsumeSummary> {
  try {
    return await consumeOnce(deps);
  } finally {
    deps.chunk?.abort(); // #712: an exit mid-chunk (a throw) writes nothing of it; after the last commit nothing is open (no-op)
  }
}

async function consumeOnce(deps: ConsumeDeps): Promise<ConsumeSummary> {
  const relayBase = deps.relayBase ?? '/api/relay';
  const doFetch = deps.fetchImpl ?? fetch;
  const now = deps.now ?? (() => new Date().toISOString());
  const mailboxId = deps.v2 ? deps.v2.mailboxId : deriveMailboxId(deps.owner.fingerprint); // v2: the blinded mailbox of this cycle (2B-4b-2); its signers replace the v1 signers below
  const summary: ConsumeSummary = { polled: 0, applied: 0, ignited: 0, notes: 0, delivered: 0, dropped: 0, held: 0, deadLettered: 0, unrecorded: 0, released: 0, lost: {}, opened_hybrid: 0, opened_classical: 0, acked: 0 };
  deps.openLegs?.take(); // discard anything counted outside a poll: a poll reports only its own opens
  deps.adoptCounts?.take();
  const v2c: V2Cycle | undefined = deps.v2 ? { healthy: false, faults: {}, refused: {} } : undefined;
  const resolvedIds = new Set<string>(); // v2: ids decided this cycle (stored or consumed): the attribution book forgets them

  // 1) Poll as owner (signed request — the bare GET occupancy oracle is closed server-side), one page at a time. Every page is its own signed request.
  // expires_at is the relay's own deletion time for the envelope (additive on the poll; absent from an older relay). Untrusted: only
  // ever compared and handed on, never used to decide whether a blob is consumed.
  type Envelope = { envelope_id: string; blob: string; expires_at?: unknown };
  const clock = deps.walk?.clock ?? monotonicMs;
  const startedAt = deps.walk?.startedAt ?? clock();
  const share = deps.walk?.share;
  const spent = (part = 1): boolean => clock() - startedAt >= WALK_BUDGET_MS * part;
  const askPage = async (after: string, signal?: AbortSignal): Promise<Response> => {
    const pollHeaders = deps.v2 ? await deps.v2.signPoll(Date.now()) : await signMailboxPollRequest({
      mailboxId,
      fingerprint: deps.owner.fingerprint,
      publicKeyArmored: deps.owner.publicKeyArmored,
      privateKeyArmored: deps.owner.privateKeyArmored,
      passphrase: deps.owner.passphrase,
      cycle: deps.owner.cycle,
      kemPublicKey: deps.owner.kemPublicKey,
      sigPublicKey: deps.owner.sigPublicKey,
      now: Date.now(),
    });
    share?.use();
    return doFetch(`${relayBase}/queue?mailbox_id=${encodeURIComponent(mailboxId)}&after=${after}`, { headers: pollHeaders, ...(signal ? { signal } : {}) });
  };
  if (share && share.free() < PAGE_COST) {
    summary.rejected = 429; // this app's own limit: the same as a relay that is busy (quiet, and the poller waits longer)
    return summary;
  }
  // What the passes of this book were when the round began: the verdict "unknown pass" is only as old as this. null = can't be read.
  const passKey = deps.v2?.passKey ? await deps.v2.passKey() : '';
  const kept = deps.walk?.memory?.open(mailboxId);
  const places = kept?.places && kept.places.passKey === passKey ? kept.places : null;
  if (kept?.places) kept.save(places && { ...places, lapFirst: !places.lapFirst }); // strictly in turn while no round gets to its second half, however this one ends
  const sink = deps.deadLetter;
  let resetReleased: ReadonlyMap<string, string> = new Map();
  if (sink?.releasedByReset) {
    try {
      resetReleased = await sink.releasedByReset();
    } catch {
      /* best effort: the frames stay held and are released on a later poll */
    }
  }
  const rest = !deps.walk?.whole && kept?.rest?.passKey === passKey ? kept!.rest : null;
  let short = rest !== null && !(await wantsFullRound(rest, deps, clock(), Date.parse(now()), (id) => resetReleased.has(recordKeyFor(id) ?? '')));
  const epochAtStart = deps.v2?.epoch?.();
  const freeAtStart = share?.free() ?? Infinity;
  const res = await askPage(encodeURIComponent(short ? rest!.tail : places ? (places.lapFirst ? places.lap : places.tail) : ''));
  if (!res.ok) {
    summary.rejected = res.status;
    return summary;
  }
  const envelopes = (await res.json()) as Envelope[]; // the first page
  if (!Array.isArray(envelopes)) {
    summary.rejected = res.status; // an answer that isn't a list is not an empty mailbox (Archie #2401)
    return summary;
  }
  if (envelopes.some((e) => rest?.letters.has(e?.envelope_id))) short = false; // the relay no longer holds that place and answered from the start: this is the first page of a full round
  let takenIn = 0; // bytes of letters, counted only where the byte limit applies (a round with a memory)
  const listed: Envelope[] = []; // everything this walk listed, in the relay's order
  const txn = deps.chunk;
  if (txn) summary.deduped = 0;
  if (deps.outOfTime) summary.deferred = 0;
  const keyOf = (e: { envelope_id?: unknown; blob?: unknown } | null | undefined) => (txn && e ? envelopeDedupeKey(relayBase, mailboxId, e.envelope_id, e.blob) : null);
  // an /ack names ids only: every listed key behind an id (#737: a reused id with two blobs in one listing has TWO keys; the ack drops both)
  // Each envelope's key is derived ONCE, here, and handle() reuses it (Apollo #3370): the key hashes the whole blob (noble sha256, ~0.5 ms per
  // 4 KB) and this pass runs BEFORE the time budget applies, so a second derivation per envelope doubled an unbudgeted cost on a full mailbox.
  const keyByEnv = new Map<unknown, string | null>();
  const keysById = new Map<string, string[]>();
  const blobsById = new Map<string, string[]>(); // v2 persisted claim: the blobs behind each id, so an acked id's claims can be settled
  const listedById = new Map<string, number>(); // see ackWhenAllTwinsDone
  // Every page passes here once, before any of it is opened.
  const takeIn = (page: readonly Envelope[]) => {
    summary.polled += page.length;
    for (const e of page) {
      listed.push(e);
      if (kept) takenIn += typeof e?.blob === 'string' ? e.blob.length : 0;
      hop(deps, 'polled', e?.envelope_id);
      if (typeof e?.envelope_id === 'string') listedById.set(e.envelope_id, (listedById.get(e.envelope_id) ?? 0) + 1);
      const k = keyOf(e);
      keyByEnv.set(e, k);
      if (deps.v2 && (deps.v2.bind || deps.v2.settle) && typeof e?.envelope_id === 'string' && typeof e.blob === 'string') {
        // The browser passes no chunk, so keyOf is null there: the applied-envelope id is derived here (it is pure) and reused when a chunk exists. It names the claim's env; never a relay id alone.
        const envId = k ?? envelopeDedupeKey(relayBase, mailboxId, e.envelope_id, e.blob);
        if (envId && deps.v2.bind) deps.v2.bind(e.blob, envId);
        const bs = blobsById.get(e.envelope_id);
        if (bs) bs.push(e.blob);
        else blobsById.set(e.envelope_id, [e.blob]);
      }
      if (k === null || typeof e.envelope_id !== 'string') continue;
      const ks = keysById.get(e.envelope_id);
      if (ks) ks.push(k);
      else keysById.set(e.envelope_id, [k]);
    }
  };
  // Only a COMPLETE walk may say what the mailbox no longer holds. Until then a commit keeps every entry of this mailbox (keys: null).
  const scope = envelopeDedupeScope(relayBase, mailboxId);
  const notWhole: ListingScope = { scope, keys: null };

  // 2) Consume each envelope independently; flush acks in 20-id chunks so
  //    (a) no /ack header ever crosses the ~16KB HTTP 431 edge cap, and
  //    (b) a deep backlog drains incrementally even under a 55s poll timeout.
  const ACK_CHUNK = 20;
  // A STAGING sink (one with flush(), e.g. the headless file sink) buffers record()/clear() and commits them in ONE write before each ack
  // chunk, so a backlog of N losses costs at most ceil(N/20) writes, not N (Archie #189076, Flint C1). Record-before-ack still holds: a
  // chunk is acked only after flush() succeeded. If flush() throws, NOTHING in that chunk is acked (it stays on the relay for a later poll)
  // and every staged record in it is re-counted from deadLettered to unrecorded. A sink without flush() (the FE) writes in record() as before.
  const stagedRecords = new Set<string>();
  // Layer 3 R2 (Hypatia #3123, Flint #3124): a trail hop states an event, so it is written only once that event is TRUE. 'dropped' =
  // recorded AND acked: queued when the row is staged, told only after ITS envelope's ack chunk returns 2xx (after the flush, so the row is
  // durable). A failed store save / flush / ack leaves the envelope on the relay and writes no 'dropped'. 'held' is told after settle().
  const pendingDrop = new Map<string, DeadLetterReason>();
  // Joiner replies waiting for the save that must come before their ack: per envelope id, the code and class and a digest of the blob. A Map: the code is chosen by whoever sent the reply.
  const stagedReplays = new Map<string, Array<{ code: string; key: 'spent' | 'forged' | 'failed'; digest: string }>>();
  const countedHere = new Set<string>(); // the fallback memory for a seam that brings none: this pass only
  let fits = false; // see the end of the walk
  const ackedIds = new Set<string>();
  let stuck = false; // a store write, a record write or an ack failed: no further page is asked for (going on would open letters that can't be cleared)
  const flushAckChunk = async (chunk: string[]) => {
    if (chunk.length === 0 || deps.owner.cycle?.ended) return;
    const staging = deps.deadLetter?.flush;
    if (staging) {
      try {
        await staging.call(deps.deadLetter);
      } catch (err) {
        for (const id of chunk) {
          if (stagedRecords.delete(id)) {
            summary.deadLettered--;
            summary.unrecorded++;
          }
        }
        console.error('[return-channel] could not commit dead-letter records (chunk left on the relay):', err instanceof Error ? err.message : 'error');
        stuck = true;
        return;
      }
      for (const id of chunk) stagedRecords.delete(id);
    }
    const ackHeaders = deps.v2 ? await deps.v2.signAck(chunk, Date.now()) : await signMailboxAckRequest({
      mailboxId,
      envelopeIds: chunk,
      fingerprint: deps.owner.fingerprint,
      publicKeyArmored: deps.owner.publicKeyArmored,
      privateKeyArmored: deps.owner.privateKeyArmored,
      passphrase: deps.owner.passphrase,
      cycle: deps.owner.cycle,
      kemPublicKey: deps.owner.kemPublicKey,
      sigPublicKey: deps.owner.sigPublicKey,
      now: Date.now(),
    });
    share?.use();
    const ackRes = await doFetch(`${relayBase}/ack`, {
      method: 'POST',
      headers: { ...ackHeaders, 'content-type': 'application/json' },
      body: JSON.stringify({ mailbox_id: mailboxId, envelope_ids: chunk }),
    });
    if (ackRes.ok) {
      summary.acked += chunk.length;
      for (const id of chunk) ackedIds.add(id);
      txn?.acked(chunk.flatMap((id) => keysById.get(id) ?? []));
      for (const id of chunk) {
        const r = pendingDrop.get(id);
        if (r === undefined) continue;
        pendingDrop.delete(id);
        hop(deps, 'dropped', id, r); // R2: recorded (flushed above) and acked: now it is true
      }
    } else stuck = true;
  };

  // Nothing is added to `toAck` in the consume loop itself: each envelope that may be acked goes through THE ACK DOOR below, which decides
  // WHAT must happen first (#720 R1: no ack of an envelope that did not become a stored message without a committed record of it).
  type Need = 'none' | 'clear' | { reason: DeadLetterReason; fp?: string; cause?: string };
  const heldNow: Array<{ id: string; blob: string; expiresAt: unknown; reason: 'missing-key' | 'ratchet-local' | 'ratchet-desync'; fp?: string; cause?: string }> = [];
  const toAck: string[] = [];
  // #737 R1 (Flint lane:svrnty #3249): an /ack names IDS only, and a relay that acks by id deletes EVERY envelope listed under that id. So
  // an id is queued for ack only once EVERY listed envelope behind it reached a terminal ack decision this pass (the door, or a release past
  // the keep bound); a twin deferred by the time budget, held, or kept on the relay by a failed record keeps the id unacked (the finished
  // twin's key is committed, so the next poll dedupes it and finishes the other). Unique ids (our relay refuses a duplicate (mailbox, id)
  // deposit, mailbox-store.ts) behave exactly as before: one listing, one decision, one push.
  // It counts DECISIONS, not distinct keys, on purpose (Flint #3264): the IDENTICAL envelope listed twice (same id AND blob = same v2 key)
  // still gets acked, because the second copy dedupes as 'cleared', which is a decision; a distinct-key count would hold that id forever.
  // It relies on each listed envelope reaching at most ONE terminal decision (the door's structure); the "acked twice" mutant pins that side.
  const doneById = new Map<string, number>();
  const ackWhenAllTwinsDone = (id: string) => {
    const n = (doneById.get(id) ?? 0) + 1;
    doneById.set(id, n);
    if (n === (listedById.get(id) ?? 1)) toAck.push(id);
  };
  const bump = (r: DeadLetterReason) => {
    summary.lost[r] = (summary.lost[r] ?? 0) + 1;
  };
  // #712 S1: a chunk is written BEFORE it is acked. false = the write failed: ack none of these `pending` (left on the relay, `unrecorded`).
  // The consumed-counters of a chunk that was never written go back to the last commit (Apollo #2429): it counts as `unrecorded` only.
  // PINNED ORDER per ack chunk (Flint #189113/#189122): store save (txn.commit) → dead-letter flush (flushAckChunk) → ack. No ack if either
  // write fails. A failed store save leaves the chunk's dead-letter ops STAGED (the sink keeps them for its next flush) and the chunk UNACKED.
  type Committed = Pick<ConsumeSummary, 'applied' | 'ignited' | 'notes' | 'delivered' | 'dropped' | 'deduped' | 'lost'>;
  const snapshot = (): Committed => ({ applied: summary.applied, ignited: summary.ignited, notes: summary.notes, delivered: summary.delivered, dropped: summary.dropped, deduped: summary.deduped, lost: { ...summary.lost } });
  let committed = snapshot();
  // The envelopes whose note a re-apply may refuse at commit (C2), by dedupe key: what a loss row for it needs (the fp is authenticated).
  const notesByKey = new Map<string, { id: string; blob: string; fp: string }>();
  // `ids` = the envelopes this commit covers that are about to be acked. An id dropped from it here is NOT acked (stays on the relay).
  const commitChunk = async (ids: string[]): Promise<boolean> => {
    if (!txn) return true;
    let refused: string[];
    try {
      refused = txn.commit(notWhole).refused;
    } catch (err) {
      Object.assign(summary, committed, { lost: { ...committed.lost } });
      summary.unrecorded += ids.length;
      stuck = true;
      // their dead-letter rows stay staged in the sink (written at its next flush, harmless for an envelope still on the relay), but none
      // of these is acked now, so none counts as dead-lettered (= recorded, then acked)
      for (const id of ids) if (stagedRecords.delete(id)) summary.deadLettered--;
      console.error('[return-channel] could not write a chunk of consumed envelopes (left on the relay):', err instanceof Error ? err.message : 'error');
      return false;
    }
    // C2: the sender was blocked (or removed) by a concurrent writer after the note opened. Removed: consumed like a stranger's note, an honest
    // 'not-in-book' loss, and with a sink its ROW is staged before the ack, never acked unrecorded. Blocked: dropped with no record (below).
    for (const k of refused) {
      const n = notesByKey.get(k);
      summary.notes--;
      summary.dropped++;
      if (!n) {
        // Flint #2829 (a): UNREACHABLE by construction (commit() refuses only keys whose note this pass applied). Loud if it ever fires:
        // there is nothing to record a row from, so it is counted as before. Counts only: never the key or an envelope id.
        console.error('[return-channel] UNREACHABLE: a chunk commit refused a key with no note in this pass (counted not-in-book, no row)');
        bump('not-in-book');
        continue;
      }
      // Blocked (not removed) meanwhile: the benign drop, as on the first pass. No count of a loss, no row, no pending notice; its id stays in
      // `ids` and is acked with the chunk.
      if (await isBlockedInBook(deps.store, n.fp)) continue;
      const i = ids.indexOf(n.id);
      if (!sink) {
        bump('not-in-book');
        continue;
      }
      const key = recordKeyFor(n.id);
      const row = key ? makeDeadLetterRow({ envelopeId: key, firstSeen: now(), reason: 'not-in-book', blob: n.blob, fp: n.fp }) : null;
      try {
        if (!row) throw new Error('unrecordable envelope id');
        await sink.record(row);
        summary.deadLettered++;
        if (sink.flush) stagedRecords.add(n.id);
        bump('not-in-book');
        pendingDrop.set(n.id, 'not-in-book'); // R2: told after its ack
      } catch (err) {
        if (i !== -1) ids.splice(i, 1);
        summary.unrecorded++;
        console.error('[return-channel] could not commit a dead-letter record (envelope left on the relay):', err instanceof Error ? err.message : 'error');
      }
    }
    for (const k of refused) notesByKey.delete(k);
    committed = snapshot();
    return true;
  };
  // v2 persisted claim: after the apply is DURABLE (commitChunk) and BEFORE the ack, each acked id's claims go pending -> done. A settle that fails removes THAT id from the chunk: it is not acked, it stays on the
  // relay and is retried (an ack after a failed settle would leave a pending row that a later same-env redelivery could win again).
  const settleChunk = async (ids: string[]): Promise<void> => {
    const settle = deps.v2?.settle;
    if (!settle) return;
    for (let i = 0; i < ids.length; ) {
      try {
        for (const blob of blobsById.get(ids[i]) ?? []) await settle(blob);
        i++;
      } catch (err) {
        ids.splice(i, 1);
        summary.unrecorded++;
        console.error('[return-channel] could not settle a replay claim (envelope left on the relay):', err instanceof Error ? err.message : 'error');
      }
    }
  };
  // COUNT BEFORE THE ACK: the replies of this chunk are saved in ONE write before the chunk is acked. The count IS the owner's notice about a real person, so a lost answer to the ack, a refused ack or a closed tab must not lose it.
  // Same idiom as settleChunk: an id whose count could not be saved is removed from the chunk (it stays on the relay, retried at the next poll); the rest is acked. One envelope counts ONCE: what was counted is remembered by a
  // digest of its blob, marked only after the save succeeded. Nothing is counted for an envelope this pass will not ack (a cycle that ended is skipped).
  const countChunk = async (ids: string[]): Promise<void> => {
    const save = deps.joiner?.saveReplayCounts;
    if (!save || ids.length === 0 || deps.owner.cycle?.ended) return;
    const memory: ReplayDigestMemory = deps.joiner?.countedDigests ?? { has: (d) => countedHere.has(d), add: (d) => void countedHere.add(d) };
    const counts: Record<string, JoinerReplayCounts> = Object.create(null);
    const marks: string[] = [];
    const touched = new Set<string>();
    for (const id of ids) {
      for (const st of stagedReplays.get(id) ?? []) {
        if (memory.has(st.digest) || marks.includes(st.digest)) continue;
        const c = (counts[st.code] ??= {});
        c[st.key] = (c[st.key] ?? 0) + 1;
        marks.push(st.digest);
        touched.add(id);
      }
    }
    if (marks.length === 0) return;
    try {
      await save(counts);
      for (const m of marks) memory.add(m);
    } catch (err) {
      for (const id of touched) {
        const i = ids.indexOf(id);
        if (i !== -1) ids.splice(i, 1);
      }
      summary.unrecorded += touched.size;
      console.error('[return-channel] could not count joiner replies (left on the relay):', err instanceof Error ? err.message : 'error');
    }
  };
  const commitThenAck = async (chunk: string[]) => {
    if (await commitChunk(chunk)) {
      await settleChunk(chunk);
      await countChunk(chunk);
      if (chunk.length > 0) await flushAckChunk(chunk);
    }
  };

  // THE ACK DOOR. Run inline, one envelope at a time, so #307's incremental chunked drain keeps working. Without a sink (headless) behaviour
  // is as before: every consumed envelope is acked. With one, an envelope is acked only after its record is committed (a loss) or its stale
  // record is cleared (it opened). A failure keeps the envelope on the relay.
  const door = async (item: { id: string; blob: string; need: Need }): Promise<void> => {
    if (deps.owner.cycle?.ended) return; // the key may already be dropped: decide nothing, leave everything on the relay
    if (!sink || item.need === 'none') {
      if (item.need !== 'none' && item.need !== 'clear') bump(item.need.reason); // consumed as a loss with no record (headless)
      ackWhenAllTwinsDone(item.id);
    } else if (item.need === 'clear') {
      try {
        await sink.clear(recordKeyFor(item.id) ?? item.id); // R5: the message replaces its flag; an envelope that is stored but whose old record cannot be cleared retries
        ackWhenAllTwinsDone(item.id);
      } catch (err) {
        summary.unrecorded++;
        console.error('[return-channel] could not clear a dead-letter record (envelope left for retry):', err instanceof Error ? err.message : 'error');
      }
    } else {
      // E1: an unsafe (attacker-chosen) id is recorded under a DERIVED safe key and the ORIGINAL id is acked, so it can neither be lost
      // unrecorded nor sit on the relay filling the mailbox. A row that cannot be built at all (not a string, an unreadable time) stays on the relay.
      const key = recordKeyFor(item.id);
      const row = key ? makeDeadLetterRow({ envelopeId: key, firstSeen: now(), reason: item.need.reason, blob: item.blob, fp: item.need.fp, cause: item.need.cause }) : null;
      if (!row) {
        summary.unrecorded++;
        return;
      }
      try {
        await sink.record(row);
        summary.deadLettered++;
        if (sink.flush) stagedRecords.add(item.id); // committed by the flush before its ack chunk
        bump(item.need.reason);
        ackWhenAllTwinsDone(item.id);
        pendingDrop.set(item.id, item.need.reason); // R2: told after its ack
      } catch (err) {
        summary.unrecorded++;
        console.error('[return-channel] could not commit a dead-letter record (envelope left on the relay):', err instanceof Error ? err.message : 'error');
      }
    }
  };

  // T4 (Flint #186298): a held frame never blocks a NEWER frame from the same peer that DOES open (each envelope is decided on its own), and a
  // later frame can heal a gap: once a NOTE from contact X is stored this poll, X's held frames are tried again in the same poll (below).
  const healed = new Set<string>(); // lower-cased fingerprints of the contacts a note from whom was stored this poll
  // v2, after a restore: letters under a pass this book does not have, oldest first; those of earlier rounds are carried, so the bound counts over all of them.
  const heldUnknown = new Map<string, CarriedLetter>(short ? rest!.carried : places?.carried);
  // v2: letters outside the date window that stay, by id; carried like the ones above, so a round that doesn't begin at the start gives a pass no new room.
  const misdated = new Map<string, MisdatedLetter>(short ? rest!.misdated : places?.misdated);
  const undecided = kept?.undecided ?? new Set<string>();
  const leftNow = new Set<string>(); // letters of this round that are for another tab
  const futureNow = new Map<string, { fp: string; version: number; places: string[] }>(); // contact updates of this round that wait for this device's clock, by letter id
  /** The room a letter of this pass has, or gets now; null = none is left. */
  const roomOf = (id: string, passId: string): Pick<MisdatedLetter, 'passId' | 'spare'> | null => {
    const had = misdated.get(id);
    if (had?.passId === passId) return had;
    let own = 0;
    let spare = 0;
    for (const m of misdated.values()) if (m.passId === passId) { if (m.spare) spare++; else own++; }
    if (undecided.has(id) && spare < MISDATED_MAX) return { passId, spare: true };
    return own < MISDATED_MAX ? { passId } : null;
  };
  const stillThere = (id: string) => {
    const m = misdated.get(id);
    if (m) misdated.set(id, { ...m, lap: lapNo });
  };
  const needsKey = new Set<string>(); // v2: letters that wait for this device's hybrid key (not `held`: nothing is recorded about them)
  const handle = async (env: Envelope, forced: boolean): Promise<'ended' | 'skipped' | Outcome['kind']> => {
    // N10: the poll-cycle unlock ended (identity locked/switched mid-tick). Everything left is UNDECIDED, not
    // undecryptable: stop and leave it in the mailbox; never decrypt/persist the rest under another identity.
    if (deps.owner.cycle?.ended) return 'ended';
    const key = keyByEnv.has(env) ? (keyByEnv.get(env) ?? null) : keyOf(env); // derived once in the upfront pass
    // C1 (#326): a previous commit already holds this envelope (killed between commit and ack). Ack it WITHOUT opening: a ratchet frame's
    // message key is spent on the first open, so a second open would fail and record a loss for a message that is safely stored.
    // Through THE ACK DOOR as a stored message ('clear'), like any other: a sink clears a stale record of it first (#720 R1/R5).
    if (txn && key && txn.isStored(key)) {
      summary.deduped!++;
      await door({ id: env.envelope_id, blob: env.blob, need: 'clear' });
      if (toAck.length >= ACK_CHUNK) await commitThenAck(toAck.splice(0, ACK_CHUNK));
      return 'terminal';
    }
    // R2: a frame the user's session reset released is recorded as session-reset and acked WITHOUT being opened (opening it again would only
    // fail and flip its record back to a hold).
    const relFp = resetReleased.get(recordKeyFor(env.envelope_id) ?? '');
    if (relFp !== undefined) {
      deps.holdBackoff?.forget(env.envelope_id);
      summary.dropped++;
      await door({ id: env.envelope_id, blob: env.blob, need: { reason: 'session-reset', fp: relFp } });
      if (toAck.length >= ACK_CHUNK) await commitThenAck(toAck.splice(0, ACK_CHUNK));
      return 'terminal';
    }
    // T2b: a held desync envelope that is not due yet is NOT tried (no ratchet open, no side effect). It still counts as held with its
    // recorded reason + fingerprint, so the record and the keep bound behave as if it had been tried and failed again.
    // A T4 retry (forced) is the one reason to try it before it is due: its peer just proved the session works.
    const backoff = deps.holdBackoff;
    const nowMs = Date.parse(now());
    if (!forced && backoff && Number.isFinite(nowMs) && !backoff.due(env.envelope_id, nowMs)) {
      heldNow.push({ id: env.envelope_id, blob: env.blob, expiresAt: env.expires_at, reason: 'ratchet-desync', fp: backoff.fpOf(env.envelope_id), cause: 'ratchet-receive-failed' });
      summary.dropped++;
      stillThere(env.envelope_id);
      return 'skipped';
    }
    txn?.enter(key); // only an envelope that is actually opened this pass belongs to the chunk (a not-yet-due hold returned above)
    let outcome: Outcome;
    try {
      outcome = await consumeOne(env.blob, deps, now, v2c);
    } catch (err) {
      // WEDGE-IMMUNITY (the line-above invariant): consumeOne is not expected to throw, but if an
      // unexpected error escapes it (a store I/O failure, an unforeseen bug), ONE envelope must never
      // wedge the whole channel. Log LOUDLY (local only — never echoed, I-1) and treat as RETRYABLE:
      // leave it in the mailbox so a transient failure retries rather than silently dropping a
      // verified update, and a persistent one is bounded by the envelope TTL.
      console.error('[return-channel] unexpected error consuming an envelope (left for retry):', err);
      outcome = { kind: 'retryable' };
    }
    // A cycle that died DURING this blob makes it look undecryptable (decryptors throw → terminal → ack-delete).
    // That is a lock/switch artefact, not a verdict on the blob: downgrade so it is never ack-deleted.
    if (outcome.kind === 'terminal' && deps.owner.cycle?.ended) outcome = { kind: 'retryable' };
    if (v2c && !deps.owner.cycle?.ended && outcome.kind === 'retryable' && outcome.misdatedOf !== undefined && roomOf(env.envelope_id, outcome.misdatedOf) === null) {
      v2c.refused['window-full'] = (v2c.refused['window-full'] ?? 0) + 1;
      outcome = { kind: 'terminal', cls: { benign: 'gate-refused' } };
    }
    const left = outcome.kind === 'retryable' && outcome.left === true;
    if (left) leftNow.add(env.envelope_id);
    if (backoff && Number.isFinite(nowMs) && !left) {
      if (outcome.kind === 'held' && outcome.cause === LONG_WALK_WAITS) {
        backoff.untried?.(env.envelope_id, outcome.fp, nowMs);
        outcome = { ...outcome, cause: 'ratchet-receive-failed' }; // recorded like any letter that isn't due yet
      } else if (outcome.kind === 'held' && outcome.reason === 'ratchet-desync') backoff.attempted(env.envelope_id, outcome.fp, nowMs);
      else backoff.forget(env.envelope_id); // opened, consumed, or no longer a desync hold: no schedule to keep
      if (outcome.kind === 'note') backoff.opened?.(outcome.event.from_fingerprint); // before the retries of this round, not only at its end
    }
    if (outcome.kind === 'retryable' && outcome.future) futureNow.set(env.envelope_id, outcome.future);
    if (v2c) {
      if (outcome.kind !== 'retryable' && outcome.kind !== 'held') resolvedIds.add(env.envelope_id);
      else if (outcome.kind === 'retryable' && outcome.v2fault) deps.v2!.attribution.note(env.envelope_id, outcome.v2fault);
      if (outcome.kind === 'retryable' && outcome.unknownPass) heldUnknown.set(env.envelope_id, { id: env.envelope_id, bytes: env.blob.length, lap: lapNo });
      else heldUnknown.delete(env.envelope_id);
      if (outcome.kind === 'retryable' && outcome.misdatedOf !== undefined) {
        const room = roomOf(env.envelope_id, outcome.misdatedOf);
        if (room) misdated.set(env.envelope_id, { ...room, lap: lapNo }); // none = the cycle ended under it: nothing was decided
      } else if (outcome.kind !== 'retryable' && outcome.kind !== 'held') {
        misdated.delete(env.envelope_id);
        undecided.delete(env.envelope_id);
      } else {
        stillThere(env.envelope_id); // a fault of this device, or held for another reason: it is still at the relay, and keeps its room
        if (outcome.kind === 'retryable' && !outcome.unknownPass && !left && !deps.owner.cycle?.ended) undecided.add(env.envelope_id);
      }
      if (outcome.kind === 'retryable' && outcome.needsKey) needsKey.add(env.envelope_id);
    }
    if (txn && key && (outcome.kind === 'applied' || outcome.kind === 'note' || outcome.kind === 'receipt')) txn.stored(key);
    if (txn && key && outcome.kind === 'note') notesByKey.set(key, { id: env.envelope_id, blob: env.blob, fp: outcome.event.from_fingerprint });
    if (outcome.kind === 'applied') {
      summary.applied++;
      if (outcome.event.ignited) summary.ignited++;
      await door({ id: env.envelope_id, blob: env.blob, need: 'clear' });
      try {
        deps.emit?.(outcome.event);
      } catch {
        /* the live-beat is best-effort; a repaint failure must not block consume/ack */
      }
    } else if (outcome.kind === 'note') {
      summary.notes++;
      healed.add(String(outcome.event.from_fingerprint).toLowerCase());
      await door({ id: env.envelope_id, blob: env.blob, need: 'clear' }); // persisted to the inbox → consumed; a record from an earlier poll is cleared
      try {
        deps.emitNote?.(outcome.event);
      } catch {
        /* inbox repaint is best-effort; a repaint failure must not block consume/ack */
      }
    } else if (outcome.kind === 'receipt') {
      summary.delivered++;
      await door({ id: env.envelope_id, blob: env.blob, need: 'clear' }); // note marked delivered → consumed
      try {
        deps.emitReceipt?.(outcome.event);
      } catch {
        /* inbox delivered-repaint is best-effort; a repaint failure must not block consume/ack */
      }
    } else if (outcome.kind === 'terminal') {
      summary.dropped++;
      // A benign terminal is consumed with no record; anything else is a LOSS and needs its record first.
      await door({ id: env.envelope_id, blob: env.blob, need: 'benign' in outcome.cls ? 'none' : outcome.cls });
      // A counted joiner reply is STAGED here, not counted: it is saved by countChunk with the chunk it is acked in, before that ack (only an envelope that reached the door and is about to be acked counts).
      if (outcome.replay) {
        const staged = stagedReplays.get(env.envelope_id) ?? [];
        staged.push({ ...outcome.replay, digest: bytesToHex(sha256(utf8ToBytes(env.blob))) });
        stagedReplays.set(env.envelope_id, staged);
      }
    } else if (outcome.kind === 'held') {
      heldNow.push({ id: env.envelope_id, blob: env.blob, expiresAt: env.expires_at, reason: outcome.reason ?? 'missing-key', fp: outcome.fp, cause: outcome.cause });
      summary.dropped++; // unchanged accounting: a held blob has always counted as not-consumed this poll
    } else {
      summary.dropped++; // retryable — leave in the mailbox for a later poll
    }
    if (toAck.length >= ACK_CHUNK) {
      const batch = toAck.splice(0, ACK_CHUNK);
      await commitThenAck(batch);
    }
    return outcome.kind;
  };

  // THE WALK. One pass over the mailbox, fed page by page; everything after it runs ONCE, over what the walk listed (nine conclusions there are
  // drawn from the whole listing and would be wrong per page). It ends COMPLETE only when it began at the start and either an empty page came, or
  // the relay does not know pages and gave its whole listing: more letters than a page holds, or an answer to `after=X` that contains X (ours
  // never does that). Any other end is INCOMPLETE and forgets nothing.
  // A mailbox that doesn't fit in one round has two PLACES (mailbox-walk.ts): first the new letters behind `tail`, for at most half of the time and
  // requests, then a piece of the `lap` over those that stay. Such a round is never COMPLETE.
  const trail = { tail: [] as string[], lap: [] as string[] }; // handled in this round, in the relay's order
  let tailPlace = short ? rest!.tail : (places?.tail ?? '');
  let lapPlace = places?.lap ?? '';
  let lapNo = places?.lapNo ?? 0;
  let lapFirst = places !== null && !places.lapFirst; // becomes false as soon as a piece of the lap was done
  let oldRelay = envelopes.length > MAILBOX_PAGE_ROWS;
  let handled = 0;
  let halted = false; // a refused or unreadable page, a failed write or ack, a lock: nothing more is asked for in this round
  /** The last letter HANDLED that is still on the relay ('' = none). Handled, not listed: a cut in mid-page must not skip the rest of it. */
  const lastThere = (t: string[]): string => {
    while (t.length > 0 && ackedIds.has(t[t.length - 1])) t.pop();
    return t.length > 0 ? t[t.length - 1] : '';
  };
  const setPlaces = () => {
    lapPlace = lastThere(trail.lap) || (ackedIds.has(lapPlace) ? '' : lapPlace);
    tailPlace = lastThere(trail.tail) || (ackedIds.has(tailPlace) ? lapPlace : tailPlace); // the tail itself was opened in a lap: the letter before it
  };
  // Written as the walk goes: the 30 s cut of a v2 cycle returns nothing.
  const keepPlaces = () => {
    if (!kept || short || deps.owner.cycle?.ended) return;
    setPlaces();
    const keep = tailPlace !== '' && !oldRelay && passKey !== null;
    kept.save(keep ? { tail: tailPlace, lap: lapPlace, lapNo: Math.max(1, lapNo), lapFirst, carried: new Map(heldUnknown), misdated: new Map(misdated), passKey } : null);
  };
  let first: Envelope[] | null = envelopes;
  /** The page behind `place`, or null when there is no room or time for it, it is refused, unreadable or never comes: what was done stands. */
  const pageAfter = async (place: string, part: number): Promise<Envelope[] | null> => {
    if (first) {
      const f = first;
      first = null;
      return f;
    }
    if (halted || deps.owner.cycle?.ended || deps.outOfTime?.() || spent(part) || (kept && takenIn >= WALK_MAX_BYTES * part) || (share && share.free() < PAGE_COST)) return null;
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), Math.max(0, startedAt + WALK_BUDGET_MS - clock()));
    try {
      const r = await askPage(encodeURIComponent(place), stop.signal);
      const list: unknown = r.ok ? await r.json() : null;
      if (Array.isArray(list)) return (list as Envelope[]).filter((e) => typeof e?.envelope_id === 'string');
    } catch {
      /* the same as a refused page */
    } finally {
      clearTimeout(timer);
    }
    halted = true;
    return null;
  };
  /** Handle the letters of one page and settle them: everything decided is stored, recorded and acked before any further page. false = cut. */
  const feed = async (page: readonly Envelope[], into: string[], part: number): Promise<boolean> => {
    const fresh = page.filter((e) => !listedById.has(e?.envelope_id)); // seen before in this walk: never opened twice, never acked for the second sighting
    takeIn(fresh);
    let cut = false;
    for (let n = 0; n < fresh.length; n++) {
      // Out of time: stop BETWEEN letters. The budget never stops the first letter of a round, so a slow relay still moves it forward.
      if (deps.outOfTime?.() || (handled > 0 && spent(part))) {
        summary.deferred = (summary.deferred ?? 0) + fresh.length - n;
        cut = true;
        break;
      }
      if ((await handle(fresh[n], false)) === 'ended') {
        halted = true;
        return false;
      }
      handled++;
      if (placeParam(fresh[n].envelope_id) !== null) into.push(fresh[n].envelope_id);
    }
    await commitThenAck(toAck.splice(0));
    if (stuck || deps.owner.cycle?.ended) halted = true;
    keepPlaces();
    return !cut && !halted;
  };
  const holds = (page: readonly Envelope[], id: string) => id !== '' && page.some((e) => e.envelope_id === id);

  let complete = false;
  let sawEnd = false; // an empty page behind the last letter: this relay knows places
  if (short) {
    for (let page = await pageAfter(tailPlace, 1); page && page.length > 0; page = await pageAfter(tailPlace, 1)) {
      const nothingNew = page.every((e) => listedById.has(e?.envelope_id));
      if (!(await feed(page, trail.tail, 1)) || nothingNew) break;
      setPlaces();
    }
  } else if (!places) {
    for (let page = await pageAfter('', 1); page; page = await pageAfter(tailPlace, 1)) {
      const last = page.length === 0 || oldRelay || holds(page, tailPlace);
      const nothingNew = page.every((e) => listedById.has(e?.envelope_id));
      const whole = await feed(page, trail.tail, 1);
      complete = last && whole;
      sawEnd = page.length === 0;
      if (!whole || last || nothingNew) break;
      setPlaces();
    }
  } else {
    const startTail = places.tail;
    let tailDone = false;
    let lapDone = false;
    const behindTail = async (part: number) => {
      const from = freeAtStart * part;
      for (;;) {
        if (first === null && freeAtStart !== Infinity && part < 1 && freeAtStart - share!.free() + PAGE_COST > from) return;
        const page = await pageAfter(tailPlace, part);
        if (!page) return;
        if (page.length === 0) {
          tailDone = true;
          return;
        }
        if (page.length > MAILBOX_PAGE_ROWS || holds(page, tailPlace)) oldRelay = halted = true;
        const nothingNew = page.every((e) => listedById.has(e?.envelope_id));
        for (const e of page) tailIds.add(e?.envelope_id);
        if (!(await feed(page, trail.tail, part)) || nothingNew) return;
      }
    };
    const tailIds = new Set<string>([startTail]); // a lap that meets one of these has come to its end
    const lapOn = async (part: number) => {
      for (;;) {
        const page = await pageAfter(lapPlace, part);
        if (!page) return;
        if (page.length > MAILBOX_PAGE_ROWS || holds(page, lapPlace)) oldRelay = halted = true;
        const end = page.length === 0 || page.some((e) => tailIds.has(e?.envelope_id));
        const nothingNew = page.every((e) => listedById.has(e?.envelope_id));
        lapFirst = false;
        const whole = await feed(page, trail.lap, part);
        if (whole && end) {
          lapDone = true;
          setPlaces();
          if (page.length === 0 && lapPlace !== '') tailPlace = lapPlace; // the end came without the tail: that letter is gone, and this is the last one
          for (const [id, c] of heldUnknown) if (c.lap < lapNo) heldUnknown.delete(id); // not seen in a whole lap: acked elsewhere, or expired
          for (const [id, m] of misdated) if (m.lap < lapNo) misdated.delete(id);
          lapNo++;
          lapPlace = '';
          trail.lap.length = 0;
          if (page.length === 0) trail.tail.length = 0;
          keepPlaces();
          return;
        }
        if (!whole || nothingNew) return;
      }
    };
    if (places.lapFirst) await lapOn(0.5);
    else {
      await behindTail(0.5);
      await lapOn(1);
    }
    if (places.lapFirst || lapDone) await behindTail(1);
    // The whole mailbox fitted in this round after all: the next one begins at the start again, and can be COMPLETE.
    if (places.lap === '' && lapDone && tailDone) fits = true;
  }
  if (!complete) summary.incomplete = true;

  // T4: retry the held frames (desync and local) of every contact whose note was stored this poll. A retried frame that opens is consumed as
  // usual and may itself heal the next one, so go round until a round frees nothing. Bounded: each round only retries what is still held.
  // L-318b: the time budget (`outOfTime`) is checked once per ROUND, in the loop condition below, not per envelope in the inner `for`. A round
  // that has started therefore finishes every retry in it unless the owner cycle ends (`'ended'`), so the budget can be overrun by up to one
  // round's worth of frames.
  const retried = new Set<string>(); // tried again since the last letter that opened
  for (let round = 0; healed.size > 0 && round <= listed.length && !deps.owner.cycle?.ended && !deps.outOfTime?.() && !spent(); round++) { // `round` cap: termination never rests on `freed` alone
    const retry = heldNow.filter((h) => h.reason !== 'missing-key' /* carries no fp today; the check keeps it out if one ever does */ && h.fp !== undefined && healed.has(h.fp.toLowerCase()));
    if (retry.length === 0) break;
    let freed = 0;
    for (const h of retry) {
      const env = listed.find((e) => e.envelope_id === h.id);
      if (!env) continue; // cannot happen (heldNow only holds envelopes of this poll); nothing is touched, and the round ends by `freed`
      heldNow.splice(heldNow.indexOf(h), 1);
      summary.dropped--; // it was counted as not-consumed when first held; handle() counts it again if it is still held
      retried.add(h.id);
      const kind = await handle(env, true);
      if (kind === 'ended') break;
      if (kind === 'applied' || kind === 'note' || kind === 'receipt' || kind === 'terminal') freed++; // consumed: it may have healed the next one
    }
    if (freed === 0) break;
    retried.clear();
  }

  // A letter held in an EARLIER round is not among those retried above, and neither is one of this round when its time was up first: each is due
  // again when a round comes to it, and not only at its next hour.
  if (!deps.owner.cycle?.ended) for (const fp of healed) deps.holdBackoff?.wake?.(fp, retried);

  // T2b: forget the schedule of every envelope the relay no longer holds (acked, expired, released), so the map stays as small as the mailbox.
  // Only after a complete walk: a letter this walk did not reach is still there.
  if (complete && !deps.owner.cycle?.ended) for (const id of undecided) if (!listedById.has(id)) undecided.delete(id);
  if (complete && deps.holdBackoff && !deps.owner.cycle?.ended) deps.holdBackoff.keepOnly(new Set(listed.map((e) => e.envelope_id)));

  // Updates that wait for this device's clock. An update carries only what changed, so one goes only when newer waiting ones of the same sender write
  // everything it writes; it goes as a stale one does. That also bounds them: one sender keeps at most one per place a contact has.
  if (futureNow.size > 1 && !deps.owner.cycle?.ended) {
    const covered = new Map<string, Set<string>>();
    for (const [id, f] of [...futureNow].sort(([, x], [, y]) => y.version - x.version)) {
      const have = covered.get(f.fp) ?? new Set<string>();
      if (f.places.every((p) => have.has(p))) await door({ id, blob: '', need: 'none' });
      else covered.set(f.fp, new Set([...have, ...f.places]));
    }
  }

  // v2: the end of the cycle settles WHO IS BLAMED for a throw. An envelope whose open or gate threw is dropped as undecodable only after K attributed throws,
  // counted only in a cycle that showed the opener healthy; it is acked through THE ACK DOOR as a benign drop (no row), in THIS cycle's final flush.
  let undecodable = 0;
  if (deps.v2 && v2c && !deps.owner.cycle?.ended) {
    const dropIds = deps.v2.attribution.settle({ healthy: v2c.healthy, present: new Set(listed.map((e) => e.envelope_id)), resolved: resolvedIds, whole: complete });
    for (const id of dropIds) {
      const env = listed.find((e) => e.envelope_id === id);
      if (!env) continue;
      await door({ id, blob: env.blob, need: 'none' });
      undecodable++;
    }
    // Held after a restore, but never more than half the box: over the bound the oldest go, as a refused letter always did.
    // Not when the passes changed since the round began (a newer backup was loaded): what was unknown then may open now, so nothing is let go.
    let over = heldUnknownOverflow([...heldUnknown.values()]);
    if (over.length > 0 && deps.v2.passKey && (passKey === null || (await deps.v2.passKey()) !== passKey)) over = []; // what is kept was kept under the old key, so the next round drops it, too
    for (const o of over) {
      await door({ id: o.id, blob: '', need: 'none' });
      heldUnknown.delete(o.id);
    }
    if (heldUnknown.size > 0) summary.heldUnknownPass = heldUnknown.size;
  }

  // Held envelopes (kept on the relay for retry): each gets a record so its FIRST-SEEN time survives across polls, then the keep bound
  // applies (<= 50 and <= 7 days; the OLDEST are released). A released envelope's record is already committed, so it is acked now.
  const stillHeld: typeof heldNow = [];
  const pendingHeld: typeof heldNow = [];
  if (sink && !deps.owner.cycle?.ended) {
    const seen: Array<{ envelope_id: string; first_seen: string; group: string }> = [];
    const byId = new Map(heldNow.map((h) => [h.id, h]));
    const idByKey = new Map<string, string>(); // record key -> the id the relay knows (they differ only for an unsafe id, E1)
    for (const h of heldNow) {
      const key = recordKeyFor(h.id);
      const row = key ? makeDeadLetterRow({ envelopeId: key, firstSeen: now(), reason: h.reason, blob: h.blob, fp: h.fp, cause: h.cause, phase: 'held' }) : null;
      if (!row || !key) continue; // not a string: cannot be recorded or bounded; it stays on the relay
      try {
        const saved = await sink.record(row);
        idByKey.set(key, h.id);
        if (sink.flush) pendingHeld.push(h); // R2: a STAGED held row is durable only after settle(); told then
        else hop(deps, 'held', h.id, h.reason); // a sink without staging wrote it in record()
        // #720 r2 (Flint, B1 for holds): an admitted contact's LOCAL frame is bounded only against that contact's own; 'missing-key' holds
        // (outsider-depositable while this device has no kem secret) share their own group. A group may only push out its own.
        const group = h.reason === 'missing-key' ? 'missing-key' : `${h.reason}:${(h.fp ?? '').toLowerCase()}`; // each ratchet class is bounded per contact, apart from the others
        seen.push({ envelope_id: saved.envelope_id, first_seen: saved.first_seen, group });
      } catch {
        /* cannot record this poll: it stays on the relay, unbounded for now; retried next poll */
      }
    }
    const groups = new Map<string, typeof seen>();
    for (const r of seen) groups.set(r.group, [...(groups.get(r.group) ?? []), r]);
    const release = [...groups.values()].flatMap((g) => planBound(g, Date.parse(now())).release);
    const released = new Set(release.flatMap((r) => idByKey.get(r.envelope_id) ?? []));
    for (const id of released) {
      const h = byId.get(id);
      // Released: the row now says RECORDED (this app no longer keeps the message), committed BEFORE the ack like every other record. If that
      // write fails the envelope stays held (not acked) and is released on a later poll.
      const key = h ? recordKeyFor(h.id) : null;
      const row = h && key ? makeDeadLetterRow({ envelopeId: key, firstSeen: now(), reason: h.reason, blob: h.blob, fp: h.fp, cause: h.cause, phase: 'recorded' }) : null;
      if (h && row) {
        try {
          await sink.record(row);
        } catch {
          summary.unrecorded++;
          stillHeld.push(h);
          continue;
        }
      }
      ackWhenAllTwinsDone(id);
      if (h) pendingDrop.set(id, h.reason); // R2: a release past the keep bound is recorded + acked, so its trail says dropped (after its ack)
      summary.released++;
      bump(h?.reason ?? 'missing-key'); // a released LOCAL ratchet frame counts as 'ratchet-local', apart from the sender-side 'ratchet-unopenable'
    }
    for (const h of byId.values()) if (!released.has(h.id)) stillHeld.push(h);
  } else {
    stillHeld.push(...heldNow);
  }
  // What stays, by id, in the relay's order. A short round adds to what the last full one left: the person is told about all of it.
  const staying = new Map<string, StayingLetter>(short ? rest!.letters : undefined);
  const heldBy = new Map(stillHeld.map((h) => [h.id, h]));
  for (const { envelope_id: id } of listed.filter((e) => typeof e?.envelope_id === 'string')) {
    const h = heldBy.get(id);
    const why = leftNow.has(id) ? 'left' : heldUnknown.has(id) ? 'pass' : h?.reason === 'missing-key' || needsKey.has(id) ? 'key' : h?.reason === 'ratchet-desync' && deps.holdBackoff?.fpOf(id) !== undefined ? 'timed' : 'soon';
    staying.set(id, { why, held: h !== undefined, expiresAt: h?.expiresAt, past: Date.parse(earliestExpiry([h?.expiresAt]) ?? '') <= Date.parse(now()) });
  }
  const pauseAfter = (): Pick<RestPlace, 'pause' | 'restartedAt' | 'helpAt' | 'helpedAt'> => {
    const at = clock();
    const stored = summary.applied > 0 || summary.notes > 0;
    // Something was stored: the store works, or it is what another letter waited for. One round for the others, not a new start of the pause: a lively chat would ask for them all the time.
    let [helpAt, helpedAt] = [short ? rest!.helpAt : Infinity, rest?.helpedAt ?? -Infinity];
    if (stored && helpAt === Infinity) helpAt = helpedAt = Math.max(at, helpedAt + RESTART_PAUSE_MS);
    const help = { helpAt, helpedAt };
    const soon = (m?: ReadonlyMap<string, StayingLetter>) => [...(m ?? [])].flatMap(([id, l]) => (l.why === 'soon' ? [id] : []));
    const before = soon(rest?.letters);
    const isNew = soon(staying).some((id) => !before.includes(id));
    if (!rest) return { ...help, pause: OFFER_AGAIN_MS, restartedAt: at };
    if (!short && before.some((id) => ackedIds.has(id))) return { ...help, pause: OFFER_AGAIN_MS, restartedAt: rest.restartedAt };
    if (isNew && at - rest.restartedAt >= RESTART_PAUSE_MS) return { ...help, pause: OFFER_AGAIN_MS, restartedAt: at };
    return { ...help, pause: short || before.length === 0 ? rest.pause : Math.min(rest.pause * 2, FULL_ROUND_EVERY_MS), restartedAt: rest.restartedAt };
  };
  const allHeld = short ? [...staying.values()].filter((l) => l.held) : stillHeld;
  summary.held = allHeld.length;

  // #720: report how many blobs are being KEPT because this device cannot open them yet. Reported on every CLEAN poll, including 0, so a
  // notice clears once they open or expire. NOT reported when the poll was refused (returned above) or the unlock cycle ended mid-tick:
  // in both the state of the mailbox is unknown, and an unknown state must neither raise nor clear the notice.
  if (!deps.owner.cycle?.ended) {
    try {
      deps.emitHeld?.(summary.held, { expiresAt: earliestExpiry(allHeld.map((h) => h.expiresAt)), ...(complete || short ? {} : { atLeast: true as const }) });
    } catch {
      /* the notice is best-effort; a repaint failure must not block consume/ack */
    }
  }

  // 3) Ack-delete any remaining terminal envelopes (owner-signed), in chunks. apply is idempotent, so a crash before ack
  //    just redelivers and re-applies harmlessly (at-least-once). Cycle ended mid-tick: flushAckChunk skips (it can't be signed).
  //    #712: the last partial chunk is written first (the cycle-ended case too: its ops passed the per-write dead() checks).
  // PINNED ORDER for the last chunk too: store save FIRST, then any dead-letter write (settle commits staged rows + prunes), then the acks.
  // A failed store save skips settle, so its dead-letter ops stay STAGED (not written ahead of the store) and nothing is acked.
  if (!(await commitChunk(toAck))) toAck.length = 0;
  else if (sink?.settle && (summary.deadLettered > 0 || heldNow.length > 0)) {
    try {
      await sink.settle();
      for (const h of pendingHeld) hop(deps, 'held', h.id, h.reason); // R2: the held rows are written now
    } catch {
      /* retention is housekeeping; it must not affect consume or ack (a staged row it could not write is flushed before its ack below) */
    }
  }
  await settleChunk(toAck); // v2 persisted claim: settled before any of these is acked (empty when the commit above failed)
  await countChunk(toAck); // joiner replies: counted before the ack, like the chunks above (an id whose count could not be saved leaves toAck)
  while (toAck.length > 0 && !deps.owner.cycle?.ended) {
    const batch = toAck.splice(0, ACK_CHUNK);
    await flushAckChunk(batch);
  }
  if (short || complete || fits) {
    if (kept && !deps.owner.cycle?.ended) {
      for (const id of ackedIds) staying.delete(id);
      const tail = [...staying.keys()].at(-1);
      const usable = !deps.walk?.whole && tail !== undefined && placeParam(tail) !== null && passKey !== null && (short || (complete && sawEnd));
      kept.saveRest(usable ? { tail, letters: staying, carried: new Map(heldUnknown), misdated: new Map(misdated), passKey, fullAt: short ? rest!.fullAt : clock(), ...pauseAfter(), epoch: short ? rest!.epoch : epochAtStart } : null);
    }
  } else keepPlaces(); // again after the last acks: a place must be a letter that is still there
  if (complete && txn?.prune && !deps.owner.cycle?.ended) {
    try {
      txn.prune({ scope, keys: new Set([...keysById.values()].flat()) }); // the acked ones, too: only a later walk that no longer sees a letter proves it is gone
    } catch (err) {
      console.error('[return-channel] could not prune the dedupe set (kept for the next poll):', err instanceof Error ? err.message : 'error');
    }
  }

  if (deps.openLegs) {
    const legs = deps.openLegs.take();
    summary.opened_hybrid = legs.hybrid;
    summary.opened_classical = legs.classical;
  }
  if (deps.adoptCounts) summary.adopt_future_ignored = deps.adoptCounts.take().future_ignored;
  if (deps.v2 && v2c) {
    summary.gateRefused = { ...deps.v2.takeCounts() }; // the session counted every policy verdict it gave, once per blob
    for (const [reason, n] of Object.entries(v2c.refused)) summary.gateRefused[reason] = (summary.gateRefused[reason] ?? 0) + n; // plus the blobs only consume saw
    if (undecodable > 0) summary.gateRefused['undecodable'] = undecodable;
    summary.gateFaults = { ...v2c.faults };
  }
  return summary;
}

/** May a letter that stays open now, or be gone? Then the round begins at the start and looks at all of them. */
async function wantsFullRound(rest: RestPlace, deps: ConsumeDeps, atMs: number, nowMs: number, releasedByReset: (id: string) => boolean): Promise<boolean> {
  const since = atMs - rest.fullAt;
  if (since >= FULL_ROUND_EVERY_MS) return true;
  const epochMoved = deps.v2?.epoch !== undefined && deps.v2.epoch() !== rest.epoch;
  let takesLeft = false;
  try { takesLeft = deps.v2?.takesLeft?.() === true; } catch { /* no */ }
  let needsKey = false;
  for (const [id, l] of rest.letters) {
    if (l.why === 'left' && takesLeft) return true;
    if (l.why === 'soon' && (epochMoved || since >= rest.pause || atMs >= rest.helpAt)) return true;
    if (l.why === 'timed' && (deps.holdBackoff?.due(id, nowMs) ?? true)) return true;
    if (!l.past && Date.parse(earliestExpiry([l.expiresAt]) ?? '') <= nowMs) return true; // the relay has deleted it: the count is no longer true
    if (releasedByReset(id)) return true;
    needsKey ||= l.why === 'key';
  }
  if (!needsKey) return false;
  return !(typeof deps.hybridSecretMissing === 'function' ? await deps.hybridSecretMissing() : deps.hybridSecretMissing);
}

/** The earliest valid expiry among `raw`, as ISO; undefined if there are none, or if ANY entry is missing or not a valid date. */
function earliestExpiry(raw: readonly unknown[]): string | undefined {
  if (raw.length === 0) return undefined;
  let min = Number.POSITIVE_INFINITY;
  for (const r of raw) {
    const t = typeof r === 'string' ? Date.parse(r) : Number.NaN;
    if (!Number.isFinite(t)) return undefined;
    if (t < min) min = t;
  }
  return new Date(min).toISOString();
}

/**
 * The keys of `after` whose value differs from `before`, plus keys that were removed (as undefined). A value is compared by its JSON form,
 * so an unchanged nested object is left out and a changed one is included whole.
 *
 * Persisting only these keeps a write that landed between the lookup and the persist (another loop, a user action) from being written back
 * to its old value. Limit: the comparison is per top-level key, so an update to `handles` or `urls` (which live inside `contact_info`) still sends the whole `contact_info` object.
 */
export function changedKeys(before: StoredContact, after: StoredContact): StoredContact {
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(after)) if (JSON.stringify(after[k]) !== JSON.stringify(before[k])) out[k] = after[k];
  for (const k of Object.keys(before)) if (!(k in after)) out[k] = undefined;
  return out as StoredContact;
}

/** True when `fp` is a contact in the book that the owner has blocked. A store that cannot answer is "not known blocked": the caller keeps its loss record. */
async function isBlockedInBook(store: ContactStore, fp: string | undefined): Promise<boolean> {
  if (!fp) return false;
  try {
    const c = await store.lookup(fp);
    if (!c) return false;
    return !admitContact(c.current) || (store.admitsPerson ? !(await store.admitsPerson(c.current)) : false);
  } catch {
    return false;
  }
}

/** What one v2 cycle learns while it consumes: whether the opener was shown to work, and the faults counted by cause. */
interface V2Cycle {
  healthy: boolean;
  faults: Record<string, number>;
  refused: Record<string, number>; // refusals consume itself counted (the session never saw those blobs)
}

/**
 * The gate's verdict for a blob no seam took, as an outcome. Asked at most ONCE per consumeOne call (the session counts on every ask), and only after
 * the blob went through the wrapped opener, so the verdict should exist. null here = the caller goes on to the v1 loss path, and that happens ONLY for an
 * ACCEPTED blob (a live, unblocked pass holder whose body is malformed: its row is the v1 behavior). A blob the gate never SAW (verdict null) is never cleared:
 * it writes no row (it may be a blocked sender's), is not attributed to the envelope, and does not prove the opener healthy.
 * POLICY => benign 'gate-refused' (acked, counted by the session, NO row), except 'epoch-window' and 'pass-full': counted, NOT acked (a receiver clock that is wrong in
 * either direction must not destroy mail; the relay deletes it at its own TTL; the round acks those over MISDATED_MAX of one pass.
 * That a wrong clock HERE destroys none even so rests on the relay: it refuses a poll signed outside its own window, RELAY_OWNER_AUTH_WINDOW_MS, a setting), and 'unknown-pass' while a restore is recent (ConsumeV2.holdUnknownPass). FAULT => retryable, never acked.
 */
function v2Outcome(v: ConsumeV2Verdict | null, blob: string, cycle: V2Cycle, holdUnknownPass = false): Outcome | null {
  if (v === null) {
    // UNSEEN: not a package => refused as not-hybrid (acked, no row; counted here, the session never saw it); a package the gate never decided => a LOCAL fault
    if (asGatedEnvelopePackage(blob) === null) {
      cycle.refused['not-hybrid'] = (cycle.refused['not-hybrid'] ?? 0) + 1;
      return { kind: 'terminal', cls: { benign: 'gate-refused' } };
    }
    cycle.faults['unseen'] = (cycle.faults['unseen'] ?? 0) + 1;
    return { kind: 'retryable' };
  }
  if (v.kind === 'accepted') {
    cycle.healthy = true;
    return null;
  }
  if (v.kind === 'policy') {
    if (v.reason !== 'not-hybrid') cycle.healthy = true; // anything but "not even a package" means the opener ran
    if (v.reason === 'unknown-pass' && holdUnknownPass) return { kind: 'retryable', unknownPass: true };
    return v.reason === 'epoch-window' || v.reason === 'pass-full' ? { kind: 'retryable', ...(v.passId !== undefined ? { misdatedOf: v.passId } : {}) } : { kind: 'terminal', cls: { benign: 'gate-refused' } };
  }
  if (v.kind === 'left') return { kind: 'retryable', left: true };
  cycle.faults[v.cause] = (cycle.faults[v.cause] ?? 0) + 1;
  if (v.cause === 'book' || v.cause === 'dedupe') cycle.healthy = true; // these happen AFTER a successful open
  return { kind: 'retryable', v2fault: v.cause };
}

/**
 * v2 SUCCESS paths (a seam verified the blob, or the decrypt opened it): it is APPLIED only if the gate ACCEPTED it. Anything else here means an opener that is not
 * the gate-wrapped one (a builder bug): acked as a benign drop, NO row, counted loudly as gateFaults['ungated'] (never as a refusal). null = go on and apply.
 */
function v2Ungated(v: ConsumeV2Verdict | null, cycle: V2Cycle): Outcome | null {
  if (v !== null && v.kind === 'accepted') {
    cycle.healthy = true;
    return null;
  }
  if (v !== null && v.kind === 'left') return { kind: 'retryable', left: true };
  cycle.faults['ungated'] = (cycle.faults['ungated'] ?? 0) + 1;
  return { kind: 'terminal', cls: { benign: 'gate-refused' } };
}

/** A genuine reply to a link that is full or past its window: acked, and counted for the owner's notice, unless its proven sender is on the block list. The outcome is the same either way but for the count. */
async function spentReply(joiner: JoinerResponseSeam, code: string, sender: string): Promise<Outcome> {
  let blocked = false;
  if (joiner.onBlockList) {
    try { blocked = await joiner.onBlockList(sender); } catch { return { kind: 'retryable' }; }
  }
  return { kind: 'terminal', cls: { benign: 'joiner-replay-counted' }, ...(blocked ? {} : { replay: { code, key: 'spent' as const } }) };
}

async function consumeOne(blob: string, deps: ConsumeDeps, now: () => string, v2c?: V2Cycle): Promise<Outcome> {
  // v2: the gate's verdict is read AT MOST ONCE per call (the session counts on every read), at whichever point the blob is decided.
  let v2v: ConsumeV2Verdict | null | undefined;
  const v2verdict = (): ConsumeV2Verdict | null => (v2v === undefined ? (v2v = deps.v2!.verdictOf(blob)) : v2v);
  // N10 (Flint #178422 blocking 1): a lock can land AFTER key() handed the key out and BEFORE we persist. Re-check the
  // cycle immediately before EVERY write below, not just at blob boundaries: a dead cycle means the identity is
  // locked/switched, so the decided-looking result must not be applied — leave the envelope in the mailbox (retryable).
  const dead = () => deps.owner.cycle?.ended === true;
  // ③ LOUD-not-silent (Flint, HNDL receive gate): a hybrid deposit we SHOULD be able to open — the owner
  // ADVERTISES a kem pub but we currently have NO derived ML-KEM secret (Athena-① pending / a transiently
  // locked session) — must NEVER be acked+DELETED (= silent-loss). Leave it for RETRY, loudly. KEYED ON
  // secret-DERIVABILITY, not open-success: when we HAVE the secret, a hybrid pkg that fails to open is
  // genuinely terminal (corrupt / wrong-recipient) and is handled by the normal decrypt path below.
  if (
    deps.hybridSecretMissing &&
    (deps.v2 ? asGatedEnvelopePackage : asMailboxEnvelopePackage)(blob) != null && // v2: a v2 letter waits for the secret like a v1 one
    (typeof deps.hybridSecretMissing === 'function' ? await deps.hybridSecretMissing() : true)
  ) {
    console.error(
      `[consume] LOUD: hybrid deposit for kem-advertising owner ${deps.owner.fingerprint.slice(0, 8)} ` +
      `with no derivable ML-KEM secret — leaving for RETRY, not acking (acking would be silent-loss). ` +
      `Needs the owner's kem secret (OwnerIdentity.kemSecretKey / vault PQ bundle) or a session unlock.`,
    );
    if (deps.v2 && v2c) {
      // v2: OUR fault, not the envelope's, and nothing can be decided without the secret. No record of any kind (a held record would keep a blocked
      // sender's envelope id on this device before the gate could refuse it); the envelope waits on the relay. Never attributed. The v1 record stays v1-only.
      v2c.faults['secret-missing'] = (v2c.faults['secret-missing'] ?? 0) + 1;
      return { kind: 'retryable', needsKey: true };
    }
    return { kind: 'held' };
  }

  // R1 RETURN-CHANNEL ROUTING (pinned by joiner-response.e2e.test.ts SEAM): try the
  // joiner-response VERIFY FIRST. It is the correct discriminator — a contact-update blob returns null
  // here (its decrypted shape lacks joiner_fingerprint → isWellFormed fails) and falls through unharmed;
  // a joiner-response verifies to a PendingJoiner. Routing by decrypt-null would silently LOSE every
  // joiner-response: it decrypts NON-null via the contact-update decryptor below, then drops on the
  // missing `envelope.fingerprint`. The two verifies are mutually exclusive (proven E2E), so
  // trying joiner-verify first can never eat a contact-update.
  if (deps.joiner && !deps.v2) {
    // (v2: the joiner seam is skipped, whatever deps carries; it verifies through its own open, outside the gate, until first contact 2(e))
    let pj: PendingJoiner | JoinerReplay | null;
    try {
      pj = await deps.joiner.verify(blob);
    } catch (err) {
      // A local oracle outage is NOT "not a joiner": falling through would misclassify the reply as noise and ack-delete it.
      // Leave the envelope for a later poll; every other mailbox item is still processed independently.
      if (err instanceof JoinerOracleUnavailableError) return { kind: 'retryable' };
      pj = null; // any other throwing joiner-verify is treated as not-a-joiner → fall through (fail-safe)
    }
    // A REDELIVERY of a reply already accepted: AUTHENTICATED by the verify itself (fingerprint-to-key binding and signature), so it is a benign terminal: acked, no row, no notice, and accept is NEVER asked
    // (it could re-queue a Gate arrival for a joiner who was already admitted or removed). The other replay classes ('spent', 'forged', 'failed-check') are not authenticated and are counted below.
    if (pj && 'replay' in pj && pj.replay === 'duplicate') {
      if (dead()) return { kind: 'retryable' };
      // It may carry a newer set for somebody who still waits. That seam never brings anybody to the Gate; a store that fails leaves the reply on the relay.
      if (pj.again && deps.joiner.acceptAgain) {
        try { await deps.joiner.acceptAgain(pj.again); } catch (err) {
          if (!isIssuedCodeAcceptRefused(err)) return { kind: 'retryable' };
        }
      }
      return { kind: 'terminal', cls: { benign: 'joiner-already-known' } };
    }
    // A reply that OPENED, is joiner-shaped and names a code that exists but is SPENT, claims an already-accepted pair and fails the checks, or names an OUTSTANDING code and fails step 5 or 6: COUNTED per code and per
    // class by the seam and acked here with no row and no loss. Only a code with no row at all (UNKNOWN) keeps the old path.
    if (pj && 'replay' in pj && (pj.replay === 'spent' || pj.replay === 'forged' || pj.replay === 'failed-check')) {
      if (dead()) return { kind: 'retryable' };
      if (pj.replay === 'spent') return spentReply(deps.joiner, pj.inviteNonce, pj.fingerprint);
      return { kind: 'terminal', cls: { benign: 'joiner-replay-counted' }, replay: { code: pj.inviteNonce, key: pj.replay === 'failed-check' ? 'failed' : 'forged' } };
    }
    if (pj && !('replay' in pj)) {
      if (dead()) return { kind: 'retryable' };
      try {
        const res = await deps.joiner.accept(pj);
        // accepted a fresh joiner → surface as an apply so the open book repaints (ignited); already in
        // the book → terminal (still ack + record, no repaint). Either way the envelope is consumed.
        return res
          ? { kind: 'applied', event: { id: pj.fingerprint, fingerprint: pj.fingerprint, ignited: res.ignited } }
          : { kind: 'terminal', cls: { benign: 'joiner-already-known' } };
      } catch (err) {
        // The accept re-checks the cap inside its compare-and-commit. A reply that was outstanding when it VERIFIED but lost the race
        // before the write is a genuine reply to a now-full link: count it as spent and ack it. Retrying it could never make a place.
        if (isIssuedCodeAcceptRefused(err) && err.reason === 'full') {
          return spentReply(deps.joiner, pj.inviteNonce, pj.fingerprint);
        }
        // A code that vanished between the oracle and the write is likewise a terminal verdict, not a store fault: nothing can be made
        // to reappear by holding the reply. (No replay row is counted for a code the device no longer knows.)
        if (isIssuedCodeAcceptRefused(err)) return { kind: 'terminal', cls: { benign: 'joiner-already-known' } };
        // A store failure while accepting a VERIFIED joiner → leave for retry (at-least-once). The accept
        // is idempotent (fingerprint-dedup), so a redelivered blob re-adds harmlessly on a later poll.
        console.error('[return-channel] joiner accept failed (left for retry):', err);
        return { kind: 'retryable' };
      }
    }
    // pj null → not a solicited joiner-response → fall through to the contact-update consume path.
  }

  // OVER-WIRE NOTE ROUTING (svrnty-note-v0) — same discipline as the joiner seam above, and for the
  // same reason: a note decrypts NON-NULL via the contact-update decryptor below, then drops on its
  // missing `envelope.fingerprint` → it would be silently ack-DELETED. Route it FIRST by its own
  // type-checked decryptor. note.verify returns null for a non-note (contact.update / joiner), which
  // falls through unharmed — so this can never eat a contact-update (note-type ≠ contact-update shape).
  if (deps.note) {
    let wire: NoteWireV0 | null;
    try {
      wire = await deps.note.verify(blob);
    } catch {
      wire = null; // a throwing note-verify is treated as not-a-note → fall through (fail-safe)
    }
    if (wire) {
      try {
        if (dead()) return { kind: 'retryable' };
        const ungatedNote = deps.v2 && v2c ? v2Ungated(v2verdict(), v2c) : null;
        if (ungatedNote) return ungatedNote;
        const accepted = await deps.note.accept(wire);
        // persisted (signed + admitted) → note (ack + inbox repaint); dropped (unsigned / forged /
        // stranger) → terminal (silent ack — I-1/I-2, the same custody as a stranger contact-update).
        if (accepted && 'dropped' in accepted) {
          // 'unverified' = the sender was never authenticated: no fingerprint travels with it (F3). The other two come after authentication.
          if (accepted.dropped === 'unverified') return { kind: 'terminal', cls: { reason: 'verify-failed' } };
          // v5.3 (Flint #2052): a ratchet frame this DEVICE could not open is HELD (kept on the relay, recorded at first sight, bounded), never acked as the sender's fault.
          if (accepted.dropped === 'ratchet-local' || accepted.dropped === 'ratchet-desync') return { kind: 'held', reason: accepted.dropped, fp: accepted.fp, cause: accepted.cause };
          // A sender the owner BLOCKED is in the book: nothing they sent is kept, noticed or recorded (no row, no fingerprint or blob at rest), so
          // a blocked contact has no channel into the owner's device. A real stranger keeps the loss record below.
          if (accepted.dropped === 'not-in-book' && (await isBlockedInBook(deps.store, accepted.fp))) return { kind: 'terminal', cls: { benign: 'note-blocked-sender' } };
          return { kind: 'terminal', cls: { reason: accepted.dropped === 'not-in-book' ? 'not-in-book' : 'ratchet-unopenable', fp: accepted.fp, cause: accepted.cause } };
        }
        // Freeze keep: the accept above staged this note HELD (its sender is frozen). Its relay copy is consumed with no record, and nothing that a note
        // arrived is counted or repainted (a screen that is never told cannot show it). Exactly true: a look-alike value is an ordinary note.
        if (accepted && 'resendRequest' in accepted) return { kind: 'terminal', cls: { benign: 'resend-request' } };
        if (accepted && 'held' in accepted && accepted.held === true) return { kind: 'terminal', cls: { benign: 'note-frozen-stored' } };
        // A plain null is a legacy drop with no reason: recorded as the conservative 'verify-failed' (never silent, never a named sender).
        return accepted
          ? { kind: 'note', event: { note_id: accepted.note_id, thread_id: accepted.thread_id, from_fingerprint: accepted.from_fingerprint } }
          : { kind: 'terminal', cls: { reason: 'verify-failed' } };
      } catch (err) {
        // A store I/O failure while persisting a VERIFIED note → leave for retry (at-least-once).
        // acceptInboundNote's putNote is idempotent on note_id, so a redelivered note re-persists harmlessly.
        console.error('[return-channel] note accept failed (left for retry):', err);
        return { kind: 'retryable' };
      }
    }
    // wire null → not a note → fall through to the contact-update consume path.
  }

  // DELIVERY-RECEIPT ROUTING (svrnty-receipt-v1) — same discipline as the joiner + note seams
  // above, same reason: a receipt decrypts NON-NULL via the contact-update decryptor, then drops on its
  // missing `envelope.fingerprint` → silently ack-DELETED. Route it by its own type-checked decryptor.
  // receipt.verify returns null for a non-receipt (note / joiner / contact-update → fall through
  // unharmed), so this can never eat another type (4-way no-cross-swallow — receipt-type ≠ the others).
  // accept recovers the outbound note + verifies the recipient's signature → marks it delivered.
  if (deps.receipt) {
    let wire: ReceiptWireV1 | null;
    try {
      wire = await deps.receipt.verify(blob);
    } catch {
      wire = null; // a throwing receipt-verify is treated as not-a-receipt → fall through (fail-safe)
    }
    if (wire) {
      try {
        if (dead()) return { kind: 'retryable' };
        const ungatedReceipt = deps.v2 && v2c ? v2Ungated(v2verdict(), v2c) : null;
        if (ungatedReceipt) return ungatedReceipt;
        const confirmed = await deps.receipt.accept(wire);
        // verified (matches a stored outbound note + recipient sig checks) → receipt (ack + delivered-repaint);
        // dropped (no matching note / forged / unverifiable recipient) → terminal (silent ack — I-1, the
        // floor 'Sent · unconfirmed.' holds, NO false Delivered).
        return confirmed
          ? { kind: 'receipt', event: { note_id: confirmed.note_id, thread_id: confirmed.thread_id, from_fingerprint: confirmed.from_fingerprint } }
          : { kind: 'terminal', cls: { benign: 'receipt-no-match' } };
      } catch (err) {
        // A store I/O failure while marking a VERIFIED note delivered → leave for retry (at-least-once).
        // putNote is idempotent on note_id, so a redelivered receipt re-sets delivered harmlessly.
        console.error('[return-channel] receipt accept failed (left for retry):', err);
        return { kind: 'retryable' };
      }
    }
    // wire null → not a receipt → fall through to the contact-update consume path.
  }

  // GIVER'S SET: v2 mailbox only. The type check is the seam's own parser over the gate's opener, so it can't eat another type.
  if (deps.giverSet && deps.v2 && v2c) {
    let wire: GiverSetWire | null;
    try {
      wire = await deps.giverSet.verify(blob);
    } catch {
      wire = null; // not this type → fall through; the gate's own verdict decides the blob below
    }
    if (wire) {
      if (dead()) return { kind: 'retryable' };
      const ungatedSet = v2Ungated(v2verdict(), v2c);
      if (ungatedSet) return ungatedSet;
      let took: 'taken' | 'refused' | 'undecided';
      try {
        took = await deps.giverSet.accept(wire);
      } catch {
        took = 'undecided';
      }
      if (took === 'undecided') return { kind: 'retryable' };
      return { kind: 'terminal', cls: { benign: took === 'taken' ? 'giver-set-taken' : 'giver-set-refused' } };
    }
  }

  // UPDATE CARRIER: v2 mailbox only, same discipline as the giver's set. Whatever the carrier answers is final; a throw or a lost turn leaves the letter on the relay.
  if (deps.carrier && deps.v2 && v2c) {
    let letter: CarrierLetter | null;
    try {
      letter = await deps.carrier.verify(blob);
    } catch {
      letter = null; // not this type → fall through; the gate's own verdict decides the blob below
    }
    if (letter) {
      if (dead()) return { kind: 'retryable' };
      const ungatedLetter = v2Ungated(v2verdict(), v2c);
      if (ungatedLetter) return ungatedLetter;
      let took: 'taken' | 'refused' | 'undecided';
      try {
        took = await deps.carrier.accept(letter);
      } catch {
        took = 'undecided';
      }
      if (took === 'undecided') return { kind: 'retryable' };
      return { kind: 'terminal', cls: { benign: took === 'taken' ? 'carrier-letter-taken' : 'carrier-letter-refused' } };
    }
  }

  // LENS-PAYLOAD ROUTING (lenses-v1.3) — same discipline as the seams above. verify returns the raw
  // payload only for a uniform 'lens' cell, so it can never eat a signed update (JSON ≠ cell).
  // accept authenticates (pair-MAC) then applies; the outcome maps: applied → an apply (repaint),
  // hello / stale → benign terminals (consumed, not a loss), null → 'unverified-frame' (no fp
  // travels: the claimed sender was never authenticated — F3).
  if (deps.lens) {
    let wire: Uint8Array | null;
    try {
      wire = await deps.lens.verify(blob);
    } catch {
      wire = null; // a throwing lens-verify is treated as not-a-lens → fall through (fail-safe)
    }
    if (wire) {
      try {
        if (dead()) return { kind: 'retryable' };
        const ungatedLens = deps.v2 && v2c ? v2Ungated(v2verdict(), v2c) : null;
        if (ungatedLens) return ungatedLens;
        const res = await deps.lens.accept(wire);
        if (res && 'applied' in res) {
          return { kind: 'applied', event: { id: res.id, fingerprint: res.fingerprint, ignited: res.ignited } };
        }
        if (res && 'hello' in res) return { kind: 'terminal', cls: { benign: 'lens-hello' } };
        if (res && 'stale' in res) return { kind: 'terminal', cls: { benign: 'lens-stale' } };
        // R2b (v1.10): a receiver-side hold is NOT acknowledged and writes NOTHING — no dead-letter
        // row, no repaint, no status. 'retryable' (not 'held', which would stage a row) leaves the
        // envelope on the relay under its own bounds; the next poll re-runs it through this route.
        if (res && 'held' in res) return { kind: 'retryable' };
        // R8a: a MAC-VERIFIED refusal is never 'unverified-frame' — each refusal carries its own
        // reason. NO fingerprint is stored: the lens pair-MAC is classical-only, so these reasons
        // are NOT in AUTHENTICATED_REASONS — the stopped state names the contact through the seam.
        if (res && 'refused' in res) {
          return { kind: 'terminal', cls: lensTerminalClass(res) };
        }
        return { kind: 'terminal', cls: { reason: 'unverified-frame' } };
      } catch (err) {
        // A store I/O failure while persisting a VERIFIED lens payload → leave for retry (at-least-once).
        console.error('[return-channel] lens accept failed (left for retry):', err);
        return { kind: 'retryable' };
      }
    }
    // wire null → not a lens payload → fall through to the contact-update consume path.
  }

  // decrypt — an undecryptable blob is not-for-us / corrupt: terminal (drop + ack), silently.
  let signed: SignedContactUpdate | null;
  try {
    signed = await deps.decrypt(blob);
  } catch {
    const gated = deps.v2 && v2c ? v2Outcome(v2verdict(), blob, v2c, deps.v2?.holdUnknownPass === true) : null; // v2: a refusal or a local fault is not a loss: it must not write a row
    if (gated) return gated;
    return { kind: 'terminal', cls: { reason: classifyBlob(blob) === 'other' ? 'unknown-format' : 'decrypt-failed' } };
  }
  if (!signed && deps.v2 && v2c) {
    const gated = v2Outcome(v2verdict(), blob, v2c, deps.v2?.holdUnknownPass === true); // v2: asked BEFORE the loss below, once, after the wrapped opener has decided
    if (gated) return gated;
  }
  if (signed && deps.v2 && v2c) {
    // v2 success path: the decrypt OPENED something. It goes on (even to a loss row for a malformed body) only if the gate ACCEPTED it.
    const ungated = v2Ungated(v2verdict(), v2c);
    if (ungated) return ungated;
  }
  if (!signed || typeof signed.envelope?.fingerprint !== 'string') {
    // FORWARD COMPAT: it opened and names a wire type this build does not have (a newer client's frame). Recorded under its own NON-MESSAGE
    // reason, so it never raises a "couldn't be opened" count; nothing it claims (sender, type) is read further or kept. Every seam above was
    // asked first, a type this build handles keeps the counted reason below, and so does a later version of a message family (future-type.ts).
    if (signed && isFutureWireType(signed)) return { kind: 'terminal', cls: { reason: 'future-type' } };
    return { kind: 'terminal', cls: { reason: classifyBlob(blob) === 'other' ? 'unknown-format' : 'decrypt-failed' } };
  }

  // whitelist-on-fetch (I-2): an update from a fingerprint not in the book is dropped unread.
  // The sender is NOT authenticated here (verify has not run), so the record carries no fingerprint (F3).
  const contact = await deps.store.lookup(signed.envelope.fingerprint);
  // Flint ruling (a): this is a NON-MESSAGE frame from a stranger. It is RECORDED (never a silent loss) but under its own reason, so it can
  // never raise an "N messages couldn't be verified" count and never lands in a message budget.
  if (!contact) return { kind: 'terminal', cls: { reason: 'unverified-frame' } };
  // A contact the owner blocked sends nothing that changes their record: dropped and acked, nothing replayed on unblock. persist decides this
  // again on the record it holds when the write runs, for a block that lands after this read.
  // for the PERSON, not the row: a blocked person's update must not land on an unflagged twin row of theirs, whichever spelling the envelope names.
  if (!admitContact(contact.current) || (deps.store.admitsPerson && !(await deps.store.admitsPerson(contact.current)))) {
    return { kind: 'terminal', cls: { benign: 'contact-update-blocked' } };
  }

  // verify — the one gate. epoch-ahead needs lineage catch-up first → retryable; all else terminal.
  let verified;
  try {
    verified = await verifyIncomingContactUpdate(signed, contact.known, { nowMs: Date.parse(now()) });
  } catch (e) {
    // Signed by the contact, but numbered more than a day ahead of this device's clock. Which of the two clocks is wrong can't be told here, so it
    // stays on the relay (thinned out at the end of the round) until this clock has caught up or the relay lets it go.
    if (e instanceof ContactUpdateRejected && e.reason === 'future-version') return { kind: 'retryable', future: { fp: contact.known.fingerprint, version: signed.envelope.version, places: placesWritten(signed.envelope.delta) } };
    const retryable = e instanceof ContactUpdateRejected && e.reason === 'epoch-ahead-needs-lineage';
    return retryable ? { kind: 'retryable' } : { kind: 'terminal', cls: { reason: 'unverified-frame' } }; // same class as a stranger frame (ruling a)
  }

  // apply — pure living-wins over the current record. stale-version = already applied → terminal.
  let applied;
  try {
    applied = applyVerifiedContactUpdate(contact.current, verified, now());
  } catch (e) {
    if (e instanceof ContactUpdateApplyRejected) return { kind: 'terminal', cls: { benign: 'contact-update-stale' } };
    throw e; // an unexpected (non-ApplyRejected) error → propagates to the guarded consume loop (wedge-immune)
  }

  // persist may throw on a store I/O failure — that too propagates to the guarded loop (retryable).
  if (dead()) return { kind: 'retryable' };
  const write = () => deps.store.persist(contact.current.id, changedKeys(contact.current, applied.next));
  let wrote: void | { applied: boolean };
  if (deps.store.guard) {
    const g = await deps.store.guard(write);
    if (g.deferred) return { kind: 'retryable' }; // an owner-protecting write holds the book: leave the envelope for a later poll
    wrote = g.value;
  } else {
    wrote = await write();
  }
  if (wrote && wrote.applied === false) return { kind: 'terminal', cls: { benign: 'contact-update-blocked' } }; // blocked since the read above: not written, not retried
  return { kind: 'applied', event: { id: contact.current.id, fingerprint: signed.envelope.fingerprint, ignited: applied.ignited } };
}
