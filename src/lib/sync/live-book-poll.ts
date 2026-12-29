// src/lib/sync/live-book-poll.ts
// The RUNTIME poll call-site for the living address book (demo-spine beat-4).
//
// consumeInboundContactUpdates is deliberately seam-injected so it stays IndexedDB-free and
// crypto-agnostic. This module is the one place those seams are bound to the real client runtime, and
// the poll loop that actually drives them:
//   • owner   — the unlocked local identity: fingerprint + armored public key (from `identity`) + the
//               private key + passphrase (from loadKey; null while the session is locked).
//   • decrypt — openpgpEnvelopeDecryptor bound to the owner's private key (the classical envelope;
//               the hybrid-PQ decryptor is a named upgrade that swaps here with zero caller change).
//   • store   — a client-store adapter: getContactByFingerprint → {known, current}; updateContact = persist.
//   • emit    — the live-beat seam: after a verified apply, emitContactChange({ids:[id],reason:'live-apply'})
//               so ContactManagement repaints the row data-live="push" — the honest beat-4 signal, which
//               can ONLY fire on an incoming apply (a local ui-edit uses reason:'ui-edit').
//
// startLiveBookPolling(identity) opens a background interval (the "living" behaviour: Alice's book
// self-updates when a peer's verified contact.update arrives, and Grow joiners land at the Gate).
// The app shell owns the loop so Galaxy / Grow see arrivals without sitting on Contacts.
// Returns stop() + burst(). FAIL-SOFT: a locked identity or a transient poll error never throws to
// React — the book just stays static until a later successful tick. All custody/verify/whitelist
// logic lives inside the caller; nothing here is smart about the social graph.

import { noteRewriteRefused } from '@/lib/messaging/rewrite-refused';
import {
  consumeInboundContactUpdates,
  type ConsumeDeps,
  type ConsumeV2,
  type ContactStore,
  type DeadLetterSink,
  type KnownContact,
  type OwnerIdentity,
} from './consume-mailbox';
import { openpgpEnvelopeDecryptor, parseContactUpdateWire } from './contact-update-envelope';
import { makeUnlockCycle, type UnlockCycle } from '@/lib/crypto/unlock-cycle';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { emitNoteArrival } from '@/lib/notes/note-events';
import { clearHeldReport, reportHeld } from '@/lib/notes/held-events';
import { busyBackoffMs, clearPollStatus, reportPollStatus } from '@/lib/notes/poll-status-events';
import {
  loadKey,
  loadPQKeys,
  onSessionLock,
  getContactByFingerprint,
  getAllContacts,
  updateContactIf,
  loadIssuedCodeMap,
  recordJoinerReplays,
  type JoinerReplayCounts,
  listLiveGatePasses,
  peerOfIssuedGatePass,
  readRestoreMark, restoreIsRecent,
  isCodeOutstanding,
  codeUnderCap,
  alreadyAccepted,
  blockStanding,
  issuedCodeEntry,
  turnedAwayOn,
  type ContactRecord,
  type IssuedCodeMap,
  AtRestUnreadableError,
  getGateClaimStore,
  giverSetAnswered,
  endWaitingSetsForOwner,
} from '@/lib/identity/client-store';
import { resolveHybrid, type HybridSecretsSource, type LivingBookHybridSecrets } from '@/lib/crypto/living-book-sleeve';
import { deriveOwnerHybridSecretsFromKey } from '@/lib/crypto/living-book-receive';
// L7 single dual-read chokepoint (Option-B): the 3 openers are classical-only; the hybrid leg + fallback
// compose HERE, once per seam, off the owner's derived mailbox secrets (openMailboxEnvelope).
import { makeHybridOpener, dualReadOpener, asGatedEnvelopePackage, restoreV1, type GatedEnvelopeOpener, type WireParser } from '@/lib/sync/hybrid-dual-read';
import { emitDeliveredReceipt } from '@/lib/messaging/receipt-emit';
import { receiptGate } from '@/lib/sync/live-gate';
import { receiptOutbox, type ReceiptOutbox } from '@/lib/sync/receipt-outbox';
import { receiptAllowedNow } from '@/lib/sync/receipt-allowed';
import { holdBackoff } from '@/lib/sync/hold-backoff';
import { holdBackoffV2 } from '@/lib/sync/hold-backoff';
import { counted, createOpenLegCounter, type OpenLegCounter } from '@/lib/sync/open-leg-counter';
import { epochOf, isMailboxV2Live, deriveOwnMailboxV2, createGateSession, createGateReplayStore, type GateSession, type OwnMailboxV2, type V2GateConfig } from '@/lib/sync/mailbox-v2-transport';
import { createAttributionBook, type AttributionBook } from '@/lib/sync/attribution-book';
import { pollWriteUnlessSafety } from '@/lib/contacts/safety-write';
import { createAdoptCounter, type AdoptCounter } from '@/lib/messaging/session-adopt-policy';
import { openMailboxEnvelope } from '@/lib/crypto/mailbox-envelope';
import type { KnownContactIdentity } from '@/lib/trust/contact-update';
import { admitContact } from '@/lib/trust/admit-contact';
import { admitPerson, admitsPersonOfRow, isFrozenPerson } from '@/lib/trust/admit-person';
import { verifiedNoteSenderId } from '@/lib/messaging/note-auth';
import { isHeldNote } from '@/lib/messaging/held-note';
import type { StoredContact } from '@/lib/contacts/apply-contact-update';
import { JoinerOracleUnavailableError, verifyJoinerResponse, type PendingJoiner, type JoinerReplay, type JoinerOracle } from '@/lib/trust/joiner-response';
import { acceptJoinerAtGate } from '@/lib/trust/grow-gate';
import { carrierTakes, createCarrierSeam, type CarrierSeam, type RunningCarrier } from '@/lib/carrier/carrier-seam';
import type { ConsumeSummary, GiverSetSeam, JoinerResponseSeam, NoteResponseSeam, ReceiptResponseSeam } from './consume-mailbox';
import { acceptInboundNote } from '@/lib/messaging/transport';
import { threadAliasPort } from '@/lib/messaging/thread-alias-store';
import { noteOpenpgpDecryptor, parseNoteWire } from '@/lib/messaging/seal';
import { parseReceiptWireV1 } from '@/lib/messaging/receipt-wire-v1';
import { parseGiverSetWire } from '@/lib/trust/giver-set-wire';
import { acceptGiverSetWire } from '@/lib/trust/giver-set-accept';
import { ownBuildOrigin } from '@/lib/config/domain';
import { receiptKeyFromHex, verifyReceiptTag } from '@/lib/crypto/receipt-mac';
import { initNotesStore, isNotesStoreUnlocked, notesStoreOwner, notesStoreGeneration, getNote, putNote, putNoteIfUnchangedSinceRead } from '@/lib/messaging/store';
import { getDeadLetter, pruneDeadLetters, putDeadLetter, releasedByReset, removeDeadLetter } from '@/lib/messaging/dead-letter-store';
import { assertNotesStoreOpenFor } from '@/lib/messaging/notes-owner-guard';
import type { NoteRecord, NoteWireV0 } from '@/lib/messaging/types';
import { createRequestShare, createWalkMemory, monotonicMs, type RequestShare, type WalkMemory } from './mailbox-walk';
import { pumpOwedUpdates } from './owed-live';
import { recordOwedOutcome } from './owed-history';

/** Steady cadence once the book is caught up. Fast enough for Gate without hammering. */
export const DEFAULT_POLL_INTERVAL_MS = 1_500;
/** After Grow mint / unlock / tab-focus — catch a joiner in ~a second, not a minute. */
export const BURST_POLL_INTERVAL_MS = 350;
export const DEFAULT_BURST_MS = 12_000;
/** Idle backoff: after this many consecutive empty polls the steady cadence doubles each poll, up to the ceiling. */
export const IDLE_TICKS_BEFORE_BACKOFF = 4;
export const MAX_IDLE_POLL_INTERVAL_MS = 15_000;
/** Relay-visible timing is metadata: idle delays get ±25% random jitter, and the first poll after a wake waits 0-1 s. Timing depends ONLY on local UI state. */
export const IDLE_JITTER_FRACTION = 0.25;
export const BURST_START_JITTER_MS = 1_000;

/**
 * Project a stored contact record into the verify seam's KnownContactIdentity.
 * Pure — the one bit of real mapping logic, unit-tested. epoch/version default to 0 (a v1 contact
 * predating the 0.14 verify bookkeeping is treated as the lowest replay floor, which is correct: the
 * first verified update it receives establishes the floor). classicalPublicKeyArmored is the armored
 * key we currently hold + trust for this contact.
 */
export function recordToKnownContact(rec: ContactRecord): KnownContactIdentity {
  return {
    fingerprint: rec.fingerprint,
    epoch: rec.epoch ?? 0,
    version: rec.version ?? 0,
    classicalPublicKeyArmored: rec.public_key,
    // pqSigningPublicKey omitted by design: the wire envelope + signature are classical (
    // the hybrid decryptor/verify path is a named upgrade, not yet on the wire). When hybrid lands, map
    // rec.pq_sig_public_key (base64) → Uint8Array here in lockstep with a hybrid decryptor swap.
  };
}

/** Build the client-store adapter the consume caller needs, bound to this owner's book. */
export function buildContactStore(ownerFingerprint: string): ContactStore {
  return {
    async lookup(contactFingerprint: string): Promise<KnownContact | null> {
      const rec = await getContactByFingerprint(ownerFingerprint, contactFingerprint);
      if (!rec) return null; // whitelist-on-fetch (I-2): not in the book → caller drops it unread, silently
      const current = rec as unknown as StoredContact; // ContactRecord ⊇ StoredContact (structural superset)
      return { known: recordToKnownContact(rec), current };
    },
    async persist(id: string, next: StoredContact): Promise<{ applied: boolean }> {
      // The write re-checks the fail-closed fingerprint↔key binding. A verified apply keeps the fingerprint immutable and only rotates
      // public_key to a validly-bound key, so the binding holds. Decided on the record held when the write commits (compare-and-swap), so a
      // block that lands after the poll's read still stops it: blocked → no write.
      // the PERSON is re-checked too (a Block on a twin row since the read). The book read is outside the row's compare-and-swap, so a Block
      // landing between the two is caught by the row check only if it is on THIS row; the next update is refused either way.
      const existingNow = await getAllContacts(ownerFingerprint);
      const row = existingNow.find((c) => c.id === id);
      if (row && !(await admitsPersonOfRow(existingNow, row))) return { applied: false };
      return updateContactIf(id, (existing) => (admitContact(existing) ? (next as Partial<ContactRecord>) : null));
    },
    admitsPerson: async (current) => admitsPersonOfRow(await getAllContacts(ownerFingerprint), current),
    // A contact can make this write happen as often as they like, so it yields to a write that protects the owner (block, trust, go-private).
    guard: (run) => pollWriteUnlessSafety(run),
  };
}

// The solicited-gate oracle (acceptNonce): accept iff `nonce` is one of OUR outstanding,
// unexpired, under-cap Grow codes AND this (claimed) joiner has not already been accepted on it.
// Receives the CLAIMED joiner fp (pre-signature) — a false claim only hurts the claimant, since the
// crypto (Invariant-1 + signature) then requires a self-consistent, validly-signed identity.
// THREE-way. 'already-accepted' is asked FIRST, independent of expiry and cap: after the real joiner is accepted the code is AT its cap (default 1) and may have expired, so asking
// outstanding and under-cap first would send a genuine redelivery to the same null as a forged or spent one. The verdict on 'already-accepted' is made by verifyJoinerResponse AFTER the
// fingerprint-to-key check and the signature; a claimed pair alone is never a duplicate.
// FOUR answers: already-accepted | ok | spent | unknown. 'spent' = the row EXISTS but is used up (accepted + released places at the cap) or past its window; no row at all is UNKNOWN (false).
export function buildJoinerOracle(codes: IssuedCodeMap, ownFp: string): JoinerOracle {
  return (nonce: string, joinerFp: string) => {
    if (alreadyAccepted(codes, ownFp, nonce, joinerFp)) return 'already-accepted';
    if (!issuedCodeEntry(codes, ownFp, nonce)) return false;
    // Somebody turned away on this code already has a counted place, so only its TIME can end it for them, never its room.
    if (turnedAwayOn(codes, ownFp, nonce, joinerFp)) return isCodeOutstanding(codes, ownFp, nonce, Date.now()) ? 'turned-away' : 'spent';
    // per-code cap (issuer-chosen at generation; default 1)
    return isCodeOutstanding(codes, ownFp, nonce, Date.now()) && codeUnderCap(codes, ownFp, nonce) ? true : 'spent';
  };
}

/** How many counted replies a tab remembers (a digest each): a bounded memory, the oldest forgotten first. */
const COUNTED_DIGEST_CAP = 5000;
const countedByOwner = new Map<string, Set<string>>();
/** The tab's memory of the replies already counted for this owner (see buildJoinerSeam). Lives as long as the tab: a reload forgets it, and a reply the relay still refuses to delete can then be counted once more. */
function tabCountedDigests(ownerFp: string): { has(d: string): boolean; add(d: string): void } {
  let set = countedByOwner.get(ownerFp);
  if (!set) {
    set = new Set<string>();
    countedByOwner.set(ownerFp, set);
  }
  const mine = set;
  return {
    has: (d) => mine.has(d),
    add: (d) => {
      mine.add(d);
      if (mine.size > COUNTED_DIGEST_CAP) {
        const oldest = mine.values().next().value;
        if (oldest !== undefined) mine.delete(oldest); // insertion order: the first one in is the oldest
      }
    },
  };
}

/**
 * Build the R1 return-channel seam bound to this owner + a per-poll issued-code snapshot (see
 * consume-mailbox JoinerResponseSeam). Exported for unit tests. The snapshot is loaded ONCE per poll
 * (loadIssuedCodeMap, expiry-pruned) so the accept-oracle stays SYNCHRONOUS over a stable view;
 * markAcceptedInMap mutates it in place so a same-poll duplicate joiner is dropped, and
 * recordAcceptedJoiner persists the accept across polls.
 */
export function buildJoinerSeam(owner: OwnerIdentity, codes: IssuedCodeMap, hybrid?: HybridSecretsSource, legs?: OpenLegCounter, opts: { codesUnavailable?: boolean } = {}): JoinerResponseSeam {
  const ownFp = owner.fingerprint;

  const openOracle = buildJoinerOracle(codes, ownFp); // exported below so the own-key read is testable on its own
  // Only a blob that opened as a joiner response reaches this oracle. Noise/contact-updates still classify normally; a genuine reply
  // hits the row-local outage and is held retryable instead of being misclassified as noise and ack-deleted.
  const acceptNonce: JoinerOracle = opts.codesUnavailable
    ? () => { throw new JoinerOracleUnavailableError(); }
    : openOracle;

  // Replies are COUNTED per code and per CLASS (a spent link replayed, a forged claim on an accepted pair, an outstanding link whose reply failed a check) by the consume loop, in ONE write per ack chunk and BEFORE that chunk is
  // acked (saveReplayCounts below); this seam only says what each reply is. What was already counted is remembered for the life of the tab (a digest of each blob), so a refused ack cannot count a reply twice.
  return {
    saveReplayCounts: (counts: Record<string, JoinerReplayCounts>) => recordJoinerReplays(ownFp, counts),
    countedDigests: tabCountedDigests(ownFp),
    onBlockList: async (fp: string) => (await blockStanding(ownFp, fp)).kind === 'on-list',
    verify: async (blob: string): Promise<PendingJoiner | JoinerReplay | null> => {
      const r = await verifyJoinerResponse(
        blob,
        // DUAL-READ: hybrid secrets (when present) let verify open a PQ-hybrid joiner-response FIRST, else
        // it falls through to the classical OpenPGP decrypt — same giver identity either way.
        { fingerprint: ownFp, privateKeyArmored: owner.privateKeyArmored, passphrase: owner.passphrase, hybrid, cycle: owner.cycle, onOpenLeg: legs ? (leg) => legs.bump(leg) : undefined },
        acceptNonce,
        { requirePq: false }, // classical-era joiners still accepted — the signature suite is separate from the envelope
      );
      return r;
    },
    accept: async (pj: PendingJoiner): Promise<{ ignited: boolean } | null> => {
      // Gate, not Known: consume the return-channel and the issued-code slot, but do not addContact
      // until the owner admits them. Methods / Galaxy / PSI stay closed until Admit.
      return acceptJoinerAtGate(ownFp, pj, codes);
    },
    acceptAgain: async (pj: PendingJoiner): Promise<void> => { await acceptJoinerAtGate(ownFp, pj, codes, undefined, undefined, true); },
  };
}

/**
 * Build the over-wire NOTE seam bound to this owner (consume-mailbox NoteResponseSeam). The mailbox is
 * shared by contact.updates + joiner-responses + over-wire notes — all the SAME openpgp envelope — so
 * WITHOUT this seam the always-on living-book poll decrypts a note via the contact-update path, fails
 * its `envelope.fingerprint` shape-check, and SILENTLY ack-DELETES it (the silent-loss). This routes a
 * note by its own type-checked decryptor to acceptInboundNote (authn-then-admit, fail-closed) → the
 * notes store. Exported for unit tests.
 */
export interface NoteSeamDeps {
  /** Owner the tab's unlocked notes store is open for (null = locked). Injectable so the guard wiring is testable. */
  openOwner: () => string | null;
  accept: typeof acceptInboundNote;
  /** The receipt outbox (default: the module one). Injectable so the rate window and the dedupe are testable on a fake clock. */
  receipts?: ReceiptOutbox;
  /**
   * #714 R1 (G2) + R2a (G3): may a queued receipt leave NOW? The receipt starts after the outbox's rate window, possibly well after the accept,
   * so a block, or the Delivery setting being turned Off, that lands in between must stop it. Default (receiptAllowedNow): the sender is still
   * admitted (in the book, not blocked) AND the setting allows it (the contact's choice over the global default), both re-read at this moment.
   * A throw means "no": nothing is sent.
   */
  isAdmittedNow?: (fromFingerprint: string) => Promise<boolean>;
  /** Test seam: the book read behind isAdmitted and isFrozen (default getAllContacts). The WHOLE book, judged per person (admit-person.ts). */
  getBook?: (ownerFingerprint: string) => Promise<unknown[]>;
  /** A restored phone's request was accepted: send the named letters once more (send-again-live.ts). Never awaited. */
  sendAgain?: (senderId: string, missing: unknown) => void;
  /** Test seam: the receipt gate (default receiptAllowedNow). */
  receiptAllowed?: typeof receiptAllowedNow;
}

export function buildNoteSeam(
  owner: OwnerIdentity,
  deps: NoteSeamDeps = { openOwner: notesStoreOwner, accept: acceptInboundNote },
  hybrid?: HybridSecretsSource,
  // Optional recipient-emit (Athena — Nov-5 delivered-receipt): after a note is accepted, send a
  // cryptographically-signed receipt back to its sender so their "Sent · unconfirmed." graduates to
  // "Delivered". Best-effort by contract — the caller's closure must never throw (a receipt is a bonus
  // on top of the already-persisted note; a failed emit must not fail note acceptance). Omitted by unit
  // tests / legacy callers → exact prior behaviour (no receipt sent).
  sendReceipt?: (wire: NoteWireV0) => Promise<void>,
  legs?: OpenLegCounter, // #720: which leg opened (counts only)
  adoptCounts?: AdoptCounter, // #720 R5: stored notes the adopt replay guard ignored for being future-dated (counts only)
  gate?: GateSession, // v2: the hybrid opener is the gate's, and the classical leg refuses
): NoteResponseSeam {
  // Single dual-read chokepoint: hybrid-FIRST (makeHybridOpener → openMailboxEnvelope + parseNoteWire),
  // classical FALLBACK (noteOpenpgpDecryptor, off the N10 unlock cycle). parseNoteWire is the type-gate on BOTH legs → no-cross-swallow.
  const classicalNote = noteOpenpgpDecryptor(owner.privateKeyArmored, owner.passphrase, owner.cycle);
  const classicalLeg = gate ? REFUSING_LEG : counted(classicalNote, 'classical', legs);
  const verifyNote = hybrid
    ? dualReadOpener(counted(cycleHybridOpener(owner, hybrid, gate, parseNoteWire), 'hybrid', legs), classicalLeg)
    : classicalLeg; // no ML-KEM secret: every open here is a classical open (on v2: none at all)
  return {
    // null for a non-note (contact.update / joiner) → consumeOne falls through to the contact path;
    // parseNoteWire is the discriminator (both legs), so this never eats a non-note.
    verify: (blob: string) => verifyNote(blob),
    accept: async (wire) => {
      // Owner guard (N10 cross-tab hardening, Flint #178309): the notes store is tab-local module state that
      // putNote writes through. If it is not open FOR THIS owner (locked, or left open for another identity),
      // refuse by THROWING → consumeOne maps it to RETRYABLE, so the note waits in the mailbox. Never omit the
      // seam instead: a missing note seam lets the blob fall through to the contact-update path and get ack-DELETED.
      assertNotesStoreOpenFor(deps.openOwner(), owner.fingerprint);
      if (owner.cycle?.ended) throw new Error('unlock cycle ended — note held for retry'); // lock landed after verify
      // acceptInboundNote: verifyNoteSender (authn — public_key↔from_fingerprint + sig) THEN admit
      // (in-book) THEN putNote; returns null on any drop (unsigned / forged / stranger — silent I-1/I-2).
      // A LOCKED notes store makes putNote throw → that propagates to the consume loop as RETRYABLE
      // (the note waits in the mailbox, never ack-deleted-unseen). buildConsumeDeps unlocks it below.
      let dropReason: 'unverified' | 'not-in-book' | 'ratchet-unopenable' | 'ratchet-local' | 'ratchet-desync' | undefined;
      let dropCause: string | undefined;
      // ONE read of the book per accept: isAdmitted and isFrozen both answer from it, so a contact cannot unfreeze between the two questions (which could keep
      // or drop a note the book said otherwise). The next note is a new accept, so a new read. Keyed on the fingerprint too: a different sender is never answered from it.
      // `fp` is the sender's DERIVED id (acceptInboundNote passes verifiedNoteSenderId), and the answer is for the PERSON: every row of theirs.
      let book: { fp: string; read: Promise<unknown[]> } | undefined;
      let senderId: string | undefined;
      const bookRows = (fp: string): Promise<unknown[]> => {
        senderId = fp;
        if (!book || book.fp !== fp) book = { fp, read: (deps.getBook ?? getAllContacts)(owner.fingerprint) as Promise<unknown[]> };
        return book.read;
      };
      let isRequest = false;
      let created = false; // #714 R1: did THIS delivery create the note row? (a redelivery, a refused rewrite and a spent frame did not)
      const rec = await deps.accept({
        onCreated: () => {
          created = true;
        },
        onDrop: (r, c) => {
          dropReason = r;
          dropCause = c;
        },
        onRewriteRefused: noteRewriteRefused,
        resendRequest: {
          raiseFloor: async (fp, signedSentAt) => {
            const { raiseAdoptFloor } = await import('@/lib/messaging/adopt-floor-store');
            return raiseAdoptFloor(fp, signedSentAt);
          },
          accepted: (id, missing) => {
            isRequest = true;
            try {
              if (deps.sendAgain) deps.sendAgain(id, missing);
              else void import('./send-again-live').then((m) => m.queueSendAgain(owner, id, missing, m.liveSendAgainPorts(owner))).catch(() => {});
            } catch { /* the request is taken either way: the restored phone asks again */ }
          },
          passed: () => { isRequest = true; },
        },
        // A sender who names a thread they are not in gets a fresh local thread, remembered here so their next notes join it (thread-alias.ts).
        threadAliases: threadAliasPort,
        wire,
        isAdmitted: async (fp) => admitPerson(await bookRows(fp), fp),
        isFrozen: async (fp) => isFrozenPerson(await bookRows(fp), fp),
        openRatchet: async (fromFp, body, ctx) => {
          const { loadOwnerRatchetIdentity, loadPeerRatchet } = await import('@/lib/messaging/ratchet-keys');
          const { openDirectNoteStagedTyped, ownerBoundRatchetIO } = await import('@/lib/messaging/direct-session');
          const { buildAdoptFirstFrame } = await import('@/lib/messaging/session-adopt-policy');
          const { listInboundSentAtFrom } = await import('@/lib/messaging/store');
          const { openRatchetClassified } = await import('@/lib/messaging/ratchet-open');
          // v5.3: every failure comes back TYPED (local = this device, verdict = the frame/card), never a bare null. R4 + R2: open WITHOUT
          // persisting (acceptInboundNote commits after the note is stored), against the session store bound to THIS owner.
          return openRatchetClassified({
            loadSelf: () =>
              loadOwnerRatchetIdentity(owner.fingerprint, {
                identity: { fingerprint: owner.fingerprint, public_key: owner.publicKeyArmored },
                post_quantum: { kem_public_key: owner.kemPublicKey, sig_public_key: owner.sigPublicKey },
              }),
            contactExists: async () => !!(await getContactByFingerprint(owner.fingerprint, fromFp)),
            loadPeer: () => loadPeerRatchet(owner.fingerprint, fromFp),
            // R5/R6: a peer's NEW first frame may replace our session, but only if the policy agrees (signed sent_at newer than every stored note from them,
            // lower-fp tie-break while ours is unconfirmed). The stored notes are read only on a desync.
            open: (self, peer) =>
              openDirectNoteStagedTyped(
                fromFp, body, self, peer, ownerBoundRatchetIO(owner.fingerprint),
                buildAdoptFirstFrame({
                  ownFingerprint: owner.fingerprint,
                  peerFingerprint: fromFp,
                  sentAt: ctx?.sentAt,
                  storedSentAts: () => listInboundSentAtFrom(fromFp),
                  adoptedFloorAt: async () => (await import('@/lib/messaging/adopt-floor-store')).getAdoptFloor(fromFp),
                  now: Date.now,
                  onIgnoredFuture: (n) => adoptCounts?.bumpFutureIgnored(n),
                }),
                { may: () => holdBackoff.mayWalkLong?.(fromFp, Date.now()) ?? true, failed: () => holdBackoff.longWalkFailed?.(fromFp, Date.now()) },
              ),
          });
        },
        // R5: after the replacing note is stored and the session committed, that contact's held frames are released as session-reset records.
        onSessionReplaced: async (fp) => {
          const { markSessionReset } = await import('@/lib/messaging/dead-letter-store');
          await markSessionReset(fp);
          const { markWaitingReseal } = await import('@/lib/messaging/retry-queue');
          await markWaitingReseal(fp);
        },
        // L-318a: this open started the session (a first frame, or a replacement): its signed sent_at becomes the contact's adopt floor, so deleting the
        // conversation can no longer lower the replay guard.
        onSessionStarted: async (fp, signedSentAt) => {
          const { raiseAdoptFloor } = await import('@/lib/messaging/adopt-floor-store');
          await raiseAdoptFloor(fp, signedSentAt);
          const { markWaitingReseal } = await import('@/lib/messaging/retry-queue');
          await markWaitingReseal(fp);
        },
        // R4: a frame from this contact opened, so "this device reset them and has received no frame since" is over.
        onFrameOpened: async (fp) => {
          const { clearResetFlagIfSet } = await import('@/lib/messaging/reset-flag-store');
          await clearResetFlagIfSet(fp);
        },
      });
      if (isRequest) return { resendRequest: true };
      if (!rec) {
        // dropped (unsigned / forged / stranger) — no receipt for a note we didn't accept. #720: say WHY, so the record is honest. A fingerprint
        // travels only for the reasons that come AFTER authentication (wire.from_fingerprint is attacker-controlled until then: F3).
        if (!dropReason) return null;
        return dropReason === 'unverified' ? { dropped: 'unverified' } : { dropped: dropReason, fp: wire.from_fingerprint, ...(dropCause ? { cause: dropCause } : {}) };
      }
      // Best-effort delivery receipt back to the sender. The wire was AUTHENTICATED by acceptInboundNote
      // (verifyNoteSender bound public_key↔from_fingerprint), so wire.public_key + wire.from_fingerprint
      // are trustworthy to seal+address a receipt to. Fail-closed on error: never let a receipt-emit
      // failure undo the note we already persisted.
      // S62 R3 (Flint #2094): the receipt is QUEUED, never awaited. It is started now or on a later tick, once per (owner, note_id) however often
      // the note is redelivered, and at most ~4 per minute, so it can neither hold the ack of the note it answers nor spend the user's send budget.
      // #714 R1 (Flint #6128/#6130): ONLY the delivery that created the row answers it. The sender's receipt key is spent by the first receipt, and an honest
      // relay does not redeliver a stored-and-acked note, so a second delivery of the same note is not asked to re-send. G2: the sender is re-checked at SEND time.
      // Freeze keep: a HELD note (its sender is frozen) was durably staged by the accept above, so its sender may be answered like an admitted contact, under the same
      // Delivery setting rules. `held` comes from the STAGED RECORD, never from contact state, and the literal below is the only place `frozenStaged` is ever passed.
      const held = isHeldNote(rec);
      if (sendReceipt && created) {
        const gate = deps.receiptAllowed ?? receiptAllowedNow;
        const stillAdmitted = deps.isAdmittedNow ?? (held
          ? (fp: string) => gate(owner.fingerprint, fp, undefined, { frozenStaged: true })
          : (fp: string) => gate(owner.fingerprint, fp));
        (deps.receipts ?? receiptOutbox).enqueue(owner.fingerprint, `${wire.from_fingerprint}|${wire.note_id}`, async () => {
          let ok = false;
          // re-checked for the PERSON, by the derived id the accept was judged on (never the claimed spelling); no id = no receipt.
          // A seam whose accept did not ask isAdmitted here re-derives the id from the verified wire; unverifiable = no receipt.
          try { const id = senderId ?? (await verifiedNoteSenderId(wire)); ok = id ? await stillAdmitted(id) : false; } catch { ok = false; } // can't tell => don't send
          return ok ? sendReceipt(wire) : undefined; // returned, not awaited here: the OUTBOX runs this callback, never the note path
        }); // note_id is SENDER-chosen: key on the sender too (Flint #2105)
      }
      return held
        ? { note_id: rec.note_id, thread_id: rec.thread_id, from_fingerprint: rec.from_fingerprint, held: true }
        : { note_id: rec.note_id, thread_id: rec.thread_id, from_fingerprint: rec.from_fingerprint };
    },
  };
}

/**
 * Build the GIVER'S SET seam bound to this owner. Through the gate's opener only: there is no way to build it without a gate. A refusal is final (the giver sends again on its own
 * events); what this device cannot decide now stays on the relay: another identity is open, its own relay origin is not known, or the store could not be read or written.
 */
export function buildGiverSetSeam(
  owner: OwnerIdentity,
  hybrid: HybridSecretsSource,
  gate: GateSession,
  legs?: OpenLegCounter,
  ownOrigin: () => string | null = ownBuildOrigin,
  /** Told about every blob that IS a giver's letter: it is no ordinary frame (setAnsweredBy). */
  isLetter?: (blob: string) => void,
): GiverSetSeam {
  const open = counted(cycleHybridOpener(owner, hybrid, gate, parseGiverSetWire), 'hybrid', legs);
  return {
    verify: async (blob) => {
      const wire = await open(blob);
      if (wire) isLetter?.(blob);
      return wire;
    },
    accept: async (wire) => {
      const r = await acceptGiverSetWire(owner.fingerprint, wire, ownOrigin);
      if (r.taken !== null) return 'taken';
      return r.why === 'store-fault' || r.why === 'own-origin-unknown' || r.why === 'not-active-identity' ? 'undecided' : 'refused';
    },
  };
}

/** The update carrier as the poll sees it: what this tab runs now, and the one letter form. Dark: no caller in the app passes one. */
export interface CarrierPollPort {
  current(): RunningCarrier | null;
  letter: {
    type: string;
    /** The opened body as a letter of this type: { cell }, cell null when it is not one of its cells; null for any other type. */
    parse: WireParser<{ cell: Uint8Array | null }>;
  };
}

/** Build the update carrier's seam bound to this owner: through the gate's opener only, and the contact comes from the pass book. */
export function buildCarrierSeam(owner: OwnerIdentity, hybrid: HybridSecretsSource, gate: GateSession, port: CarrierPollPort, legs?: OpenLegCounter): CarrierSeam {
  return createCarrierSeam({
    owner: owner.fingerprint,
    current: () => port.current(),
    open: counted(cycleHybridOpener(owner, hybrid, gate, port.letter.parse), 'hybrid', legs),
    passOf: (blob) => gate.passOf(blob),
    peerOfPass: (passId) => peerOfIssuedGatePass(owner.fingerprint, passId),
    now: () => Date.now(),
  });
}

/**
 * Build the DELIVERY-RECEIPT seam bound to this owner (consume-mailbox ReceiptResponseSeam) — the SENDER side (S62, contract v7). The receipt
 * is the designated-verifier MAC receipt (receipt-wire-v1.ts): it names no sender and carries no signature, so the ONLY thing that can
 * confirm it is the per-note receipt key WE stored on the outbound record when we sent the note. Exported for unit tests.
 *
 * ★ THE HONESTY INVARIANT (Flint carry-forward): `delivered: true` is written on EXACTLY ONE LINE, the putNote below, reached ONLY after
 * verifyReceiptTag returns true. Every other path (unknown note, an INBOUND note with that id, no stored key, a code other than 'delivered',
 * a wrong or relay-forged tag, a tag transplanted from another note) returns null → the note keeps the honest 'Sent · unconfirmed.' floor.
 * A false "Delivered" is UNREACHABLE by construction. The key dies with the confirmation: the row is rewritten WITHOUT receipt_key.
 */
export interface ReceiptSeamDeps {
  getNote: typeof getNote;
  putNote: typeof putNote;
  /** Compare-and-write the receipt mark over the exact row the key was read from. Production wires this to the notes store's ciphertext compare. */
  writeNoteIfUnchanged?: (next: NoteRecord, expected: NoteRecord) => Promise<boolean>;
}

export function buildReceiptSeam(
  owner: OwnerIdentity,
  hybrid?: HybridSecretsSource,
  deps: ReceiptSeamDeps = { getNote, putNote },
  legs?: OpenLegCounter, // #720: which leg opened (counts only)
  gate?: GateSession, // v2: the hybrid opener is the gate's
): ReceiptResponseSeam {
  // A v1 receipt is ALWAYS sealed hybrid (receipt-emit.ts never downgrades), so there is no classical leg to read: without the owner's ML-KEM
  // secret nothing can be opened here, and the blob falls through exactly like any other unopenable one. Opens are counted like every other
  // hybrid open (opened_hybrid); there is no classical receipt to count.
  const verifyReceipt = hybrid ? counted(cycleHybridOpener(owner, hybrid, gate, parseReceiptWireV1), 'hybrid', legs) : async () => null;
  return {
    // null for a non-receipt (contact.update / joiner / note) → consumeOne falls through; parseReceiptWireV1 is the discriminator.
    verify: (blob) => verifyReceipt(blob),
    accept: async (wire) => {
      // 'delivered' is the only code this build acts on (read receipts are opt-in and reciprocal, a later slice); anything else is dropped silently.
      if (wire.code !== 'delivered') return null;
      // Recover OUR stored outbound note: the only source of the key.
      const note = await deps.getNote(wire.note_id);
      if (!note || note.direction !== 'outbound') return null; // unknown, or an inbound note that merely shares the id
      const rk = receiptKeyFromHex(note.receipt_key);
      if (!rk) return null; // no stored key (older note, or already confirmed): nothing can verify this
      const peerFp = note.to_fingerprints[0];
      if (!peerFp) return null;
      if (!verifyReceiptTag(rk, note.note_id, wire.code, wire.tag)) return null; // forged / transplanted / wrong code: floor holds, NO false Delivered
      // ★ THE ONE LINE: a VERIFIED receipt → mark the note delivered and let the key go. Idempotent on redelivery (a second receipt finds no key).
      // The write is a compare-and-write against the row the key came from: a Send again take-back landing meanwhile is merged, never undone.
      let current = note;
      for (let tries = 0; tries < 4; tries++) {
        if (current.direction !== 'outbound') break;
        if (current.delivered === true && !current.receipt_key) break;
        const { receipt_key: _spent, ...rest } = current;
        void _spent;
        const delivered = { ...rest, delivered: true } as NoteRecord;
        if (deps.writeNoteIfUnchanged) {
          if (await deps.writeNoteIfUnchanged(delivered, current)) break;
        } else {
          await deps.putNote(delivered);
          break;
        }
        if (tries === 3) break;
        const fresh = await deps.getNote(wire.note_id);
        if (!fresh) break;
        current = fresh;
      }
      return { note_id: note.note_id, thread_id: note.thread_id, from_fingerprint: peerFp };
    },
  };
}

// deriveOwnerHybridSecrets moved to @/lib/crypto/living-book-receive (shared by the FE + headless consume
// deps so the one dual-read chokepoint derives owner open-material the same way on both paths).

/**
 * The hybrid leg's envelope opener, bound to the poll cycle (S14 on N10; Flint #179187). A lock/switch mid-tick
 * must stop the hybrid leg exactly like the classical one. A dead cycle opens NOTHING: null falls through to the
 * classical leg, which also refuses, so the consume loop sees a dead cycle and leaves the envelope retryable
 * (never acked). `hybrid` may be a lazy provider (see lazyCycleHybrid); it is resolved only when a hybrid-shaped
 * package actually reaches this opener, and the cycle is re-checked after it resolves.
 */
export function openHybridForCycle(owner: { cycle?: UnlockCycle }, hybrid: HybridSecretsSource, gate?: GateSession): GatedEnvelopeOpener {
  const open: GatedEnvelopeOpener = async (pkg) => {
    if (owner.cycle?.ended) return null;
    if (pkg.v === 2 && !gate) return null; // a v2 letter is read through the gate only
    const h = await resolveHybrid(hybrid);
    if (!h || owner.cycle?.ended) return null; // no derivable secret, or a lock landed while deriving
    // v2: put back v: 1 and MY OWN mailbox_fp (bound into the key and the AAD, so a letter sealed to another mailbox fails at the tag); a carried fp is refused
    const v1 = pkg.v === 2 ? restoreV1(pkg, h.myFp) : pkg;
    return v1 ? openMailboxEnvelope(v1, h.secrets, h.myFp) : null;
  };
  return gate ? gate.wrap(open) : open; // v2: the ONE wrap point; the gate decides once per envelope and returns the body with the frame stripped
}

/** The per-type hybrid opener of this cycle. With a gate it reads the v2 shape as well (asGatedEnvelopePackage); without one it is the v1 opener it always was. */
function cycleHybridOpener<T>(owner: { cycle?: UnlockCycle }, hybrid: HybridSecretsSource, gate: GateSession | undefined, parseWire: WireParser<T>): (blob: string) => Promise<T | null> {
  const open = openHybridForCycle(owner, hybrid, gate);
  return gate ? makeHybridOpener(open, parseWire, asGatedEnvelopePackage) : makeHybridOpener(open, parseWire);
}

/** v2 has no classical leg: a blob only a classical opener could read is refused, never read (that would bypass the gate). */
const REFUSING_LEG = async (): Promise<null> => null;

/** The contact-update catch-all opener: hybrid first, classical fallback. With a v2 gate the hybrid opener is the gate's and the classical leg REFUSES. */
export function buildContactUpdateDecrypt(
  owner: { cycle?: UnlockCycle },
  hybrid: HybridSecretsSource | undefined,
  classicalCU: ReturnType<typeof openpgpEnvelopeDecryptor>,
  legs?: OpenLegCounter,
  gate?: GateSession,
): ReturnType<typeof openpgpEnvelopeDecryptor> {
  const classicalLeg = gate ? (REFUSING_LEG as ReturnType<typeof openpgpEnvelopeDecryptor>) : counted(classicalCU, 'classical', legs);
  return hybrid ? dualReadOpener(counted(cycleHybridOpener(owner, hybrid, gate, parseContactUpdateWire), 'hybrid', legs), classicalLeg) : classicalLeg;
}

export interface LazyCycleHybrid {
  /** Memoized for the cycle. Derives on the FIRST call from the cycle's already-unlocked key (no second unlock). */
  source: () => Promise<LivingBookHybridSecrets | undefined>;
  /** What has been derived so far (for zeroing at cycle end); undefined before the first hybrid blob arrives. */
  current: () => LivingBookHybridSecrets | undefined;
}

/**
 * Flint R1/R2 (#275): derive the owner's hybrid open-material LAZILY and from the poll cycle's single unlock.
 *  • classical identity or empty/classical mailbox → nothing is derived, no key is touched (zero cost);
 *  • the first hybrid-shaped blob derives once, reusing cycle.key() (the unlock the classical decryptors share);
 *  • nothing is derived before then, so an error between "cycle created" and "deps returned" finds no derived secret;
 *  • if the cycle ended while deriving, the freshly derived bytes are zeroed immediately and never returned.
 * Zeroing at cycle end is cycleDroppingHybrid(base, current). Fail-soft: any read error → undefined (classical).
 */
export function lazyCycleHybrid(
  cycle: UnlockCycle,
  kemPublicKey: string | undefined,
  loadKemSecret: () => Promise<string | undefined>,
  derive: typeof deriveOwnerHybridSecretsFromKey = deriveOwnerHybridSecretsFromKey, // injectable for tests
): LazyCycleHybrid {
  let pending: Promise<LivingBookHybridSecrets | undefined> | null = null;
  let derived: LivingBookHybridSecrets | undefined;
  return {
    source() {
      if (!kemPublicKey || cycle.ended) return Promise.resolve(undefined);
      if (!pending) {
        pending = (async () => {
          try {
            const kemSecretB64 = await loadKemSecret();
            if (!kemSecretB64) return undefined;
            const key = await cycle.key(); // throws if the cycle ended; caught below
            const h = await derive(key, kemPublicKey, kemSecretB64);
            if (!h) return undefined;
            if (cycle.ended) {
              h.secrets.x25519Sec.fill(0);
              h.secrets.mlkem1024Sec.fill(0);
              return undefined;
            }
            derived = h;
            return h;
          } catch {
            return undefined; // never block the poll on a PQ-key read
          }
        })();
      }
      return pending;
    },
    current: () => derived,
  };
}

/** Run `build`; if it throws, end the cycle (drops the unlocked-key reference + zeroes anything derived) and rethrow. */
export async function dropCycleOnThrow<T>(cycle: UnlockCycle, build: () => Promise<T>): Promise<T> {
  try {
    return await build();
  } catch (e) {
    cycle.drop();
    throw e;
  }
}

/**
 * Wrap the poll's unlock cycle so dropping it (the callers' `finally`) also zeroes the derived hybrid secret BYTES:
 * the derived secret bytes have tick lifetime. Not claimed: the passphrase and the ML-KEM secret's base64 STRING are
 * JS strings and cannot be zeroed. `getHybrid` is read at drop time because the secrets are derived lazily.
 */
export function cycleDroppingHybrid(base: UnlockCycle, getHybrid: () => LivingBookHybridSecrets | undefined, onDrop?: () => void): UnlockCycle {
  return {
    get ended() {
      return base.ended;
    },
    key: () => base.key(),
    drop() {
      base.drop();
      const h = getHybrid();
      if (h) {
        h.secrets.x25519Sec.fill(0);
        h.secrets.mlkem1024Sec.fill(0);
      }
      onDrop?.(); // v2: the own mailbox's secrets are zeroed with the cycle
    },
  };
}

// #720: the "kept because this device can't open it yet" report belongs to ONE identity. Drop it on session lock AND on identity switch
// (client-store fires these hooks from both), so identity A's count can never show under identity B.
onSessionLock(clearHeldReport);
onSessionLock(clearPollStatus); // copy v1 §B: identity A's refused-poll state never shows under identity B
onSessionLock(() => receiptOutbox.clear()); // queued receipts and the dedupe set belong to the session that was locked
let locks = 0; // the places kept in a big mailbox are true only within one unlock
onSessionLock(() => { locks++; });
let pulls = 0; // a pull-to-refresh can take a letter off the relay that the ticking poller still counts as waiting
const walkMemory = (): WalkMemory => createWalkMemory(() => locks, () => pulls);
// One share for each road, over every mailbox it polls, its acks and pull-to-refresh.
let shares: { v1: RequestShare; v2: RequestShare } = { v1: createRequestShare(), v2: createRequestShare() };
export function _resetRequestSharesForTests(clock?: () => number): void {
  shares = { v1: createRequestShare(undefined, clock), v2: createRequestShare(undefined, clock) };
}
onSessionLock(() => holdBackoff.clear()); // the retry schedule of held frames belongs to the identity that was unlocked
onSessionLock(() => holdBackoffV2.clear());

/**
 * #720: the dead-letter sink bound to THIS owner. Every call first checks that the notes store is open FOR THIS OWNER (the same guard the
 * note seam uses): a store left open for another identity must never receive this identity's records, so a mismatch THROWS and the
 * envelope stays on the relay.
 */
export function buildDeadLetterSink(owner: OwnerIdentity, openOwner: () => string | null = notesStoreOwner): DeadLetterSink {
  return {
    record: async (row) => {
      assertNotesStoreOpenFor(openOwner(), owner.fingerprint);
      await putDeadLetter(row);
      return (await getDeadLetter(row.envelope_id)) ?? row; // the stored row carries the EARLIEST first_seen
    },
    clear: async (id) => {
      assertNotesStoreOpenFor(openOwner(), owner.fingerprint);
      await removeDeadLetter(id);
    },
    settle: async () => {
      assertNotesStoreOpenFor(openOwner(), owner.fingerprint);
      await pruneDeadLetters(Date.now());
    },
    releasedByReset: async () => {
      assertNotesStoreOpenFor(openOwner(), owner.fingerprint);
      return releasedByReset();
    },
  };
}

/** ConsumeV2.passKey: the ids of the live passes and the restore mark. An unreadable mark is a state of its own; an unreadable book has no key. */
export async function passKeyOf(fingerprint: string): Promise<string | null> {
  try {
    const ids = (await listLiveGatePasses(fingerprint)).map((p) => p.passId).sort();
    const mark = await readRestoreMark(fingerprint);
    return JSON.stringify([ids, mark.state === 'ok' ? mark.value : mark.state]);
  } catch {
    return null;
  }
}

/** Assemble the consume deps from an unlocked identity, or null if it's locked / has no armored key. */
export async function buildConsumeDeps(
  identity: unknown,
  opts: { fetchImpl?: typeof fetch; v2?: { gate: V2GateConfig; state: V2PollerState; own: OwnMailboxV2; carrier?: CarrierPollPort } } = {},
): Promise<ConsumeDeps | null> {
  if (!opts.v2) receiptOutbox.pump(); // (the v2 cycle of a tick does not pump a second time) // S62 R3-3: every poll tick lets queued receipts start as the rate window allows (cheap; never awaits a send)
  const id = identity as {
    identity?: { fingerprint?: string; public_key?: string };
    post_quantum?: { kem_public_key?: string; sig_public_key?: string };
  } | null;
  const fingerprint = id?.identity?.fingerprint;
  const publicKeyArmored = id?.identity?.public_key;
  if (!fingerprint || !publicKeyArmored) return null;
  const key = await loadKey(fingerprint); // null while the session is locked (keys encrypted at rest)
  if (!key) return null;
  // `lazy` is declared below because it needs the cycle; the getter only runs at drop time, after it exists.
  const cycle = cycleDroppingHybrid(makeUnlockCycle(key.privateKey, key.passphrase), () => lazy.current(), opts.v2 ? () => opts.v2!.own.drop() : undefined);
  const owner: OwnerIdentity = {
    fingerprint,
    publicKeyArmored,
    privateKeyArmored: key.privateKey,
    passphrase: key.passphrase,
    // One unlock for this poll cycle (decryptors + poll/ack signing). The caller drops it when the cycle ends.
    cycle,
    // §5 canonical-id: thread the identity's PQ pubkeys so the owner-auth bundle lets the relay
    // recompute the 64-hex canonical fp. IdentityData.post_quantum is top-level (browser-identity.ts).
    // Absent (classical identity) → verify falls back to the 40-hex OpenPGP path.
    kemPublicKey: id?.post_quantum?.kem_public_key,
    sigPublicKey: id?.post_quantum?.sig_public_key,
  };
  // HNDL dual-read: this owner's mailbox open-material lets the openers open a PQ-hybrid deposit FIRST, falling
  // back to classical for legacy blobs. DERIVED LAZILY (Flint R1/R2 on #275): nothing is read or unlocked until a
  // hybrid-shaped blob arrives, and then from the cycle's ONE unlock (no second decryptKey). Fail-soft: a classical
  // identity / PQ-read error → no secret → classical openers. ML-KEM secret = vault PQ bundle (loadPQKeys); the
  // enc (x25519) secret = the cycle's unlocked identity key.
  const lazy = lazyCycleHybrid(cycle, owner.kemPublicKey, async () => {
    const pq = await loadPQKeys(fingerprint);
    return pq?.pq_kem_secret_key ?? pq?.kem?.secretKey;
  });
  const hybrid = lazy.source;


  // R1 return-channel: load the issued-code snapshot ONCE per poll (this fn is called per poll cycle by
  // both pollLiveBookOnce and startLiveBookPolling.tick) so the joiner accept-oracle is sync + reflects
  // codes minted since the last poll. loadIssuedCodeMap prunes expired entries.
  // If this throws, the poll never receives deps and so never runs its cycle.drop(): end the cycle here (R1).
  let codes: IssuedCodeMap;
  let codesUnavailable = false;
  try {
    codes = await loadIssuedCodeMap(fingerprint);
  } catch (e) {
    // Row-local containment (#828): the issued-code bag is the accept oracle, not the mailbox itself. A corrupt one holds only
    // joiner-acceptance work retryable; contact updates, notes, receipts and noise must keep moving and must not be misclassified.
    if (!(e instanceof AtRestUnreadableError)) {
      cycle.drop(); // same contract as dropCycleOnThrow: a build fault never leaks this poll's unlocked-key reference
      throw e;
    }
    codes = Object.create(null);
    codesUnavailable = true;
  }
  // Unlock the notes store so received over-wire notes PERSIST on arrival (not just once /msg is open).
  // Same unlock passphrase the vault uses (store.ts initNotesStore, separate salt); the poll only runs
  // for an UNLOCKED identity, so the credential is already in memory — no new trust boundary crossed.
  // Guarded (idempotent) + fail-soft: if it can't unlock, the note seam's putNote throws → the note is
  // held as retryable in the mailbox (never ack-deleted-unseen), so there is still no silent-loss.
  // Only init when LOCKED. If it is already open for a DIFFERENT owner we must not init over it (openDb caches the
  // previous identity's handle); note accept() refuses in that state (see buildNoteSeam), so notes are held, not lost.
  if (!isNotesStoreUnlocked()) {
    try {
      await initNotesStore(key.passphrase, fingerprint); // owner-scope: per-identity notes DB (P1#1)
    } catch {
      /* notes store unavailable → notes are held (retryable), delivered when it unlocks. No loss. */
    }
  }
  // Recipient-emit of delivery receipts (S62 slice 3, contract v6): ONLY the designated-verifier MAC receipt (receipt-emit.ts), sealed
  // hybrid. The old identity-signed receipt was a transferable proof that we received a note; it is gone (S62 slice 4, receipt-seam.test.ts
  // pins that no v0 receipt API exists), and the sender side (buildReceiptSeam) verifies only the MAC.

  // contact-update (the consume catch-all): single dual-read chokepoint — hybrid-first + classical fallback.
  const classicalCU = openpgpEnvelopeDecryptor(key.privateKey, key.passphrase, owner.cycle);
  const legs = createOpenLegCounter(); // #720: opened_hybrid / opened_classical per poll (counts only)
  const adoptCounts = createAdoptCounter(); // #720 R5: future-dated stored notes the adopt replay guard ignored (counts only)
  // v2: ONE gate session for THIS cycle (it holds the per-envelope decisions and the accepted bodies, so it never outlives the cycle); the pass book is
  // read fresh for every new envelope and THROWS when locked or unreadable (a fault, never an empty book); the replay store belongs to the poller.
  const gate: GateSession | undefined = opts.v2
    ? createGateSession({ mailboxId: opts.v2.own.mailboxId, config: opts.v2.gate, book: () => listLiveGatePasses(fingerprint), ...(opts.v2.state.persisted ? { persisted: getGateClaimStore(fingerprint) } : { dedupe: opts.v2.state.dedupe }), ...(opts.v2.carrier ? { takes: carrierTakes(opts.v2.carrier.letter.type, fingerprint, () => opts.v2!.carrier!.current()) } : {}) })
    : undefined;
  // v2: for a while after a restore, a letter under a pass this book does not have waits at the relay instead of being refused there.
  const holdUnknownPass = opts.v2 ? await restoreIsRecent(fingerprint) : false;
  const letters = new Set<string>(); // the giver's letters of this cycle
  return {
    owner,
    openLegs: legs,
    adoptCounts,
    decrypt: buildContactUpdateDecrypt(owner, hybrid, classicalCU, legs, gate),
    store: buildContactStore(fingerprint),
    // v2: NO joiner seam (it verifies through its own open, outside the gate, until first contact exists); consume skips it on v2 as well
    joiner: gate ? undefined : buildJoinerSeam(owner, codes, hybrid, legs, { codesUnavailable }),
    // S62: after a note is durably stored (acceptInboundNote returned), answer its sender with the hybrid MAC receipt. Best-effort:
    // the send is QUEUED (receipt-outbox.ts), never awaited, so a failed or slow receipt cannot fail or delay the note.
    note: buildNoteSeam(owner, undefined, hybrid, async (wire) => {
      await emitDeliveredReceipt(wire, { fetchImpl: opts.fetchImpl, ...receiptGate(fingerprint) });
    }, legs, adoptCounts, gate),
    receipt: buildReceiptSeam(owner, hybrid, {
      getNote,
      putNote,
      writeNoteIfUnchanged: (next, expected) => putNoteIfUnchangedSinceRead(next, expected, fingerprint, notesStoreGeneration()),
    }, legs, gate),
    giverSet: gate ? buildGiverSetSeam(owner, hybrid, gate, legs, ownBuildOrigin, (blob) => letters.add(blob)) : undefined, // v2 only
    ...(gate && opts.v2?.carrier ? { carrier: buildCarrierSeam(owner, hybrid, gate, opts.v2.carrier, legs) } : {}), // v2 only, and only when asked
    ...(gate && opts.v2 ? { v2: { ...toConsumeV2(opts.v2.own, gate, opts.v2.state.attribution, setAnsweredBy(fingerprint, gate, giverSetAnswered, (blob) => letters.has(blob))), holdUnknownPass, epoch: () => epochOf(Date.now(), opts.v2!.gate.epochMs), passKey: () => passKeyOf(fingerprint) } } : {}),
    // ③ loud-not-silent (Flint #168225): a hybrid blob is never acked unopened. advertise-kem-pub but
    // the ML-KEM secret did NOT derive (loadPQKeys failed / transiently locked) ⇒ a hybrid blob is LEFT FOR
    // RETRY by consumeOne, never silently acked+dropped. Keyed on ACTUAL derivability (re-evaluated every
    // poll off loadPQKeys) — a derivable owner is FALSE → opens; never retryable-forever (Flint #168382).
    // Lazy: evaluated only when a hybrid-shaped blob arrives (consumeOne), off the same memoized derivation.
    hybridSecretMissing: async () => !!owner.kemPublicKey && !(await hybrid()),
    emit: (e) => emitContactChange({ ids: [e.id], reason: 'live-apply' }),
    // Over-wire note persisted on the shared poll → fan the inbox-repaint to the Notes tab
    // (NotesInbox subscribes to subscribeNoteArrivals). Mirrors emit: for contacts. (Athena — live-repaint wire.)
    // kind + to_fingerprint (Athena, notifications spec v1): a listener can tell a NEW inbound note from a receipt, and whose mail it is.
    emitNote: (e) => emitNoteArrival({ ...e, kind: 'note', to_fingerprint: owner.fingerprint }),
    // Delivery receipt verified on the shared poll → an OUTBOUND note is now 'Delivered'. Reuse the note-
    // arrival bus so the open thread re-reads + repaints the status (no new emitter). (Athena — delivered-repaint.)
    emitReceipt: (e) => emitNoteArrival({ ...e, kind: 'receipt', to_fingerprint: owner.fingerprint }),
    // #720: hybrid blobs this device cannot open YET stay on the relay; tell the Chat tab how many (0 clears) and the earliest relay deadline.
    emitHeld: (n, info) => reportHeld(n, info),
    deadLetter: buildDeadLetterSink(owner),
    holdBackoff, // T2b: a held ratchet-desync frame waits twice as long after each failed try, up to an hour
    fetchImpl: opts.fetchImpl,
  };
}

// ---- v2 (dark): the guard, the adapter, the per-poller state, the builder ----

/** Drop the own mailbox if the build throws or yields nothing; a successful build keeps it for the cycle, whose drop zeroes it. */
export async function guardOwnForBuild<T>(own: { drop(): void }, build: () => Promise<T | null>): Promise<T | null> {
  try {
    const r = await build();
    if (r === null) own.drop();
    return r;
  } catch (e) {
    own.drop();
    throw e;
  }
}

/** The account's status over two cycles: the WORSE of the two ('ok', i.e. "Caught up", only when both are ok). */
const STATUS_ORDER: readonly PollOnceStatus[] = ['ok', 'checked-waiting', 'busy', 'unreadable', 'rejected', 'locked'];
export function worseStatus(a: PollOnceStatus, b: PollOnceStatus): PollOnceStatus {
  return STATUS_ORDER[Math.max(STATUS_ORDER.indexOf(a), STATUS_ORDER.indexOf(b))];
}

/**
 * The giver's set is answered by the first ORDINARY frame its pass clears: told after that frame was dealt with for good, once per pass and cycle. `isLetter`: the giver's own letter
 * clears a pass too, but it can overtake frames written under the set before it, so it ends nothing (plan v10, rule 4). FAIL-SOFT: a mark that could not be
 * cleared costs one more copy of the set, which changes nothing at the joiner, and the next frame clears it. So it never holds back an ack.
 */
export function setAnsweredBy(owner: string, session: Pick<GateSession, 'passOf'>, answered: typeof giverSetAnswered = giverSetAnswered, isLetter: (blob: string) => boolean = () => false): (blob: string) => Promise<void> {
  const told = new Set<string>();
  return async (blob) => {
    const passId = session.passOf(blob);
    if (passId === null || told.has(passId) || isLetter(blob)) return;
    try {
      await answered(owner, passId);
      told.add(passId);
    } catch {
      console.error('[live-book-poll] could not clear the mark of an answered set (it is sent once more)');
    }
  };
}

/** The consume side's view of one v2 cycle: the own mailbox's id and signers, the gate session's verdicts and counts, the poller's attribution book. */
export function toConsumeV2(own: Pick<OwnMailboxV2, 'mailboxId' | 'signPoll' | 'signAck'>, session: Pick<GateSession, 'verdictOf' | 'takeCounts' | 'bind' | 'settle' | 'takesLeft'>, attribution: AttributionBook, answered?: (blob: string) => Promise<void>): ConsumeV2 {
  return {
    mailboxId: own.mailboxId,
    signPoll: (now) => own.signPoll(now),
    signAck: (ids, now) => own.signAck(ids, now),
    verdictOf: (blob) => session.verdictOf(blob),
    bind: (blob, env) => session.bind(blob, env),
    settle: async (blob) => {
      await session.settle(blob);
      await answered?.(blob);
    },
    takeCounts: () => session.takeCounts(),
    takesLeft: () => session.takesLeft(),
    attribution,
  };
}

/** What a v2 poller remembers across cycles (in memory: a reload forgets): the replay claims and the attribution counts. Cleared on a session lock, like every per-session structure here. */
export interface V2PollerState {
  attribution: AttributionBook;
  dedupe: ReturnType<typeof createGateReplayStore>;
  /** The gate claims through the persisted, sealed replay store (getGateClaimStore) instead of `dedupe`. OFF unless asked; the app's gate asks for it (live-gate.ts), and there is none while the live flag is false. */
  persisted: boolean;
  /** Where this poller stands in a mailbox that doesn't fit in one round. */
  walk: WalkMemory;
  /** The once-per-unlock orphan sweep has run (re-armed by a session lock). */
  swept: boolean;
}
const v2PollerStates = new Set<V2PollerState>();
export function createV2PollerState(opts: { persisted?: boolean } = {}): V2PollerState {
  const state: V2PollerState = { attribution: createAttributionBook(), dedupe: createGateReplayStore(), persisted: opts.persisted === true, swept: false, walk: walkMemory() };
  v2PollerStates.add(state);
  return state;
}
export function releaseV2PollerState(state: V2PollerState): void {
  v2PollerStates.delete(state);
}
onSessionLock(() => {
  for (const st of v2PollerStates) {
    st.attribution = createAttributionBook(); // identity A's replay claims and throw counts must never reach identity B's cycles
    st.dedupe = createGateReplayStore();
    st.swept = false; // the once-per-unlock sweep runs again after the next unlock
  }
});

type SweepStore = { takeCounts(): Record<string, number>; sweepOrphans(): Promise<unknown> };

/**
 * The orphan sweep's trigger, FIRE-AND-FORGET and CAUGHT: once per unlock (the first cycle after it) and again after a cycle in which the store reset a damaged salt ('store-reset'). The sweep is never awaited, so
 * its failure (a stale salt, a locked store, an IndexedDB fault) must not become an unhandled rejection, and it never changes the cycle's status. A null store (not persisted) does nothing.
 * It takes the store's counts ONCE (they are cleared by the take) and RETURNS them, so the cycle can report what the store counted: the same counts decide the sweep and reach the summary. Once taken they are ALWAYS returned, whatever the sweep then does.
 */
export function sweepAfterCycle(state: Pick<V2PollerState, 'swept'>, store: SweepStore | null): Record<string, number> {
  if (!store) return {};
  const counts = store.takeCounts();
  const reset = (counts['store-reset'] ?? 0) > 0;
  if (!state.swept || reset) {
    try {
      const sweeping = store.sweepOrphans();
      state.swept = true; // spent only once the sweep has STARTED: one that throws at once is tried again next cycle
      void sweeping.catch(() => undefined);
    } catch {
      /* a sweep that cannot start must not cost this cycle the counts it already took: they are returned below */
    }
  }
  return counts;
}

/**
 * What the cycle calls: the trigger with EVERYTHING it does inside one catch, the fetch of the store included. By the time it runs the cycle's envelopes are applied and acked, so nothing it does (a store that
 * cannot be fetched, a take that throws, a sweep that throws at once) may change the cycle's status. A fault gives no counts; it is never an error of the cycle.
 */
export function runSweepTrigger(state: Pick<V2PollerState, 'swept'>, getStore: () => SweepStore | null): Record<string, number> {
  try {
    return sweepAfterCycle(state, getStore());
  } catch {
    return {};
  }
}

/** Between two pieces of a tidy. */
const TIDY_PAUSE_MS = 20;
type TidyStore = Pick<ReturnType<typeof getGateClaimStore>, 'tidy'>;
/**
 * After a cycle: the replay store drops the records of passes that have left the book and counts the others per pass (its `tidy`; the store knows whether it is owed). FIRE-AND-FORGET and
 * CAUGHT, as the sweep above: a store that cannot be fetched, a lock or a book that cannot be read costs nothing but this try, and the next cycle asks again. The promise is for tests.
 *  - EXPIRY ONLY AFTER A POLL THE RELAY ACCEPTED (`round` is that poll's summary), by the clock read BEFORE it (`atMs`): a phone clock far ahead would make every record look expired, and the relay refuses a
 *    poll whose time is outside its own window. After a refused one the records of passes that have left still go: that needs no clock, so a Block clears while the clock is wrong.
 *  - THE LIST IS THE GATE'S OWN: the gate session of buildConsumeDeps reads listLiveGatePasses too, so no pass the gate still accepts letters under can be missing here.
 */
export function tidyAfterCycle(fingerprint: string, epochMs: number, atMs: number, round: Pick<ConsumeSummary, 'rejected'>, getStore: () => TidyStore = () => getGateClaimStore(fingerprint)): Promise<void> {
  return (async () => {
    await getStore().tidy({
      nowEpoch: round.rejected === undefined ? epochOf(atMs, epochMs) : null,
      passIds: async () => (await listLiveGatePasses(fingerprint)).map((p) => p.passId),
      pause: () => new Promise((r) => setTimeout(r, TIDY_PAUSE_MS)),
    });
  })().catch(() => undefined);
}

/** A store-reset means EVERY replay record was lost and a salt-stale means a claim was held for a retry: neither is ever silent. Numbers only, fixed names, no id or key. */
function reportStoreCounts(counts: Record<string, number>): void {
  const reset = counts['store-reset'] ?? 0;
  const stale = counts['salt-stale'] ?? 0;
  if (reset > 0 || stale > 0) console.error(`[live-book-poll] claim store: store-reset=${reset} salt-stale=${stale}`);
}

/** TESTS ONLY: the v2 builder with a chosen live flag. No shipped file other than this one references it. */
export async function _buildConsumeDepsV2WithForTests(
  identity: unknown,
  opts: { fetchImpl?: typeof fetch; gate?: V2GateConfig; state: V2PollerState; carrier?: CarrierPollPort },
  live: boolean,
): Promise<ConsumeDeps | null> {
  // ALL FOUR must hold, and the cheap ones are checked before any vault work: the live flag, an EXPLICIT gate config (no default), the hybrid identity, a stored root.
  if (!live || !opts?.gate) return null;
  const id = identity as { identity?: { fingerprint?: string }; post_quantum?: { kem_public_key?: string } } | null;
  const fingerprint = id?.identity?.fingerprint;
  if (!fingerprint || !id?.post_quantum?.kem_public_key) return null;
  const own = await deriveOwnMailboxV2(fingerprint);
  if (own === null) return null;
  const gate = opts.gate;
  return guardOwnForBuild(own, async () => {
    const deps = await buildConsumeDeps(identity, { fetchImpl: opts.fetchImpl, v2: { gate, state: opts.state, own, ...(opts.carrier ? { carrier: opts.carrier } : {}) } });
    return deps && { ...deps, holdBackoff: holdBackoffV2 }; // its own list: a clean v1 round forgets what v1 no longer holds, and must not forget v2's
  });
}

/** The v2 cycle's deps, or null (the flag is a constant false today, so this is null in every real run). */
export function buildConsumeDepsV2(identity: unknown, opts: { fetchImpl?: typeof fetch; gate?: V2GateConfig; state: V2PollerState; carrier?: CarrierPollPort }): Promise<ConsumeDeps | null> {
  return _buildConsumeDepsV2WithForTests(identity, opts, isMailboxV2Live());
}

export interface LiveBookPollHandle {
  stop: () => void;
  /** Temporarily poll at BURST_POLL_INTERVAL_MS, then settle back. The first poll waits 0-1 s (BURST_START_JITTER_MS). Resets the idle backoff. */
  burst: (durationMs?: number) => void;
  /** While on, the idle backoff is disabled and the cadence stays at the steady interval (used while the Notes tab is open). */
  keepSteady: (on: boolean) => void;
}

/**
 * Start polling the owner's return-channel mailbox on an interval. Each tick consumes any pending
 * verified contact.updates; on a successful apply the caller emits reason:'live-apply' → the open book
 * repaints the row data-live="push". Returns a handle whose stop() clears the interval.
 *
 * Fail-soft + non-overlapping: a locked identity or a transient error is swallowed (logged locally, never
 * echoed — I-1) so one bad tick can neither throw to React nor wedge the loop; the next tick retries.
 * The first tick fires immediately so a freshly-opened book catches already-waiting mail without waiting
 * a full interval.
 */
/**
 * What one poll can honestly say (copy v4, Hypatia c109fb20; Archie #2401/#2404/#2414):
 * - 'ok': the relay answered with a list and nothing was left on it (every polled envelope acked; none held, none unrecorded). The ONLY
 *   status that may be shown as "Caught up."
 * - 'checked-waiting': the relay answered with a list, but envelopes are still on it (held, unrecorded, retryable, or an ack that failed).
 * - 'rejected': the poll was refused (non-OK status). NOT an empty mailbox.
 * - 'busy': the relay is shedding load (429/503). NOT a refusal of this device and NOT an empty mailbox; retried silently with backoff.
 * - 'unreadable': the relay answered 2xx but the body was not a list. Also NOT an empty mailbox, and not a refusal.
 * - 'locked': no poll ran (locked / no identity), or the unlock cycle ended mid-poll, so the mailbox state is unknown.
 */
export type PollOnceStatus = 'ok' | 'checked-waiting' | 'rejected' | 'busy' | 'unreadable' | 'locked';

export function pollStatusOf(
  summary: Pick<ConsumeSummary, 'rejected' | 'polled' | 'acked' | 'held' | 'unrecorded' | 'incomplete'>,
  cycleEnded = false,
): PollOnceStatus {
  if (cycleEnded) return 'locked';
  if (summary.rejected === 429 || summary.rejected === 503) return 'busy';
  if (summary.rejected !== undefined) return summary.rejected >= 200 && summary.rejected < 300 ? 'unreadable' : 'rejected';
  if (summary.held > 0 || summary.unrecorded > 0 || summary.acked < summary.polled || summary.incomplete) return 'checked-waiting';
  return 'ok';
}

/**
 * One consume tick — used by Galaxy pull-to-refresh. Fail-soft: locked / no
 * identity is a no-op (the book is still re-read by the caller). Does not invent
 * a living wire; it only consumes what the mailbox already has. Returns what the
 * poll can honestly report, so the caller never says "Caught up." for a poll that
 * was refused or never ran. A thrown error (network) still propagates.
 */
const pullMemory = walkMemory(); // pull-to-refresh has its own places: it never moves those of the ticking poller
async function pollV1Once(identity: unknown, opts: { fetchImpl?: typeof fetch; buildDeps?: typeof buildConsumeDeps }): Promise<PollOnceStatus> {
  const deps = await (opts.buildDeps ?? buildConsumeDeps)(identity, { fetchImpl: opts.fetchImpl });
  if (!deps) {
    reportPollStatus('locked');
    return 'locked';
  }
  try {
    const summary = await consumeInboundContactUpdates({ ...deps, walk: { share: shares.v1, memory: pullMemory, whole: true } });
    const status = pollStatusOf(summary, deps.owner.cycle?.ended);
    reportPollStatus(status, Date.now(), summary.rejected);
    return status;
  } finally {
    deps.owner.cycle?.drop();
  }
}

// ---- the dual poll (dark): v1 first and UNGATED exactly as ever; the v2 cycle after its own offset, in its own cycle, and independent of v1 both ways ----

/** The v2 cycle starts this long after v1, DRAWN PER TICK (never "right after": two requests back to back would let the relay link the blinded mailbox to the identity). */
export const V2_OFFSET_MIN_MS = 2_000;
export const V2_OFFSET_MAX_MS = 8_000;
export function v2OffsetMs(random: () => number = Math.random): number {
  return V2_OFFSET_MIN_MS + Math.floor(random() * (V2_OFFSET_MAX_MS - V2_OFFSET_MIN_MS + 1));
}
const realSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

interface V2PollOpts {
  fetchImpl?: typeof fetch;
  buildDepsV2?: typeof buildConsumeDepsV2; // injection for tests; the default builds nothing while the live flag is false
  endWaiting?: (owner: string) => Promise<unknown>; // injection for tests; the default ends the owner's waiting links that are over
  v2?: { gate: V2GateConfig; persisted?: boolean; carrier?: CarrierPollPort }; // an EXPLICIT gate config switches the v2 cycle on (the app's comes from live-gate.ts, none while dark); no default. persisted: see V2PollerState
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  v2Deadline?: (ms: number) => Promise<void>; // injection for tests: resolves when the cycle's deadline is up; the default is a timer
}

/** A v2 cycle is ENDED this long after its offset wait, whatever the relay does: a v2 fetch that never answers must not keep the poller in flight (v1's own fetch has no deadline today: a pre-existing limit, not changed here). */
export const V2_CYCLE_DEADLINE_MS = 30_000;

function cycleDeadline(ms: number, injected?: (ms: number) => Promise<void>): { promise: Promise<void>; cancel: () => void } {
  if (injected) return { promise: injected(ms), cancel: () => {} };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const promise = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, ms);
  });
  return { promise, cancel: () => clearTimeout(timer) };
}

/**
 * One v2 cycle: wait its own offset, build, consume once, drop. It NEVER throws: whatever goes wrong here (the builder, the consume, the relay) is logged and
 * reported as "checked-waiting" (the mailbox state is not known), and v1 is untouched either way. null = nothing was built (the flag is off, no root, ...).
 */
async function runV2Cycle(identity: unknown, opts: V2PollOpts, state: V2PollerState, whole?: true): Promise<V2CycleSummary | null> {
  try {
    await (opts.sleep ?? realSleep)(v2OffsetMs(opts.random));
    const startedAt = monotonicMs();
    const cutoff = cycleDeadline(V2_CYCLE_DEADLINE_MS, opts.v2Deadline); // armed BEFORE anything is built: a deadline that cannot be armed ends the cycle here, with nothing live
    try {
      const abort = new AbortController();
      const baseFetch = opts.fetchImpl ?? fetch;
      const fetchImpl = ((input: RequestInfo | URL, init?: RequestInit) => baseFetch(input, { ...init, signal: init?.signal ? AbortSignal.any([init.signal, abort.signal]) : abort.signal })) as typeof fetch;
      let deps: Awaited<ReturnType<typeof buildConsumeDepsV2>> = null;
      let ended = false; // the deadline ended this cycle: whatever the builder yields late is dropped, never run
      const body = (async () => {
        const built = await (opts.buildDepsV2 ?? buildConsumeDepsV2)(identity, { fetchImpl, gate: opts.v2!.gate, state, ...(opts.v2!.carrier ? { carrier: opts.v2!.carrier } : {}) });
        if (ended) {
          built?.owner.cycle?.drop();
          return null;
        }
        deps = built;
        if (!built) return null;
        try {
          // Waiting links that are over go before any letter of this round is opened. A failure costs one round and never stops the poll.
          try { await (opts.endWaiting ?? endWaitingSetsForOwner)(built.owner.fingerprint); } catch { /* the next round tries again */ }
          built.walk = { startedAt, share: shares.v2, memory: state.walk, whole };
          const atMs = Date.now();
          const summary = await consumeInboundContactUpdates(built);
          const storeCounts = state.persisted ? runSweepTrigger(state, () => getGateClaimStore(built.owner.fingerprint)) : {};
          reportStoreCounts(storeCounts);
          if (state.persisted) void tidyAfterCycle(built.owner.fingerprint, opts.v2!.gate.epochMs, atMs, summary);
          return { status: pollStatusOf(summary, built.owner.cycle?.ended), polled: summary.polled, acked: summary.acked, rejected: summary.rejected, ...(Object.keys(storeCounts).length > 0 ? { storeCounts } : {}) };
        } finally {
          built.owner.cycle?.drop(); // zeroes the own mailbox's secrets with the cycle
        }
      })();
      // no code runs between creating the body and racing it, so the race's own handler is attached before the body can settle: an abandoned body that fails later is handled
      const won = await Promise.race([body, cutoff.promise.then(() => 'deadline' as const)]);
      if (won !== 'deadline') return won;
      // the deadline: END the cycle (not just stop waiting): cancel the request and drop the cycle, so a late answer is a no-op and the own mailbox's secrets are zeroed now
      ended = true;
      abort.abort();
      (deps as Awaited<ReturnType<typeof buildConsumeDepsV2>>)?.owner.cycle?.drop();
      console.error('[live-book-poll] v2 cycle hit its deadline and was ended (v1 is unaffected)');
      return { status: 'checked-waiting', polled: 0, acked: 0 };
    } finally {
      cutoff.cancel();
    }
  } catch (err) {
    console.error('[live-book-poll] v2 cycle failed (v1 is unaffected):', err);
    return { status: 'checked-waiting', polled: 0, acked: 0 };
  }
}

/** What one v2 cycle reports. `storeCounts` (numbers only, keyed by a fixed name) is present only when the persisted replay store counted something this cycle: store-reset, salt-stale, pruned-corrupt, orphans-swept. */
export interface V2CycleSummary {
  status: PollOnceStatus;
  polled: number;
  /** How many letters this cycle finished with. A letter left on the relay is polled every time and never counted here. */
  acked: number;
  rejected?: number;
  storeCounts?: Record<string, number>;
}

let pollOnceV2State: V2PollerState | undefined;

/** TESTS ONLY: one v2 cycle with a chosen poller state (the shipped poll's own state is module-private). No shipped file references it. */
export function _runV2CycleForTests(identity: unknown, opts: V2PollOpts, state: V2PollerState): Promise<V2CycleSummary | null> {
  return runV2Cycle(identity, opts, state);
}

export async function pollLiveBookOnce(identity: unknown, opts: { fetchImpl?: typeof fetch; buildDeps?: typeof buildConsumeDeps } & V2PollOpts = {}): Promise<PollOnceStatus> {
  try {
    return await pullOnce(identity, opts);
  } finally {
    pulls++; // however it ended: it may have finished with some letters first
  }
}
async function pullOnce(identity: unknown, opts: { fetchImpl?: typeof fetch; buildDeps?: typeof buildConsumeDeps } & V2PollOpts): Promise<PollOnceStatus> {
  if (!opts.v2) return pollV1Once(identity, opts); // v2 absent (every production run today): exactly the v1 poll
  let v1: PollOnceStatus | undefined;
  let v1Threw = false;
  let v1Error: unknown;
  try {
    v1 = await pollV1Once(identity, opts);
  } catch (err) {
    v1Threw = true; // a v1 failure never skips v2; it still propagates, as it always did, once v2 has run
    v1Error = err;
  }
  if (v1 === 'locked') return v1; // no identity: neither mailbox is polled
  const v2 = await runV2Cycle(identity, opts, (pollOnceV2State ??= createV2PollerState({ persisted: opts.v2.persisted })), true);
  if (v1Threw) throw v1Error;
  return v2 ? worseStatus(v1 as PollOnceStatus, v2.status) : (v1 as PollOnceStatus); // "ok" (Caught up) only if BOTH cycles are ok
}

/**
 * Poll delay policy (pure). The steady cadence doubles after IDLE_TICKS_BEFORE_BACKOFF consecutive empty polls, capped at
 * maxIdleMs. A burst always polls at BURST_POLL_INTERVAL_MS; `steady` (the Notes tab is open) switches the backoff off.
 */
export function nextPollDelayMs(a: { idleTicks: number; bursting: boolean; steady?: boolean; intervalMs: number; maxIdleMs: number }): number {
  if (a.bursting) return BURST_POLL_INTERVAL_MS;
  const over = a.idleTicks - IDLE_TICKS_BEFORE_BACKOFF;
  if (a.steady || over <= 0) return a.intervalMs;
  return Math.max(a.intervalMs, Math.min(a.maxIdleMs, a.intervalMs * 2 ** Math.min(over, 10)));
}

/** base ± IDLE_JITTER_FRACTION, uniformly. `random` is injectable for tests. Never keyed on content. */
export function jitterDelayMs(baseMs: number, random: () => number = Math.random): number {
  return Math.round(baseMs * (1 + (random() * 2 - 1) * IDLE_JITTER_FRACTION));
}

/** 0..BURST_START_JITTER_MS random wait before the first poll of a burst. */
export function burstStartDelayMs(random: () => number = Math.random): number {
  return Math.floor(random() * BURST_START_JITTER_MS);
}

/** Timer functions, injectable so the scheduler can be driven deterministically in tests. Defaults to the real ones. */
export interface PollTimers {
  set: (fn: () => void, ms: number) => unknown;
  clear: (handle: unknown) => void;
}
const REAL_TIMERS: PollTimers = {
  set: (fn, ms) => setTimeout(fn, ms),
  clear: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

export function startLiveBookPolling(
  identity: unknown,
  opts: {
    intervalMs?: number;
    maxIdleIntervalMs?: number;
    fetchImpl?: typeof fetch;
    buildDeps?: typeof buildConsumeDeps;
    random?: () => number;
    timers?: PollTimers;
    buildDepsV2?: typeof buildConsumeDepsV2;
    v2?: { gate: V2GateConfig; persisted?: boolean; carrier?: CarrierPollPort };
    sleep?: (ms: number) => Promise<void>;
    v2Deadline?: (ms: number) => Promise<void>;
  } = {},
): LiveBookPollHandle {
  const intervalMs = opts.intervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const maxIdleMs = opts.maxIdleIntervalMs ?? MAX_IDLE_POLL_INTERVAL_MS;
  const random = opts.random ?? Math.random;
  const T = opts.timers ?? REAL_TIMERS;
  let stopped = false;
  let inFlight = false;
  let timer: unknown = null;
  let burstTimer: unknown = null;
  let bursting = false;
  let steady = false;
  let idleTicks = 0; // consecutive polls that found nothing; reset by any non-empty poll, a burst, or a keepSteady change
  let busyStreak = 0; // consecutive polls the relay shed (429/503); any other answer resets it
  const v1Memory = walkMemory();
  const v2State = opts.v2 ? createV2PollerState({ persisted: opts.v2.persisted }) : undefined; // the v2 cycle's replay claims and attribution counts: this poller's, cleared on a lock

  // The burst cadence stays exact; every other delay is jittered.
  const nextDelay = () => {
    const base = nextPollDelayMs({ idleTicks, bursting, steady, intervalMs, maxIdleMs });
    if (busyStreak > 0) return jitterDelayMs(Math.max(base, busyBackoffMs(busyStreak)), random); // a busy relay gets backed off, burst or not
    return bursting ? base : jitterDelayMs(base, random);
  };

  const schedule = () => {
    if (timer) T.clear(timer);
    timer = null;
    if (stopped) return;
    timer = T.set(() => void tick(), nextDelay());
  };

  const tick = async () => {
    if (stopped || inFlight) return; // never overlap polls
    inFlight = true;
    let counts = true; // a poll that never reached the relay (locked / cycle ended) says nothing about idleness
    let active = false;
    let locked = false; // a locked identity polls neither mailbox
    let v1Report: { status: PollOnceStatus; rejected?: number } | undefined; // v2 enabled: v1's report waits for the v2 cycle so the account reports the WORSE of the two
    try {
      const deps = await (opts.buildDeps ?? buildConsumeDeps)(identity, { fetchImpl: opts.fetchImpl });
      if (!deps) {
        locked = true;
        reportPollStatus('locked');
        counts = false;
        return; // locked / no identity — stay static, retry at the current cadence
      }
      try {
        const summary = await consumeInboundContactUpdates({ ...deps, walk: { share: shares.v1, memory: v1Memory } });
        const status = pollStatusOf(summary, deps.owner.cycle?.ended);
        if (v2State) v1Report = { status, rejected: summary.rejected };
        else reportPollStatus(status, Date.now(), summary.rejected); // copy v1 §B: 3 refused in a row → Chat notice
        busyStreak = status === 'busy' ? busyStreak + 1 : 0;
        if (status === 'locked' || status === 'busy') counts = false; // a shed poll says nothing about whether the mailbox is idle
        if (status === 'locked') locked = true;
        active = summary.acked > 0; // only a letter we finished with, as for v2 below: those that stay come back on every poll and would keep the phone at full pace
        // The owed contact-method queue takes its turn beside the living-book poll. It is fire-and-forget here: a slow relay
        // answer must not hold the mailbox poll hostage, and the queue's own round lock keeps overlapping ticks to one round.
        void pumpOwedUpdates(deps.owner.fingerprint, { outcome: (event) => recordOwedOutcome(deps.owner.fingerprint, event) }).catch(() => undefined);
      } finally {
        deps.owner.cycle?.drop();
      }
    } catch (err) {
      // local-only diagnostic; never surfaced to the peer/relay (I-1). One bad tick must not wedge the loop.
      console.error('[live-book-poll] poll tick failed (will retry):', err);
    } finally {
      // v2 (dark): after v1, whatever v1 did (success, refusal or a throw it logged), its own cycle at its own offset; it never throws and never touches v1's results
      let v2r: Awaited<ReturnType<typeof runV2Cycle>> = null;
      if (v2State && opts.v2 && !locked && !stopped) {
        v2r = await runV2Cycle(identity, { fetchImpl: opts.fetchImpl, buildDepsV2: opts.buildDepsV2, v2: opts.v2, sleep: opts.sleep, v2Deadline: opts.v2Deadline, random }, v2State);
        // Only a letter we FINISHED with counts as activity. Letters that stay on the relay (after a restore: those under a pass this phone does not have) come back on
        // every poll, for up to 30 days; counting them would keep the phone polling at full pace, and anybody who knows the address could cause it.
        if (v2r && v2r.acked > 0) active = true;
      }
      if (v1Report) {
        // the account reports the WORSE of the two cycles, so a v2 refusal reaches the same notice as a v1 one (a v2 failure is never silence)
        const worse = v2r ? worseStatus(v1Report.status, v2r.status) : v1Report.status;
        reportPollStatus(worse, Date.now(), v2r && worse === v2r.status && v2r.status !== v1Report.status ? v2r.rejected : v1Report.rejected);
      }
      inFlight = false;
      if (counts) idleTicks = active ? 0 : idleTicks + 1;
      schedule();
    }
  };

  const burst = (durationMs = DEFAULT_BURST_MS) => {
    if (stopped) return;
    idleTicks = 0;
    bursting = true;
    if (burstTimer) T.clear(burstTimer);
    burstTimer = T.set(() => {
      burstTimer = null;
      bursting = false;
      idleTicks = 0;
    }, durationMs);
    // The first poll after a wake waits 0-1 s (not an exact focus timestamp). If a poll is already in flight, its
    // finally{} reschedules at the burst cadence instead.
    if (!inFlight) {
      if (timer) T.clear(timer);
      timer = T.set(() => void tick(), burstStartDelayMs(random));
    }
  };

  const keepSteady = (on: boolean) => {
    if (stopped || steady === on) return;
    steady = on;
    idleTicks = 0;
    if (!inFlight && !bursting) schedule(); // take the new cadence now, not after a pending long wait
  };

  void tick(); // immediate first poll; each poll schedules the next

  return {
    stop: () => {
      stopped = true;
      if (v2State) releaseV2PollerState(v2State);
      if (timer) T.clear(timer);
      timer = null;
      if (burstTimer) T.clear(burstTimer);
      burstTimer = null;
    },
    burst,
    keepSteady,
  };
}
