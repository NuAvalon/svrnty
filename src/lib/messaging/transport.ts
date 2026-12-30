// src/lib/messaging/transport.ts
// Deposit / consume notes via the EXISTING dumb mailbox — no new relay smarts.
// Discriminator is inside the sealed payload (svrnty-note-v0), not an HTTP path.

import { deriveMailboxId } from '@/lib/relay/mailbox-auth';
import { sealNoteTo, noteWireBytes, noteOpenpgpDecryptor } from './seal';
import { signNoteWire, verifiedNoteSenderId } from './note-auth';
import { NOTE_WIRE_TYPE } from './domains';
import type { NoteWireV0, ParticipantKind } from './types';
import { aliasThatFits, freshThreadIdFor, threadHasParticipant, type ThreadAliasPort } from './thread-alias';
import { newNoteId, putNote, putNoteReportingCreated, putThread, listThreads, listThreadsIncludingHeld, newThreadId, newReceiptNonce, getNote, countHeldFrom, countHeldFromFast, listWaitingStoredNotes } from './store';
import { HOLD_CAP_PER_SENDER, isHeldNote, isHeldThread, clearedHeld, heldStampsFor } from './held-note';
import { newReceiptKey, receiptKeyToHex } from '@/lib/crypto/receipt-mac';
import type { NoteRecord } from './types';
import { nextLastActivity } from './thread-activity';
import { isTripleRatchetBody, chooseWireBody, ownerBoundRatchetIO, type OpenFailure, type RatchetIO, type StagedOpen } from './direct-session';
import type { RatchetIdentity, RatchetPeer } from '@/lib/crypto/message-ratchet';
import { FUTURE_SLACK_MS, parseSentAtMs } from './session-adopt-policy';
import type { RecipientGate } from '@/lib/sync/contact-update-gate';
import { routeV2Send, sameRouteClass, frameFromPlan, type RoutePorts, type RouteGate, type SiteRoute } from '@/lib/sync/v2-send-route';
import { noteBodyCap, noteFits } from './note-size';
import { DEFAULT_RELAY_BASE, POST_TIMEOUT_MS, RETRY_SEALED_CAP_BYTES, retryWaitMs, type PreparedRetrySeal } from './retry-queue';
import { waitingRelayRefusal } from './retry-policy';
export { POST_TIMEOUT_MS } from './retry-queue';

export interface NoteSenderIdentity {
  fingerprint: string;
  participant_kind: ParticipantKind;
}

/** Seal + deposit one note to a peer's mailbox (opaque blob). */
/**
 * How a send failed, keyed by WHERE it failed (Flint #823 T1; the same three-way split as devin-comm #285). It matters because the
 * three need three different things from the user:
 *  - 'not-sent'       threw before the POST was made (gate/ratchet/sign/seal). Nothing left this device.
 *  - 'refused'        the relay ANSWERED and turned the deposit down (4xx) and then a local save failed. The relay holds nothing, but the
 *                     sealed message DID reach it, so this must not say "nothing left this device". (A refusal with a good local save resolves
 *                     {deposited:false} instead of throwing.)
 *  - 'unconfirmed'    the POST itself threw or timed out with no answer. The relay MAY have it: a network error after the server received the
 *                     bytes looks exactly like "never arrived", so this must never read as "not sent".
 *  - 'sent-not-saved' the relay accepted it (2xx), then writing the local copy failed. It IS sent; this device just has no record.
 *  - 'blocked'        the address book, read when Send ran, refused this recipient. Nothing was built or sent, and no local copy exists.
 */
export type NoteSendFailureKind = 'not-sent' | 'refused' | 'unconfirmed' | 'sent-not-saved' | 'blocked';

export class NoteSendError extends Error {
  readonly kind: NoteSendFailureKind;
  readonly note_id: string;
  readonly thread_id: string;
  constructor(kind: NoteSendFailureKind, cause: unknown, ids: { note_id: string; thread_id: string }) {
    super(`note send failed (${kind}): ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = 'NoteSendError';
    this.kind = kind;
    this.note_id = ids.note_id;
    this.thread_id = ids.thread_id;
  }
}

type SendStage = 'before-post' | 'posting' | 'refused' | 'after-deposit';
type SendProgress = { stage: SendStage; note_id: string; thread_id: string };

/** How long the deposit POST may take before the send is called UNCONFIRMED instead of hanging. POST_TIMEOUT_MS lives in retry-queue.ts and is re-exported here. */

const FAILURE_KIND_BY_STAGE: Record<SendStage, NoteSendFailureKind> = {
  'before-post': 'not-sent',
  refused: 'refused',
  posting: 'unconfirmed',
  'after-deposit': 'sent-not-saved',
};

export type SendNoteToPeerArgs = {
  sender: NoteSenderIdentity;
  /** Sender's own openpgp identity key material — signs the note so the recipient can authenticate
   *  `from_fingerprint` (fingerprintMatchesKey binds senderPublicKeyArmored ↔ sender.fingerprint). */
  senderPublicKeyArmored: string;
  senderPrivateKeyArmored: string;
  passphrase: string;
  /** §5 canonical-fp binding: the sender's PQ pubkeys (base64). Thread BOTH so a CANONICAL (64-hex)
   *  sender authenticates — verifyNoteSender recomputes SHA256(sign‖enc‖kem‖sig). A classical (40-hex)
   *  sender omits them → the OpenPGP-fp path. Sourced from the identity's post_quantum. */
  senderPqKemPublicKey?: string;
  senderPqSigPublicKey?: string;
  peerFingerprint: string;
  peerPublicKeyArmored: string;
  /** The RECIPIENT's verified ML-KEM-1024 pubkey (base64). Present ⇒ the note is sealed PQ-hybrid (HNDL).
   *  ABSENT ⇒ fail-closed: the note is NOT deposited (never downgraded to classical). */
  peerPqKemPublicKey?: string;
  /** The recipient's ML-DSA key as read when the note was sealed. It is not used by today's note seal, but a retry
   *  compares all three recipient keys before reusing bytes. */
  peerPqSigPublicKey?: string;
  /** Required: may this recipient be sent anything, per the address book as it stands at send time? A note to a blocked person hands them a message from someone hiding from them. */
  admit: RecipientGate;
  body: string;
  threadId?: string;
  relayBase?: string;
  fetchImpl?: typeof fetch;
  /** When both sides have X25519 + ML-KEM AND the peer has been observed to send ratchet frames (D1), the inner body is a
   *  triple-ratchet packet; otherwise it is the plain body, which still travels inside the hybrid outer seal. */
  ownerRatchet?: RatchetIdentity;
  peerRatchet?: RatchetPeer;
  /**
   * Send a note we already have ONCE MORE (send-again.ts): its id, time, thread, text and receipt key come from this row, and the row and its thread are not written.
   * A row without a receipt key (Delivered already, or past the relay's hold) goes without one: a new key would undo what is known. `body` and `threadId` are not read.
   */
  again?: NoteRecord;
  /** Test seam: shortens the deposit POST wait (default POST_TIMEOUT_MS). */
  postTimeoutMs?: number;
  /** Test seam for the secure random draw used by the first waiting retry's jitter. */
  retryRandom?: () => number;
  /**
   * DARK (4d-2): the explicit switch for a v2 (gated) send. Absent = today's v1 send, byte for byte, and the route helper is never called. Nothing in the app passes it; it also needs the live
   * flag, which is false in every shipped app. `ports` is a test seam for the store and latch readers.
   */
  v2?: { gate: RouteGate; ports?: RoutePorts };
  /** Test seam: the stores this flow writes through. Defaults are the real encrypted IndexedDB stores. */
  io?: { ratchet?: RatchetIO; putNote?: typeof putNote; putThread?: typeof putThread; listThreads?: typeof listThreads; listNotes?: () => Promise<NoteRecord[]>; route?: typeof routeV2Send };
};

export type SendNoteToPeerResult = {
  note_id: string;
  thread_id: string;
  deposited: boolean;
  refusedStatus?: number;
  waiting?: boolean;
  /** Freshly sealed v0 bytes from a Send again try the relay definitely refused, so the take-back can keep them for the next try. */
  sendAgainSealed?: NoteRecord['send_again_sealed'];
};

/** Send one note. Resolves {deposited:true} when the relay accepted it and the local copy is saved; {deposited:false, waiting:true} when
 *  a 429 or another non-terminal 4xx made it wait for the retry queue; and {deposited:false} when a 400/413 (or no verified kem) left it finally "not sent".
 *  Anything else THROWS a {@link NoteSendError} naming the kind. */
export async function sendNoteToPeer(args: SendNoteToPeerArgs): Promise<SendNoteToPeerResult> {
  const prog: SendProgress = { stage: 'before-post', note_id: '', thread_id: '' };
  try {
    return await sendNoteToPeerStaged(args, prog);
  } catch (e) {
    if (e instanceof NoteSendError) throw e;
    throw new NoteSendError(FAILURE_KIND_BY_STAGE[prog.stage], e, prog);
  }
}

async function earlierWaitingForPeer(args: SendNoteToPeerArgs, peerFingerprint: string): Promise<boolean> {
  const notes = args.io?.listNotes ? await args.io.listNotes() : await listWaitingStoredNotes();
  return notes.some((n) => n.direction === 'outbound' && n.relay === 'waiting' && n.to_fingerprints.length === 1 && n.to_fingerprints[0] === peerFingerprint);
}

async function saveOutboundCopy(
  args: SendNoteToPeerArgs,
  ids: { note_id: string; thread_id: string; sent_at: string; body: string },
  outcome: Pick<NoteRecord, 'relay' | 'retry' | 'receipt_key' | 'receipt_nonce'>,
): Promise<void> {
  const local: NoteRecord = {
    note_id: ids.note_id,
    thread_id: ids.thread_id,
    direction: 'outbound',
    from_fingerprint: args.sender.fingerprint,
    to_fingerprints: [args.peerFingerprint],
    sent_at: ids.sent_at,
    body: ids.body,
    participant_kind: args.sender.participant_kind,
    retention: { expires_at: null },
    wire_type: NOTE_WIRE_TYPE,
    ...(outcome.receipt_nonce ? { receipt_nonce: outcome.receipt_nonce } : {}),
    ...(outcome.receipt_key ? { receipt_key: outcome.receipt_key } : {}),
    ...(outcome.relay ? { relay: outcome.relay } : {}),
    ...(outcome.retry ? { retry: outcome.retry } : {}),
  };
  await (args.io?.putNote ?? putNote)(local);

  const threads = await (args.io?.listThreads ?? listThreads)();
  let thread = threads.find((t) => t.thread_id === ids.thread_id);
  if (!thread) {
    thread = {
      thread_id: ids.thread_id,
      kind: 'direct',
      participants: [
        {
          fingerprint: args.peerFingerprint,
          kind: 'human', // display kind; peer's self-claim arrives on inbound
          display_name: args.peerFingerprint.slice(0, 8),
        },
      ],
      created_at: ids.sent_at,
      last_activity_at: nextLastActivity(undefined, ids.sent_at, Date.now()),
      retention: { expires_at: null },
    };
  } else {
    thread = { ...thread, last_activity_at: nextLastActivity(thread.last_activity_at, ids.sent_at, Date.now()) };
  }
  await (args.io?.putThread ?? putThread)(thread);
}

/** Give an outbound row the S62 receipt material it needs for the user-visible fresh-try path. Existing material is never rotated. */
export function noteWithReceiptMaterial(note: NoteRecord): NoteRecord {
  if (note.receipt_nonce && note.receipt_key) return note;
  const fresh = { receipt_nonce: newReceiptNonce(), receipt_key: receiptKeyToHex(newReceiptKey()) };
  return {
    ...note,
    receipt_nonce: note.receipt_nonce ?? fresh.receipt_nonce,
    receipt_key: note.receipt_key ?? fresh.receipt_key,
  };
}

/** Seal (or reseal) a stored waiting note under the recipient keys read for THIS try. The note id, thread, time,
 *  body and any existing receipt key/nonce stay the note's own; only the ratchet/wire sealing is made fresh here. */
export async function sealStoredNoteForRetry(args: {
  note: NoteRecord;
  senderPublicKeyArmored: string;
  senderPrivateKeyArmored: string;
  passphrase: string;
  senderPqKemPublicKey?: string;
  senderPqSigPublicKey?: string;
  peerFingerprint: string;
  peerPublicKeyArmored: string;
  peerPqKemPublicKey?: string;
  ownerRatchet?: RatchetIdentity;
  peerRatchet?: RatchetPeer;
  ratchet?: RatchetIO;
}): Promise<PreparedRetrySeal> {
  if (!args.peerPqKemPublicKey) throw new Error('recipient has no verified pq kem key');
  const receipt_nonce = args.note.receipt_nonce ?? newReceiptNonce();
  const receipt_key = args.note.receipt_key ?? receiptKeyToHex(newReceiptKey());
  const ratchetIo = args.ratchet ?? ownerBoundRatchetIO(args.note.from_fingerprint);
  const { wireBody, ratcheted, session: sealedRatchetSession } = await chooseWireBody(
    {
      body: args.note.body,
      peerFingerprint: args.peerFingerprint,
      canDeposit: true,
      ownerRatchet: args.ownerRatchet,
      peerRatchet: args.peerRatchet,
    },
    ratchetIo,
  );
  const session = ratcheted ? sealedRatchetSession : undefined;
  const unsignedWire: NoteWireV0 = {
    type: NOTE_WIRE_TYPE,
    note_id: args.note.note_id,
    thread_id: args.note.thread_id,
    from_fingerprint: args.note.from_fingerprint,
    sent_at: args.note.sent_at,
    body: wireBody,
    participant_kind: args.note.participant_kind,
    receipt_nonce,
    receipt_key,
  };
  const wire = await signNoteWire(
    unsignedWire,
    args.senderPublicKeyArmored,
    args.senderPrivateKeyArmored,
    args.passphrase,
    args.senderPqKemPublicKey,
    args.senderPqSigPublicKey,
  );
  return {
    blob: await sealNoteTo(wire, args.peerPublicKeyArmored, args.peerPqKemPublicKey),
    mailbox_id: deriveMailboxId(args.peerFingerprint),
    receipt_nonce,
    receipt_key,
    ...(session ? { session } : {}),
  };
}

async function sendNoteToPeerStaged(args: SendNoteToPeerArgs, prog: SendProgress): Promise<SendNoteToPeerResult> {
  // First, before any ratchet, signature, seal or local row: a refused note must leave no trace. A missing or throwing check is 'not-sent' via the wrapper.
  if (typeof args.admit !== 'function') throw new Error('recipient check is required');
  if (!args.admit(args.peerFingerprint)) {
    throw new NoteSendError('blocked', new Error('recipient is blocked or not in the address book'), { note_id: '', thread_id: args.threadId ?? '' });
  }
  const again = args.again;
  const body = again ? again.body : args.body;
  if (!noteFits(body)) {
    throw new NoteSendError('not-sent', new Error(`note body exceeds ${noteBodyCap()} byte cap`), { note_id: '', thread_id: args.threadId ?? '' });
  }
  const fetchImpl = args.fetchImpl ?? fetch;
  const relayBase = args.relayBase ?? DEFAULT_RELAY_BASE;
  const thread_id = again?.thread_id ?? args.threadId ?? newThreadId();
  const note_id = again?.note_id ?? newNoteId();
  prog.note_id = note_id;
  prog.thread_id = thread_id;
  const sent_at = again?.sent_at ?? new Date().toISOString();
  // Delivery-receipt (Athena — Nov-5): a per-note freshness nonce, carried SEALED+SIGNED inside the wire
  // (it is part of noteSigningInput → sender-signed under DOMAIN_NOTE) and kept on the local record as the
  // sender's source-of-truth. The recipient echoes it in a recipient-signed receipt; the sender verifies
  // the echo against this stored value. Always generated — harmless if the peer never returns a receipt
  // (the note simply stays the honest 'Sent · unconfirmed.' floor).
  const receipt_nonce = again ? again.receipt_nonce : newReceiptNonce();
  // S62 A5-d: the per-note receipt KEY (CSPRNG, 32 bytes, fresh per note, never reused). It rides ONLY inside the signed, sealed wire and on the
  // sender's own encrypted outbound record below; the recipient returns a MAC under it after the durable store, which only we can check.
  const receipt_key = again ? again.receipt_key : receiptKeyToHex(newReceiptKey());

  // ONE predicate decides "can this note be deposited" for BOTH the ratchet policy and the deposit gate below. Two copies of it would
  // let R1 regress silently if one changed (Flint #769).
  const canDeposit = !!args.peerPqKemPublicKey;
  // A new note to someone with any waiting note goes behind that queue and is not sealed yet.
  if (!again && await earlierWaitingForPeer(args, args.peerFingerprint)) {
    await saveOutboundCopy(args, { note_id, thread_id, sent_at, body }, { relay: 'waiting' });
    return { note_id, thread_id, deposited: false, waiting: true };
  }
  // 4d-2 (DARK): the v2 PRE-FLIGHT. It sits right after `admit` and BEFORE the ratchet: a latched person or a held send must leave no trace (no ratchet write, no signature, no local row, no
  // POST). Its answer fixes the route CLASS for this message; the real call below only frames the signed bytes, and a different class there HOLDS (never a path switch).
  const route = args.io?.route ?? routeV2Send;
  const v2Args = (body: Uint8Array) => ({ owner: args.sender.fingerprint, peer: args.peerFingerprint, body, now: Date.now(), gate: args.v2?.gate, ports: args.v2?.ports });
  let preflight: SiteRoute | undefined;
  if (args.v2 && canDeposit) {
    preflight = await route(v2Args(new Uint8Array(0)));
    if (preflight.kind === 'blocked') throw new NoteSendError('blocked', new Error('recipient is latched (blocked or removed)'), { note_id: '', thread_id: args.threadId ?? '' });
    if (preflight.kind === 'hold') throw new Error(`v2 send held: ${preflight.reason}`);
  }
  // Send again prefers the ciphertext the waiting queue already sealed for THIS note. Reposting those bytes uses no ratchet
  // step; resealing every refused tap would walk the session until the friend's side could no longer open it. A v2 send never
  // uses this v1-kept blob and takes the ordinary seal path instead.
  const ratchetIo = args.io?.ratchet ?? ownerBoundRatchetIO(args.sender.fingerprint);   // R2: every session read/write is checked against the acting owner
  let repost = !args.v2 && again?.send_again_sealed?.sealed_blob && again.send_again_sealed.mailbox_id ? again.send_again_sealed : undefined;
  if (repost) {
    const clean = (v: unknown) => (typeof v === 'string' ? v : '');
    const sameKeys = clean(repost.peer_public_key_armored) === clean(args.peerPublicKeyArmored)
      && clean(repost.peer_pq_kem_public_key) === clean(args.peerPqKemPublicKey)
      && clean(repost.peer_pq_sig_public_key) === clean(args.peerPqSigPublicKey);
    const sealedDh = clean(repost.ratchet_dh_public_key);
    const sealedKem = clean(repost.ratchet_kem_public_key);
    let sameSession = !sealedDh && !sealedKem; // a plain inner body does not depend on the chat session
    if (!sameSession) {
      const current = await ratchetIo.read(args.peerFingerprint);
      sameSession = current.state === 'ok' && clean(current.snapshot.myDhPk) === sealedDh && clean(current.snapshot.myKemPk) === sealedKem;
    }
    if (!sameKeys || !sameSession) repost = undefined; // bytes made for other keys or another chat instance are not available for this message
  }
  // R1 + D1: the wire-body policy is one function, in the only safe order (gate -> ratchet -> sign -> seal -> POST). A note that
  // cannot be deposited (no verified ML-KEM key) touches NO ratchet state, and a peer not yet observed to send ratchet frames
  // gets the plain body. See chooseWireBody (direct-session.ts).
  let sealedSession: { dhPublicKey?: string; kemPublicKey?: string } | undefined;
  let wire: NoteWireV0 | undefined;
  if (!repost) {
    const { wireBody, ratcheted, session: chosenRatchetSession } = await chooseWireBody(
      {
        body,
        peerFingerprint: args.peerFingerprint,
        canDeposit,
        ownerRatchet: args.ownerRatchet,
        peerRatchet: args.peerRatchet,
      },
      ratchetIo,
    );
    sealedSession = ratcheted ? chosenRatchetSession : undefined;

    const unsignedWire: NoteWireV0 = {
      type: NOTE_WIRE_TYPE,
      note_id,
      thread_id,
      from_fingerprint: args.sender.fingerprint,
      sent_at,
      body: wireBody,
      participant_kind: args.sender.participant_kind,
      ...(receipt_nonce ? { receipt_nonce } : {}),
      ...(receipt_key ? { receipt_key } : {}),
    };

    // Sign BEFORE sealing so the recipient can authenticate the sender (not just decrypt). The
    // signature travels inside the sealed blob — confidentiality is unchanged; authenticity is added.
    wire = await signNoteWire(
      unsignedWire,
      args.senderPublicKeyArmored,
      args.senderPrivateKeyArmored,
      args.passphrase,
      args.senderPqKemPublicKey, // §5: canonical-fp binding (both must be present to bind; else classical path)
      args.senderPqSigPublicKey,
    );
  }
  // fail-closed: no pq_kem → skip, never downgrade (HNDL). A recipient without a verified ML-KEM-1024
  // pubkey is NOT deposited to in a classical/downgraded form; the local copy is kept as "not sent".
  // 4d-2 (DARK): the REAL route call, with the signed bytes. It must be the SAME class the pre-flight returned (a pre-flight exists only when the note can be deposited): any difference HOLDS,
  // never a switch of path mid-message. It sits above the deposit block so that block stays "if (canDeposit) { seal; POST }" (pinned by ratchet-send-policy.test.ts).
  let plan: Extract<SiteRoute, { kind: 'v2' }> | undefined;
  let plannedBody: Uint8Array | undefined;
  if (preflight) {
    plannedBody = noteWireBytes(wire!);
    const real = await route(v2Args(plannedBody));
    if (!sameRouteClass(preflight, real)) throw new Error('v2 send held: the route changed between the pre-flight and the send');
    if (real.kind === 'v2') plan = real;
  }
  let deposited = false;
  let refusedStatus: number | undefined;
  let sealedBlob: string | undefined;
  let sealedMailboxId: string | undefined;
  let sealedAt: string | undefined;
  let firstTryAt: string | undefined;
  if (canDeposit) {
    const blob = repost ? repost.sealed_blob : await sealNoteTo(wire!, args.peerPublicKeyArmored, args.peerPqKemPublicKey!, plan ? frameFromPlan(plan, plannedBody!) : undefined);
    const mailbox_id = repost ? repost.mailbox_id : plan ? plan.mailboxId : deriveMailboxId(args.peerFingerprint);
    sealedBlob = blob;
    sealedMailboxId = mailbox_id;
    sealedAt = new Date().toISOString();
    // From here a throw means the relay MAY hold the note (unconfirmed). A bounded wait turns a hang into that same outcome.
    prog.stage = 'posting';
    // A hard race, not just an abort signal: a fetch implementation that ignores the signal must not be able to hang the send.
    const abort = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        abort.abort();
        reject(new Error('the relay did not answer in time'));
      }, args.postTimeoutMs ?? POST_TIMEOUT_MS);
    });
    firstTryAt = new Date().toISOString();
    const posted = fetchImpl(`${relayBase}/envelope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mailbox_id, blob }),
      signal: abort.signal,
    });
    posted.catch(() => {}); // if the timeout wins, a later rejection of this promise must not surface as an unhandled one
    let res: Response;
    try {
      res = await Promise.race([posted, timedOut]);
    } finally {
      clearTimeout(timer);
    }
    deposited = res.ok;
    // 408 is not a refusal: the relay may have read the request before it gave up waiting (relay-tiers.ts treats it the same way).
    const refused = res.status >= 400 && res.status < 500 && res.status !== 408;
    if (refused) {
      refusedStatus = res.status;
    }
    // 2xx: the relay holds it, so a failure to save locally is "sent, not saved". A 4xx (but 408) is the relay's definite answer to this
    // deposit: only 400/413 end the letter here, while 429 and the other 4xx answers wait below; either way it is the 'refused' stage because
    // the sealed message did reach the relay, so it is not "nothing left this device". Anything else without a 2xx (a 5xx, and especially a 502/504 from the gateway in front of the relay) can
    // come back AFTER the relay stored the envelope (an upstream timeout, a crash after insert), so it is UNCONFIRMED, never "not sent":
    // "not sent, still in the box" would invite a resend that duplicates, with no relay-side dedupe yet (Flint #852).
    if (!res.ok && !refused) {
      throw new Error(`the relay answered ${res.status}; it may have stored the message`);
    }
    prog.stage = deposited ? 'after-deposit' : 'refused';
  } else {
    console.warn('[notes] fail-closed: recipient has no pq_kem — note NOT deposited (never downgrade, HNDL)');
  }

  const freshAgainSealed: NoteRecord['send_again_sealed'] | undefined =
    again && !args.v2 && !repost && refusedStatus !== undefined && sealedBlob && sealedMailboxId
      ? {
          sealed_blob: sealedBlob,
          mailbox_id: sealedMailboxId,
          sealed_at: sealedAt,
          ...(args.peerPublicKeyArmored ? { peer_public_key_armored: args.peerPublicKeyArmored } : {}),
          ...(args.peerPqKemPublicKey ? { peer_pq_kem_public_key: args.peerPqKemPublicKey } : {}),
          ...(args.peerPqSigPublicKey ? { peer_pq_sig_public_key: args.peerPqSigPublicKey } : {}),
          ...(sealedSession?.dhPublicKey ? { ratchet_dh_public_key: sealedSession.dhPublicKey } : {}),
          ...(sealedSession?.kemPublicKey ? { ratchet_kem_public_key: sealedSession.kemPublicKey } : {}),
        }
      : undefined;
  if (again) {
    // The row stands as it is: writing it here would lose a Delivered that arrived meanwhile. The fresh bytes travel back
    // to the caller, whose take-back compare-and-write is allowed to keep them on the row.
    return { note_id, thread_id, deposited, refusedStatus, ...(freshAgainSealed ? { sendAgainSealed: freshAgainSealed } : {}) };
  }

  // Local outbound copy (encrypted at rest in notes store — caller must have unlocked it)
  const retryableRefusal = refusedStatus !== undefined && waitingRelayRefusal(refusedStatus);
  const retryBlobOk = !!sealedBlob && new TextEncoder().encode(sealedBlob).length <= RETRY_SEALED_CAP_BYTES;
  const waiting = retryableRefusal && retryBlobOk && !args.v2;
  await saveOutboundCopy(
    args,
    { note_id, thread_id, sent_at, body },
    {
      relay: deposited ? 'taken' : waiting ? 'waiting' : 'not-sent',
      retry: waiting ? {
        sealed_blob: sealedBlob,
        mailbox_id: sealedMailboxId,
        first_try_at: firstTryAt,
        sealed_at: sealedAt,
        next_try_at: new Date(Date.parse(firstTryAt ?? new Date().toISOString()) + retryWaitMs(0, args.retryRandom)).toISOString(),
        tries: 1,
        step: 1,
        peer_public_key_armored: args.peerPublicKeyArmored,
        peer_pq_kem_public_key: args.peerPqKemPublicKey,
        peer_pq_sig_public_key: args.peerPqSigPublicKey,
        ...(sealedSession?.dhPublicKey ? { ratchet_dh_public_key: sealedSession.dhPublicKey } : {}),
        ...(sealedSession?.kemPublicKey ? { ratchet_kem_public_key: sealedSession.kemPublicKey } : {}),
      } : undefined,
      receipt_nonce,
      receipt_key: deposited || waiting ? receipt_key : undefined,
    },
  );

  return { note_id, thread_id, deposited, refusedStatus, ...(waiting ? { waiting } : {}) };
}

/**
 * Try to interpret a decrypted mailbox plaintext JSON as a note.
 * Returns null if it isn't a note (e.g. contact.update) — caller continues other pipelines.
 */
export function tryParseNoteWire(obj: unknown): NoteWireV0 | null {
  if (!obj || typeof obj !== 'object') return null;
  const o = obj as Record<string, unknown>;
  if (o.type !== NOTE_WIRE_TYPE) return null;
  if (typeof o.body !== 'string' || typeof o.from_fingerprint !== 'string') return null;
  return o as unknown as NoteWireV0;
}

/** Build the OpenPGP note decryptor for the unlocked owner. */
export { noteOpenpgpDecryptor };

/**
 * Admit-check: only persist inbound notes from fingerprints already in the book.
 * `isAdmitted` is injected so this module never imports the contacts store directly.
 */
export async function acceptInboundNote(args: {
  wire: NoteWireV0;
  /** called with the sender's DERIVED 64-hex id (verifiedNoteSenderId), never the claimed wire string: answer for the PERSON (admitPerson). */
  isAdmitted: (fingerprint: string) => Promise<boolean>;
  /** Freeze keep: asked ONLY when isAdmitted said no. True = the sender is FROZEN (in the book and blocked): the note is authenticated, opened and stored
   *  HELD (kept as evidence, hidden from every default reader) instead of dropped. Absent or false = today's drop, unchanged. */
  isFrozen?: (fingerprint: string) => Promise<boolean>;
  peerDisplayName?: string;
  peerKind?: ParticipantKind;
  /** Open a triple-ratchet inner body. Required when the body is a ratchet packet. May return the plaintext (already committed, legacy)
   *  or a {@link StagedOpen}, whose session advance is committed HERE only after the note and thread are stored (R4). */
  openRatchet?: (fromFingerprint: string, body: string, ctx: { sentAt: string | undefined }) => Promise<string | StagedOpen | OpenFailure | null>;
  /** #720 R5: told AFTER the note is stored and the session is committed that this open REPLACED our session with the sender (their reset), so their held frames can be released. Best effort: a throw is swallowed and the frames simply stay held. */
  onSessionReplaced?: (fromFingerprint: string) => Promise<void>;
  /** #720 R4: told AFTER a ratchet frame from this sender opened, its note was stored and the session committed: any "reset, no frame since" flag for them is over. Best effort: a throw is swallowed (the next opened frame clears it). Not called for a frame that did not open, nor for a note that is not a ratchet frame. */
  onFrameOpened?: (fromFingerprint: string) => Promise<void>;
  /** L-318a: told AFTER the note is stored and the session committed that this open STARTED the session (a first frame, or a replacement), with that frame's SIGNED sent_at, so the adopt floor can be raised. Best effort: a throw is swallowed and the floor simply stays where it was. */
  onSessionStarted?: (fromFingerprint: string, signedSentAt: string) => Promise<void>;
  /**
   * A RESTORED PHONE'S REQUEST (a signed note with `missing`, send-again.ts). With this port such a note is never stored; without it, it is an ordinary note.
   * Not stored means the replay guard has no note to compare with, so the adopt floor is raised to its signed time BEFORE the session is committed, for every request.
   * It answers whether the floor ROSE. A request that would START a chat without raising it is an old one (after a reset no chat is stored, so nothing else asks the floor): nothing is committed.
   * `raiseFloor` throwing = nothing is committed, the throw goes out, and the letter is tried again. `accepted` is told after the commit; `passed` = authentic, but not acted on.
   */
  resendRequest?: { raiseFloor: (fromFingerprint: string, signedSentAt: string) => Promise<boolean>; accepted: (senderId: string, missing: unknown) => void; passed: () => void; nowMs?: () => number };
  /** Test seam: the stores this flow writes through. Defaults are the real encrypted IndexedDB stores. */
  io?: { putNote?: typeof putNote; putNoteChecked?: typeof putNoteReportingCreated; putThread?: typeof putThread; listThreads?: typeof listThreads; listThreadsIncludingHeld?: typeof listThreadsIncludingHeld; getNote?: typeof getNote; countHeldFrom?: typeof countHeldFrom; nowMs?: () => number };
  /**
   * #714 R1: told (once, at the END of the flow: note and thread stored, session committed) that THIS call CREATED the note row. Never told for a
   * redelivery of a stored note, a first-write-wins refusal, a frame whose key was already spent, or a drop. The receipt layer answers only this
   * delivery. If the note is stored but a later step throws, nothing is told and the retry finds the row: that note gets no receipt (the sender
   * shows "delivery unknown"), pinned by a test.
   */
  onCreated?: () => void;
  /**
   * #720: told WHY a note was not stored, at the moment it is dropped (additive; the return value is unchanged). 'unverified' = the
   * sender could not be authenticated; 'not-in-book' and 'ratchet-unopenable' come only after authentication succeeded.
   */
  onDrop?: (reason: 'unverified' | 'not-in-book' | 'ratchet-unopenable' | 'ratchet-local' | 'ratchet-desync', cause?: string) => void;
  /**
   * FIRST WRITE WINS: told (once) when a note from the SAME sender reused an already-stored note_id with DIFFERENT content. The stored row is
   * kept as it was, the stored note is returned (like a redelivery: acked, no loss record), and the frame's ratchet advance is still committed.
   */
  onRewriteRefused?: () => void;
  /**
   * THREAD MEMBERSHIP: the local alias that keeps ONE conversation in ONE thread when a sender names a thread they are not a participant of (thread-alias.ts). Optional: without it
   * such a sender's every note still gets its own fresh thread, and never joins the claimed one. Both calls throw while the store is locked (the accept then retries).
   */
  threadAliases?: ThreadAliasPort;
}): Promise<NoteRecord | null> {
  // AUTHENTICATE before admit (Flint #55 merge-gate): a note's from_fingerprint is attacker-controlled
  // until the signature is verified and bound to the carried public_key. Unsigned or forged ⇒ drop
  // HERE, before isAdmitted — admission is not authentication.
  // admission keys on the DERIVED id (from the verified keys), never the claimed from_fingerprint: the claim may be any spelling of the id
  // (case, separators, a 16+ hex prefix), and a per-spelling lookup let a blocked person pick an unflagged twin row of themselves.
  const senderId = await verifiedNoteSenderId(args.wire);
  if (!senderId) {
    args.onDrop?.('unverified');
    return null; // unsigned / forged sender — structural drop
  }
  let held = false;
  if (!(await args.isAdmitted(senderId))) {
    if (args.isFrozen && (await args.isFrozen(senderId))) {
      // a HELD note is kept only under the CANONICAL spelling (the derived id, exactly). The per-sender hold cap counts stored notes by the claimed
      // string, and any 16-64 hex spelling with any separators now verifies, so other spellings would each get their own cap: no cap at all. An honest
      // client always sends the canonical id; another spelling from a frozen person is dropped, as an unmatched spelling was before this change.
      if (args.wire.from_fingerprint !== senderId) {
        args.onDrop?.('not-in-book');
        return null;
      }
      held = true; // frozen: keep it, below, through the SAME open and store steps (the per-sender cap is applied after the collision check)
    } else {
      args.onDrop?.('not-in-book');
      return null; // spam / stranger — structural drop
    }
  }
  // note_id is chosen by the SENDER, and the notes store is keyed on note_id ALONE (store.ts: keyPath 'note_id', putNote is a put), so a note that
  // reuses an id would silently REPLACE the stored row: our own outbound copy of a note we sent this contact (they hold that id: we sent it to
  // them), or another contact's inbound note. Launch gate (Archie #2110): refuse BEFORE any ratchet work. The same sender's redelivery (same
  // direction and from_fingerprint) is the idempotent case and proceeds. A store error here throws (retryable), exactly like putNote below.
  const prior = await (args.io?.getNote ?? getNote)(args.wire.note_id);
  if (prior && (prior.direction !== 'inbound' || prior.from_fingerprint !== args.wire.from_fingerprint)) return null;
  // Freeze keep, redelivery and cap. A note this sender already has stored as an ORDINARY row (from before they were frozen) is never rewritten as held: it is
  // dropped as it is today, with nothing touched. A redelivery of a note already HELD is idempotent and never capped (a completed delivery is not a loss).
  // Otherwise a NEW held note over HOLD_CAP_PER_SENDER is not kept: authenticated and opened like any note (session continuity is not content: without the
  // advance an unfreeze would leave the session behind), nothing stored, no creation reported (so no receipt), and the same relay-visible drop a stranger gets.
  // A count that cannot be read THROWS (retryable): never "no cap".
  let overCap = false;
  if (held && prior) {
    if (!isHeldNote(prior)) {
      args.onDrop?.('not-in-book');
      return null;
    }
  } else if (held) {
    overCap = (await (args.io?.countHeldFrom ?? countHeldFromFast)(args.wire.from_fingerprint)) >= HOLD_CAP_PER_SENDER;
  }
  // THREAD MEMBERSHIP. thread_id is chosen by the SENDER, so it can name a thread they are not in (another contact's, or a held one). A sender who is not a participant of the
  // thread they name is NEVER filed into it: the note goes to a fresh LOCAL thread, built exactly as if the claimed id were unknown, so the claimed thread is untouched (a held thread
  // stays held and un-surfaced, last_activity_at does not move) and the ack and receipt the sender gets do not tell a known id from an unknown one (the owner's later reply, under the fresh id, does: a stated bound). Later notes from
  // the same sender under the same claimed id join that fresh thread through the alias. The membership test runs FIRST: a real participant always joins their own thread and the
  // alias is never consulted for them. An evicted or missing alias only costs a split (another fresh thread), never a join. A store that cannot be read THROWS (retryable).
  const claimedThreadId = args.wire.thread_id;
  let threadId = claimedThreadId;
  let aliasToRemember = false;
  {
    const listed = await (args.io?.listThreadsIncludingHeld ?? args.io?.listThreads ?? listThreadsIncludingHeld)();
    const known = listed.find((t) => t.thread_id === claimedThreadId);
    if (known && !threadHasParticipant(known, args.wire.from_fingerprint)) {
      const mapped = aliasThatFits(args.threadAliases ? await args.threadAliases.resolve(args.wire.from_fingerprint, claimedThreadId) : null, listed, args.wire.from_fingerprint);
      // A redelivery of a note this sender already has stored under a fresh thread finds that thread again, even if the alias was lost.
      threadId = freshThreadIdFor({ mapped, priorThreadId: prior ? prior.thread_id : null, claimed: claimedThreadId, mint: newThreadId });
      aliasToRemember = !mapped;
    }
  }
  const request = args.resendRequest && Array.isArray(args.wire.missing) ? args.resendRequest : undefined;
  let body = args.wire.body;
  let staged: StagedOpen | undefined;
  let viaRatchet = false;
  // What a note that opened and was committed tells its observers (best effort: the note is stored and the session committed, so a throw changes nothing).
  const afterCommit = async (): Promise<void> => {
    if (staged?.replaced) {
      try { await args.onSessionReplaced?.(args.wire.from_fingerprint); } catch { /* best effort: the note is stored and the session committed; the frames just stay held */ }
    }
    if (staged?.startedSession) {
      try { await args.onSessionStarted?.(args.wire.from_fingerprint, args.wire.sent_at); } catch { /* best effort: the note is stored and the session committed; the floor stays where it was */ }
    }
    if (viaRatchet) {
      try { await args.onFrameOpened?.(args.wire.from_fingerprint); } catch { /* best effort: the note is stored and the session committed; the flag is cleared by the next frame that opens */ }
    }
  };
  if (isTripleRatchetBody(body)) {
    // v5.3 (Flint #2052): UNKNOWN IS LOCAL. Only a failure the ratchet path positively typed as the frame's fault ('verdict') is
    // 'ratchet-unopenable'. No ratchet opener at all, a plain null (a cause nobody identified) and a typed 'local' failure are all
    // 'ratchet-local': this device may be able to open the frame later, so it must be HELD, not acked as the sender's fault.
    if (!args.openRatchet) {
      args.onDrop?.('ratchet-local', 'no-ratchet-opener');
      return null;
    }
    // ctx.sentAt is the note's SIGNED sent_at exactly as received (never defaulted to now): the replay guard in the opener's adopt policy reads it.
    const opened = await args.openRatchet(args.wire.from_fingerprint, body, { sentAt: args.wire.sent_at });
    // #720 r2 (Flint): at-least-once redelivery. The session advances only AFTER the note and thread are stored (R4), so a frame that no
    // longer opens while this sender's note is already stored is a completed delivery whose ack never landed: its message key is spent.
    // Return the stored note (no drop, no loss record). Checked only on failure, so every R4 retry (session not yet advanced) still opens.
    if (opened === null || (typeof opened === 'object' && 'failed' in opened)) {
      const prior = await (args.io?.getNote ?? getNote)(args.wire.note_id);
      if (prior && prior.from_fingerprint === args.wire.from_fingerprint) return prior;
      // A request that doesn't open is no lost message (redelivered after its commit, refused by the replay guard or the tie-break): the restored phone asks again.
      if (request && !held && opened !== null && opened.kind !== 'local') {
        request.passed();
        return null;
      }
    }
    if (opened === null) {
      args.onDrop?.('ratchet-local');
      return null;
    }
    if (typeof opened === 'object' && 'failed' in opened) {
      args.onDrop?.(opened.kind === 'verdict' ? 'ratchet-unopenable' : opened.kind === 'desync' ? 'ratchet-desync' : 'ratchet-local', opened.cause);
      return null;
    }
    viaRatchet = true; // the opener produced a body: this frame opened
    if (typeof opened === 'string') {
      body = opened;
    } else {
      body = opened.plaintext;
      staged = opened;
    }
  }
  // R5: a StagedOpen holds the per-peer session lock. It is freed by commit() below, or HERE on any other exit (putNote/putThread
  // throwing included), so a failed store write can never leave a peer's session locked.
  try {
  if (request) {
    // Only a frame of a chat between these two people's keys counts, with a time the guard can hold: an unusable or future time raises no floor, and the frame could return later.
    const at = parseSentAtMs(args.wire.sent_at);
    if (!staged || !(at <= (request.nowMs ?? Date.now)() + FUTURE_SLACK_MS)) {
      if (held) args.onDrop?.('not-in-book');
      else request.passed();
      return null; // nothing committed: the finally below gives the lock back
    }
    const rose = await request.raiseFloor(args.wire.from_fingerprint, args.wire.sent_at);
    if (staged.startedSession && !rose) {
      if (held) args.onDrop?.('not-in-book');
      else request.passed();
      return null; // an old request after a reset here: it would put back a chat the other phone has left
    }
    await staged.commit();
    await afterCommit();
    if (held) {
      args.onDrop?.('not-in-book'); // frozen: the chat stays in step, and nothing is sent to them
      return null;
    }
    request.accepted(senderId, args.wire.missing);
    return null;
  }
  if (overCap) {
    if (staged) await staged.commit();
    await afterCommit();
    args.onDrop?.('not-in-book');
    return null;
  }
  // FIRST WRITE WINS (Archie #2653, Flint #2650): the same sender may REDELIVER a stored note (identical content: proceed, putNote is idempotent), but may
  // not REWRITE it. A different body, thread or time under a stored note_id is refused and the stored row is left exactly as it was. The frame was
  // legitimately consumed (its key is spent), so its ratchet advance is still committed: only its CONTENT is refused. Without that, the receiver's
  // session would sit one step behind what the sender believes. The lock is released by the finally below on every exit.
  if (prior && (prior.body !== body || prior.thread_id !== threadId || (!!args.wire.sent_at && prior.sent_at !== args.wire.sent_at))) {
    if (staged) await staged.commit();
    args.onRewriteRefused?.();
    return prior;
  }
  // THE HOLD IS THE OWNER'S: a held note leaves it only by the owner's own action (the hold view's move), never by the sender's timing. An ADMITTED sender (unblocked since) re-sending, in a fresh frame, a note this
  // device already holds is a DUPLICATE: the stored held row is left exactly as it is (its stamps too), and the frame's ratchet advance is still committed, exactly as the refusal above does (session continuity is
  // not content). No write at all (so the count row and the thread are untouched), no creation reported (so no receipt beyond what a duplicate gets), and no rewrite-refused signal: identical content is not an attack.
  if (prior && !held && isHeldNote(prior)) {
    if (staged) await staged.commit();
    return prior;
  }
  const sent_at = args.wire.sent_at || new Date().toISOString();
  const record: NoteRecord = {
    note_id: args.wire.note_id,
    thread_id: threadId,
    direction: 'inbound',
    from_fingerprint: args.wire.from_fingerprint,
    to_fingerprints: [], // self
    sent_at,
    body,
    participant_kind: args.wire.participant_kind || args.peerKind || 'human',
    retention: { expires_at: null },
    wire_type: NOTE_WIRE_TYPE,
    // The record is built from NAMED fields only (never a spread of the wire), and the hold's own stamps come from the OWNER'S clock and the stored prior row: a wire that carries held, held_at or expiry_seen_at sets none of them.
    ...(held ? { held: true as const, ...heldStampsFor(prior, (args.io?.nowMs ?? Date.now)()) } : {}),
  };
  // Created = the write itself found no row. With the real store that is one readwrite transaction (putNoteReportingCreated), so a second tab
  // delivering the same blob cannot also report a creation. An injected plain putNote (tests) falls back to "no stored row was seen above".
  let created: boolean;
  if (args.io?.putNoteChecked) created = await args.io.putNoteChecked(record);
  else if (args.io?.putNote) { await args.io.putNote(record); created = !prior; }
  else created = await putNoteReportingCreated(record);

  // The thread is looked up INCLUDING held ones: the ordinary reader skips a thread that exists only because of held notes, so a second held note (or the
  // first note after an unblock) would find "no thread", rebuild it and move its created_at.
  const threads = await (args.io?.listThreadsIncludingHeld ?? args.io?.listThreads ?? listThreadsIncludingHeld)();   // production passes no io: the real include-held reader
  let thread = threads.find((t) => t.thread_id === record.thread_id);
  const threadExisted = !!thread;
  if (!thread) {
    thread = {
      thread_id: record.thread_id,
      kind: args.wire.ring_channel_id ? 'ring' : 'direct',
      participants: [
        {
          fingerprint: args.wire.from_fingerprint,
          kind: record.participant_kind,
          display_name: args.peerDisplayName || args.wire.from_fingerprint.slice(0, 8),
        },
      ],
      ring_channel_id: args.wire.ring_channel_id,
      created_at: sent_at,
      last_activity_at: nextLastActivity(undefined, sent_at, Date.now()),
      retention: { expires_at: null },
      ...(held ? { held: true as const } : {}),
    };
  } else {
    // An ADMITTED arrival on a thread that exists only because of held notes makes the row an ordinary thread again; created_at stays. Its held notes keep their own flag.
    const base = !held && isHeldThread(thread) ? clearedHeld(thread) : thread;
    thread = { ...base, last_activity_at: nextLastActivity(thread.last_activity_at, sent_at, Date.now()) };
  }
  // A held note on a thread that already exists writes NOTHING to it: a moved last_activity_at would show the owner's own screen that something arrived.
  if (!(held && threadExisted)) await (args.io?.putThread ?? putThread)(thread);
  // Remember the alias only now that the note and its fresh thread are stored. Best effort: a failed write costs one more split later, never a join (and the note is already stored).
  if (aliasToRemember && args.threadAliases) {
    try { await args.threadAliases.remember(args.wire.from_fingerprint, claimedThreadId, threadId); } catch { /* the next note from this sender makes another fresh thread */ }
  }
  // R4: ONLY NOW is the ratchet advance persisted: the note and its thread are durably stored. A failure anywhere above leaves the
  // session untouched, so the retried envelope opens again. If this commit itself fails the note is already stored (putNote is idempotent
  // on note_id), the session is still un-advanced, and the retry re-opens, re-stores harmlessly and commits.
  if (staged) await staged.commit();
  await afterCommit();
  if (created) { try { args.onCreated?.(); } catch { /* a receipt hook must never fail a stored note */ } }
  return record;
  } finally {
    staged?.release();
  }
}
