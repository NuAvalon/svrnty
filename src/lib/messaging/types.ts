// src/lib/messaging/types.ts
// Notes / future-messaging types (Phase 3.2). Ephemeral conversation objects —
// never mixed into the living-book TrustEdge schema.

import { NOTE_WIRE_TYPE } from './domains';
import type { EnvelopeSignature } from '@/lib/crypto/sign-envelope';

/** Who is speaking — humans and human-trusted agents share the admit-to-speak rule. */
export type ParticipantKind = 'human' | 'agent';

export type ThreadKind = 'direct' | 'ring';

/** Retention: book is permanent; notes are user-ruled / optionally TTL'd. */
export interface RetentionPolicy {
  /** ISO timestamp after which the client should drop the note; null = keep until user deletes */
  expires_at: string | null;
}

export interface ThreadParticipant {
  fingerprint: string;
  kind: ParticipantKind;
  /** Local display name YOU gave them (from the book); never trusted from wire alone */
  display_name: string;
}

export interface NoteThread {
  thread_id: string;
  kind: ThreadKind;
  /** direct: one peer; ring: local membership list (never a server roster) */
  participants: ThreadParticipant[];
  /** Ring channel id when kind === 'ring' */
  ring_channel_id?: string;
  created_at: string;
  last_activity_at: string;
  retention: RetentionPolicy;
  /** Present (and true) ONLY on a thread that exists because of held notes: a contact was frozen when they arrived. Default readers skip it. It lives
   *  inside the sealed payload; no plaintext column, index or key name carries it. */
  held?: true;
}

export type NoteDirection = 'outbound' | 'inbound';

export interface NoteRecord {
  note_id: string;
  thread_id: string;
  direction: NoteDirection;
  from_fingerprint: string;
  to_fingerprints: string[]; // direct: [peer]; ring: fan-out list (local)
  sent_at: string;
  body: string;
  participant_kind: ParticipantKind;
  retention: RetentionPolicy;
  /** Wire protocol version that produced this note */
  wire_type: typeof NOTE_WIRE_TYPE;
  // ── Delivery receipt (S62: the designated-verifier MAC receipt, receipt-mac.ts / receipt-wire-v1.ts) ──────────────────────
  /** OUTBOUND only: the S06 per-note freshness nonce the sender embedded in NoteWireV0.receipt_nonce. LEGACY: the identity-signed v0 receipt
   *  that echoed it is gone (S62 slice 4), so nothing verifies against it any more; it is kept only so stored rows and the wire stay
   *  readable. Absent on notes sent before the receipt flow / on inbound notes. */
  receipt_nonce?: string;
  /** OUTBOUND only (S62 A5-d): the per-note 32-byte receipt key (64 hex) the sender sealed inside NoteWireV0.receipt_key. It is the ONLY
   *  secret that can verify the recipient's MAC receipt (crypto/receipt-mac.ts). It lives here, in the encrypted notes store, and nowhere
   *  else: never logged, rendered, exported or sent outside the seal (pinned by receipt-key-wire.test.ts W5). The row is rewritten
   *  without it once the note is Delivered or past the relay window. */
  receipt_key?: string;
  /** OUTBOUND only: TRUE iff a VERIFIED MAC delivery receipt has been processed for this
   *  note (set on EXACTLY ONE line — the receipt consume seam, after verifyReceiptTag→true; NEVER from a
   *  bare ack, a relay flag, or any unverified signal). Drives the 'delivered' status (notes-status.ts). */
  delivered?: boolean;
  /** OUTBOUND only: what the relay path can say about this note, written with the row itself from this phone's own result. 'taken' = the
   *  relay answered 2xx; 'not-sent' = it definitely refused it, or nothing was posted. Never why, never from the wire. Absent = this row can't say
   *  (saved before this field existed, or the result was unclear). Inside the sealed payload only: no plaintext column, index or key name carries it. */
  relay?: 'taken' | 'not-sent' | 'waiting' | 'not-delivered';
  /** OUTBOUND waiting notes only: the relay-sealed retry state, inside this encrypted record. The blob is the ONLY sealed copy for
   *  this recipient, capped at 64 KB; it is never exported, backed up or logged. Absent `sealed_blob` means this note is waiting
   *  behind an older one and has not been sealed yet. */
  retry?: {
    sealed_blob?: string;
    mailbox_id?: string;
    first_try_at?: string;
    sealed_at?: string;
    next_try_at?: string;
    tries?: number;
    peer_public_key_armored?: string;
    peer_pq_kem_public_key?: string;
    peer_pq_sig_public_key?: string;
    /** Non-secret public ratchet keys identifying the session instance the inner body was sealed in. Never chain/root/key material. */
    ratchet_dh_public_key?: string;
    ratchet_kem_public_key?: string;
    /** The PERSON queue's next exponential step (0 = RETRY_BASE_MS), handed from a leaving head to the next waiting note. */
    step?: number;
    /** At-the-floor sender choice state. It is part of the sealed note row only; no plaintext column or key carries it. */
    floor?: {
      asked_at: string;
      choice?: 'keep' | 'remind';
      ask_again_at?: string;
    };
    reseal?: true;
    /** A try was posted and no definite refusal answered it: the relay may hold the note. Set before each POST. */
    maybe_taken?: true;
  };
  /** OUTBOUND not-sent rows only: a try before the end may have arrived, so the line never says "Not sent". */
  maybe_taken?: true;
  /** OUTBOUND only: the owner-used-one-fresh-try marker for a not-delivered note. Inside this encrypted record, never a plaintext column. */
  send_again_used?: true;
  /** OUTBOUND only: how the last user-spent fresh try ended when the row still cannot say delivered. `refused` lets the button come
   *  back without losing the true "Sent again" line; `unclear` keeps it spent because the bytes may have arrived. */
  send_again_last?: 'refused' | 'unclear';
  /** OUTBOUND only: when the relay took this note (ISO), whether that acceptance was the waiting queue's try or a user-spent
   *  Send again try. The relay-hold clocks run from this acceptance, not from the original letter's sent_at. The field name is
   *  kept for stored-row compatibility. */
  send_again_taken_at?: string;
  /** OUTBOUND only: the sender dropped this waiting note. Its relay state remains exactly 'not-sent'; this mark only lets the row offer the one fresh Send again path. */
  dropped_waiting?: true;
  /** OUTBOUND not-delivered notes only: the sealed letter kept on a terminal not-delivered row, so Send again can post the same bytes
   *  without another ratchet step. This is ciphertext plus a mailbox id inside the encrypted note row only: never logged, rendered or exported. */
  send_again_sealed?: {
    sealed_blob: string;
    mailbox_id: string;
    sealed_at?: string;
    peer_public_key_armored?: string;
    peer_pq_kem_public_key?: string;
    peer_pq_sig_public_key?: string;
    ratchet_dh_public_key?: string;
    ratchet_kem_public_key?: string;
  };
  /** INBOUND only: present (and true) when the sender was FROZEN (in the book and blocked) as this note arrived, so it is kept as evidence and hidden from every
   *  default reader. Inside the sealed payload only: no plaintext column, index or key name carries it, and an ordinary note has no such key at all. */
  held?: true;
  /** HELD notes only, written in ONE place (acceptInboundNote's held branch) from the OWNER'S clock: when this note was first held (ISO). The hold's age limit runs from THIS and from nothing the sender
   *  controls (not sent_at, not retention). Absent on a note held before this field existed (the sweep stamps it, never deletes on sight). Inside the sealed payload only. */
  held_at?: string;
  /** HELD notes only, written by the age sweep from the owner's clock: when the sweep FIRST saw this note past the limit. Deletion needs this stamp AND a grace after it (held-note.ts), so a device
   *  clock that jumps forward and stays there gives days to notice, not an instant loss. Cleared when the clock says the note is no longer past the limit. */
  expiry_seen_at?: string;
}

/**
 * Plaintext payload sealed to recipient(s). Pre-ratchet (v0): classical confidentiality
 * only — NOT forward-secret. See docs/MESSAGING_PRIOR_ART.md claim ladder.
 */
export interface NoteWireV0 {
  type: typeof NOTE_WIRE_TYPE;
  note_id: string;
  thread_id: string;
  from_fingerprint: string;
  sent_at: string;
  body: string;
  participant_kind: ParticipantKind;
  /** Optional; omitted on direct threads */
  ring_channel_id?: string;
  // Delivery-receipt (Athena — Nov-5 delivered-receipt): per-note freshness nonce. This is a SIGNED
  // payload field — it is INSIDE noteSigningInput (canonical.ts excludes only signature/public_key/pq
  // pubkeys), so the sender signs it under DOMAIN_NOTE and the recipient's verifyNoteSender authenticates
  // it. Backward-compatible: absent on pre-receipt senders → canonicalize drops the absent key → the
  // DOMAIN_NOTE preimage is byte-identical to today's. LEGACY (S06): the identity-signed receipt that echoed it was removed in S62
  // slice 4; the MAC receipt authenticates with receipt_key instead. Optional on the TYPE (older records / a sender that didn't opt in may lack it).
  receipt_nonce?: string;
  // S62 A5-d: the per-note receipt key (32 random bytes, 64 hex), INSIDE the sealed note and, like receipt_nonce, inside noteSigningInput
  // (canonical.ts excludes only signature/public_key/pq pubkeys), so the sender signs it and a tamperer cannot swap it. The recipient
  // derives the MAC key from it (crypto/receipt-mac.ts) and returns a tag only the sender can check. Absent on pre-S62 senders.
  receipt_key?: string;
  // A RESTORED PHONE'S REQUEST: the ids of our notes it could not open (send-again.ts). Present, even empty, = this note is that request and not a message: a build that
  // knows the field never stores it. Signed like every field here; a build that doesn't know it shows the note's text.
  missing?: string[];
  // ── Sender authentication (Apollo — Flint #55 forgeable-sender merge-gate) ──────────────────
  // Without these a note is only ENCRYPTED, not SIGNED: from_fingerprint would be attacker-set and
  // any admitted contact's fingerprint could be forged. `public_key` is the sender's openpgp key;
  // `signature` is signWithEnvelope(DOMAIN_NOTE, noteSigningInput(wire)). acceptInboundNote binds
  // public_key↔from_fingerprint (fingerprintMatchesKey) then verifies BEFORE admit. Optional on the
  // TYPE (a local outbound copy / older record may lack them), but acceptInboundNote REJECTS an
  // inbound wire that is missing or fails them. Both are EXCLUDED from noteSigningInput.
  public_key?: string;
  signature?: EnvelopeSignature;
  // §5 canonical-fp binding: the sender's PQ PUBLIC keys, so verifyNoteSender can recompute the 64-hex
  // canonical fingerprint = SHA256(sign‖enc‖kem‖sig) and confirm from_fingerprint↔key for a CANONICAL
  // identity. Absent for a classical (40-hex OpenPGP) sender → fingerprintMatchesKey falls back to the
  // getFingerprint() path. Public keys only; possession is proved by the signature. Both are EXCLUDED
  // from noteSigningInput (the pinned DOMAIN_NOTE preimage is unchanged — they bind via the fp-match).
  pq_kem_public_key?: string; // base64(ML-KEM-1024 pubkey, 1568B)
  pq_sig_public_key?: string; // base64(ML-DSA-87 pubkey, 2592B)
}

/** Local ring-channel state — NEVER uploaded as a roster table. */
export interface RingChannel {
  channel_id: string;
  /** Local label only; never sent to relay as group name */
  local_label: string;
  member_fingerprints: string[];
  /** Epoch bumps on membership change → content key rotation (3.4) */
  key_epoch: number;
  /** AES-256 content key, base64 — wrapped per-member for distribution; plaintext only in unlocked client */
  content_key_b64: string;
  created_at: string;
  rotated_at: string;
}
