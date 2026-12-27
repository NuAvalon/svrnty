// src/lib/format/envelope.ts
// Signed-envelope FIELD DEFINITIONS + canonical signing-input for svrnty Tier-0 (Queue B 0.1/0.2).
// FORMAT half: what fields exist + their canonical bytes. CRYPTO half (domain-sep prefix, suite_id,
// sign/verify) = the 0.1 signing layer. Signing structure:
//   sign( LP(domain_tag) ‖ LP(suite_id) ‖ signingInput(...) )        LP = length-prefixed
// The DOMAIN_* tags live here as the SINGLE SOURCE OF TRUTH so the tag strings never drift between
// the format layer and the signing layer (which imports these).
// Spec §A2/A3

import { canonicalize } from './canonical';

// --- Domain-separation tags (shared vocab; the signing layer length-prefixes these before signing) ---
export const DOMAIN_TRUST_SIGNAL = 'svrnty:trust-signal:v1';
export const DOMAIN_CONTACT_UPDATE = 'svrnty:contact-update:v1';
export const DOMAIN_SLUG_CLAIM = 'svrnty:slug-claim:v1';
export const DOMAIN_IDENTITY_CARD = 'svrnty:identity-card:v1';
export const DOMAIN_FIRST_ROOT = 'svrnty:identity-first-root:v1';
export const DOMAIN_FIRST_EVERYDAY = 'svrnty:identity-first-everyday:v1';
export const DOMAIN_CHANGE_AUTHORITY = 'svrnty:identity-change-authority:v1';
export const DOMAIN_CHANGE_NEW = 'svrnty:identity-change-new:v1';
export const DOMAIN_CHANGE_BEFORE = 'svrnty:identity-change-before:v1';
// Key-lineage sub-domains for the rotation/recovery signing. Crypto lives in the signing layer; the tag
// STRINGS live here so the domain-separation vocabulary stays single-source (a signer/verifier tag
// drift is a domain-confusion bug — centralizing eliminates that class).
export const DOMAIN_KEY_ROTATION = 'svrnty:key-rotation:v1';
export const DOMAIN_KEY_RECOVERY = 'svrnty:key-recovery:v1';
// Authority-key pre-rotation (KERI-style). Dedicated tag — must not collide with card-sign,
// mailbox-auth, note-auth, or DOMAIN_KEY_ROTATION. Both legs of sig_by_authority bind this domain
// via sign-envelope LP + suite framing.
export const DOMAIN_ROTATION = 'svrnty:rotation:v1';
// R1 mutual-connect (the pending-joiner return channel). The crypto lives in the signing layer; the tag
// STRINGS live here as single-source so a signer/verifier drift can't cause domain confusion — a
// joiner-response signature can never verify as a contact-update / identity-card, and vice-versa.
export const DOMAIN_JOINER_RESPONSE = 'svrnty:joiner-response:v1';
// The signed block of an invite that names its one-time meeting mailbox (src/lib/invite/meeting.ts). Its own tag: it can't stand in for a card or an answer.
export const DOMAIN_INVITE_MEET = 'svrnty:invite-meet:v1';
/** The joiner's answer to such an invite (src/lib/invite/meeting-answer.ts). Always signed with both halves. */
export const DOMAIN_MEET_ANSWER = 'svrnty:meet-answer:v1';
/**
 * Domain tags that were once signed under and are not any more. The STRING stays so the separation tests keep proving that a signature made under it is refused
 * everywhere else, and so it is never reused for another meaning. Nothing signs or verifies under an entry here.
 */
export const RETIRED_DOMAINS = ['svrnty:mutual-vouch:v1'] as const;
// Introduce (3-party KNOW-layer). An introducer (already in the recipient's KNOW set) brings a
// newcomer into the recipient's book. TWO domain-separated signatures, never cross-verifiable:
//   - DOMAIN_INTRODUCTION         = the introducer's signature over the whole introduction envelope.
//   - DOMAIN_INTRODUCTION_CONSENT = the introduced person's signature over a recipient-scoped consent
//     token. BOTH required → an introducer cannot push someone into a graph without that person's
//     consent (survivor-safety S1), and the consent names the recipient so it can't be reused elsewhere.
// Introduce is KNOW-layer only — NOTHING to do with trust; `introduced_by` is historical
// provenance, not a live dependency.
export const DOMAIN_INTRODUCTION = 'svrnty:introduction:v1';
export const DOMAIN_INTRODUCTION_CONSENT = 'svrnty:introduction-consent:v1';
// Roll frame: one signature over the frame's digest (header + every section), never cross-verifiable with a
// contact update. The signed input is hex(SHA-256(...)), so the attached classical leg embeds 64 hex, not the frame.
export const DOMAIN_ROLL_FRAME = 'svrnty:roll-frame:v1';
// T1 DID-Document mutation (add/revoke a device verificationMethod, serviceEndpoint move, key-rotation
// folded in). Signed by the COLD-SEED rotation-authority key (Flint X5) over canonicalize(DID-Doc w/ seq).
// DISTINCT from DOMAIN_ROTATION so a DID-Doc-update signature can never verify as a rotation-successor and
// vice-versa (domain separation). PENDING Flint's concur ☀7490 (this-vs-reuse-DOMAIN_ROTATION).
export const DOMAIN_DID_DOC = 'svrnty:did-doc:v1';
// #705 INT-4 human-signed agent cert set (trust/agent-cert.ts): "these agents are mine, for this scope". A human
// key signs it; DISTINCT from every other tag so it can never verify as a card, vouch, signal or rotation (V4).
export const DOMAIN_AGENT_CERT_SET = 'svrnty:agent-cert-set:v1';
// #705 ORG-1 org member list (trust/org-list.ts): an org key signs WHO IS LISTED, nothing else (O1). DISTINCT from every
// other tag, so an org signature can never verify as a vouch, card, cert or signal; v0 orgs cannot act, attest or vouch.
export const DOMAIN_ORG_MEMBER_LIST = 'svrnty:org-member-list:v1';

// --- A2: Durable identity + epoch/lineage (formats-cheap: fields only, no rotation UX) ---

/**
 * Successor authorization. `kind` is an OPEN discriminant — the verifier FAIL-CLOSES (throws) on
 * any kind it does not implement. Rotation is the launch kind (authority reveal + hybrid
 * authority signature). Recovery / revocation / authority-transfer kinds slot in later via a
 * schema version bump; an old verifier must never silently accept them.
 */
export type RotationSuccessorAuth = {
  kind: 'rotation';
  /** Revealed next-epoch authority pubs (hex of raw 32B ed25519 ‖ 2592B ML-DSA-87). */
  auth_pubkeys: { sign: string; pq_sig: string };
  /** Hybrid sig BY those pubs over rotationSigningInput (hex of ed25519-sig ‖ ML-DSA-sig). */
  sig_by_authority: string;
};

export type SuccessorAuth =
  | RotationSuccessorAuth
  | { kind: 'recovery'; quorum_sigs: string[]; threshold: number }
  | { kind: string; [key: string]: unknown };

/**
 * Durable identity: `fingerprint` is genesis-derived and NEVER changes across rotation;
 * `epoch` + `successor` carry the lineage so the living address book survives key rotation
 * (epoch-catch-up: accept a newer validly-successored epoch after verifying lineage).
 * `next_authority_commitment` is the anti-theft pin: SHA256 of the next epoch's raw hybrid
 * authority pubs, minted at genesis while the cold seed is in hand. '' for pre-mint/legacy cards.
 */
export interface DurableIdentity {
  fingerprint: string;      // immutable across rotations (= TrustEdge.peer_fingerprint)
  epoch: number;            // monotonic; +1 per rotation/recovery
  next_authority_commitment: string; // 64-hex SHA256(authEd ‖ authDsa) for epoch+1; '' if legacy
  successor?: {
    new_fingerprint: string;
    new_public_key: string;
    epoch: number;          // = this.epoch + 1
    next_authority_commitment: string; // the pin for the epoch AFTER this successor
    auth: SuccessorAuth;    // signing-layer crypto
  };
}

// --- A3: Envelopes (the field sets the signing layer signs) ---

/**
 * contact.update delta envelope. Ordering key = `version` (monotonic), NOT `updated_at`
 * (timestamps lie under clock skew). Receiver rejects version <= last-seen before any sig work.
 */
export interface ContactUpdateEnvelope {
  fingerprint: string;             // card owner (durable identity)
  epoch: number;                   // owner's current epoch — receiver verifies lineage
  version: number;                 // monotonic card version
  updated_at: string;              // ISO-8601 UTC — audit/display only, NOT the ordering key
  changed_fields: string[];        // allowlist subset; unknown field → reject the whole update
  delta: Record<string, unknown>;  // only the changed fields
}

/**
 * R1 pending-joiner RETURN-CHANNEL envelope (KNOWN tier). Closes the one-directional Grow asymmetry
 * (the joiner adds the giver via a relay/QR invite, but the giver never learns → no
 * mutual edge → the contact.update wire can't reach the joiner). After the joiner adds the giver, the
 * joiner SIGNS this self-asserted identity claim and deposits it (per-peer-encrypted) to the giver's
 * mailbox; the giver verifies and surfaces the joiner as KNOWN (unverified TOFU — the 3-state floor)
 * Identity-only BY DESIGN: once the edge is mutual the giver holds the joiner's card,
 * so the already-live contact.update wire (0.4) carries METHODS both ways — this envelope only needs
 * to make the edge exist. NOT a monotonic stream (a one-shot handshake) → no `version`; replay is
 * bounded by the single-use `invite_nonce` (the giver's own relay code), not a version floor.
 */
export interface JoinerResponseEnvelope {
  joiner_fingerprint: string;         // self-asserted; the verifier re-derives H(joiner_public_key) (Invariant-1)
  joiner_epoch: number;               // the joiner's current key epoch — seeds the giver's future-update floor
  joiner_public_key: string;          // armored classical (OpenPGP/Ed25519) — the key the signature verifies against (TOFU)
  joiner_pq_sig_public_key?: string;  // base64(ML-DSA-87 pubkey); present iff hybrid. Bound by the classical sig (anti-swap). OMITTED when absent (canonical rejects null).
  joiner_pq_kem_public_key?: string;  // base64(ML-KEM-1024 pubkey, 1568B); §5 canonical-fp binding — with sign‖enc‖sig the verifier recomputes the 64-hex canonical id. OMITTED when absent (canonical rejects null).
  joiner_next_authority_commitment?: string; // 64 lowercase hex: the joiner's own next-authority pin (the one its signed card carries). OMITTED when absent; signed with the rest, so an old receiver that ignores it still verifies.
  joiner_display_name: string;        // self-asserted (KNOWN = unverified, so a self-asserted name is the correct trust level)
  giver_fingerprint: string;          // the giver this response is FOR — binds it so a copied blob can't be replayed to another giver's mailbox
  invite_nonce: string;               // the giver's relay code the joiner used — proves the joiner used THIS giver's invite (anti-unsolicited); single-use, giver-side
  ts: string;                         // ISO-8601 UTC — audit/display only
  // #1105 M1 (pass exchange): the joiner's pass FOR the giver and the pair key, carried only after the joiner's own Admit. ALL FIVE or NONE
  // (a partial set drops the response); exact widths, lower-case hex; OMITTED when absent (canonical rejects null). Signed with the rest, so an
  // old receiver that ignores them still verifies, and a relay that strips them breaks the signature. pair_key is the envelope's first SECRET:
  // the whole blob is hybrid-sealed to the giver, and a receiver accepts these fields only from the hybrid leg.
  joiner_gate_pass?: string;          // 32 B pass the joiner issued to the giver, 64 lower-case hex (IssuedGatePass.pass)
  joiner_pass_id?: string;            // its id, 16 B as 32 lower-case hex (the gated frame carries it; the joiner's book is keyed on it)
  joiner_pass_seq?: number;           // its issue sequence, integer 0..2^32-1 (the giver never lowers a held pass)
  joiner_mailbox_id?: string;         // the joiner's v2 mailbox id, 'mbx2_' + 64 lower-case hex (where the giver writes, gated by this pass)
  pair_key?: string;                  // K, 32 random bytes as 64 lower-case hex (Step 2 derives the trust-line MAC key from it)
  // Padding, '0' characters only, so the envelope has ONE length whether or not the five fields above are in it (plan v8 M1j). Signed with
  // the rest, so nobody can strip it; an old receiver ignores it. It hides WHETHER a pass is inside, not who runs the new version (old answers stay shorter).
  pad?: string;
}

/**
 * Introduce (3-party KNOW-layer). The consent token the INTRODUCED person signs (DOMAIN_INTRODUCTION_CONSENT).
 * Recipient-SCOPED: naming recipient_fingerprint means this consent authorizes being introduced to THIS
 * recipient by THIS introducer only — it can't be harvested once and sprayed into other graphs (survivor-safety).
 * The signature verifies against the introduced person's own key (the one that hashes to introduced_fingerprint).
 */
export interface IntroductionConsent {
  introduced_fingerprint: string;   // the newcomer (= H(introduced_public_key), Invariant-1) — who consents
  introducer_fingerprint: string;   // the introducer the newcomer consents to be introduced BY
  recipient_fingerprint: string;    // the recipient the newcomer consents to be introduced TO (scopes the consent)
  // The NAME the newcomer consents to be introduced UNDER (deadname / survivor-safety).
  // The newcomer SIGNS this, and verify cross-checks it === envelope.introduced_display_name, so the
  // introducer cannot introduce them under a name they did not consent to (incl. a deadname).
  display_name: string;
  nonce: string;                    // binds this introduction instance; anti-replay (recipient dedups per (nonce, introduced_fp))
  ts: string;                       // ISO-8601 UTC, signed by the newcomer. verifyIntroduction refuses a consent older than 7 days or more than 5 minutes ahead of the recipient's clock.
}

/**
 * The introduction envelope the INTRODUCER signs (DOMAIN_INTRODUCTION). Carries the newcomer's self-asserted
 * card (so the recipient can add them to KNOW) plus the newcomer's recipient-scoped consent TOKEN (the raw
 * data; the newcomer's signature over it travels top-level on SignedIntroduction, alongside the introducer's).
 * The introducer's signature covers this whole envelope (consent token included) → it binds "I introduce N,
 * with this consent, to R" as one unit; tampering the token breaks BOTH signatures. recipient_fingerprint
 * binds the whole thing to its intended recipient (no replay to a third party).
 */
export interface IntroductionEnvelope {
  introducer_fingerprint: string;          // the introducer (recipient already HOLDS this key — verified, not TOFU)
  recipient_fingerprint: string;           // who this introduction is FOR — no replay to another recipient
  introduced_fingerprint: string;          // the newcomer (= H(introduced_public_key), Invariant-1)
  introduced_public_key: string;           // the newcomer's armored classical key — introducer-sig & consent-sig verify against it (TOFU)
  introduced_pq_sig_public_key?: string;   // base64(ML-DSA-87); §5 canonical-fp binding. OMITTED when absent (canonical rejects null).
  introduced_pq_kem_public_key?: string;   // base64(ML-KEM-1024, 1568B); §5 canonical-fp binding. OMITTED when absent.
  introduced_display_name: string;         // the newcomer's self-asserted name (KNOWN = unverified)
  consent: IntroductionConsent;            // the newcomer's recipient-scoped consent TOKEN (its signature is top-level on SignedIntroduction)
  context: string;                         // free-text "how/why" (e.g. "met at the conference") — self-asserted
  nonce: string;                           // MUST equal consent.nonce (bound)
  ts: string;                              // ISO-8601 UTC — audit/display only
}

/**
 * F6 slug-claim (closes the unsigned-slug-claim gap). Server verifies the signature against
 * `public_key` AND that `fingerprint === H(public_key)` — proving private-key possession over
 * THIS claim, not merely presenting a public key. (Reuses the canonical envelope, own sub-domain.)
 */
export interface SlugClaim {
  slug: string;
  fingerprint: string;      // MUST equal H(public_key), server-verified
  public_key: string;
  timestamp: string;        // ISO-8601 UTC — replay-bounded by the freshness window
  // §5 canonical-fp binding: the claimant's PQ PUBLIC keys, so a 64-hex canonical fingerprint recomputes
  // SHA256(sign‖enc‖kem‖sig) and matches. EXCLUDED from slugClaimSigningInput (below) — they bind via the
  // fp-match, NOT the signature, so the byte-exact input the LIVE Python satellite verifies is UNCHANGED.
  // Absent for a classical (40-hex OpenPGP) claim → the OpenPGP-fp path. OMITTED when absent (canonical rejects null).
  pq_kem_public_key?: string; // base64(ML-KEM-1024 pubkey, 1568B)
  pq_sig_public_key?: string; // base64(ML-DSA-87 pubkey, 2592B)
}

/**
 * Identity-exchange card (the QR/relay/copy-link payload). SIGNED so a receiver can re-verify
 * the pq keys were not swapped on an untrusted carrier — the signature binds `pq_kem_public_key`
 * (+ `pq_sig_public_key`) to the classical key that hashes to `identity.fingerprint` (Invariant-1).
 * Shape is byte-exact per the (A) crypto spec (§3);
 * `signature`/`pq_signature` attach TOP-LEVEL (canonical exclude is top-level-only) and live on
 * SignedIdentityCard in identity-card-sign.ts, NOT here.
 */
export interface IdentityCard {
  version: string;                  // '1.1' once next_authority_commitment is on the card; '1.0' legacy
  type: string;                     // 'identity-exchange'
  created_at: string;               // ISO-8601 UTC
  identity: {
    fingerprint: string;            // = H(public_key), Invariant-1
    display_name: string;
    public_key: string;             // classical (PGP armored)
    email: string;
    pq_sig_public_key: string;      // base64(ML-DSA pubkey)
    pq_kem_public_key: string;      // base64(ML-KEM pubkey) — the field the signature protects
    next_authority_commitment: string; // 64-hex authority pin; '' for pre-mint/legacy cards
    // ── piece-2 device-mailbox (onion seal-target) ──────────────────────────────────────────────
    // The sender's PUBLIC device-mailbox: content-fp + x25519/ml-kem public keys (hex). Under identity.*
    // so identityCardSigningInput (top-level exclude only) COVERS them → the signature authenticates the
    // seal-target against the fp-bound classical key, exactly as it protects pq_kem (a swapped mailbox =
    // a swapped seal-target = the same MITM an unsigned carrier allows). OPTIONAL + byte-preserving:
    // ABSENT (OMITTED, never null — canonicalize rejects null) on legacy/pre-feature cards → the card
    // canonicalizes identically to before, so legacy cards still verify. Import stores them ONLY under a
    // VALID signature (classifyImportedCard branch 4) + a content-fp self-consistency check.
    mailbox_fp?: string;            // 64 hex — SHA256(x25519_pub ‖ mlkem1024_pub)
    mailbox_x25519_pk?: string;     // 64 hex — 32B X25519 public
    mailbox_mlkem1024_pk?: string;  // 3136 hex — 1568B ML-KEM-1024 encapsulation key
    // true = the sender's app took this block from its sealed row (own-card.ts). ABSENT on every card made before that, and on a card without a block.
    // Under the signature like the block. A receiver seals only to a marked block (peerDeviceMailbox) and never replaces a marked one (mailboxToStore).
    mailbox_sealed?: true;
    // ── #588 T4 mutual-trust beacon key (DARK) ──────────────────────────────────────────────────────
    // The identity's BabyJubJub beacon PUBLIC key (base64 of the pinned 32-byte encoding in crypto/beacon-key.ts) and its monotonic
    // generation. Under identity.* so the card signature covers both (a swap or a strip breaks it). OPTIONAL + byte-preserving: ABSENT on every
    // card built without a beacon key, so such a card canonicalizes exactly as before. A receiver stores them ONLY under a valid signature.
    beacon_public_key?: string;
    beacon_key_generation?: number;
  };
  // Self-attested entity type, bound in the signed card (identityCardSigningInput canonicalizes the whole
  // card minus signature/pq_signature, so a top-level entity_type IS signed) → immutable for the identity's
  // life, like the DID-Doc subject_type. OPTIONAL + byte-preserving: ABSENT on legacy/pre-field cards → the
  // card canonicalizes exactly as before, and import MUST render "unknown", NEVER default "human" (G-legacy).
  // ATTESTED, not verified — svrnty can't prove embodiment; any badge must read "attested: <type>".
  entity_type?: 'agent' | 'human' | 'org';
}

// --- Canonical signing inputs (the signing layer prefixes LP(domain)‖LP(suite_id) then signs) ---

/** Canonical bytes for a contact.update signature (excludes any attached `signature`). */
export function contactUpdateSigningInput(env: ContactUpdateEnvelope): string {
  return canonicalize(env, { exclude: ['signature'] });
}

/** Canonical bytes for an F6 slug-claim signature. Excludes the §5 PQ pubkeys so the signed byte-vector
 *  the LIVE Python satellite verifies stays UNCHANGED (they bind via the fp-match, not the signature);
 *  'signature' is a top-level attachment on SignedSlugClaim. */
export function slugClaimSigningInput(claim: SlugClaim): string {
  return canonicalize(claim, { exclude: ['signature', 'pq_kem_public_key', 'pq_sig_public_key'] });
}

/** Canonical bytes for a joiner-response signature (excludes any attached `signature`). */
export function joinerResponseSigningInput(env: JoinerResponseEnvelope): string {
  return canonicalize(env, { exclude: ['signature'] });
}

/** Canonical bytes for the INTRODUCER's signature over an introduction (excludes any top-level attachments).
 *  The nested `consent` token is covered (top-level-only exclude), so the introducer's signature binds it. */
export function introductionSigningInput(env: IntroductionEnvelope): string {
  return canonicalize(env, { exclude: ['signature', 'consent_signature'] });
}

/** Canonical bytes for the INTRODUCED person's consent signature (over the recipient-scoped consent token). */
export function introductionConsentSigningInput(consent: IntroductionConsent): string {
  return canonicalize(consent, { exclude: ['signature'] });
}

/**
 * Canonical bytes for an identity-card signature. Excludes BOTH top-level signature fields
 * (`signature` classical + `pq_signature` hybrid) — the signer signs the card without them, and
 * canonical's exclude is top-level-only so `identity.*` (incl. both pq keys) stays covered.
 * Sign and verify BOTH call this single-source helper → byte-exact by construction.
 */
export function identityCardSigningInput(card: IdentityCard): string {
  return canonicalize(card, { exclude: ['signature', 'pq_signature'] });
}

/** Fields the rotation-authority hybrid signature covers. Single-source with the verifier. */
export interface RotationSigningFields {
  durable_id: string;
  prior_epoch: number;
  prior_authority_commitment: string;
  successor_epoch: number;
  new_fingerprint: string;
  next_authority_commitment: string;
}

/**
 * Canonical bytes for a rotation-authority signature. identityCardSigningInput is unchanged —
 * next_authority_commitment on the card is covered by canonicalize (not excluded). This helper is
 * the GENERIC successor signing-input (authority domain), not the card domain.
 */
export function rotationSigningInput(fields: RotationSigningFields): string {
  return canonicalize(fields);
}
