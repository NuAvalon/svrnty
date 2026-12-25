// src/lib/sync/know-layer-sync.ts
// KNOW-layer PSI overlay — the frontend deps-impl + trigger that wire Apollo's syncMutualTrust
// (mutual-trust-sync.ts crypto #1-3) into the running app. This is #4 of the PSI KNOW-overlay.
//
// LANE / COLLAB-SEAM (Archie #126453): this module APPLIES Apollo's consent-gated PSI result — it
// NEVER computes visibility itself. `disclosed` arrives already consent-gated + fail-closed from
// Apollo's compute (completeTrustSync); we only persist it to disclosed_circle (know) / they_trust
// (trust), intersected with the local book.
//
// §C FIREWALL (Flint F1, NON-NEGOTIABLE): disclosed_circle / they_trust / open_visibility are
// owner-local and MUST NEVER ride the wire. This module's only write is client-store.updateContact
// (local IndexedDB) — it makes NO network call and imports NO publish/serialize path, so it cannot
// leak them. The publish boundary (trust-recipe.stripOwnerLocalForPublish) strips them regardless
// (verified: disclosed-circle-strip.test.ts).
//
// FAIL-CLOSED (Flint D1/D2/D4): getKnownPeers returns the open_visibility SUBSET of the book — the
// consent gate for BOTH roles + the data-minimization boundary. Empty ⇒ no participation ⇒ nothing
// disclosed. applyMutualResult fail-closes on malformed input.
//
// C1 (Flint, CRITICAL): syncMutualTrust defaults `layer` to 'trust' and the responder consent gate
// is guarded by `layer === 'know'` — so an implicit/missing layer SKIPS consent (fail-OPEN). The
// trigger here passes 'know' EXPLICITLY. See runKnowLayerSyncTick.
//
// SEAM-INJECTION (matches consume-mailbox / live-book-poll): the store is injectable (defaults to the
// real client-store) so the deps are unit-testable IndexedDB-free. PSISyncOptions is built by
// buildPsiSyncOptions (scalar-extracted Ed25519 seed, in-memory only) and passed into the trigger.

import { decryptKey, readPrivateKey } from 'openpgp';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { verifySatelliteKey, PINNED_SATELLITE_MAILBOX_FP_DEV, type PsiSessionKey } from '@/lib/crypto/psi-wire-seal';
import { mailboxFpOf } from '@/lib/crypto/mailbox-keys';
import {
  getAllContacts,
  loadKey,
  updateContact,
  type ContactRecord,
} from '@/lib/identity/client-store';
import { extractRawSign, signBind, signPsiAuthWrapped } from '@/lib/identity/raw-sign';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';
import { inKnowRevealSet } from '@/lib/trust/know-reveal-set';
import { runAllowedRevokeTick } from './reconcile-allowed-hook';
import { isTrustPilotBuild } from '@/lib/claim-gates';
import { isDecayed, type TrustEdge } from '@/lib/trust/types';
import {
  syncMutualTrust,
  completeTrustSync,
  type OrchestratorDeps,
  type PSISyncOptions,
  type PSIKeypair,
  type PsiPqWrapConfig,
} from '@/lib/trust/mutual-trust-sync';

// ── Store seam (injectable for tests; defaults to the real IndexedDB client-store) ───────────────

export interface KnowOverlayStore {
  getAllContacts: (ownerFingerprint: string) => Promise<ContactRecord[]>;
  updateContact: (id: string, updates: Partial<ContactRecord>) => Promise<void>;
}

const defaultStore: KnowOverlayStore = { getAllContacts, updateContact };

// ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

/**
 * Project this owner's stored records onto TrustEdges via the ONE canonical projection
 * (contact-edge.ts — the single source of truth). Records without a REAL fingerprint (keyless / gray
 * vCard contacts) are dropped BEFORE projection: they cannot participate in PSI, and contactRecordToEdge
 * falls peer_fingerprint back to c.id, which would otherwise smuggle a UUID into the blinded set. So the
 * raw `fingerprint` field is the minimization guard.
 */
async function ownerEdges(store: KnowOverlayStore, ownerFingerprint: string): Promise<TrustEdge[]> {
  const contacts = await store.getAllContacts(ownerFingerprint);
  return contacts
    .filter((c) => typeof c.fingerprint === 'string' && c.fingerprint.length > 0)
    .filter((c) => c.metadata?.grow_gate !== true) // Gate arrivals must never enter PSI
    // Chaos #111 (Flint survivor-safety ruling): a BLOCKED peer must NEVER enter any PSI reveal path —
    // fail-closed BY CONSTRUCTION at the single projection source, so neither getKnownPeers (the
    // open_visibility reveal set) nor getTrustedPeers can leak a blocked peer regardless of whether a
    // revoke handler happened to clear open_visibility/trusted. Mirrors isContactBlocked()
    // (trust-actions.ts): blocked lives on the record (or metadata.blocked); inlined to avoid a
    // lib→components import. A survivor who blocks an adversary drops them from discovery here, now.
    .filter((c) => !(c.blocked || c.metadata?.blocked))
    .map(contactRecordToEdge);
}

/** Staleness-scheduler input: last mutual sync for this edge (null = never synced ⇒ stale ⇒ candidate). */
function lastSyncOf(edge: TrustEdge): string | null {
  return edge.mutual?.last_sync ?? null;
}

// ── The 3 pieces — the OrchestratorDeps Apollo's syncMutualTrust consumes ────────────────────────

/**
 * Build the KNOW-overlay OrchestratorDeps bound to one owner's local book.
 *
 * - getTrustedPeers (TRUST layer, required by the interface + read by the staleness scheduler): the
 *   trusted, non-decayed set — matching TrustGraphManager.getTrustedEdges (`trusted && !isDecayed`).
 * - getKnownPeers   (KNOW layer, #4): the open_visibility SUBSET — the consent gate + minimization
 *   boundary. Empty ⇒ fail-closed.
 * - applyMutualResult: APPLY Apollo's consent-gated `disclosed` to disclosed_circle (know) /
 *   they_trust (trust), intersected with the book. Never computes; never serializes on the wire.
 */
export function buildKnowOverlayDeps(
  ownerFingerprint: string,
  store: KnowOverlayStore = defaultStore,
): OrchestratorDeps {
  return {
    getTrustedPeers: async () => {
      const edges = await ownerEdges(store, ownerFingerprint);
      // #704 (A) due queue: a peer with a live initiator session is `pending` (skipped until it completes or
      // expires), so K-per-tick rotates through the book instead of re-initiating the first peer forever.
      const contacts = await store.getAllContacts(ownerFingerprint);
      const withSession = new Set(
        contacts
          .filter((c) => typeof c.psi_session_id === 'string' && c.psi_session_id.length > 0)
          .map((c) => c.fingerprint),
      );
      // Logical order of attempts (markPsiAttempted): the scheduler tries the least recently attempted peer first. A number, never a time.
      const trySeq = new Map(contacts.map((c) => [c.fingerprint, typeof c.psi_try_seq === 'number' ? c.psi_try_seq : 0] as const));
      return edges
        .filter((e) => e.trusted && !isDecayed(e))
        .map((e) => ({
          fingerprint: e.peer_fingerprint,
          lastSync: lastSyncOf(e),
          pending: withSession.has(e.peer_fingerprint),
          lastTrySeq: trySeq.get(e.peer_fingerprint) ?? 0,
        }));
    },

    getKnownPeers: async () => {
      const edges = await ownerEdges(store, ownerFingerprint);
      // KNOWN reveal set (two-layer model, piece-1) = open_visibility ∩ !blocked ∩ !per_contact_private
      // (blocked already dropped at ownerEdges). KNOWN = contacts you've ADDED + opted open-visible
      // (incl unverified) — the && trusted term moved to the TRUSTED layer (piece-2). The known-layer
      // EXITS that still drop a peer: go-private (open_vis→false), block (ownerEdges), per_contact_private
      // (new, piece-1), remove. `!e.per_contact_private` is TRUTHY-exclusion = fail-closed (a malformed/
      // truthy pcp EXCLUDES; undefined = not-private = included). Empty ⇒ fail-closed (reveals nothing).
      // The reveal set is the ONE shared answer (inKnowRevealSet), also read by runPsiCompletionPass and the headless report.
      return edges
        .filter(inKnowRevealSet)
        .map((e) => ({ fingerprint: e.peer_fingerprint, lastSync: lastSyncOf(e) }));
    },

    getTrustVisiblePeers: async () => {
      const edges = await ownerEdges(store, ownerFingerprint);
      // TRUST reveal set (piece-2) = the opt-in subset over MUTUAL bonds only. BLIND-UNTIL-MUTUAL is a
      // HARD anti-coercion floor (Peter #172746 / Archie confirmed-model-delta #172822): a one-way /
      // PENDING trust is NEVER revealed to anyone — especially not the person trusted (else they can
      // coerce). So the reveal gates on `reciprocal` (the MUTUAL bond), NEVER one-way `trusted`. A peer
      // is included ONLY if:
      //   • e.mutual?.reciprocal === true   — the bond is MUTUAL. reciprocal has NO writer in this build
      //       (#593 removed the affirm wire), so nothing passes this test and the mutual reveal stays dark,
      //   • !isDecayed(e)                   — the bond is non-decayed,
      //   • e.trust_visibility === true     — owner opted this bond into trust-viz (party-controlled),
      //   • e.peer_discoverable_as_trusted === true — the peer's OWN viz-consent (party-controlled), AND
      //   • !e.per_contact_private          — go-private excludes from every PSI reveal.
      // (The OTHER party applies the same filter → a bond lands in BOTH input sets only when mutual AND
      // both parties opted it visible → the intersection reveals ONLY mutual, party-consented bonds.)
      // Every condition is TRUTHY-exclusion = fail-closed: absent/false EXCLUDES. Empty ⇒ reveals nothing.
      // COUPLING: `reciprocal` has no writer since #593 → this stays empty = correctly DARK. A future writer
      // must be a reviewed affirmation wire (Flint's floor (b)), never a local shortcut. `blocked` already dropped at ownerEdges.
      return edges
        .filter(
          (e) =>
            e.mutual?.reciprocal === true &&
            !isDecayed(e) &&
            e.trust_visibility === true &&
            e.peer_discoverable_as_trusted === true &&
            !e.per_contact_private,
        )
        .map((e) => ({ fingerprint: e.peer_fingerprint, lastSync: lastSyncOf(e) }));
    },

    applyMutualResult: async (peerFingerprint, layer, disclosed) => {
      // FAIL-CLOSED validation — on anything malformed we persist NOTHING (never guess a wider set).
      if (layer !== 'know' && layer !== 'trust') {
        throw new Error('applyMutualResult: unknown layer — fail-closed');
      }
      if (typeof peerFingerprint !== 'string' || peerFingerprint.length === 0) {
        throw new Error('applyMutualResult: missing peer fingerprint — fail-closed');
      }
      if (!Array.isArray(disclosed)) {
        throw new Error('applyMutualResult: malformed disclosed set — fail-closed');
      }

      const contacts = await store.getAllContacts(ownerFingerprint);
      const bookFps = new Set(
        contacts
          .filter((c) => typeof c.fingerprint === 'string' && c.fingerprint.length > 0)
          .map((c) => c.fingerprint as string),
      );
      const peer = contacts.find((c) => c.fingerprint === peerFingerprint);
      if (!peer) {
        // Unknown peer — never materialize a disclosure row for a non-contact (caller swallows).
        throw new Error('applyMutualResult: peer not in book — fail-closed');
      }

      // disclosed ∩ book (strings only, de-duplicated). This is the ENTIRE persisted set — never more.
      // We APPLY, we do not compute: no self/peer heuristics, no inference — just Apollo's result ∩ book.
      const inBook = [
        ...new Set(disclosed.filter((fp): fp is string => typeof fp === 'string' && bookFps.has(fp))),
      ];

      // Owner-local write ONLY (IndexedDB). No wire/serialize path is imported or reachable here (§C).
      const field: 'disclosed_circle' | 'they_trust' =
        layer === 'know' ? 'disclosed_circle' : 'they_trust';
      await store.updateContact(peer.id, { [field]: inBook } as Partial<ContactRecord>);
    },
  };
}

// ── Trigger ──────────────────────────────────────────────────────────────────────────────────────

export type SyncMutualTrustFn = typeof syncMutualTrust;
type SyncMutualTrustResult = Awaited<ReturnType<SyncMutualTrustFn>>;

// ── PSI initiator session persistence (Option A — blinder ON the contact record) ──────────────────
// The PSI initiator starts a session on one tick but the responder answers ASYNC (the satellite is a
// blind mailbox), so completion runs on a LATER tick — which needs the single-use blind scalar (sk_A)
// + the blinded fp ORDER carried across the gap. Per Peter's design the blinder lives ON THE PEER'S
// CONTACT RECORD (not a separate store): the contact body is already AES-GCM encrypted at rest (enc-b),
// so the scalar inherits at-rest protection, and its lifecycle ties to the contact — retract
// (go-private / untrust / delete) drops it for free (forward-revocation).
//
// DENIABILITY (Hypatia disclosure-model design-of-record): NO wall-clock. Expiry uses an ATTEMPT
// COUNTER (a logical clock) — psi_attempts bumps per not-ready completion; past MAX we drop the session
// (≈ the 1h satellite TTL at the 5-min tick). Overwrite-not-append: one in-flight session per peer.
const MAX_PSI_ATTEMPTS = 12; // ≈ 1h at the 5-min KNOW tick — matches the satellite session TTL

const CLEARED_PSI_SESSION: Partial<ContactRecord> = {
  psi_session_id: undefined, psi_sk_A: undefined, psi_pub: undefined,
  psi_fp_order: undefined, psi_layer: undefined, psi_attempts: undefined, psi_pq_session: undefined,
};

// ── The initiator's per-session PQ response key must survive between ticks ───────────────────────────
// With pqWrap the satellite SEALS the result to the response_pub the initiator registered at initiate, and delivers it
// EXACTLY ONCE (infra/svrnty/satellite.py psi_get_result marks the session 'complete' on the first read). The matching
// secret (PsiSessionKey) is minted at initiate, but completion runs on a LATER tick: if it is not persisted, the result
// can never be opened and the first read destroys it (Chaos #183). Same lifetime and same handling as psi_sk_A: written
// onto the peer's contact record (encrypted at rest), cleared on completion / expiry / de-consent.
const PSI_SESSION_V = 1;
const X25519_LEN = 32, MLKEM_PUB_LEN = 1568, MLKEM_SEC_LEN = 3168;

function b64ToBytes(b64: string): Uint8Array {
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

/** Serialize the initiator's PQ response key for the contact record. Contains SECRETS: persist only where psi_sk_A already lives. */
export function serializePsiSession(k: PsiSessionKey): string {
  return JSON.stringify({
    v: PSI_SESSION_V,
    x25519_pub: bytesToB64(k.keypair.x25519Pub), x25519_sec: bytesToB64(k.keypair.x25519Sec),
    mlkem1024_pub: bytesToB64(k.keypair.mlkem1024Pub), mlkem1024_sec: bytesToB64(k.keypair.mlkem1024Sec),
  });
}

/** Restore a persisted PQ response key, or null on ANY malformation (wrong version/lengths, bad base64, not a string). Fail-closed. */
export function restorePsiSession(raw: unknown): PsiSessionKey | null {
  if (typeof raw !== 'string' || raw.length === 0) return null;
  try {
    const o = JSON.parse(raw) as Record<string, unknown>;
    if (o.v !== PSI_SESSION_V) return null;
    const take = (k: string, len: number): Uint8Array | null => {
      const v = o[k];
      if (typeof v !== 'string') return null;
      const b = b64ToBytes(v);
      return b.length === len ? b : null;
    };
    const x25519Pub = take('x25519_pub', X25519_LEN), x25519Sec = take('x25519_sec', X25519_LEN);
    const mlkem1024Pub = take('mlkem1024_pub', MLKEM_PUB_LEN), mlkem1024Sec = take('mlkem1024_sec', MLKEM_SEC_LEN);
    if (!x25519Pub || !x25519Sec || !mlkem1024Pub || !mlkem1024Sec) return null;
    const keypair = { x25519Pub, x25519Sec, mlkem1024Pub, mlkem1024Sec };
    return {
      keypair,
      responsePub: { x25519_pub_b64: bytesToB64(x25519Pub), mlkem1024_pub_b64: bytesToB64(mlkem1024Pub), mailbox_fp: mailboxFpOf(keypair) },
    };
  } catch {
    return null;
  }
}

/** Persist the sessions initiated this tick onto each peer's contact record (overwrite any prior — one in-flight per peer). */
export async function savePsiInitiated(
  store: KnowOverlayStore,
  ownerFingerprint: string,
  initiated: SyncMutualTrustResult['initiated'],
): Promise<void> {
  if (!initiated || initiated.length === 0) return;
  const byFp = new Map((await store.getAllContacts(ownerFingerprint)).map((c) => [c.fingerprint, c]));
  for (const s of initiated) {
    const contact = byFp.get(s.peerFingerprint);
    if (!contact) continue; // only ever store a session against a real book contact
    await store.updateContact(contact.id, {
      psi_session_id: s.sessionId,
      psi_sk_A: s.keypair.privateKey,
      psi_pub: s.keypair.publicKey,
      psi_fp_order: s.fpOrder,
      psi_layer: 'know',
      psi_attempts: 0,
      psi_pq_session: s.pqSession ? serializePsiSession(s.pqSession) : undefined,
    } as Partial<ContactRecord>);
  }
}

/**
 * Record that a real request was attempted to these peers this tick, successful or not, as a LOGICAL sequence number on the contact
 * (psi_try_seq = 1 + the largest on the book, in attempt order). The scheduler sorts the due peers by it, least recently attempted first,
 * so a peer whose request errors or whose session expires unanswered goes behind the peers not yet tried instead of being first again.
 * A sequence and not a timestamp: the session lifecycle here deliberately uses no wall-clock. It is NOT part of CLEARED_PSI_SESSION: it
 * outlives sessions, that is its job. It does not touch last_sync, so an attempt never looks like a sync.
 */
export async function markPsiAttempted(
  store: KnowOverlayStore,
  ownerFingerprint: string,
  attempted: readonly string[] | undefined,
): Promise<void> {
  if (!attempted || attempted.length === 0) return;
  const contacts = await store.getAllContacts(ownerFingerprint);
  let next = contacts.reduce((m, c) => Math.max(m, typeof c.psi_try_seq === 'number' ? c.psi_try_seq : 0), 0);
  for (const fp of attempted) {
    const c = contacts.find((x) => x.fingerprint === fp);
    if (!c) continue;
    next += 1;
    await store.updateContact(c.id, { psi_try_seq: next } as Partial<ContactRecord>);
  }
}

/**
 * Completion pass — finish any sessions saved on prior ticks (the initiator half that was previously
 * never wired: the tick discarded `initiated` → completeTrustSync had zero callers → no intersection →
 * no trust map). For every contact:
 *  - FORWARD-REVOCATION: a de-consented peer (open_visibility !== true) → drop the in-flight session
 *    AND clear disclosed_circle. They fall out of discovery; nothing corroborates the past.
 *  - READY: completeTrustSync applies the mutual set (deps.applyMutualResult) → clear the session.
 *  - NOT-READY: bump psi_attempts (logical clock); past MAX clear it (expiry — responder never answered).
 * Fail-soft per contact — one bad session never wedges the pass.
 */
export type CompleteTrustSyncFn = typeof completeTrustSync;

export async function runPsiCompletionPass(
  store: KnowOverlayStore,
  ownerFingerprint: string,
  deps: OrchestratorDeps,
  options: PSISyncOptions,
  completeFn: CompleteTrustSyncFn = completeTrustSync,
): Promise<void> {
  const contacts = await store.getAllContacts(ownerFingerprint);
  for (const c of contacts) {
    const consented = inKnowRevealSet(contactRecordToEdge(c));
    const hasSession = typeof c.psi_session_id === 'string' && c.psi_session_id.length > 0;
    const hasDisclosed = Array.isArray(c.disclosed_circle) && c.disclosed_circle.length > 0;
    try {
      // Forward-revocation: a de-consented peer must not complete or retain a disclosure.
      if (!consented) {
        if (hasSession || hasDisclosed) {
          await store.updateContact(c.id, { ...CLEARED_PSI_SESSION, disclosed_circle: [] } as Partial<ContactRecord>);
        }
        continue;
      }
      if (!hasSession) continue;
      // Fail-closed: an incomplete session record (missing scalar/order) can't complete — drop it,
      // never proceed with a guessed sk_A.
      if (typeof c.psi_sk_A !== 'string' || !Array.isArray(c.psi_fp_order)) {
        await store.updateContact(c.id, CLEARED_PSI_SESSION);
        continue;
      }
      const keypair: PSIKeypair = { privateKey: c.psi_sk_A, publicKey: typeof c.psi_pub === 'string' ? c.psi_pub : '' };
      const layer: 'know' | 'trust' = c.psi_layer === 'trust' ? 'trust' : 'know';
      const pqSession = restorePsiSession(c.psi_pq_session);
      // Sealed wire but no usable response key (a session saved before this fix, or a damaged record): the satellite
      // would seal the result to a key we no longer hold and consume it on the first read, so DO NOT read. Drop the
      // session; the next tick re-initiates.
      if (options.pqWrap && !pqSession) {
        await store.updateContact(c.id, CLEARED_PSI_SESSION);
        continue;
      }
      const result = await completeFn(deps, c.psi_session_id as string, c.fingerprint, keypair, options, c.psi_fp_order as string[], layer, pqSession ?? undefined);
      if (result && !('error' in result)) {
        // Applied → ephemeral delete, and this IS a mutual sync: stamp last_sync so the staleness scheduler stops re-queuing the peer for 24 h.
        // Only a completed exchange writes it (an unanswered or errored attempt must not: living-edge-status shows it as the last contact).
        // Everything else already in `mutual` is kept as it is; a fresh record gets the benign default shape (no trust claim).
        const mutual = { they_trust_me: null, reciprocal: false, ...(c.mutual ?? {}), last_sync: new Date().toISOString() };
        await store.updateContact(c.id, { ...CLEARED_PSI_SESSION, mutual } as Partial<ContactRecord>);
      } else {
        const attempts = (typeof c.psi_attempts === 'number' ? c.psi_attempts : 0) + 1;
        await store.updateContact(
          c.id,
          attempts > MAX_PSI_ATTEMPTS ? CLEARED_PSI_SESSION : ({ psi_attempts: attempts } as Partial<ContactRecord>),
        );
      }
    } catch {
      // local-only; never surface. A THROWN completion counts as an attempt (same logical clock as not-ready), so a
      // poisoned session expires instead of being retried forever (it used to leave psi_attempts untouched).
      try {
        const attempts = (typeof c.psi_attempts === 'number' ? c.psi_attempts : 0) + 1;
        await store.updateContact(c.id, attempts > MAX_PSI_ATTEMPTS ? CLEARED_PSI_SESSION : ({ psi_attempts: attempts } as Partial<ContactRecord>));
      } catch { /* store unavailable: retry next tick */ }
    }
  }
}

/**
 * One KNOW-layer sync tick. Returns syncMutualTrust's result so the caller can persist the
 * newly-initiated blinders (the completion loop lives in startKnowLayerSync, which holds owner+store).
 *
 * ★★ C1 (Flint, CRITICAL): pass 'know' EXPLICITLY. syncMutualTrust defaults `layer` to 'trust', and
 * respondToTrustSync's consent gate is `if (layer === 'know' && !consentSet.has(...)) continue` — so
 * an implicit/'trust' layer SKIPS the KNOW consent gate entirely (fail-OPEN). Do NOT rely on the
 * default; this literal 'know' is the tested privacy contract.
 */
export async function runKnowLayerSyncTick(
  deps: OrchestratorDeps,
  options: PSISyncOptions,
  syncFn: SyncMutualTrustFn = syncMutualTrust,
): Promise<SyncMutualTrustResult> {
  return syncFn(deps, options, 'know');
}

export interface KnowLayerSyncHandle {
  stop: () => void;
}

/** KNOW visibility is not latency-critical (staleness window is 24h); a modest interval avoids
 *  hammering the satellite while still driving the responder path (psiPending) on app-open + periodically. */
const DEFAULT_KNOW_SYNC_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes

/** Resolve the owner fingerprint from the unlocked identity shape (same object ContactManagement holds). */
function ownerFingerprintOf(identity: unknown): string | null {
  const id = identity as { identity?: { fingerprint?: string } } | null;
  const fp = id?.identity?.fingerprint;
  return typeof fp === 'string' && fp.length > 0 ? fp : null;
}

/** Same-origin proxy prefix — the browser cannot reach the docker-internal satellite host. */
export const SATELLITE_BROWSER_BASE = '/api/satellite';

export type LoadIdentityKey = (
  fingerprint: string,
) => Promise<{ privateKey: string; passphrase: string } | null>;

function bytesToB64(bytes: Uint8Array): string {
  if (typeof btoa === 'function') {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }
  return Buffer.from(bytes).toString('base64');
}

/**
 * Bind the raw sign pubkey at the satellite (prerequisite for PSI auth tag#3).
 *
 * POST-DIRECT (the deployed satellite /bind is POST-only + self-nonce'd — the old GET-challenge is
 * vestigial, satellite.py). The deployed BindRequest (satellite.py) requires exactly:
 *   { fingerprint, sig_pubkey, nonce, epoch, binding_sig }
 *   binding_sig = base64 Ed25519(IDENTITY seed, "svrnty-bind:{sig_pubkey_hex}:{nonce}:{epoch}")
 * The identity seed signs its OWN pubkey into the sig_pubkey slot (self-bind — the current sole-key
 * model; operational-key separation is a tracked key-hygiene fast-follow, NOT flip-blocking per Flint's
 * ruling). The satellite re-verifies binding_sig against the STORED identity public_key, so this is safe
 * even when reachable (gated-A).
 *
 * NONCE: a fresh client-generated lowercase-hex nonce per attempt — the satellite's single-use
 * bind_nonces floor rejects any reuse (409), so a fresh nonce is the client half of the replay floor.
 * EPOCH: client-local, init 0, ADOPT-ON-409. If the satellite's current epoch ≠ 0 it answers 409
 * "stale epoch (current=N)"; we adopt N (satellite-sourced, NEVER registration — sovereignty:
 * client → FE-proxy → satellite, zero registration dependency) and retry once.
 *
 * Returns false on any non-ok / network miss — caller stays fail-closed (no PSI).
 */
export async function runBindCeremony(args: {
  satelliteUrl: string;
  fingerprint: string;
  seed: Uint8Array;
  signPub: Uint8Array;
  fetchImpl?: typeof fetch;
}): Promise<boolean> {
  const fetchImpl = args.fetchImpl ?? fetch;
  const base = args.satelliteUrl.replace(/\/$/, '');
  const signPubHex = bytesToHex(args.signPub);

  const postBind = (epoch: number): Promise<Response> => {
    const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(16))); // fresh lowercase-hex, even length
    const binding_sig = bytesToB64(signBind(args.seed, signPubHex, nonce, epoch));
    return fetchImpl(`${base}/bind`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fingerprint: args.fingerprint,
        sig_pubkey: signPubHex,
        nonce,
        epoch,
        binding_sig,
      }),
    });
  };

  try {
    let res = await postBind(0); // client-local epoch init 0
    if (res.status === 409) {
      const current = await parseStaleEpoch(res);
      if (current === null) return false; // 409 but not a parseable stale-epoch (e.g. nonce-reuse) ⇒ fail-closed
      res = await postBind(current); // adopt satellite's current epoch, re-sign (fresh nonce), retry once
    }
    return res.ok; // 200 { status: "bound" }
  } catch {
    return false;
  }
}

/** Parse the satellite's 409 "stale epoch (current=N)" detail → N (int ≥ 0), or null if unparseable. */
async function parseStaleEpoch(res: Response): Promise<number | null> {
  try {
    const body = await res.json();
    const m = /current=(\d+)/.exec(String(body?.detail ?? ''));
    if (!m) return null;
    const n = Number(m[1]);
    return Number.isInteger(n) && n >= 0 ? n : null;
  } catch {
    return null;
  }
}

/**
 * Decrypt the vaulted OpenPGP identity (session must be unlocked), scalar-extract the
 * Ed25519 seed into a closure (in-memory only — never persisted), and return PSI options.
 * Null if locked / missing key / bind did not complete — fail-closed, no sync.
 */
export async function buildPsiSyncOptions(
  identity: unknown,
  deps: {
    loadKey?: LoadIdentityKey;
    satelliteUrl?: string;
    fetchImpl?: typeof fetch;
    skipBind?: boolean;
    /** Per-satellite anti-swap pin for the mailbox key (dev default; prod/self-host supplies its own). */
    pinnedFp?: string;
  } = {},
): Promise<PSISyncOptions | null> {
  const fp = ownerFingerprintOf(identity);
  if (!fp) return null;
  const load = deps.loadKey ?? loadKey;
  const key = await load(fp);
  if (!key?.privateKey || !key.passphrase) return null;

  let decrypted: any;
  try {
    const locked = await readPrivateKey({ armoredKey: key.privateKey });
    decrypted = locked.isDecrypted()
      ? locked
      : await decryptKey({ privateKey: locked, passphrase: key.passphrase });
  } catch {
    return null;
  }

  let seed: Uint8Array;
  let signPub: Uint8Array;
  try {
    ({ seed, signPub } = extractRawSign(decrypted));
  } catch {
    return null;
  }

  const satelliteUrl = (deps.satelliteUrl ?? SATELLITE_BROWSER_BASE).replace(/\/$/, '');
  let pqWrap: PsiPqWrapConfig | undefined;
  if (!deps.skipBind) {
    const bound = await runBindCeremony({
      satelliteUrl,
      fingerprint: fp,
      seed,
      signPub,
      fetchImpl: deps.fetchImpl,
    });
    if (!bound) return null;

    // FE-WIRING (b): the deployed satellite ENFORCES sealed PSI (an unsealed body is rejected
    // "invalid PSI envelope"). Fetch its mailbox key, anti-swap-verify vs the pin, and populate pqWrap
    // so the KNOW-sync seals (mutual-trust-sync consumes options.pqWrap). FAIL-CLOSED: no reachable /
    // verifiable key ⇒ no pqWrap ⇒ null — proceeding unsealed is pointless (satellite would 400) AND
    // would put the blinded set on the wire in clear. The primitive (verifySatelliteKey/sealPsiToSatellite)
    // is piece-1; this is the wiring that makes the real client actually use it at flip.
    const satelliteKeys = await fetchAndVerifySatelliteKey(satelliteUrl, deps.pinnedFp, deps.fetchImpl);
    if (!satelliteKeys) return null;
    pqWrap = { satelliteKeys };
  }

  return {
    satelliteUrl,
    myFingerprint: fp,
    signFn: (data: Uint8Array) => signPsiAuthWrapped(seed, data),
    ...(pqWrap ? { pqWrap } : {}),
  };
}

/**
 * Fetch the deployed satellite mailbox key (GET {satelliteUrl}/trust/psi/satellite-key — the live
 * psi-namespaced alias), anti-swap-verify the hex pubkeys against the pin, and return the verified
 * MailboxPublicKeys to seal to. Null (fail-closed) on any network miss, malformed body, or pin mismatch
 * — a swapped/wrong key is REJECTED, never sealed to.
 */
async function fetchAndVerifySatelliteKey(
  satelliteBase: string,
  pinnedFp: string = PINNED_SATELLITE_MAILBOX_FP_DEV,
  fetchImpl: typeof fetch = fetch,
): Promise<ReturnType<typeof verifySatelliteKey>> {
  try {
    const res = await fetchImpl(`${satelliteBase}/trust/psi/satellite-key`);
    if (!res.ok) return null;
    const rec = (await res.json()) as { x25519_pk?: unknown; mlkem1024_pk?: unknown };
    if (typeof rec.x25519_pk !== 'string' || typeof rec.mlkem1024_pk !== 'string') return null;
    return verifySatelliteKey(hexToBytes(rec.x25519_pk), hexToBytes(rec.mlkem1024_pk), pinnedFp);
  } catch {
    return null;
  }
}

/**
 * Start the app-open + periodic KNOW-layer sync. Mirrors startLiveBookPolling (live-book-poll.ts):
 * immediate first tick, setInterval, FAIL-SOFT (a locked/absent identity or a transient error never
 * throws to React), NON-OVERLAPPING (inFlight guard). Returns a handle whose stop() clears the interval.
 *
 * `options` comes from buildPsiSyncOptions (raw Ed25519 signFn + satellite URL). No options ⇒
 * the caller must not start this loop — fail-closed (no sync ⇒ nothing disclosed).
 */
export function startKnowLayerSync(
  identity: unknown,
  options: PSISyncOptions,
  opts: { intervalMs?: number; store?: KnowOverlayStore; syncFn?: SyncMutualTrustFn; allowedRevoke?: (ownerFp: string) => Promise<void> } = {},
): KnowLayerSyncHandle {
  // A trust pilot build never runs this loop, whoever starts it: no tick, no timer, so no pending read, no initiate and no completion read.
  // startPsiDiscovery (the only caller) is already dark there through its gate; this is the loop's own stop, for a caller that does not ask the gate.
  if (isTrustPilotBuild()) return { stop: () => {} };
  const intervalMs = opts.intervalMs ?? DEFAULT_KNOW_SYNC_INTERVAL_MS;
  const syncFn = opts.syncFn ?? syncMutualTrust;
  let stopped = false;
  let inFlight = false;

  const tick = async () => {
    if (stopped || inFlight) return; // never overlap ticks
    const owner = ownerFingerprintOf(identity);
    if (!owner) return; // no unlocked identity — stay inert, retry next tick
    inFlight = true;
    try {
      const store = opts.store ?? defaultStore;
      const deps = buildKnowOverlayDeps(owner, store);
      // 0. #959: seed the owner's allowed set (the first tick is the unlock) and send every DELETE that is owed to the satellite's allowed list. Independent of the PSI session work
      //    below, so a failure here never stops it. The default is fail-soft and quiet.
      try { await (opts.allowedRevoke ?? runAllowedRevokeTick)(owner); } catch (err) { console.error('[know-layer-sync] allowed revoke tick failed (will retry):', err); }
      // 1. Complete initiator sessions saved on prior ticks (responder answers async) + forward-revoke
      //    de-consented peers. THIS closes the initiator half that was never wired = the trust map.
      await runPsiCompletionPass(store, owner, deps, options);
      // 2. Respond to pending + initiate new sessions ('know' explicit — C1).
      const result = await runKnowLayerSyncTick(deps, options, syncFn);
      // 3. Persist the newly-initiated blinders so a later tick can complete them.
      await savePsiInitiated(store, owner, result.initiated);
      // 4. Rotate the queue: remember who was attempted, so a failing or unanswering peer is not first again next tick.
      await markPsiAttempted(store, owner, result.attempted);
    } catch (err) {
      // local-only diagnostic; never surfaced to peer/relay. One bad tick must not wedge the loop.
      console.error('[know-layer-sync] tick failed (will retry):', err);
    } finally {
      inFlight = false;
    }
  };

  void tick(); // immediate first sync on app-open
  const timer = setInterval(() => void tick(), intervalMs);

  return {
    stop: () => {
      stopped = true;
      clearInterval(timer);
    },
  };
}
