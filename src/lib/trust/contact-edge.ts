// src/lib/trust/contact-edge.ts
// The ONE ContactRecord → TrustEdge projection. Single source of truth so no field silently
// vanishes at the record→edge boundary — that bug class is "PQ-keys-dropped-on-every-edge":
// pq_* were stored on the ContactRecord (client-store.ts open bag), but the live UI built its
// TrustEdges through hand-rolled inline maps (app/page.tsx main map + JoinerCeremony lattice) that
// enumerated a fixed field list and never carried pq — so pq was dropped on every projected edge.
//
// Everything that turns a stored contact into a TrustEdge projects through THIS function:
//   - the live UI (app/page.tsx TrustMap, JoinerCeremony lattice),
//   - the import/dedup path (dedupeContacts `existing` is projected upstream here).
// ContactRecord stores `pq_*_public_key`; TrustEdge exposes `peer_pq_*_public_key`.
// Name, email and the whole key set come from one shape, so aliases cannot override a stored record.

import { contactKeyFields, type KeySource } from './trust-recipe';
import type { TrustEdge } from './types';
import { awaitsKnowAnswer, readVisibility } from '@/lib/contacts/contact-visibility';

/**
 * The ONE "is this edge trusted?" predicate (piece-1 ★★ TRUSTED-DEFINITION CONSISTENCY, Athena #158853).
 * Exported + shared so the reveal (contactRecordToEdge below), the H1 clamp (ContactManagement),
 * the §G legacy sweep (client-store) and the H2 disable (ContactDetailDialog) all derive "trusted"
 * from ONE definition and cannot silently drift (Flint's before-flip reliability finding #158889 —
 * it was 4 verbatim hand-copies + 2 test copies; now a single source).
 *
 * `??` semantics (the non-obvious part): an explicit `c.trusted === false` WINS over trust_level —
 * `??` only falls back to the trust_level check when `c.trusted` is null/undefined, so a
 * {trusted:false, trust_level:'trusted'} edge is NOT trusted. The reveal HIDES such an edge, so every
 * gate MUST agree or a {trusted:false,...} edge slips a clamp/sweep while the reveal hides it (the gap).
 */
export function edgeTrusted(c: TrustFields): boolean {
  return (c.trusted ?? (c.trust_level === 'verified' || c.trust_level === 'trusted')) === true;
}

// Stored rows and already projected edges both arrive here. Legacy passthrough fields
// can be untyped, including a claimed trust flag (checked by strict equality).
type TrustFields = { trusted?: unknown; trust_level?: string };
type ContactProjectionSource = KeySource & TrustFields & Partial<Pick<TrustEdge,
  'last_interaction' | 'decay_days' | 'trust_history' | 'connection_channels' | 'added_at'
>> & Partial<Record<keyof TrustEdge, unknown>> & {
  id?: string;
  peer_name?: string;
  peer_email?: string;
  peer_public_key?: string;
  name?: string;
  email?: string;
  public_key?: string;
  pq_kem_public_key?: string;
  pq_sig_public_key?: string;
  verified_at?: string;
  connection_status?: unknown;
  pending_intro?: unknown;
  metadata?: Record<string, unknown> & {
    share_settings?: unknown;
  };
};

function isProjectedEdge(source: ContactProjectionSource): boolean {
  return typeof source.peer_fingerprint === 'string' && typeof source.fingerprint !== 'string';
}

/**
 * Project a stored contact record onto a TrustEdge for display / trust-graph / encryption use.
 * Accepts the open-bag ContactRecord (or an already-edge-shaped object) without mixing their key fields.
 *
 * Carries the post-quantum keys (`peer_pq_kem_public_key` / `peer_pq_sig_public_key`) through — a
 * TrustEdge with undefined pq silently downgrades the encrypt-toward-peer path to classical (the
 * HNDL hole re-opened at the projection layer), so the projection MUST surface them.
 */
export function contactRecordToEdge<T extends ContactProjectionSource>(c: T): TrustEdge {
  const projected = isProjectedEdge(c);
  const share = c.metadata?.share_settings as Record<string, unknown> | undefined;
  return {
    id: c.id,
    ...contactKeyFields(c),
    // A contact without keys has no fingerprint (Invariant-1): the map then keys it by its own id, never by a number from elsewhere.
    peer_fingerprint: (projected ? c.peer_fingerprint : c.fingerprint) || '',
    peer_name: projected ? c.peer_name : c.name,
    peer_email: (projected ? c.peer_email : c.email) || '',
    peer_public_key: (projected ? c.peer_public_key : c.public_key) || '',
    // Routes through the shared edgeTrusted predicate (above) so reveal ≡ clamp ≡ sweep ≡ disable
    // by construction — a single edit to the trusted-definition propagates to every gate.
    trusted: edgeTrusted(c),
    trusted_since: c.trusted_since || c.verified_at || null,
    last_interaction: c.last_interaction || c.verified_at || c.added_at || new Date().toISOString(),
    decay_days: c.decay_days || 730,
    trust_history: c.trust_history || [],
    verification: c.verification || { method: 'none', verified_at: null },
    // Owner-local verify (trust prereq). Private — never a public badge.
    owner_verify: c.owner_verify || c.metadata?.owner_verify,
    mutual: c.mutual || { they_trust_me: null, last_sync: null, reciprocal: false },
    tags: (c.tags || c.metadata?.tags || []) as string[],
    notes: (c.notes || c.metadata?.notes || '') as string,
    connection_channels: c.connection_channels || [],
    // Contact channels (phones/emails/urls/handles) — carry them so vCard-imported phones survive the
    // record→edge projection. phones parse (vcard.ts) + persist (ContactRecord) but were
    // dropped HERE, the same "field vanishes at the record→edge boundary" class this file kills for pq.
    contact_info: c.contact_info,
    added_at: c.added_at || new Date().toISOString(),
    // Post-quantum keys — the fix for "PQ-keys-dropped-on-every-edge". ContactRecord stores
    // `pq_*_public_key`; a peer-shaped source may already carry `peer_pq_*`. Carry either.
    peer_pq_sig_public_key: projected ? c.peer_pq_sig_public_key : c.pq_sig_public_key,
    peer_pq_kem_public_key: projected ? c.peer_pq_kem_public_key : c.pq_kem_public_key,
    // Demo / UI connection lifecycle (pending intro ≠ trust). Open-bag passthrough.
    connection_status: c.connection_status || c.metadata?.connection_status,
    pending_intro: c.pending_intro || c.metadata?.pending_intro,
    // CUR-5 — owner-local block flag (like tags: never publish on the wire).
    blocked: !!(c.blocked ?? c.metadata?.blocked),
    distress_inbound: !!(c.distress_inbound ?? c.metadata?.distress_inbound),
    disclosed_circle: c.disclosed_circle || c.metadata?.disclosed_circle,
    they_trust: c.they_trust || c.metadata?.they_trust,
    open_visibility: !!(
      c.open_visibility ?? share?.open_visibility
    ),
    // piece-1: per-contact-private (owner-local, mirrors open_visibility's storage in share_settings).
    // ONE projected bit: held back = the old flag, OR the owner's switch does not read VISIBLE (switched off, or
    // never asked). An edge already projected carries its bit and no share_settings, so it is taken as it is.
    per_contact_private:
      !!(c.per_contact_private ?? share?.per_contact_private) ||
      (!projected && readVisibility(c.metadata) !== 'visible'),
    know_unanswered: projected ? c.know_unanswered === true : awaitsKnowAnswer(c.metadata),
    // piece-2 trust tier: owner-local trust-PSI opt-in (mirrors open_visibility's share_settings storage).
    // Default false = fail-closed (trusting ≠ consenting to disclose that trust).
    trust_visibility: !!(
      c.trust_visibility ?? share?.trust_visibility
    ),
    // piece-2 trust tier: the PEER's OWN published discoverable-as-trusted consent, synced to this edge
    // (like they_trust/disclosed_circle — fleet-filled). Default false = fail-closed (true-3-way C3).
    peer_discoverable_as_trusted: !!(
      c.peer_discoverable_as_trusted ?? c.metadata?.peer_discoverable_as_trusted
    ),
    // Living-book glass phases (local / demo metadata — fleet fills receipts later).
    metadata: c.metadata
      ? {
          connection_status: c.metadata.connection_status,
          pending_intro: c.metadata.pending_intro,
          method_delivery: c.metadata.method_delivery,
          trust_outbound: c.metadata.trust_outbound,
          trust_probe: c.metadata.trust_probe,
          last_moment: c.metadata.last_moment,
          last_moment_at: c.metadata.last_moment_at,
          sample_lane: c.metadata.sample_lane,
          sample: c.metadata.sample,
          sample_revision: c.metadata.sample_revision,
          grow_gate: c.metadata.grow_gate,
          grow_invite_nonce: c.metadata.grow_invite_nonce,
          grow_mint_channel: c.metadata.grow_mint_channel,
        }
      : undefined,
  } as TrustEdge;
}
