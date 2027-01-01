/**
 * Witnessed peer↔peer trust chords — the open-visibility spec.
 *
 * If I trust Sally and Joe, they trust me, and we all have open visibility
 * for trusted contacts, I see that they trust each other (and they see that
 * I trust them). That is consented disclosure, not Facebook-style inference.
 *
 * Glass NEVER computes PSI. It only draws a chord when both edges already
 * carry fleet-filled (or demo stand-in) fields AND the local open-visibility
 * predicate holds. This module does not start know-layer sync (that is
 * ContactManagement -> startKnowLayerSync, gated on `isPSIDiscoveryLive()`).
 * Co-membership of an owner tag is not a bond.
 * `metadata.mutual_contacts` (card-exchange leftover) is NOT disclosed_circle.
 *
 * CONSENT (#255, two-tier): owner visibility toward a peer is a per-person
 * override on top of a per-tier global default (default OFF, Archie spec v2
 * #170171). Evaluated LIVE at query time — there is no materialized edge, so
 * toggling either level off drops the chord on the next call.
 *   • TRUSTED tier per-person = open_visibility (swept on untrust by the #111
 *     honor-severance migration — that's correct: untrust exits the trusted tier).
 *   • KNOWN tier   per-person = share_settings.known_visibility (a sibling the
 *     #111 sweep PRESERVES — known ≠ trust, so untrust must NOT drop a known chord),
 *     falling back to legacy open_visibility for backward-compat.
 * A per-person boolean (true OR false) WINS over the global default; unset
 * inherits the tier's global default.
 *
 * SEVERANCE (Flint gate): a blocked contact NEVER rides the chord mesh — the
 * shared `chordEligible` base applies the canonical `!blocked` guard
 * (admitContact) to BOTH tiers and the global-default path, at the render
 * chokepoint, regardless of tier/field/global-default. Block is suppression +
 * flag (not a remove), so without this guard a blocked peer whose open_visibility
 * was never cleared would still be drawn. The guard also closes the pre-existing
 * latent trusted-tier exposure (blocked + trusted + open_vis → chord) independent
 * of #255.
 *
 * SCOPE: the global default feeds ONLY this chord predicate. It is structurally
 * unreachable from allowed-sync.ts (discovery / allowed_senders) — this module
 * does not import it — so flipping a global "see each other" toggle NEVER makes
 * a contact discoverable to strangers.
 *
 * TRUST LINES (isTrustLinesLive): when live, the TRUST layer comes only from the
 * viewer's lit trust lines and REPLACES the they_trust path for that layer; Know
 * chords are unchanged. The switch is in ONE place (trustLayerChords), read by both
 * witnessedPeerChords and peerTrustNeighbors, so no state mixes the two sources.
 * A lit line is NOT a theyTrustSet source and is not routed through
 * held-affirmatives gateEdgeTransitiveSets: its consent is the line itself (both
 * ends derived it for this viewer) plus the read's allowed-sender filter.
 *
 * KNOW LINES (isKnowLinesLive): the same for the Know layer. When live it comes only from the ties and REPLACES the
 * disclosed_circle path; the switch is in ONE place (knowLayerChords). The open-visibility settings above are not asked
 * for a tie: a tie is there only when BOTH people show the other to this viewer, so each end's consent is in the tie.
 */

import type { TrustEdge } from '@/lib/trust/types';
import { admitContact } from '@/lib/trust/admit-contact';
import { blockedPersonIndex } from './admit-person';
import { isKnowLinesLive } from './know-lines-live';
import { canonicalPersonId } from './person-id';
import type { LitLine } from '@/lib/trust/trust-line-matcher';
import { isTrustLinesLive } from '@/lib/trust/trust-lines-live';

export type WitnessedPeerChord = {
  a: string;
  b: string;
};

export type WitnessedPeerLayer = 'know' | 'trust';

export type LayeredPeerChord = WitnessedPeerChord & { layer: WitnessedPeerLayer };

/**
 * Owner's per-tier global default: do my mutually-{known,trusted} contacts see
 * each other by default? Both default OFF (#255 — opt-in, revocable). A per-person
 * setting overrides the matching tier.
 */
export interface GlobalOpenVisibility {
  known: boolean;
  trusted: boolean;
}

/** All-off default — the safe baseline when the owner has set no global toggle. */
export const GLOBAL_OPEN_VISIBILITY_OFF: GlobalOpenVisibility = { known: false, trusted: false };

type ChordSource = TrustEdge & {
  open_visibility?: boolean;
  peer_mutual?: Array<{ peer_fingerprint: string }>;
  metadata?: {
    they_trust?: string[];
    blocked?: boolean;
    share_settings?: { open_visibility?: boolean; known_visibility?: boolean };
  };
};

function fpOf(c: TrustEdge): string {
  return (c.peer_fingerprint || '').toLowerCase();
}

/** A set value only if it is an explicit boolean; undefined means "inherit the global default". */
function triState(v: unknown): boolean | undefined {
  return typeof v === 'boolean' ? v : undefined;
}

function theyTrustSet(c: ChordSource): Set<string> {
  const ids = [
    ...(c.they_trust || []),
    ...(c.metadata?.they_trust || []),
    ...((c.peer_mutual || []).map((p) => p.peer_fingerprint)),
  ];
  return new Set(ids.map((id) => (id || '').toLowerCase()).filter(Boolean));
}

/**
 * Per-person TRUSTED-tier visibility override (tri-state). open_visibility is the
 * trusted-tier owner intent; share_settings.open_visibility is its metadata mirror.
 */
function perPersonTrustedVis(c: ChordSource): boolean | undefined {
  return triState(c.open_visibility) ?? triState(c.metadata?.share_settings?.open_visibility);
}

/**
 * Per-person KNOWN-tier visibility override (tri-state). known_visibility is the
 * un-swept sibling (#255); falls back to legacy open_visibility for backward-compat.
 */
function perPersonKnownVis(c: ChordSource): boolean | undefined {
  return (
    triState(c.metadata?.share_settings?.known_visibility) ??
    triState(c.open_visibility) ??
    triState(c.metadata?.share_settings?.open_visibility)
  );
}

/**
 * Owner opted in toward this peer for the given tier: per-person override (if set),
 * else the tier's global default. The single consent chokepoint — both tiers route here.
 */
export function ownerVisibilityToward(
  c: ChordSource,
  tier: WitnessedPeerLayer,
  globals: GlobalOpenVisibility = GLOBAL_OPEN_VISIBILITY_OFF,
): boolean {
  const perPerson = tier === 'trust' ? perPersonTrustedVis(c) : perPersonKnownVis(c);
  if (perPerson !== undefined) return perPerson;
  return tier === 'trust' ? globals.trusted : globals.known;
}

/**
 * Shared chord-eligibility floor applied to BOTH tiers (Flint gate): the peer is
 * not blocked (canonical !blocked dual, admitContact) and has a fingerprint.
 * Severance bites here regardless of tier / field / global-default.
 */
function chordEligible(c: TrustEdge): boolean {
  return admitContact(c) && !!fpOf(c);
}

/**
 * Eligible for open-visibility peer chords with the owner:
 * not blocked, trusted by me, they trust me, and I opened visibility toward them
 * (per-person override, else the trusted-tier global default).
 */
export function isOpenVisibilityMutual(c: TrustEdge, globals?: GlobalOpenVisibility): boolean {
  if (!chordEligible(c)) return false;
  if (!c.trusted) return false;
  const theyTrustMe = c.mutual?.reciprocal === true || c.mutual?.they_trust_me === true;
  if (!theyTrustMe) return false;
  return ownerVisibilityToward(c as ChordSource, 'trust', globals);
}

/**
 * Undirected chords among people in MY book who mutually trust me, have
 * open visibility, and whose `they_trust` lists include each other.
 * Fail closed on one-way they_trust, missing open vis, or non-reciprocal.
 */
export function witnessedPeerTrustChords(
  contacts: TrustEdge[],
  globals?: GlobalOpenVisibility,
): WitnessedPeerChord[] {
  // a person with ANY blocked edge (a colon-form or prefix twin) draws no chord through any of their edges.
  const blockedOf = blockedPersonIndex(contacts);
  const eligible = contacts.filter((c) => isOpenVisibilityMutual(c, globals) && fpOf(c) && !blockedOf(c));
  const chords: WitnessedPeerChord[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const A = eligible[i] as ChordSource;
      const B = eligible[j] as ChordSource;
      const af = fpOf(A);
      const bf = fpOf(B);
      if (!af || !bf || af === bf) continue;
      if (!theyTrustSet(A).has(bf) || !theyTrustSet(B).has(af)) continue;
      const key = af < bf ? `${af}|${bf}` : `${bf}|${af}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const [left, right] = af < bf ? [A, B] : [B, A];
      chords.push({ a: left.peer_fingerprint, b: right.peer_fingerprint });
    }
  }
  return chords;
}

function theyKnowSet(c: ChordSource): Set<string> {
  const extra = c as ChordSource & {
    disclosed_circle?: string[];
    metadata?: { disclosed_circle?: string[] };
  };
  const ids = [
    ...(extra.disclosed_circle || []),
    ...(extra.metadata?.disclosed_circle || []),
  ];
  return new Set(ids.map((id) => (id || '').toLowerCase()).filter(Boolean));
}

function isPendingStar(c: TrustEdge): boolean {
  const e = c as TrustEdge & { connection_status?: string; pending_intro?: unknown };
  return e.connection_status === 'pending' || !!e.pending_intro;
}

/**
 * Eligible for open-visibility Know chords with the owner:
 * not blocked, in the book (Known), not pending, and I opened visibility toward
 * them (per-person override, else the known-tier global default).
 * Trust is NOT required — Know ≠ Trust.
 */
export function isOpenVisibilityKnown(c: TrustEdge, globals?: GlobalOpenVisibility): boolean {
  if (!chordEligible(c)) return false;
  if (isPendingStar(c)) return false;
  return ownerVisibilityToward(c as ChordSource, 'know', globals);
}

function chordKey(a: string, b: string): string {
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  return x < y ? `${x}|${y}` : `${y}|${x}`;
}

/**
 * Undirected Know chords among people in MY book who consented to visibility
 * and whose disclosed_circle (fleet visible() ∩ book) lists each other.
 * Fail closed on one-way disclosure, missing open vis, or pending Gate/intro.
 * Tags never invent a Know bond.
 */
export function witnessedPeerKnowChords(
  contacts: TrustEdge[],
  globals?: GlobalOpenVisibility,
): WitnessedPeerChord[] {
  const blockedOf = blockedPersonIndex(contacts);
  const eligible = contacts.filter((c) => isOpenVisibilityKnown(c, globals) && !blockedOf(c)); // per person
  const chords: WitnessedPeerChord[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < eligible.length; i++) {
    for (let j = i + 1; j < eligible.length; j++) {
      const A = eligible[i] as ChordSource;
      const B = eligible[j] as ChordSource;
      const af = fpOf(A);
      const bf = fpOf(B);
      if (!af || !bf || af === bf) continue;
      if (!theyKnowSet(A).has(bf) || !theyKnowSet(B).has(af)) continue;
      const key = chordKey(af, bf);
      if (seen.has(key)) continue;
      seen.add(key);
      const [left, right] = af < bf ? [A, B] : [B, A];
      chords.push({ a: left.peer_fingerprint, b: right.peer_fingerprint });
    }
  }
  return chords;
}

/**
 * Where the trust layer comes from. `live` is isTrustLinesLive(); `lit` is the
 * lines of ONE fresh readTrustLines result. Live with no lines means NO trust
 * chords, never a fall back to they_trust.
 */
export interface TrustLayerSource {
  readonly live: boolean;
  readonly lit: readonly LitLine[];
}

/** The shape readTrustLines returns (the identity store's sealed-read result), spelled out here so this pure module
 *  imports nothing from the store's restore layer. */
export type TrustLinesRead = { state: 'ok'; value: readonly LitLine[] } | { state: 'absent' } | { state: 'unreadable' };

/**
 * The only way callers build a source: from a readTrustLines result, made now,
 * with the CURRENT admitted-and-unblocked sender set. Never a kept LitLine array.
 * Only an 'ok' read gives lines: a locked session or an unreadable store (both
 * read as 'unreadable') or no read at all gives an EMPTY trust layer, so a broken
 * store can never re-admit a withdrawn line through the old source.
 */
export function trustLayerSource(read?: TrustLinesRead): TrustLayerSource {
  const live = isTrustLinesLive();
  return { live, lit: live && read?.state === 'ok' ? read.value : [] };
}

/**
 * Trust chords from lit trust lines: one per line whose two ends are both in MY
 * book, chord-eligible (not blocked) and not pending. A fingerprint with ANY
 * ineligible record is out (fail closed). A line with an end I don't hold draws
 * nothing; nothing is inferred from names or tags.
 */
export function trustLineChords(lit: readonly LitLine[], contacts: TrustEdge[]): WitnessedPeerChord[] {
  const out = new Set<string>();
  const byFp = new Map<string, TrustEdge>();
  const blockedOf = blockedPersonIndex(contacts);
  for (const c of contacts) {
    const f = fpOf(c);
    if (!f) continue;
    if (!chordEligible(c) || blockedOf(c) || isPendingStar(c)) out.add(f); // per person
    else if (!byFp.has(f)) byFp.set(f, c);
  }
  const chords: WitnessedPeerChord[] = [];
  const seen = new Set<string>();
  for (const line of lit) {
    const af = (line.presenter || '').toLowerCase();
    const bf = (line.voucher || '').toLowerCase();
    if (!af || !bf || af === bf || out.has(af) || out.has(bf)) continue;
    const A = byFp.get(af);
    const B = byFp.get(bf);
    if (!A || !B) continue;
    const key = chordKey(af, bf);
    if (seen.has(key)) continue;
    seen.add(key);
    const [left, right] = af < bf ? [A, B] : [B, A];
    chords.push({ a: left.peer_fingerprint, b: right.peer_fingerprint });
  }
  return chords;
}

/** THE switch: lit lines when live, the they_trust path when dark. Nothing else picks the trust layer's source. */
function trustLayerChords(
  contacts: TrustEdge[],
  globals: GlobalOpenVisibility | undefined,
  source: TrustLayerSource,
): WitnessedPeerChord[] {
  return source.live ? trustLineChords(source.lit, contacts) : witnessedPeerTrustChords(contacts, globals);
}

/** Two people who know each other, by person id (the full 64-hex fingerprint): one entry of createKnowTies().ties(). */
export type KnowPair = readonly [string, string];

/** Where the Know layer comes from. `live` is isKnowLinesLive(). Live with no pairs means NO Know chords, never disclosed_circle.
 *  No pairs is not "nobody knows anybody": only KnowPairsRead's state 'ok' says that, so such a sentence asks the read and never the number of pairs. */
export interface KnowLayerSource {
  readonly live: boolean;
  readonly pairs: readonly KnowPair[];
}

/**
 * What the app knows about the ties now. 'reading': they are being rebuilt after an unlock, and `value` has those found so far, so a missing one says nothing:
 * only 'ok' may be read as "these two don't know each other". 'unreadable' covers a locked session and the time before the rebuilding begins.
 */
export type KnowPairsRead = { state: 'ok'; value: readonly KnowPair[] } | { state: 'reading'; value: readonly KnowPair[] } | { state: 'unreadable' };

/** What may be drawn from a read. Every state is named here, and a new one doesn't compile until it is: nothing is drawn for a state nobody thought of. */
function drawablePairs(read: KnowPairsRead | undefined): readonly KnowPair[] {
  if (!read) return [];
  switch (read.state) {
    case 'ok':
    case 'reading': return read.value;
    case 'unreadable': return [];
    default: { const never: never = read; void never; return []; }
  }
}

/** The only way callers build a source. Nothing old is drawn in place of ties that can't be read. */
export function knowLayerSource(read?: KnowPairsRead): KnowLayerSource {
  const live = isKnowLinesLive();
  return { live, pairs: live ? drawablePairs(read) : [] };
}

/**
 * Know chords from ties: one per pair whose two people are both in MY book, chord-eligible (not blocked) and not pending.
 * A person is matched by the full 64-hex id only, never by a prefix or a name. An id with ANY ineligible record, or with
 * two records, is out (fail closed). Nothing is inferred for a person I don't hold.
 * WHO I HIDE FROM: somebody I keep my own lines private from, or whom I haven't answered for, gets no line at either end: who doesn't show doesn't look.
 * The question is the edge's one bit, worked out from the stored answer (contact-edge.ts); a bit that isn't exactly false counts as hidden.
 * A limit: this is this app's own rule. The other phone isn't told, so a changed app could still draw what it was sent.
 */
export function knowTieChords(pairs: readonly KnowPair[], contacts: TrustEdge[]): WitnessedPeerChord[] {
  const out = new Set<string>();
  const byId = new Map<string, TrustEdge>();
  const blockedOf = blockedPersonIndex(contacts);
  for (const c of contacts) {
    const id = canonicalPersonId(c.peer_fingerprint);
    if (id === null) continue;
    if (byId.has(id) || !chordEligible(c) || blockedOf(c) || isPendingStar(c) || c.per_contact_private !== false) out.add(id); // per person
    else byId.set(id, c);
  }
  const chords: WitnessedPeerChord[] = [];
  const seen = new Set<string>();
  for (const [p, q] of pairs) {
    const [x, y] = p < q ? [p, q] : [q, p];
    if (x === y || out.has(x) || out.has(y)) continue;
    const X = byId.get(x);
    const Y = byId.get(y);
    if (!X || !Y || seen.has(`${x}|${y}`)) continue;
    seen.add(`${x}|${y}`);
    chords.push({ a: X.peer_fingerprint, b: Y.peer_fingerprint });
  }
  return chords;
}

/** Whether the map says that lines wait for my choice: only while Know's lines are drawn, and somebody on it is still without an answer. A private answer is an answer. */
export function linesWaitForMyChoice(contacts: TrustEdge[], source: Pick<KnowLayerSource, 'live'>): boolean {
  return source.live && contacts.some((c) => c.know_unanswered === true && chordEligible(c) && !isPendingStar(c));
}

/** THE switch: ties when live, the disclosed_circle path when dark. Nothing else picks the Know layer's source. */
function knowLayerChords(
  contacts: TrustEdge[],
  globals: GlobalOpenVisibility | undefined,
  source: KnowLayerSource,
): WitnessedPeerChord[] {
  return source.live ? knowTieChords(source.pairs, contacts) : witnessedPeerKnowChords(contacts, globals);
}

/**
 * Consent mesh: Know filaments plus Trust filaments.
 * A Trust chord supersedes Know for the same pair (don't double-draw).
 * Each layer's source defaults to its live flag with nothing read.
 */
export function witnessedPeerChords(
  contacts: TrustEdge[],
  globals?: GlobalOpenVisibility,
  source: TrustLayerSource = trustLayerSource(),
  know: KnowLayerSource = knowLayerSource(),
): LayeredPeerChord[] {
  const trust = trustLayerChords(contacts, globals, source);
  const trustKeys = new Set(trust.map((c) => chordKey(c.a, c.b)));
  const out: LayeredPeerChord[] = trust.map((c) => ({ ...c, layer: 'trust' as const }));
  for (const c of knowLayerChords(contacts, globals, know)) {
    if (trustKeys.has(chordKey(c.a, c.b))) continue;
    out.push({ ...c, layer: 'know' });
  }
  return out;
}

export function peerTrustNeighbors(
  focusId: string,
  contacts: TrustEdge[],
  globals?: GlobalOpenVisibility,
  source: TrustLayerSource = trustLayerSource(),
): Set<string> {
  const id = (focusId || '').toLowerCase();
  const out = new Set<string>();
  if (!id) return out;
  for (const { a, b } of trustLayerChords(contacts, globals, source)) {
    if (a.toLowerCase() === id) out.add(b);
    if (b.toLowerCase() === id) out.add(a);
  }
  return out;
}
