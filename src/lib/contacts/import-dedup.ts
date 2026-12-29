// src/lib/contacts/import-dedup.ts
// Top-level dedup ENGINE for the IMPORT flow (Queue B 0.12).
// Wraps the dedup primitives (dedup.ts). Import-time dedup — NOT sync/merge (cross-device vault sync).
//
// The living-wins field-union (livingWinsMerge, now a primitive in dedup.ts) is the SHARED
// "living-data-wins" mechanism: the same rule powers import dedup ("imports never
// overwrite attested data") AND the live-update beat ("Bob's edit updates Alice's entry").
//
// v1 scope (demo-safe, conservative):
//   - EXACT-KEY dedup only: match iff two contacts share ≥1 normalized channel (phone E.164 /
//     folded email). Fuzzy name-matching → review is DEFERRED (over-merge is the cardinal sin).
//   - Ambiguous (>1 existing match) → review card-stack, NEVER a silent merge.
//   - SECURITY: a single-match auto-merge that
//     would ADD ≥1 net-new reachability channel to a TRUSTED-living target → route to review
//     (channel-INJECTION guard). Net-new is read from the ACTUAL livingWinsMerge survivor via
//     addsRawChannel (RAW values), so a raw-unioned UNNORMALIZABLE channel (bare national phone /
//     custom handle) can't slip past a normalized-key check. livingWinsMerge already protects
//     trust-flags + attested scalars; this closes the reachability-channel-injection vector.

import type { TrustEdge } from '@/lib/trust/types';
import { edgeChannels, dedupKey, livingWinsMerge, addsRawChannel, type ChannelSource } from './dedup';

export interface AutoMerge {
  /** The field-union result (living wins). Applied to storage on user confirm. */
  survivor: TrustEdge;
  /** The existing living edge this incoming matched. */
  existing: TrustEdge;
  /** The imported (usually gray) contact that merged in. */
  incoming: Partial<TrustEdge>;
}

export interface DedupPlan {
  /** Single exact-key match → auto-merged (field-union, living wins). */
  autoMerge: AutoMerge[];
  /**
   * Needs the user before applying: an ambiguous match (>1 existing) OR a guarded merge into
   * a trusted edge. `reason` tells the UI which copy to show — disambiguation ("which contact?") vs a
   * channel-injection security warning ("adds new reachability to a TRUSTED contact — confirm").
   */
  review: { incoming: Partial<TrustEdge>; candidates: TrustEdge[]; reason?: 'ambiguous' | 'trusted-net-new' }[];
  /** No channel match → a new (gray) contact. */
  fresh: Partial<TrustEdge>[];
}

/** A Partial import row read as a channel source (peer_email may be absent on a gray card). */
const asSource = (e: Partial<TrustEdge>): ChannelSource => ({
  peer_email: e.peer_email ?? '',
  contact_info: e.contact_info,
});

/** Trusted-living = rank 2 (dedup.ts rank()): a linked svrnty identity (fingerprint) AND trusted. */
const isTrustedLiving = (e: TrustEdge): boolean => !!e.peer_fingerprint && e.trusted;

/** Does a value hold anything at all? Raw values count: a phone number that can't be normalized is still something. */
const holds = (v: unknown): boolean =>
  Array.isArray(v) ? v.some(holds) : v && typeof v === 'object' ? Object.values(v).some(holds) : v !== undefined && v !== null && v !== '';

/** Somebody known by a name and nothing else (a note may stand beside it): no key, no email, no number, no handle. null for everybody else, and for somebody without a name. */
const nameOnlyKey = (e: Partial<TrustEdge>): string | null =>
  !e.peer_name || e.peer_fingerprint || e.peer_public_key || e.peer_email || holds(e.contact_info) ? null : JSON.stringify([e.peer_name, e.notes || '']);

/** The keys a match is made of, each once. */
const matchKeys = (e: ChannelSource): Set<string> =>
  new Set(edgeChannels(e).map(dedupKey).filter((k): k is string => k !== null));

/**
 * Who in the book shares a channel with an imported row: the same answer as asking sharesChannel of every entry, in the book's own order,
 * but the book is read once and not once per imported row (5,000 rows against 5,000 entries is 25 million comparisons).
 */
function matcher(existing: TrustEdge[]): (src: ChannelSource) => TrustEdge[] {
  const at = new Map<string, number[]>();
  existing.forEach((e, i) => {
    for (const k of matchKeys(e)) {
      const list = at.get(k);
      if (list) list.push(i); else at.set(k, [i]);
    }
  });
  return (src) => {
    const found = new Set<number>();
    for (const k of matchKeys(src)) for (const i of at.get(k) ?? []) found.add(i);
    return [...found].sort((a, b) => a - b).map((i) => existing[i]);
  };
}

/**
 * Classify each imported contact against the existing living book.
 * Idempotent: re-importing the same card re-matches its own channel → auto-merge, never a new fresh row.
 * Somebody with only a name has no channel to match. They are matched by exactly that name and note, against a book entry that holds nothing else either, and each entry answers for ONE
 * imported row: two people of one name in a file stay two people, and the same file again adds neither.
 */
export function dedupeContacts(incoming: Partial<TrustEdge>[], existing: TrustEdge[]): DedupPlan {
  const plan: DedupPlan = { autoMerge: [], review: [], fresh: [] };
  if (incoming.length === 0) return plan;
  const matchesOf = matcher(existing);
  const byName = new Map<string, TrustEdge[]>();
  for (const e of existing) {
    const k = nameOnlyKey(e);
    if (k === null) continue;
    const list = byName.get(k);
    if (list) list.push(e); else byName.set(k, [e]);
  }
  for (const inc of incoming) {
    const nameKey = nameOnlyKey(inc);
    const sameName = nameKey === null ? undefined : byName.get(nameKey)?.shift();
    const matches = sameName ? [sameName] : matchesOf(asSource(inc));
    if (matches.length === 1) {
      const target = matches[0];
      const survivor = livingWinsMerge(target, inc);
      // auto-merging an import into a TRUSTED-living edge UNIONs the import's
      // channels onto it (livingWinsMerge) — a channel-INJECTION vector. If the merge ADDS a reachability
      // channel to a trusted target, route to review; idempotent/no-net-new or non-trusted → auto-merge.
      // addsRawChannel reads the actual survivor's RAW channels, so unnormalizable injections can't slip past.
      if (isTrustedLiving(target) && addsRawChannel(target, survivor)) {
        plan.review.push({ incoming: inc, candidates: [target], reason: 'trusted-net-new' });
      } else {
        plan.autoMerge.push({ survivor, existing: target, incoming: inc });
      }
    } else if (matches.length > 1) {
      plan.review.push({ incoming: inc, candidates: matches, reason: 'ambiguous' });
    } else {
      plan.fresh.push(inc);
    }
  }
  return plan;
}
