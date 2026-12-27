// src/lib/contacts/import-apply.ts
// The confirm→apply step of the 0.12 import flow. Consumes a DedupPlan (from dedupeContacts)
// + the user's review choices → concrete storage operations (adds/updates).
// TrustEdge-level; the UI converts each op to a ContactRecord at the addContact/updateContact call.
//
// CONFIRM-GATE (invariant B2): this applies a CONFIRMED plan. It runs ONLY after
// the user has SEEN the autoMerge set + resolved the review card-stack. A review row with no explicit
// 'merge' choice FALLS BACK to a fresh contact — never a silent merge of an ambiguous row.

import type { TrustEdge } from '@/lib/trust/types';
import type { DedupPlan } from './import-dedup';
import { livingWinsMerge } from './dedup';

/** The user's decision for one ambiguous (review) row: merge into a chosen candidate, or keep as new. */
export type ReviewChoice =
  | { action: 'merge'; candidateId: string }
  | { action: 'skip' };

export interface ImportOps {
  /** New (gray) contacts → addContact(). */
  adds: Partial<TrustEdge>[];
  /** Existing edges → updateContact(id, survivor) — the living-wins field-union result. */
  updates: { id: string; survivor: TrustEdge; /** The merge changed nothing: there is nothing to write. */ same: boolean }[];
}

/**
 * The contact fields an import writes, from an edge: primary phone/email, the phones/emails lists and contact_info. The trust decision is NOT among them: a new contact is given 'unverified'
 * by the caller that adds it, and a merge leaves the owner's decision as it is. Without a key the fingerprint is empty, and the store keeps an empty one ABSENT (many such contacts coexist).
 */
export function infoFieldsOf(e: Partial<TrustEdge>) {
  const phones = e.contact_info?.phones ?? [];
  const emails = e.contact_info?.emails ?? [];
  return {
    fingerprint: e.peer_fingerprint || '',
    name: e.peer_name || '',
    email: e.peer_email || emails[0] || '',
    public_key: e.peer_public_key || '',
    phone: phones[0] || '',
    phones,
    emails,
    notes: e.notes || '',
    contact_info: e.contact_info ?? { phones, emails },
  };
}

/** One value for comparing: keys in one order, and whatever holds nothing (absent, '', an empty list or object) left out. */
function plain(v: unknown): unknown {
  if (Array.isArray(v)) return v.length ? v.map((x) => plain(x) ?? null) : undefined;
  if (v && typeof v === 'object') {
    const kept = Object.entries(v).map(([k, x]) => [k, plain(x)] as const).filter(([, x]) => x !== undefined).sort(([p], [q]) => (p < q ? -1 : 1));
    return kept.length ? Object.fromEntries(kept) : undefined;
  }
  return v === '' || v === null ? undefined : v;
}

/** Did a merge change nothing that would be written? Asked of the very fields the write takes (infoFieldsOf), so a field added there is compared here too. */
function sameInfo(before: TrustEdge, after: TrustEdge): boolean {
  return JSON.stringify(plain(infoFieldsOf(before))) === JSON.stringify(plain(infoFieldsOf(after)));
}

/**
 * Turn a CONFIRMED DedupPlan into storage ops.
 *  - autoMerge → update (existing.id → survivor)
 *  - fresh     → add
 *  - review[i] → choices[i]: 'merge' into the chosen candidate (update), else 'skip'/absent/invalid → add as fresh
 * `choices` is index-aligned with plan.review. Missing/invalid/skip defaults to fresh — the fail-safe
 * that keeps the never-silent-merge invariant: an ambiguous row is never merged without an explicit pick.
 */
export function applyImportPlan(plan: DedupPlan, choices: ReviewChoice[] = []): ImportOps {
  const ops: ImportOps = { adds: [], updates: [] };

  for (const am of plan.autoMerge) {
    ops.updates.push({ id: am.existing.id, survivor: am.survivor, same: sameInfo(am.existing, am.survivor) });
  }
  for (const f of plan.fresh) {
    ops.adds.push(f);
  }
  plan.review.forEach((row, i) => {
    const choice = choices[i];
    if (choice && choice.action === 'merge') {
      const target = row.candidates.find((c) => c.id === choice.candidateId);
      if (target) {
        const survivor = livingWinsMerge(target, row.incoming);
        ops.updates.push({ id: target.id, survivor, same: sameInfo(target, survivor) });
        return;
      }
      // invalid candidateId → fall through to fresh (never guess which candidate to merge into)
    }
    ops.adds.push(row.incoming); // skip / absent / invalid → keep as a new gray contact
  });

  return ops;
}
