// src/lib/identity/owner-data-rows.ts
// What two of the owner's own rows are made of: their types, their strict readers, their empty value, and how old plaintext copies are found and joined. Kept apart from the
// screens so that client-store can work out by itself what a NEW row starts with when one that can't be opened is set aside: no caller hands it any content.
import { OWNER_DATA_LEGACY_PREFIX, type OwnerRowRules } from './owner-data-legacy';

export type MethodKind = 'email' | 'phone' | 'signal' | 'site' | 'name' | 'note';

export type MethodRevisionStatus = 'local-only' | 'queued-stub';

export interface MethodRevision {
  id: string;
  /** Local monotonic counter for this owner's log (UI). Wire version is set by the crypto layer. */
  localVersion: number;
  created_at: string;
  kind: MethodKind;
  value: string;
  /** Prior value this revision replaced (for one-tap restore). */
  previousValue?: string;
  /** Peers chosen to notify on this send (audience). Empty = local draft only. */
  recipientFingerprints: string[];
  status: MethodRevisionStatus;
  note?: string;
  /** Set when the owner chose "Forget who I told" for this revision: the list above was emptied on purpose. */
  recipientsForgotten?: true;
}

/** Reader for a stored log (the sealed row, and the old plaintext key when it is moved in). Not an array: refused (null). Malformed revisions are dropped, as before. */
export function parseMethodHistory(x: unknown): MethodRevision[] | null {
  if (!Array.isArray(x)) return null;
  const out: MethodRevision[] = [];
  for (const r of x as unknown[]) {
    if (!r || typeof r !== 'object') continue;
    const v = r as Record<string, unknown>;
    if (typeof v.id !== 'string' || typeof v.localVersion !== 'number' || typeof v.kind !== 'string' || typeof v.value !== 'string') continue;
    const rev: MethodRevision = {
      id: v.id,
      localVersion: v.localVersion,
      created_at: typeof v.created_at === 'string' ? v.created_at : '',
      kind: v.kind as MethodKind,
      value: v.value,
      recipientFingerprints: Array.isArray(v.recipientFingerprints) ? (v.recipientFingerprints as unknown[]).filter((f): f is string => typeof f === 'string') : [],
      status: v.status === 'queued-stub' ? 'queued-stub' : 'local-only',
    };
    if (typeof v.previousValue === 'string') rev.previousValue = v.previousValue;
    if (typeof v.note === 'string') rev.note = v.note;
    if (v.recipientsForgotten === true) rev.recipientsForgotten = true;
    out.push(rev);
  }
  return out;
}

/**
 * Join plaintext copies of one owner's log (two case spellings of the fingerprint, M8): every revision kept once (the first copy of an id wins), oldest first by
 * created_at, then localVersion. Nothing is dropped except an exact repeat of an id.
 */
export function unionMethodHistory(logs: MethodRevision[][]): MethodRevision[] {
  const seen = new Set<string>();
  const out: MethodRevision[] = [];
  for (const log of logs) {
    for (const r of log) {
      if (seen.has(r.id)) continue;
      seen.add(r.id);
      out.push(r);
    }
  }
  return out
    .map((r, i) => ({ r, i }))
    .sort((x, y) => (x.r.created_at < y.r.created_at ? -1 : x.r.created_at > y.r.created_at ? 1 : x.r.localVersion - y.r.localVersion || x.i - y.i))
    .map((x) => x.r);
}

export type LocalMethodsBag = {
  signal?: string;
  site?: string;
};

// The old plaintext key was `svrnty.local-methods.` + the fingerprint's hex digits, lower-cased (read only by the move in owner-data-legacy.ts).
const localMethodsLegacyId = (fingerprint: string) => fingerprint.replace(/[^0-9a-fA-F]/g, '').toLowerCase();

/** Strict reader for a stored bag: an object; only string signal / site are kept. Anything else is refused (null). */
export function parseLocalMethods(x: unknown): LocalMethodsBag | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  const out: LocalMethodsBag = {};
  if (typeof o.signal === 'string') out.signal = o.signal;
  if (typeof o.site === 'string') out.site = o.site;
  return out;
}

/** The rows that may be set aside, one by one. A row joins only by its own review: the card isn't here (a new card needs new lens ids first). */
export const SET_ASIDE_RULES = {
  'method-history': {
    empty: (): MethodRevision[] => [],
    parse: parseMethodHistory,
    legacyPrefix: OWNER_DATA_LEGACY_PREFIX['method-history'],
    legacyId: (ownerFingerprint: string): string => ownerFingerprint,
    union: unionMethodHistory,
  } satisfies OwnerRowRules<MethodRevision[]>,
  'local-methods': {
    empty: (): LocalMethodsBag => ({}),
    parse: parseLocalMethods,
    legacyPrefix: OWNER_DATA_LEGACY_PREFIX['local-methods'],
    legacyId: localMethodsLegacyId,
  } satisfies OwnerRowRules<LocalMethodsBag>,
} as const;
export type SetAsideRow = keyof typeof SET_ASIDE_RULES;
