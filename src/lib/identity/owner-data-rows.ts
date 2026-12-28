// src/lib/identity/owner-data-rows.ts
// What the owner's own rows are made of: their types, their strict readers, their empty value, and how old plaintext copies are found and joined. Kept apart from the
// screens so that client-store can work out by itself what a NEW row starts with when one that can't be opened is set aside: no caller hands it any content.
import { OWNER_DATA_LEGACY_PREFIX, type OwnerRowRules } from './owner-data-legacy';

export type MethodKind = 'email' | 'phone' | 'signal' | 'site' | 'name' | 'note';

export type MethodRevisionStatus = 'local-only' | 'queued-stub';

export interface MethodOwedOutcome {
  result: 'sent' | 'not-sent' | 'give-up';
  /** H3 only: how many people the give-up covered. H1/H2 are one revision per recipient. */
  people?: number;
}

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
  /** Set only while that Forget is unfinished: the list was emptied, but the owed row has not yet been written clear. */
  recipientsForgetPending?: true;
  /** Structured owed-update outcome. Rendered with a fresh book name; the row itself never stores that name. */
  owedOutcome?: MethodOwedOutcome;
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
    if (v.recipientsForgetPending === true) rev.recipientsForgetPending = true;
    if (v.owedOutcome && typeof v.owedOutcome === 'object' && !Array.isArray(v.owedOutcome)) {
      const o = v.owedOutcome as Record<string, unknown>;
      if (o.result === 'sent' || o.result === 'not-sent' || o.result === 'give-up') {
        rev.owedOutcome = { result: o.result };
        if (typeof o.people === 'number' && Number.isInteger(o.people) && o.people > 0) rev.owedOutcome.people = o.people;
      }
    }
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

// The old plaintext keys of the drafts and the card were their prefix + the fingerprint's hex digits, lower-cased (read only by the move in owner-data-legacy.ts).
const hexLegacyId = (fingerprint: string) => fingerprint.replace(/[^0-9a-fA-F]/g, '').toLowerCase();

/** Strict reader for a stored bag: an object; only string signal / site are kept. Anything else is refused (null). */
export function parseLocalMethods(x: unknown): LocalMethodsBag | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  const out: LocalMethodsBag = {};
  if (typeof o.signal === 'string') out.signal = o.signal;
  if (typeof o.site === 'string') out.site = o.site;
  return out;
}

export type OwnerMethodKind =
  | 'email'
  | 'phone'
  | 'signal'
  | 'telegram'
  | 'instagram'
  | 'whatsapp'
  | 'site'
  | 'url'
  | 'custom';

export type OwnerMethod = {
  id: string;
  kind: OwnerMethodKind;
  value: string;
  label?: string;
};

/** How you appear on one face. All optional — empty falls back to the signed identity. */
export type OwnerLensProfile = {
  displayName?: string;
  handle?: string;
  note?: string;
};

export type OwnerLens = {
  id: string;
  name: string;
  methodIds: string[];
  preferredMethodId?: string;
  profile?: OwnerLensProfile;
};

export type OwnerCardBag = {
  methods: OwnerMethod[];
  lenses: OwnerLens[];
  defaultLensId?: string;
};

export function emptyOwnerCard(): OwnerCardBag {
  const everyone: OwnerLens = { id: 'lens-everyone', name: 'Everyone', methodIds: [] };
  return { methods: [], lenses: [everyone], defaultLensId: everyone.id };
}

const str = (x: unknown): x is string => typeof x === 'string';

/**
 * Reader for a stored card (the sealed row, and the old plaintext key when it is moved in). As lenient as the plaintext reader was (two arrays make a card), but members
 * that are not the right shape are dropped rather than handed to render. Not an object with both arrays: refused (null).
 */
export function parseOwnerCard(x: unknown): OwnerCardBag | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  if (!Array.isArray(o.methods) || !Array.isArray(o.lenses)) return null;
  const methods: OwnerMethod[] = [];
  for (const m of o.methods as unknown[]) {
    if (!m || typeof m !== 'object') continue;
    const r = m as Record<string, unknown>;
    if (!str(r.id) || !str(r.kind)) continue;
    methods.push({ id: r.id, kind: r.kind as OwnerMethodKind, value: str(r.value) ? r.value : '', ...(str(r.label) ? { label: r.label } : {}) });
  }
  const lenses: OwnerLens[] = [];
  for (const l of o.lenses as unknown[]) {
    if (!l || typeof l !== 'object') continue;
    const r = l as Record<string, unknown>;
    if (!str(r.id)) continue;
    const lens: OwnerLens = { id: r.id, name: str(r.name) ? r.name : '', methodIds: Array.isArray(r.methodIds) ? (r.methodIds as unknown[]).filter(str) : [] };
    if (str(r.preferredMethodId)) lens.preferredMethodId = r.preferredMethodId;
    if (r.profile && typeof r.profile === 'object' && !Array.isArray(r.profile)) {
      const p = r.profile as Record<string, unknown>;
      const profile: OwnerLensProfile = {};
      if (str(p.displayName)) profile.displayName = p.displayName;
      if (str(p.handle)) profile.handle = p.handle;
      if (str(p.note)) profile.note = p.note;
      lens.profile = profile;
    }
    lenses.push(lens);
  }
  return { methods, lenses, ...(str(o.defaultLensId) ? { defaultLensId: o.defaultLensId } : {}) };
}

/**
 * What a card written by the way out starts with. Every lens gets an id that nobody holds: a person is given a lens by its id, so a new card with an old id (the first lens
 * always has the same one, and an old copy brings all of its own) would give people a lens the owner may have narrowed since. The default follows. Never a card without
 * a lens: such a card gets the fixed first id, with every method, when it is opened. Method ids stay, because what a person was sent is kept by them.
 */
export function withNewLensIds(card: OwnerCardBag): OwnerCardBag {
  const from = card.lenses.length ? card : { ...card, lenses: emptyOwnerCard().lenses };
  const at = from.lenses.findIndex((l) => l.id === from.defaultLensId);
  const lenses = from.lenses.map((l) => ({ ...l, id: `lens-${crypto.randomUUID()}` }));
  return { methods: from.methods, lenses, defaultLensId: lenses[Math.max(at, 0)].id };
}

/** The rows that may be set aside, one by one. A row joins only by its own review. */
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
    legacyId: hexLegacyId,
  } satisfies OwnerRowRules<LocalMethodsBag>,
  'owner-card': {
    empty: emptyOwnerCard,
    parse: parseOwnerCard,
    legacyPrefix: OWNER_DATA_LEGACY_PREFIX['owner-card'],
    legacyId: hexLegacyId,
    startOver: withNewLensIds,
  } satisfies OwnerRowRules<OwnerCardBag>,
} as const;
export type SetAsideRow = keyof typeof SET_ASIDE_RULES;
