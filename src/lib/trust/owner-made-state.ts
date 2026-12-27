// The state only the owner makes on a contact: the Verify stamp, the Trust grant, what the other side is said to trust, and the distress mark.
// ONE list, read off the fields the readers accept (ownerHasVerified, the trust gate, the edge projection in contact-edge.ts). Everything that
// drops hostile or at-rest state (the plaintext import, the unlock heal) uses this list, and the store sinks use the same names to decide
// whether a write carries a stamp. A new reader field belongs here: src/lib/trust/owner-made-state.test.ts turns red until it is.
//
// Run: npx tsx --test src/lib/trust/owner-made-state.test.ts

/** Top-level record fields no file, card or at-rest row may hand us. */
export const OWNER_MADE_TOP_LEVEL = [
  'owner_verify',
  'trusted',
  'trusted_since',
  'verified_at',
  'mutual',
  'they_trust',
  'distress_inbound',
] as const;

/** The same state when it rides inside `metadata` (the edge projection reads both places). */
export const OWNER_MADE_IN_METADATA = ['owner_verify', 'distress_inbound', 'they_trust'] as const;

type Bag = Record<string, unknown>;
const isBag = (v: unknown): v is Bag => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * A copy of `record` with every owner-made field removed, and how many were present. A claimed grant (trust_level 'trusted' or 'verified')
 * becomes 'known'; a claimed legacy `verification` is reset to none. Nothing else is touched. Pure: the input is never changed.
 */
export function stripOwnerMadeState<T extends object>(record: T): { clean: T; stripped: number } {
  const clean: Bag = { ...(record as Bag) };
  let stripped = 0;
  for (const k of OWNER_MADE_TOP_LEVEL) {
    if (k in clean && clean[k] !== undefined) stripped++;
    delete clean[k];
  }
  if (clean.trust_level === 'trusted' || clean.trust_level === 'verified') {
    clean.trust_level = 'known';
    stripped++;
  }
  const v = clean.verification;
  if (isBag(v) && v.method !== undefined && v.method !== 'none') {
    clean.verification = { method: 'none', verified_at: null };
    stripped++;
  }
  if (isBag(clean.metadata)) {
    const meta: Bag = { ...clean.metadata };
    for (const k of OWNER_MADE_IN_METADATA) {
      if (k in meta && meta[k] !== undefined) stripped++;
      delete meta[k];
    }
    clean.metadata = meta;
  }
  return { clean: clean as T, stripped };
}

/** What the OTHER side said, kept in the same list: it isn't the owner's to end. */
const SAID_BY_THEM: readonly string[] = ['mutual', 'they_trust', 'distress_inbound'];

/**
 * The patch that ends what the OWNER had checked and given on this record: the Verify stamp in both places, the legacy verification and every spelling of a grant, taken from the one list
 * above. What the other side said stays, and so does everything else. A field that goes is present as undefined, so a merge over the stored row drops it. Pure.
 */
export function withoutVerifyAndTrust<T extends object>(record: T): Partial<T> {
  const was = record as Bag;
  const patch: Bag = { ...(stripOwnerMadeState(record).clean as Bag) };
  for (const k of OWNER_MADE_TOP_LEVEL) patch[k] = SAID_BY_THEM.includes(k) ? was[k] : undefined;
  if (isBag(was.metadata) && isBag(patch.metadata)) {
    for (const k of OWNER_MADE_IN_METADATA) if (SAID_BY_THEM.includes(k) && k in was.metadata) patch.metadata[k] = was.metadata[k];
  }
  return patch as Partial<T>;
}

const stampAt = (rec: unknown, where: 'top' | 'meta'): unknown => {
  if (!isBag(rec)) return undefined;
  return where === 'top' ? rec.owner_verify : isBag(rec.metadata) ? rec.metadata.owner_verify : undefined;
};

/** True when the record carries a stamp in either place. */
export function carriesOwnerStamp(record: unknown): boolean {
  const top = stampAt(record, 'top');
  const meta = stampAt(record, 'meta');
  return (top !== undefined && top !== null) || (meta !== undefined && meta !== null);
}

/** A stamp reduced to its named fields, as strings. Absent is the empty string; a field that is not a string cannot equal one that is. */
function stampKey(stamp: unknown): string {
  if (stamp === undefined || stamp === null) return '';
  if (!isBag(stamp)) return '\u0000not-an-object';
  return JSON.stringify([stamp.owner_verified_at, stamp.method, stamp.fingerprint, stamp.current_fp].map((f) => typeof f === 'string' ? f : null));
}

/**
 * Whether a write changes the stamp: equality on the named fields as strings, in both places, never a general deep compare. A stamp that is
 * added, removed or different in any named field is a change; an extra unnamed field on an unchanged stamp is not (no reader looks at it).
 */
export function ownerStampChanged(existing: unknown, next: unknown): boolean {
  return stampKey(stampAt(existing, 'top')) !== stampKey(stampAt(next, 'top'))
    || stampKey(stampAt(existing, 'meta')) !== stampKey(stampAt(next, 'meta'));
}
