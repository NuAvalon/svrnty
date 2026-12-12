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
  // The owner's consent to be revealed: the edge reads these at the top level BEFORE it reads metadata.share_settings, so a row that
  // holds no key could otherwise enrol its own key in the Know set.
  'open_visibility',
  'trust_visibility',
] as const;

/** The same state when it rides inside `metadata` (the edge projection reads both places). */
export const OWNER_MADE_IN_METADATA = ['owner_verify', 'distress_inbound', 'they_trust'] as const;

/**
 * The share settings that GRANT a reveal. A row at rest or in a file may not carry one: each is set to false. A restriction it carries
 * (per_contact_private, share_card off) is left as it was, because a file may only tighten.
 */
export const CONSENT_GRANT_SHARE_KEYS = ['open_visibility', 'trust_visibility', 'share_trusted_circle', 'share_groups'] as const;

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
  // A restriction only counts at the top level when it is true. The edge reads the top level BEFORE metadata.share_settings (`??`), so a planted
  // top-level `false` would hide a nested `true`: a restriction removed. Dropping it lets the nested value govern; a truthy one stays (it tightens).
  if ('per_contact_private' in clean && !clean.per_contact_private) {
    if (clean.per_contact_private !== undefined) stripped++;
    delete clean.per_contact_private;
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
    if (isBag(meta.share_settings)) {
      const ss: Bag = { ...meta.share_settings };
      for (const k of CONSENT_GRANT_SHARE_KEYS) {
        if (ss[k] !== undefined && ss[k] !== false) { ss[k] = false; stripped++; }
      }
      meta.share_settings = ss;
    }
    clean.metadata = meta;
  }
  return { clean: clean as T, stripped };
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
  return [stamp.owner_verified_at, stamp.method, stamp.fingerprint].map((f) => (typeof f === 'string' ? `s:${f}` : '\u0000')).join('|');
}

/**
 * Whether a write changes the stamp: equality on the named fields as strings, in both places, never a general deep compare. A stamp that is
 * added, removed or different in any named field is a change; an extra unnamed field on an unchanged stamp is not (no reader looks at it).
 */
export function ownerStampChanged(existing: unknown, next: unknown): boolean {
  return stampKey(stampAt(existing, 'top')) !== stampKey(stampAt(next, 'top'))
    || stampKey(stampAt(existing, 'meta')) !== stampKey(stampAt(next, 'meta'));
}
