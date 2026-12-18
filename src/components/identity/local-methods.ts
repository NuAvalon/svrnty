/**
 * Local-only drafts for Signal / Site until contact.update allowlist grows.
 * Email stays on identity.identity.email (existing field).
 * Never put this bag on the wire — local UX only.
 *
 * Held sealed at rest (client-store 'local-methods' row) and in memory only while unlocked (owner-data.ts). Locked or not loaded: empty, and a save is refused.
 * The old plaintext key `svrnty.local-methods.<hex>` is moved into the sealed row on the first unlocked load, then removed.
 */

import { readOwnerRow, saveOwnerRow, type OwnerRowSpec } from '@/lib/identity/owner-data';
import { OWNER_DATA_LEGACY_PREFIX } from '@/lib/identity/owner-data-legacy';

export type LocalMethodsBag = {
  signal?: string;
  site?: string;
};

// The old plaintext key was `svrnty.local-methods.` + the fingerprint's hex digits, lower-cased (read only by the migration in owner-data.ts).
const legacyIdFor = (fingerprint: string) => fingerprint.replace(/[^0-9a-fA-F]/g, '').toLowerCase();

/** Strict reader for a stored bag: an object; only string signal / site are kept. Anything else is refused (null). */
export function parseLocalMethods(x: unknown): LocalMethodsBag | null {
  if (!x || typeof x !== 'object' || Array.isArray(x)) return null;
  const o = x as Record<string, unknown>;
  const out: LocalMethodsBag = {};
  if (typeof o.signal === 'string') out.signal = o.signal;
  if (typeof o.site === 'string') out.site = o.site;
  return out;
}

export const LOCAL_METHODS_ROW: OwnerRowSpec<LocalMethodsBag> = {
  row: 'local-methods',
  empty: () => ({}),
  parse: parseLocalMethods,
  legacyPrefix: OWNER_DATA_LEGACY_PREFIX['local-methods'],
  legacyId: legacyIdFor,
};

export function loadLocalMethods(fingerprint: string): LocalMethodsBag {
  return readOwnerRow(LOCAL_METHODS_ROW, fingerprint).value;
}

function mergeLocalMethods(held: LocalMethodsBag, patch: LocalMethodsBag): LocalMethodsBag {
  const next = { ...held, ...patch };
  // Drop empty strings
  if (next.signal !== undefined && !next.signal.trim()) delete next.signal;
  if (next.site !== undefined && !next.site.trim()) delete next.site;
  if (next.signal === undefined) delete next.signal;
  if (next.site === undefined) delete next.site;
  return next;
}

/** Apply a patch (rebased onto the stored bag when it is written). Refused while locked or not loaded: the held bag is returned unchanged. */
export function saveLocalMethods(fingerprint: string, patch: LocalMethodsBag): LocalMethodsBag {
  return saveOwnerRow(LOCAL_METHODS_ROW, fingerprint, (held) => mergeLocalMethods(held, patch)).value;
}
