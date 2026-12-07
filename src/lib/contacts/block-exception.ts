// src/lib/contacts/block-exception.ts
// The one exception to "a keyed row whose fingerprint does not bind to its key cannot be updated". A row stored by an older build can hold a fingerprint that no longer binds to its key;
// the store refuses every update of it, so a Block could not even set the blocked flag, and an owner could not make that choice about someone in their own book. The binding check exists to
// stop a forged contact being stored or trusted; refusing a Block protects nobody. So an update that is EXACTLY the Block patch, applied to the row the write read, is allowed through it.
// Nothing else is: a rename, a key change, trust up, an Unblock, a demotion alone, or a Block with anything riding along.
//
// The comparison is strict: field by field over the union of both records' keys, deep, key presence included, array order included. The merge the store runs adds no bookkeeping field
// (`{ ...existing, ...patch, id }`), so the list of fields the comparison may skip is EMPTY. It is a named constant and a test pins it empty, so widening it is a reviewed change.
import type { ContactRecord } from '@/lib/identity/client-store';
import { blockPatch } from '@/lib/contacts/metadata-patches';

export const BLOCK_EXCEPTION_IGNORED_FIELDS: readonly string[] = [];

// An object counts as an object only if it is a plain one (its prototype is Object.prototype or null). Anything else (a Date, a Map, a class instance, a boxed string, an object with a
// toJSON) is compared by IDENTITY, so it can never equal a plain value that merely looks like it: what is stored is what was compared.
const isPlain = (x: unknown): x is Record<string, unknown> => {
  if (typeof x !== 'object' || x === null) return false;
  const proto = Object.getPrototypeOf(x);
  return proto === Object.prototype || proto === null;
};
const own = (o: object, k: PropertyKey): boolean => Object.prototype.hasOwnProperty.call(o, k);

function sameDeep(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (own(a, i) !== own(b, i)) return false; // a hole is not a value
      if (own(a, i) && !sameDeep(a[i], b[i])) return false;
    }
    return true;
  }
  if (isPlain(a) && isPlain(b)) {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      if (own(a, k) !== own(b, k) || !sameDeep(a[k], b[k])) return false; // key presence is by OWN property
    }
    return true;
  }
  return Object.is(a, b);
}

/** True iff `next` is exactly `existing` with the Block patch applied. `existing` must be the row the compare-and-swap read inside the write, never a record a caller hands in. */
export function isExactBlockUpdate(existing: ContactRecord, next: ContactRecord): boolean {
  const expected: Record<string, unknown> = { ...existing, ...(blockPatch(existing, true) as object), id: existing.id };
  const got: Record<string, unknown> = isPlain(next) ? { ...(next as unknown as Record<string, unknown>) } : { __notPlain__: true };
  for (const k of BLOCK_EXCEPTION_IGNORED_FIELDS) { delete expected[k]; delete got[k]; }
  return sameDeep(expected, got);
}
