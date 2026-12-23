// src/lib/sync/future-type.ts
// Forward compatibility of the receive path. A body that OPENS and names a wire type this build does not have is a newer client's frame,
// not a message that failed: the consume path records it as the NON-MESSAGE reason 'future-type' (dead-letter.ts), so an old build never
// shows "N messages couldn't be opened" for it. Pure: no I/O, and the type string is only tested, never kept.

import { HANDLED_WIRE_TYPES } from './wire-types';

/** svrnty-<name>-v<n>: lower-case name parts joined by '-', a version of at most 4 digits. */
const WIRE_TYPE_SHAPE = /^svrnty-([a-z0-9]+(?:-[a-z0-9]+)*)-v([0-9]{1,4})$/;
const MAX_TYPE_LENGTH = 64;

/** HANDLED_WIRE_TYPES (wire-types.ts) is the one list of types this build routes. One of these reaching the catch-all means its own seam
 * REFUSED it, which keeps that seam's reason (counted, as before): a handled type is never hidden as future-type. */
export { HANDLED_WIRE_TYPES };

/**
 * Families whose frames ARE messages. A later version of one is still a message this device could not read, so the user stays told
 * (counted, a "couldn't be opened" line): only non-message families go quiet. A family is matched as an ANCHORED PREFIX of the name:
 * 'note' = svrnty-note-v<n> or svrnty-note-<more>-v<n> (svrnty-note-group-v1 counted), never svrnty-notebook-v1. The naming rule that makes
 * this safe on builds already installed is in wire-types.ts.
 */
export const MESSAGE_WIRE_FAMILIES: ReadonlySet<string> = new Set<string>(['note']);

/** True when the type's name part (svrnty-<name>-v<n>) is a message family itself or starts with one followed by '-'. */
export function isMessageFamily(name: string): boolean {
  for (const fam of MESSAGE_WIRE_FAMILIES) if (name === fam || name.startsWith(fam + '-')) return true;
  return false;
}

/** True only for an opened plain object whose `type` is a well-formed svrnty wire type that is neither handled here nor a message family. */
export function isFutureWireType(body: unknown): boolean {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return false;
  const t = (body as Record<string, unknown>).type;
  if (typeof t !== 'string' || t.length > MAX_TYPE_LENGTH) return false;
  const m = WIRE_TYPE_SHAPE.exec(t);
  if (!m) return false;
  if (HANDLED_WIRE_TYPES.has(t)) return false;
  return !isMessageFamily(m[1]);
}
