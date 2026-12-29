// src/lib/sync/wire-types.ts
// The ONE list of top-level wire `type` values this build's receive path routes, each with the consume seam (a ConsumeDeps key) whose own
// parser takes it. The forward-compat check (future-type.ts) reads this list; wire-types-route.test.ts ties it to the real routes both ways:
// every listed type reaches its seam (never 'future-type', never the catch-all), and every typed seam in consumeOne and every exported
// *_WIRE_TYPE constant is listed. A new wire type = one entry here + its seam, in the same change: either alone fails the pin.
//
// NAMING RULE (proposed, not yet adopted): ANY future wire type that carries something a PERSON sent MUST be named
// svrnty-note-<x>-v<n>. Builds already installed count every svrnty-note-* frame they can't read ("couldn't be opened") and let every
// other unknown type go quiet (future-type.ts), so a person's message under any other name would vanish from an old build without a line.

import type { ConsumeDeps } from './consume-mailbox';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import { RECEIPT_V1_WIRE_TYPE } from '@/lib/messaging/receipt-wire-v1';

export type SeamKey = keyof ConsumeDeps;

/** type -> the seam that routes it. */
export const ROUTED_WIRE_TYPES: Readonly<Record<string, SeamKey>> = Object.freeze({
  [NOTE_WIRE_TYPE]: 'note',
  [RECEIPT_V1_WIRE_TYPE]: 'receipt',
});

/** Seams that route by their own SHAPE, with no top-level `type` (a joiner reply's envelope, a lens cell): never in the list above. */
export const UNTYPED_SEAMS: ReadonlyArray<SeamKey> = Object.freeze(['joiner', 'lens'] as SeamKey[]);

/**
 * Seams asked on the v2 mailbox only. The giver's set names a type (svrnty-giver-set-v1), and that type is NOT in the list above on purpose: on the v1 mailbox it is not routed, and
 * a listed type that no seam takes would be counted as a message that couldn't be opened. Unlisted, it goes quiet there (future-type.ts).
 */
export const V2_ONLY_SEAMS: ReadonlyArray<SeamKey> = Object.freeze(['giverSet', 'carrier'] as SeamKey[]);

/** The types this build handles, read by the forward-compat check. */
export const HANDLED_WIRE_TYPES: ReadonlySet<string> = new Set<string>(Object.keys(ROUTED_WIRE_TYPES));
