// src/lib/trust/know-lines-live.ts
import { isKnowLive } from './know-live';

/**
 * KNOW LINES are the trust map's Know layer. FALSE in every shipped app: the value is Know's one switch (know-live.ts).
 *
 * When true, the Know chords between my contacts come ONLY from the ties in the tables my contacts sent me (know-ties.ts:
 * a pair is there when each of the two shows the other, to me), and the older disclosed_circle path is not read at all
 * (peer-trust-chords.ts witnessedPeerChords). The trust layer is the same either way.
 *
 * Its own module, so the pure chord code can read it without the claim-gates barrel (which pulls in the client store).
 * claim-gates.ts re-exports it, and claim-gates.test.ts holds it false.
 *
 * Flip to true ONLY when the whole path is wired and reviewed: the carrier runs in the app, the ties are rebuilt from the
 * stored tables after unlock, the app hands them to the trust map and again when they change, plus a browser run with
 * three identities. Update claim-gates.test.ts in the same change.
 */
export function isKnowLinesLive(): boolean {
  return isKnowLive();
}
