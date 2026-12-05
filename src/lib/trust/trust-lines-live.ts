// src/lib/trust/trust-lines-live.ts
/**
 * TRUST LINES are the trust map's trust layer. FALSE today.
 *
 * When true, the trust chords between my contacts come ONLY from my lit trust lines (trust-line-matcher litLines over
 * the held tables of the senders I allow), and the older they_trust / metadata.they_trust / peer_mutual path is not
 * read for the trust layer at all (peer-trust-chords.ts witnessedPeerChords). Know chords are the same either way.
 *
 * Its own module, not a body in claim-gates.ts, so the pure chord code can read it without importing the claim-gates
 * barrel (which pulls in the biometric seam and the client store). claim-gates.ts re-exports it, and claim-gates.test.ts
 * holds it false.
 *
 * Flip to true ONLY when the whole path is wired and reviewed: the roll clock and paced send, the receive seam that
 * accepts tables, the read with the allowed-sender set, and the trust map passing those lit lines in, plus a
 * two-identity browser run. Update claim-gates.test.ts in the same change.
 */
export function isTrustLinesLive(): boolean {
  return false;
}
