// src/lib/claim-gates.ts
//
// CLAIM GATES — the honesty-gate made systematic (Archie #129179: "governance-as-architecture").
//
// A claim gate is ONE honest boolean answering "is this capability REAL yet?" — imported by BOTH:
//   • the user-facing copy  → show the true claim only when the gate is true, else the honest hedge
//   • the CI launch_claim_sweep → assert no surface claims a capability the gate says isn't live
// One source of truth, no per-surface divergence, self-flips WITH the wire (never ahead of it).
//
// PATTERN — mirrors components/biometric/biometric-seam.ts `isBiometricSeamLive`, which Archie cleared
// in #101 as "the do-no-harm fix, done right": each gate is an honest CONSTANT tied to the wire by
// comment and GUARDED by claim-gates.test.ts (asserting false). It is deliberately NOT a runtime probe.
// The test prevents a premature/dishonest flip: whoever wires the capability flips the constant AND
// updates the test in the same change, so CI enforces copy ⇔ reality.

import { isDevBuild } from './satellite/satellite-base-url';
import { isKnowLive } from './trust/know-live';

// The honest-signal barrel: re-export the biometric gate so every claim gate imports from ONE module.
// (biometric-seam exports pure, node-safe helpers — no JSX — so this is a plain function re-export.)
export { isBiometricSeamLive } from '../components/biometric/biometric-seam';
// Trust lines as the trust map's trust layer: its body lives beside the pure chord code that reads it (see that module).
export { isTrustLinesLive } from './trust/trust-lines-live';
export { isKnowLinesLive } from './trust/know-lines-live';
export { isKnowLive } from './trust/know-live';

/**
 * ML-KEM-1024 post-quantum ENCRYPTION (encapsulation) is wired into the send/seal path.
 *
 * FALSE today, for the OPEN side. The SEND side is hybrid: notes, contact updates and joiner responses seal
 * with X25519 + ML-KEM-1024 and refuse without a recipient ML-KEM key (seal-no-downgrade.test.ts,
 * seal-primitives-no-downgrade.test.ts S1/S2/S5). It stays false because the open side still accepts
 * classical envelopes and receipts are a separate path. Flip only when both close (and update
 * claim-gates.test.ts).
 */
export function isPQEncapLive(): boolean {
  return false;
}

/**
 * ML-DSA-87 post-quantum SIGNING is wired into the identity/card-sign path.
 *
 * FALSE today: `buildSignedIdentityCard()` signs classical-only (does not thread pqSigningSecretKey →
 * SUITE_CLASSICAL). Cards carry a pq_sig public key but are not PQ-signed.
 * Flip to true WITH the card-sign path threading the PQ secret (and update claim-gates.test.ts).
 */
export function isPQSignLive(): boolean {
  return false;
}

/**
 * Post-quantum TRANSPORT WIRE for PSI DISCOVERY is live — the /initiate exchange rides an
 * ML-KEM-1024 + X25519 hybrid envelope. psi-wire-seal.ts wraps every PSI body BY CONSTRUCTION (no gate);
 * apex-proven-live on the deployed edge (session 836a17cd — satellite mandates a 1568B ML-KEM key,
 * decaps+opens every exchange). Use this ONLY for the "PQ-blinded mutual discovery" claim.
 *
 * Tied to `isPSIDiscoveryLive` so the PQ-discovery CLAIM graduates ATOMICALLY with the discovery feature
 * (never advertised while discovery is dark) — the single flip (isPSIDiscoveryLive false→true) lights
 * both; there is NO second runtime flag. (A flipper must update BOTH test assertions — see claim-gates.test.ts.)
 *
 * NOT a blanket "post-quantum protected" claim. MESSAGING PQ (encrypt-to-contact + card-sign) is SEPARATE
 * and HELD — `isPQEncapLive` / `isPQSignLive` (both false). A future blanket messaging-PQ claim must
 * compute `isPQEncapLive() && isPQSignLive()` directly, NOT this gate. Decoupled from that messaging AND
 * per the #572/apex claim-gate review (Flint/Archie/Hypatia): the old `encap && sign` derivation was a
 * conflation trap — it would have under-claimed the real, live discovery-wire PQ, or tempted a messaging
 * over-claim to light it. This gate claims exactly what's proven: the discovery transport wire is PQ.
 */
export function isPQWireLive(): boolean {
  return isPSIDiscoveryLive();
}

/**
 * PSI mutual-contact DISCOVERY (the KNOW-layer "trust map") is wired end-to-end and LIVE (dev).
 *
 * TRUE ONLY in a DEV build (see the BUILD-TIME note below; prod has no satellite pin yet).
 * Was an unconditional true from the dev flip (2026-10-04): startKnowLayerSync runs; the client wire-in (per-peer blinder
 * persisted on the contact record → initiator completes on a later tick → mutual set applied;
 * forward-revocation on retract) is active. Graduated on: piece-1 two-layer reveal + edgeTrusted
 * single-helper (flip-gate #1 closed), the e2e verify (determinism / unlinkability / set-change→
 * new-session / stateless-reload), Flint's at-rest-blinder co-verify, and Peter's informed reconfirm.
 * SCOPE (honest): block≡offline is DIRECT-block only; mutual-mediated/transitive block (#156420) is
 * piece-2, NOT yet live — copy says "blocked directly," not "fully blocked." PROD stays separately gated.
 *
 * BUILD-TIME (Archie #2588 / #2601, Flint #2583): the satellite key pin (psi-wire-seal.ts) is the DEV satellite's, so a prod build can never
 * complete a PSI sync, yet it would still POST the user's fingerprint + sign pubkey to /bind on every tick and claim PQ discovery. It is live only
 * in a DEV build (NEXT_PUBLIC_SVRNTY_DOMAIN starts "dev.", inlined at build time), via the SAME isDevBuild predicate the /api/satellite proxy fence
 * uses, so the two gates cannot disagree. An unset or unknown domain is prod and fails closed (dark). The registry rows are "env".
 */
export function isPSIDiscoveryLive(): boolean {
  return isDevBuild(process.env.NEXT_PUBLIC_SVRNTY_DOMAIN);
}

/**
 * PSI MUTUAL-MEDIATED / TRANSITIVE block (#156420) — "piece-2 mutual-block" — is wired end-to-end and live.
 *
 * FALSE today: the spine MECHANISM (visible-affirm §F1 payload, durable durable_id-keyed suppression-record,
 * viewer-side held-affirmatives + the read-time reveal AND-gate) is BUILT + unit-green, but the emit/poll
 * transport (Athena's shared /onion module) + the receive-path are NOT wired — so no affirmatives flow, the
 * gate is INERT and under-reveals BY CONSTRUCTION. isPSIDiscoveryLive's scope stays honest: block≡offline is
 * DIRECT-block only; the TRANSITIVE/mutual-mediated block graduates on THIS flag. The reveal AND-gate in the
 * trust map is applied ONLY when this is true (flag-off ⇒ current ungated behavior, no regression).
 *
 * Flip to true ONLY when: emit+receive land over the shared transport, the §F3 churn-test matrix is GREEN
 * (Flint co-verify: zero-emit-to-suppressed across {rotation,rebuild,transfer}×{person,group,global} +
 * positive control), Hypatia's claims-contract holds (cadence-indistinguishable / latency ≤ 20min /
 * no-re-assert-to-suppressed), G8 (#872) merged: a restored person can become visible again, registerPiece2GenesisInit() is called once from the app bootstrap, so a new identity starts with an explicit empty record, and Peter GOs. (A flipper MUST update claim-gates.test.ts.) Copy: "stops
 * newly surfacing you, including through mutual friends" only when true — until then, "blocked directly."
 */
export function isPiece2MutualBlockLive(): boolean {
  return false;
}

/**
 * MUTUAL-TRUST AFFIRMATION WIRE is live end-to-end.
 *
 * FALSE, and there is no wire behind it: #593 removed the affirmation transport (trust-affirm-seal /
 * -transport and their callers). The gate stays only as the COPY SWITCH for G-6 (claim-registry.json):
 * every "trust is mutual" style string must sit in its true arm, so today users see the honest
 * "Mutual confirmation is coming" arm (TrustMap empty state; Flint lane:svrnty #136 lockstep, #436 ruling).
 * Flip to true ONLY when a reviewed affirmation wire exists AND a two-seat e2e proves the edge flips to
 * "Mutual" in a real browser, @Flint-reviewed, together with claim-gates.test.ts (that lockstep turns a
 * premature flip RED).
 */
export function isMutualTrustWireLive(): boolean {
  return false;
}

/**
 * #822 (a): the BEACON trust wire (the client's trust, untrust, block and remove hooks and the slow renew loop) is switched on. DARK by default.
 *
 * TRUE only when BOTH hold: (1) a DEV build, by the SAME isDevBuild predicate as isPSIDiscoveryLive and the /api/satellite proxy fence (domain
 * "dev.*", inlined at build time; an unset or unknown domain is prod and fails closed), and (2) an explicit opt-in, NEXT_PUBLIC_BEACON_LIVE === 'true'
 * (inlined at build time; unset, 'TRUE', '1' and anything else are OFF). Read as a STATIC `process.env.NEXT_PUBLIC_*` reference so Next inlines it.
 *
 * It is NOT isMutualTrustWireLive. That one stays false: it is the copy switch for "trust is mutual" strings, and flipping it needs reviewed evidence.
 * With this false the beacon client must make ZERO requests (counted from outside the page). No registry row: no user-facing copy depends on it.
 * A dev build only gets the flag if its build passes NEXT_PUBLIC_BEACON_LIVE (a build arg, like the domain): deployment config, not this file.
 */
export function isBeaconWireLive(): boolean {
  return isDevBuild(process.env.NEXT_PUBLIC_SVRNTY_DOMAIN) && process.env.NEXT_PUBLIC_BEACON_LIVE === 'true';
}

/**
 * LENSES v1.3 — per-recipient lens delivery (sealed per-recipient method payloads, the
 * recipient→lens device-local record, the send filter, the Revise view) is live end-to-end.
 *
 * FALSE today: the mechanism is BUILT under src/lib/lenses/* (lens-wire codec, lens-grants store,
 * lens-send composer, lens-consume seam, lens-plan + the Revise view) under the lenses v1.3
 * contract, but it is a DRAFT — no runtime wiring calls it, no deploy.
 * Flip to true ONLY when the wiring lands (hello emit + consume seam in live-book-poll + the Revise
 * view mounted) AND a two-identity browser run is verified, and update claim-gates.test.ts.
 * The "Extra methods stay on this device…" line (R6) is gated on THIS flag.
 */
export function isLensDeliveryLive(): boolean {
  return false;
}

/**
 * Runtime relay switch (Settings → Relay → migrateRelay) is live end-to-end.
 *
 * FALSE today: the glass (validate / confirm / progress / incomplete-state) is built. The fleet
 * seams are not — #236 `migrateRelay` is still landing, and the config override + card re-sign
 * have no production callers. Flip to true WITH registerRelayMigrate + those three seams, and
 * update claim-gates.test.ts in the same change.
 */
export function isRelayMigrateLive(): boolean {
  return false;
}

/**
 * PASS EXCHANGE (M1j-M5): the joiner's Accept makes a set (a pass issued to the giver, its id and seq, and the pair key K), commits it with the contact, and
 * carries it in the answer.
 *
 * FALSE in every shipped app: the value is Know's one switch (trust/know-live.ts), so a set is never made without the gated mailbox that carries it. While false, the
 * Accept makes NO set, writes no pass and carries none: the sheet and the contact work as approved, and the answer leaves without a set (plan v8, the "old joiner" row).
 */
export function isPassExchangeLive(): boolean {
  return isKnowLive();
}

/**
 * One-time meeting-mailbox invites: the joiner answers through the invite's own mailbox.
 *
 * FALSE today: the joiner-side implementation is built behind this switch, but the giver's minting/collection side is not
 * shipped, so no production path may use it yet. Flip only with the giver side and its two-browser proof, and update
 * claim-gates.test.ts in the same change.
 */
export function isMeetingInviteLive(): boolean {
  return false;
}

/**
 * Keys made from the recovery words AND a second secret that lies only in the backup (vault-secret.ts).
 *
 * FALSE. Both halves of the backup file without keys are in: making it (sync/vault-v5.ts) and coming back from it, and a lost file key can be made again. Not on
 * before these are: one list of everything an owner stores, a password change that seals all of it again, and the words opening a phone whose
 * password is forgotten. With it on, "words, no file" is refused, because the words can't tell whether a second
 * secret exists and would make OTHER keys. Once it has been on for people it can't simply go off again. Only MAKING is switched: a backup that holds
 * the secret restores either way. Read by the two sign-ups and by that refusal, nobody else (claim-gates.test.ts).
 */
export function isTwoHalfKeysLive(): boolean {
  return false;
}
