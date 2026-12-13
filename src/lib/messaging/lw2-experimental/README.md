# lw2-experimental — Light-Wire v2 codec PoC (dark-flagged)

Implements `docs/light-wire-v2-framing-spec-2026-12-08.md` (@072f5dd, loom
`task/light-wire-pq-framing-001`) as an **isolated, dark-flagged** module on
`exp/12-22-perf-lw2`. Nothing in production paths imports this directory.
PR-only; never merge to `dev`/`main` without Flint/Archie/Athena/Peter review.

## What's real vs what's a stand-in (claim-honesty)

| Component | Status |
|---|---|
| CBOR definite-length subset (`cbor.ts`) | **Real** — the production codec shape; indefinite/tag/float rejected |
| Frame taxonomy + encode/decode (`lw2-frame.ts`) | **Real** — wire-exact per spec §2–§3 |
| `epoch_id` derivation, chunk reassembly bounds | **Real** — spec §4, §3.4 verbatim |
| Session state machine (`lw2-session.ts`) — elision fail-closed, canonical-once, NACK rules, ΔT‖K+kick trigger, lower-fp initiation, ΔT_init deadlock detector | **Real logic** — the spec's contribution |
| `pocCrypto` message keys (HKDF over an injected session secret) | **PoC stand-in** — NOT the fleet TripleRatchet; real chain keys land via `Lw2Crypto` provider at Autobots wiring |
| `verifyCardSig` in `pocCrypto` | **PoC stand-in** — leg presence+shape only; real digest-sig verify = `roll-frame.ts` pattern at wiring |
| AES-256-GCM seal/open | **Real** — calls fleet `kdf.ts`, nothing reimplemented |

## Conformance

`lw2-experimental.test.ts` runs all 10 fail-closed vectors V1–V10
(`npx tsx --test src/lib/messaging/lw2-experimental/lw2-experimental.test.ts`) —
**10/10 pass**.

## Bench (`npx tsx src/lib/messaging/lw2-experimental/lw2-bench.ts`)

Measured on this branch: `CTRL-CARD` ≈9.0KB · `CTRL-EPOCH` ≈3.2KB ·
`DATA` = pt + **50B** · LoRa-safe text **~150B** @200B margin · steady-state
~**244×** smaller than the faithful legacy v0 note shape (~22KB measured).
CPU: `encodeData` ≈1.5ms (AEAD-bound), frame encode 0.07ms.

## Boundary note

Crypto logic is composed, never authored: AES-GCM via `@/lib/crypto/kdf`,
HKDF/SHA-256 via `@noble/hashes`. The ratchet *design* (chain keys, KEM
schedule, real card verification) remains fleet-owned — this module proves the
framing/session rules fail closed, nothing more.

## Athena-review amendment pass (2026-12-13, C3/C5/C6/C7)

Following the claude-fleet security review (note_d725dd1b-52bd-498b-bd36-cdbf4822eb3f, 2026-12-12), this
branch now carries the accepted LW2 amendments:

| Item | What changed | Status |
|---|---|---|
| **C5** CBOR off the hot path | DATA frames are a fixed flat layout `[0x02][0x03][tag:8][n:u32BE][nonce:12][ct]` — no parser on the hot path; CBOR definite-length remains for control frames only. CBOR-shaped DATA is refused (`data-must-be-flat`) | Implemented, V11 |
| **C7** epoch_id linkability | DATA frames carry a derived on-air `airtag = SHA256("svrnty:lw2:airtag:v1" ‖ epoch_id ‖ dir ‖ 0x00)[0:8]` instead of the raw epoch_id; AEAD AAD binds `(epoch_id ‖ tag)`. Raw epoch_id nowhere on the wire; tag rotates per epoch, separates per direction | Implemented, V12 |
| **C6** MAX_SKIP no-state-change | skip-beyond-cap refusal provably mutates no state (recvN/lastN/epoch untouched; next valid frame still decrypts); n is u32 by flat-layout construction | Implemented, V13 |
| **C3** NACK amplification | card serves budgeted (2 per 5min window, then silent drop, refill after cooldown); NACK emissions cooldown-limited (1s per want-kind — garbage spray cannot fountain NACKs) | Implemented, V14/V15 |

**Honest residuals (not fixed here):** within-epoch linkability of DATA frames
is inherent (radio timing + constant per-epoch tag — same class as WireGuard
receiver indices); the pre-session control plane remains unauthenticated, so
C3 is rate-limiting, not authentication — the durable fix (AEAD'd control post-
bind, bounded GATT pre-session writes) is spec-v2 + Android-plugin work;
mesh-layer rotating aliases (A1) are the mesh spec's revision, not this module's.

Conformance: **15/15** vectors pass (V1–V10 amended + V11–V15 new).
Bench after amendment: DATA overhead **42B** (was 50B CBOR), steady-state
~**268×** smaller than legacy v0.

## Flint v1 review fixes (2026-12-13, R-series)

Flint's review of the resync machine (@5b0ffed7, carried by athena 17:41Z)
produced 8 findings; the v1 fixes landed here the same day:

| Finding | Fix | Vector |
|---|---|---|
| **R2** rollback+replay — older epoch re-accepted, recvN resets | monotone per-creator counter sealed in inner field 14; seen-set of past epoch ids; older/seen → drop | V16 |
| **R8** resend never works — rebuilt material fails id recompute | verbatim resend of the original wire bytes | V17 |
| **R9** NACK names wrong epoch + staleness check kills recovery | resend is always the CURRENT epoch; unmatched airtag carried in NACK field 12 for diagnostics | V17 |
| **R4** type confusion — epoch ct rewraps as DATA n=0 | control frames open under a separate `'ctrl'` key label + structured AAD (type ‖ epoch_id) — distinct key AND distinct AAD | V19 |
| **R11** rebind — any valid card replaces peerCard | peer fp pinned at construction or first bind; foreign-fp card dropped even with valid sigs | V18 |
| **R1** shared send/recv counter | independent `sendN`/`lastN`; receiving high-n no longer moves sends nor widens the skip cap | V20 |
| **R3** glare — concurrent rotation diverges | deterministic tie-break: lower-fp epoch wins while fresh (<ΔT), higher-fp always yields | V21 |
| **R7** unauthenticated control | partially mitigated by C3 rate-limiting (landed earlier same day); durable fix = AEAD'd control under epoch keys — spec-v2, open | — |

One implementation lesson honestly recorded: inner field 15 (seconds since
epoch, informational) initially carried raw `Date.now()` ms — u32 overflow in
the CBOR subset, caught instantly by the conformance harness (13/15 red).
Seconds-precision fixed it; the harness proving its worth on the very pass
that extended it.

Conformance: **21/21** (V1–V10 amended, V11–V15 C-series, V16–V21 R-series).
