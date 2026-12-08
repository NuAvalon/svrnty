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
