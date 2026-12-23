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

`lw2-experimental.test.ts` currently runs **25 executable tests** — V1–V24
plus the chunk-budget regression — with
`npx vitest run src/lib/messaging/lw2-experimental/lw2-experimental.test.ts`.
Current conformance on this branch: **25/25 pass** (details in the final
section below).

## Bench (`npx tsx src/lib/messaging/lw2-experimental/lw2-bench.ts`)

Measured on this branch: `CTRL-CARD` ≈9.0KB · `CTRL-EPOCH` ≈3.2KB ·
`DATA` = pt + **42B** (`26B` flat header + `16B` AES-GCM tag) · LoRa-safe text **~158B** @200B margin · steady-state
~**244×** smaller than the faithful legacy v0 note shape (~22KB measured).
CPU: `encodeData` ≈1.5ms (AEAD-bound), frame encode 0.07ms.

## Boundary note

Crypto logic is composed, never authored: AES-GCM via `@/lib/crypto/kdf`,
HKDF/SHA-256 via `@noble/hashes`. The ratchet *design* (chain keys, KEM
schedule, real card verification) remains fleet-owned — this module proves the
framing/session rules fail closed, nothing more.

## Snapshot handling and rollback boundary

With real chain keys, the session snapshot is **key material**: it must be
sealed at rest under a device key and never logged. A restored older snapshot
must not deliver a message twice. Production restore therefore requires both a
snapshot sealed at rest under a device key and an external monotone counter
kept outside the snapshot. The current experimental snapshot does not enforce
rollback protection on its own.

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

## Chunk-budget fix + current conformance (2026-12-20 experiment branch)

`chunkFrame` now budgets the actual worst-case definite-length CBOR CHUNK
header instead of the earlier approximate 18B header: **24B** below MTU 280
(where payload lengths remain below 256 bytes) and **25B** at MTU
280 and above (covering multi-byte payload lengths and multi-digit `i`/`nParts`
uints). Every encoded chunk is explicitly asserted against the requested MTU,
and too-small budgets throw `lw2: mtu too small` instead of silently floor-ing
to a one-byte payload.

Current executable conformance on this branch: **25/25 tests pass** —
V1–V24 plus the chunk-budget regression covering MTUs **182, 244, and 512**
with enough payload to force `nParts >= 24` (two-byte CBOR uint indices), each
reassembled byte-for-byte by `ChunkReassembler`.

## Scope & figure reconciliations

- **Legacy size figure (14–16 KB vs 21,962 B):** in `lw2-bench.ts`, the inner
  single-base64 JSON packet (`8,915B` card incl. `4,627B` ML-DSA-87 sig +
  `3,168B` repeated KEM header + metadata) is ~16.45 KB (matching the 14–16 KB
  source audit where classical-only cards ran smaller); the outer `armored`
  double-base64 POST wrapper expands that JSON by ~4/3 to **21,962 bytes**.
- **Framing vs ratcheting (PQXDH / SPQR):** LW2 is strictly a wire-framing
  codec behind the `Lw2Crypto` seam. **PQXDH** (asynchronous prekey-server
  session establishment) and **SPQR** (sparse ongoing PQ ratcheting over an
  established session, no prekey server) are distinct layers; established
  ratcheting alternatives remain under independent evaluation and require
  external assurance + Flint/Athena review before any production crypto claims.

## Meshtastic / LoRa Total-Airtime Comparison (LW2 vs Signal/SPQR Model)

**Provenance & labels:**
- **Build SHA:** `1a95968b` (`exp/android-ble-lw2-mesh`), using **`pocCrypto`**
  (labeled PoC stand-in — NOT production `TripleRatchet` or production SPQR).
- **Exact encoded LW2 sizes (measured at `1a95968b`):** `DATA` (`40B` pt) =
  **82 B** (`42 B` overhead, 1 pkt); `CTRL_SEC` ACK = **63 B** (1 pkt);
  `CTRL_EPOCH` = **3,241 B** → **19 chunks** at `200 B` app MTU (`max 198 B`,
  `last 95 B`); `CTRL_CARD` = **8,990 B** (`8,787 B` PQ keys + ML-DSA-87 sig =
  97.7%) → **52 chunks** at `200 B` MTU (`max 200 B`, `last 37 B`).
- **Signal/SPQR comparator:** rough serialization estimate (**137 B** per DATA
  with a 32 B SPQR chunk) — **modeled estimate, never a measured radio run**.
- **Radio model (modeled LoRa — NOT hardware LoRa):** Semtech SX126x Time-on-Air
  (explicit header, CRC on, preamble 16, `+28 B` Meshtastic OTA + Data protobuf
  header, `200 B` conservative app MTU) under **LongFast** (`SF11 / 250 kHz /
  CR 4/5`, `LDRO off`) and **ShortFast** (`SF7 / 250 kHz / CR 4/5`). Hardware
  measurements exist only for **BLE** (`BENCH_RESULT=PASS` on dual Pixels:
  `14.8 s` cold-start radio time for mutual `CTRL_CARD` + `CTRL_EPOCH` + ACK +
  DATA; `1,156 ms` mean steady-state DATA).
- **Relay multiplier:** on a Meshtastic flood mesh with `R` relaying nodes,
  multiply every channel airtime figure below by **`(1 + R)`** (e.g. `3×` for
  2 relays).

### `tick()` & epoch-renewal audit (`lw2-session.ts`)
- **`tick(now)` has no internal timer** — it is purely caller-driven. Calling it
  on an idle timer with `DEFAULT_EPOCH_CFG.deltaTms = 3,600,000 ms` (1 h) would
  emit a 19-chunk `CTRL_EPOCH` every hour with zero traffic.
- Even when called **only before sending pending traffic**, the `1 h` default
  triggers a full 19-chunk `CTRL_EPOCH` on every check-in spaced >1 h apart.
- **Incomplete renewals & loss:** `makeEpochFrame()` immediately overwrites
  `this.epoch` before `CTRL_ACK`, and `NACK(2)` resends the **entire 19-chunk
  epoch verbatim** (no per-chunk selective NACK). Under `10%` per-packet LoRa
  loss, first-try epoch survival is `0.9^19 = 13.5%` (~7.4 full resends expected
  without selective NACK or FEC), and first-try `CTRL_CARD` survival is
  `0.9^52 = 0.42%`.

### Scenario comparison (modeled LoRa, 0-hop, 0% loss; multiply by `1 + R` for `R` relays)

| Scenario (40 B plaintext) | LW2 (`1a95968b`, `pocCrypto`) | LongFast ToA | ShortFast ToA | SPQR est (`137 B` modeled) | LongFast ToA | ShortFast ToA |
|---|---|---:|---:|---|---:|---:|
| **A1. 4 check-ins (0/6/12/18 h), bidir, `ΔT=1h` default** | 4 epochs + 4 ACK + 4 DATA = **84 pkts** | **153.13 s** | 14.35 s | 4 DATA = **4 pkts** | **5.84 s** | 0.55 s |
| **A2. 4 check-ins (0/6/12/18 h), 1-way, `ΔT=1h` default** | 4 epochs + 4 DATA = **80 pkts** (all un-ACKed) | **149.42 s** | 14.02 s | 4 DATA = **4 pkts** (PQ PCS stalls until reply) | **5.84 s** | 0.55 s |
| **A3. 4 check-ins (0/6/12/18 h), `ΔT=24h` warm epoch** | 4 DATA = **4 pkts** (0 PQ refresh in window) | **4.20 s** | 0.39 s | 4 DATA = **4 pkts** (128 B PQ progress) | **5.84 s** | 0.55 s |
| **A4. 4 check-ins, `ΔT=24h` w/ 1 epoch renewal** | 1 epoch + 1 ACK + 4 DATA = **24 pkts** | **41.44 s** | 3.88 s | 4 DATA = **4 pkts** | **5.84 s** | 0.55 s |
| **B1. 50-msg burst, bidir (`K=50`, 1 epoch)** | 50 DATA + 1 epoch + 1 ACK = **70 pkts** | **89.76 s** | 8.31 s | 50 DATA = **50 pkts** (~1,600 B PQ chunks ≈ half ML-KEM-1024 RT) | **73.01 s** | 6.87 s |
| **B2. 50-msg burst, 1-way (`K=50`, 1 epoch)** | 50 DATA + 1 epoch = **69 pkts** | **88.84 s** | 8.23 s | 50 DATA = **50 pkts** (PQ PCS stalls until reply) | **73.01 s** | 6.87 s |
| **C. Reconnect after 24 h offline (time to 1st msg)** | 1 epoch + 1 ACK + 1 DATA = **21 pkts** | **38.28 s** | 3.59 s | 1 DATA = **1 pkt** (delivers immediately on chain) | **1.46 s** | 0.14 s |
| **D. Cold first-contact over LoRa (mutual cards + epoch)** | 2 cards (104) + 1 epoch (19) + 1 ACK + 1 DATA = **125 pkts** | **238.81 s** | 22.43 s | Prekey/setup outside 137 B DATA model | — | — |

**Apples-to-apples PQ-progress note:** 50 SPQR packets at 32 B/chunk carry
`1,600 B` of sparse PQ material (roughly half of an ML-KEM-1024 EK+CT round-trip
of `3,136 B` before erasure-coding overhead), whereas one LW2 `CTRL_EPOCH`
completes a full ML-KEM-1024 exchange in one burst. Conversely, in a **strictly
one-way** stream, SPQR delivers every message in 1 packet while PQ PCS waits for
a reply; LW2's current single-slot `this.epoch` overwrite stalls subsequent
one-way DATA if any epoch chunk drops.

### ADR recommendation (when full card or epoch should travel over LoRa)
1. **Never send a full `CTRL_CARD` (8,990 B / 52 chunks) over LoRa.** Exchange
   and verify cards out-of-band over **BLE** (hardware-measured `14.8 s` total
   cold-start on dual Pixels) or **internet**, then operate warm over LoRa using
   the locally pinned verified card.
2. **Missing or stale credentials after key rotation — fail closed.**
   `bindCardFrame()` enforces `fromFp === SHA-256(sign‖enc‖kem‖sig)`, requires
   both Ed25519 + ML-DSA-87 legs, and pins `pinnedPeerFp` (`reject:rebind-fp`).
   If a peer's card is missing or rotated out-of-band, reject unverified frames
   and prompt for an explicit BLE/QR/internet re-bind rather than silently
   relaxing verification or serving 52-chunk cards over LoRa.
3. **Do not send monolithic 19-chunk `CTRL_EPOCH` bursts over lossy LoRa at
   short `ΔT`.** Only call `tick()` on pending traffic (never idle), use a
   LoRa-appropriate `ΔT` (`>= 24 h` / message-gated), retain the previous active
   epoch until `CTRL_ACK`, and for LoRa either add **per-chunk selective NACK /
   FEC** or evaluate an **SPQR-class sparse PQ ratchet** behind `Lw2Crypto`.
   Codec framing (`LW2`) and ratchet selection remain strictly separate
   decisions.
