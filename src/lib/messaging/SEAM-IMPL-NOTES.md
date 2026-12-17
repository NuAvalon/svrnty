# transport.deliver() seam — implementation notes for review (mneme, 2026-12-17)

**Branch:** `task/transport-deliver-seam-001` · **Spec:** `pq-groups-ring-channels-spec-2026-12-08` §6, migration step 2 · **Status:** the transport half of the seal-vs-POST split, landed byte-compatibly. Step 1 (`prepareDeposit` extraction) is the next branch — order inverted deliberately, see below.

## What landed

| File | Contents |
|---|---|
| `transport-deliver.ts` | the seam contract: `PreparedDelivery {mailbox_id, bytes}` / `DeliveryReceipt {delivered\|refused\|unconfirmed}` / `DeliverTransport` port — plus `httpRelayTransport`, the first and (so far) only adapter |
| `transport-deliver.test.ts` | 6 byte-compat proofs: POST shape byte-identical, 2xx/4xx/5xx/timeout/network-throw mapping, the hard-race semantic (a signal-ignoring fetch cannot hang the send), byte-passthrough |
| `transport.ts` | the inline POST block of `sendNoteToPeerStaged` replaced by `transport.deliver()` through the default adapter — **the only pre-existing file touched** |

## Byte-compatibility evidence

- `send-outcomes.test.ts` **12/12 unchanged** — including the two pinned user-facing error strings (`answered ${status}` / `did not answer in time`), which the send path now reconstructs from receipt `detail` byte-identically
- `ratchet-send-policy.test.ts` **11/11 unchanged** — the gate→ratchet→sign→seal→POST order pinning
- `send-recipient-gate` 9/9, `thread-activity-send` 2/2, plus the full dependent-test sweep (20 files) — results in the branch history
- zero test files modified; zero behavior intended to change. If a reviewer finds an observable difference, that is a bug in this branch, not an acceptable drift.

## Decisions a reviewer should scrutinize

1. **`detail` on the receipt** (`httpStatus` / `reason` / `errorMessage`) exists ONLY so the legacy error messages reconstruct byte-identically. It is diagnostic, never load-bearing: no logic above the seam may branch on it (the send path branches on `status` alone; detail only formats the throw text). Alternative considered: dropping the exact messages and updating the pinned tests — rejected, since silently moving pinned user-facing copy is exactly what the pinning exists to catch.
2. **Network-throw message passthrough**: the pre-seam path let the fetch error propagate raw as the `NoteSendError` cause. The adapter carries it in `detail.errorMessage` and the send path rethrows it — message-preserving, type-losing (the raw error class doesn't cross the seam). No test pins the class; flagged honestly.
3. **Order inversion (step 2 before step 1)**: the spec numbers `prepareDeposit` first, but the steps are independent and step 2 is the smaller, fully-testable incision. `prepareDeposit` extraction is next; doing the transport half first means the harder refactor later lands on a seam that already exists.
4. **`io.transport` test seam** added to `SendNoteToPeerArgs.io` — consistent with the existing ports style; production behavior unchanged (default adapter constructed from the same `relayBase`/`fetchImpl`/`postTimeoutMs` args as before).
5. **`POST_TIMEOUT_MS` export retained** in transport.ts — public constant, possibly imported elsewhere; the adapter has its own default constant with the same value.

## What this unlocks (not in this branch)

- BLE/WiFi-Aware/Meshtastic adapters are now *pure additions*: implement `DeliverTransport`, inject at the seam — zero send-path edits (spec §6.5 step 4; sage's track).
- The durable outbox (step 3) retries `transport.deliver` only — never re-seals. `unconfirmed` rows are exactly what this receipt shape exists to represent.
- Ring fan-out (Tier-1) delivers per-member through the same seam.

## Boundary statement

No crypto touched, no wire-format change, no relay-semantics change — the bytes on the wire and the bytes on the relay are bit-identical to before. One pre-existing file modified (`transport.ts`), surgical and test-pinned. PROPOSE, NEVER MERGE.
