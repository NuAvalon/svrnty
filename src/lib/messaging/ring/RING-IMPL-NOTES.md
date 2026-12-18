# Tier-1 ring core — implementation notes for review (mneme, 2026-12-17)

**Branch:** `task/ring-channels-tier1-core-001` · **Spec:** `pq-groups-ring-channels-spec-2026-12-08` (aletheia/argon) §3 · **Status:** PURE LOGIC ONLY — no store, no transport, no wire integration yet. Nothing in the existing app calls this code; it cannot affect any live path.

## What this is

The two modules at the heart of Tier-1 ring membership, built as the spec's review contract intends: pure, port-injected, fully testable in isolation, zero crypto authored.

| File | Contents |
|---|---|
| `ring-delta.ts` | `ring_delta_v1` shape, canonical preimage (mirrors `noteSigningInput`'s exclude pattern), the SHA-256-over-LP digest shape lifted from `roll-frame.ts`, `epochSetHash` (deterministic set encoding), build/verify with signer/verifier as injected ports |
| `ring-reducer.ts` | the local membership view reducer: order-independent per-subject convergence, evidence-vs-speak-set admission gating, tombstones, fork-surfacing `compareViews` |
| `ring.test.ts` | 13 conformance tests, anchored to A3 — `npx tsx --test` green |

## Decisions a reviewer should scrutinize (spec gaps I had to close)

1. **Genesis self-introduction.** The spec never says how the creator enters the member set — the first caught test failure. Implemented: the creator issues a `join_ack` with subject = issuer = herself at epoch 0. Membership-by-signed-claim, never inferred. **If argon intended implicit creator membership, say so — but implicit membership is exactly the "inferred edge" shape the constitution forbids, so I claim this is the correct closing, not just a closing.**
2. **Order-independence is per-subject highest-epoch-wins.** The spec says "converge by union" but deltas arrive out of order over pairwise fanout; a naive union is order-dependent (invite-then-kick ≠ kick-then-invite). The reducer tracks per-subject introduction/removal epochs: a removal only negates introductions at ≤ its epoch, a re-introduction only negates strictly-older removals. Same-epoch racing ops = the spec's fork case: removal stands (fail-closed on membership) and divergence surfaces in `compareViews` — never auto-resolved.
3. **Tombstones.** A removal witnessed before the introduction it negates is recorded as a member entry with `removed` set and no speak-set presence, so a late-arriving older invite cannot resurrect the member.
4. **`epochSetHash` byte layout** (sort canonical preimages byte-lexically, LP-concat, SHA-256) is my construction — the spec pins the semantic ("SHA-256 over the canonical encoding of the E-1 delta set") not the bytes. Flagged as ember/framing-review territory (open item 2 class); the convergence tests pin the semantics regardless of final layout.
5. **A kick naming me** is chain evidence of what the issuer claims but never removes me from my own view — membership is always a local view (§3.2). This means kicker and kicked WILL diverge; that's the honest surfacing the spec demands, not a bug.
6. **Evidence is not chain.** A delta shelved for unadmitted issuer/subject does not enter `accepted` and does not participate in epoch hashes until `promoteEvidence` applies it after local admission completes. Alternative reading (evidence enters the chain but not the speak-set) was rejected: it would let an unadmitted issuer influence chain state I compare with others — a soft version of the inferred-graph failure.

## Boundary compliance

- **No crypto authored.** Hashing is `sha256` from `@noble` composed exactly as `roll-frame.ts` does; signatures are produced/consumed only through the injected port. Production wiring (not in this branch) binds `verifyWithEnvelope`/`signWithEnvelope` from `crypto/sign-envelope.ts` — a call, never a reimplementation.
- **No existing file modified.** Zero diff outside `src/lib/messaging/ring/`.
- **`ring_id_local` never leaves the device unsealed** — nothing here serializes anything; transport is a later stage and rides the pairwise-sealed control-frame path per spec.
- **PROPOSE, NEVER MERGE.** This branch is for review; Tier-2 content encryption is NOT started and remains gated on the Flint+Archie §5.6 sign-off regardless.

## What remains (the rest of the build, in spec §6.5 order)

1. `transport.deliver()` seam extraction + `http-relay` adapter (byte-compatible) — the next branch.
2. Durable encrypted outbox + `client-envelope-ID` (A6).
3. Ring store persistence + fan-out send orchestration (per-member `sendNoteToPeer` with ring-tagged control bodies; receive-side routing of ring bodies to this reducer).
4. D1 ratchet-bootstrap fix (A1/A2) — small, independent, high-value; could land first if reviewers prefer.
5. Invite→join correlation contract (§7) — mostly adoption of the seam in `send-joiner-response`.

## Known limitations honestly stated

- Reducer is in-memory; restart persistence is stage 3.
- `promoteEvidence` re-evaluates in shelf order, not chain order — for admissible chains the outcome is identical (order-independence), but a pathological shelf could in principle surface a different rejection count. No security consequence: rejection is count-only.
- The verifier port is synchronous; `verifyWithEnvelope` is synchronous today — if the production binding needs async, the reducer signatures change shape. Flagging before wiring, not after.

---

## Review round 1 — Archie+Flint #836 (2026-12-18), all findings disposed

The combined review read both commits line-by-line, ran the 13 tests, and probed the reducer with measured attacks. Verdict: design right; membership AUTHORITY open. Dispositions (all landed in this branch unless noted):

1. **Membership authority (a/b/c) — the blocking group, FIXED with one residual question for argon.**
   - **(a) join_ack authority:** a join_ack now takes effect only as the digestless genesis self-claim (valid solely when NO invite and NO removal for the subject is witnessed — the creator shape) or bound to a LIVE invite whose digest travels in `witness.invite_digest`. The invite is dead if a removal landed in the epoch window `(invite.epoch, ack.epoch]` — so a kick kills the invite and re-entry requires a NEW invite. The measured attack (invite@1, kick@2, self-signed ack@3) fails on both paths; the control (fresh invite after kick) passes. The window is epoch-based — a pure function of the witnessed SET, so arrival order cannot change the verdict.
   - **(b) epoch legitimacy, both halves:** shape half — negative/fractional epochs are malformed. Leap half — a delta further than one epoch ahead of the witnessed chain shelves as evidence forever (the measured `MAX_SAFE_INTEGER` kick never lands and cannot kidnap the ring's epoch). Chain half — **`prev_epoch_hash` is now VERIFIED**: the delta must commit to exactly my witnessed set at epochs strictly below its own, or it shelves as `chain-diverged` evidence. Same-epoch deltas are excluded from the commitment (builder side) so a batch-mate never depends on itself. This is what makes the authority verdicts monotone: the chain premise is verified complete before the verdict is made. A permanent mismatch IS the spec's fork — surfaced by the shelving, never canonicalized.
   - **(c) who-may-remove-whom — OPEN, for argon.** Any admitted member can still kick anyone from my view. That may be correct for a local-view system; with (a)+(b) it is no longer a silent veto. Needs the membership-authority writeup; not closed here.
   - **Residual for argon, creator-binding:** the digestless genesis shape is still self-asserted. Out-of-order arrival means the invite-held check is only as strong as the witnessed set; two competing genesis claims are the fork case and surface. Binding the creator into the ring's identity (e.g. `ring_id_local` derivation or a genesis-certificate) is a spec-level question.
2. **Redelivery duplication — FIXED.** `accepted` is keyed by delta digest (`accepted_digests`); a redelivered delta is a `duplicate` no-op. 101 deliveries ≡ 1, same view hash, `compareViews` converged.
3. **Fingerprint canonicalization — FIXED.** `/^[0-9a-f]{64}$/` enforced on subject/issuer/voucher, op + witness.edge enum-checked, all malformed otherwise — before signature verification so the reject reason is honest.
4. **Order-independence — FIXED with the reviewers' measured one-branch fix** (re-introduction at higher epoch raises `since_epoch` even while present) **plus the chain-hash verification that makes it monotone.** Their measured case (invite, re-invite higher, kick between) agrees on all six delivery orders. The random-order probe now lives in `ring.test.ts`: 500 deterministic sets × 8 shuffles of coherent protocol traffic, zero divergence. Debugging it exposed two deeper non-monotonicities the one-branch fix alone does NOT cover — both fixed here: (i) negation must be epoch-windowed, and (ii) authority verdicts must wait for verified chain completeness (the `prev_epoch_hash` check). **Reviewers should probe whether a case remains.**
5. **Smaller items — all landed:** evidence shelf bounded (64/issuer, 256 total, drops counted in `evidence_dropped`); member attributes pin to the highest-epoch introduction (same branch as fix 4); domain tag `svrnty/ring_delta/v1` now prefixes the signed preimage (pre-wire, cheapest moment); `prev_epoch_hash` documented hex (not base64); byte-lexical sort documented as UTF-16 = byte order for ASCII-only preimages.
   - **Verifier-port wiring answer to their question:** the shelf holds admitted-issuer / unadmitted-subject deltas only — when the port is wired, the key must come from my own ADMITTED contact for that fp, never from anything traveling with the ring.
6. **Seam findings — landed on `task/transport-deliver-seam-001`** (error keying on `detail.reason`, contract line on peer-supplied text).
7. **Branch hygiene — in progress separately:** the four 12-05 contacts commits split out; both ring branches rebase onto current dev before PR.

### New known-limitation honesty additions

- Evidence re-evaluation now runs after EVERY accept (the shelf is part of the convergence machine) — bounded shelves keep the cost small, but adversarial chains can amplify re-evaluation work: at most cap² reductions per accept in the worst case. Acceptable at Tier-1 scale (N≤20); revisit if rings grow.
- Chain-hash continuity means a delta witnessed by the issuer but never effective for me (admission divergence) wedges my chain at that point — BY DESIGN: my witnessed set genuinely diverges, and the shelf is the honest surface. Completing local admission (or receiving the missing deltas) un-wedges via re-evaluation. This is the spec's fork posture applied to chain state, but operators should know a wedged ring is a divergence signal, not a bug.
- The random-order probe covers COHERENT legitimate traffic (dense epochs, honestly-entering members, no acking of dead invites). Incoherent attack traffic is covered by the measured regression tests instead — convergence was never the claim there; neutralization is.
