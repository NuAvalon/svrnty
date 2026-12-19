# Tier-1 ring core — implementation notes for review (mneme, 2026-12-18, ROUND-2 REWRITE)


## ROUND-4 coupled-core addendum (2026-12-18)

Implemented at the round-4 layer while the epoch/state-transition design remains intentionally separate:

- `ring_id_local` is creator-bound: `deriveRingIdLocal(label, creator_fp, random)` is base64 of the first 16 bytes of SHA-256 over the canonical LP preimage; the parentless genesis `join_ack` carries `witness.ring_label` and `witness.ring_random`, and a parentless `join_ack` whose signer does not hash to the id is terminal-invalid. This is a local construction awaiting Flint's byte-level review.
- Observer reduction no longer pins a genesis. Only the viewer's own signed ack (or creator genesis) can pin; before that signature an invited viewer sees pending/no members. A later second own-signature leading to a different beginning is a fork even after the first pin — the pin is not first-arrival-wins.
- Ring state remains contact-independent; contacts and blocking only subtract in the local list. A live way in is an invite (or the creator's root genesis), never the invitee's own ack; otherwise dropping the inviter could never subtract the invitee. Removed-member tombstones stay in `effect.members` as evidence even when no live way in remains — `speakSet` still excludes them.
- Cap-deferred deltas activate only through a namer with remaining cost share. Activation ordering is digest order, not arrival order. The deferred mark survives activation and `cost_shares` carries the deterministic attribution forward, so the adopted parent consumes the namer's future ordinary share on later arrivals.
- The non-monotone void fixed point uses a bounded deterministic escalation only after a void state repeats: once the escalation voids an act it stays void, guaranteeing termination pending the epoch mechanism.


## ROUND-5 review addendum (2026-12-18)

Flint's round-5 probes are disposed as follows:

- Genesis form is bounded: `witness.ring_random` must be exactly 32 bytes as 64 lowercase hex characters, and `witness.ring_label` is capped at 128 UTF-8 bytes. The 128-byte label cap is the local conservative closing of Flint's length-limit request and remains review-visible. Probe fixtures that used the old 16-byte random constant were extended to 32 bytes; no probe logic changed.
- Intake's "in the ring" holding test uses `effect.ring_members`, the contact-independent ring list before local subtraction. `effect.members` remains MY shortened list only. This closes the blocked-admin removal freeze (K2/K4) without letting blocking add anybody.
- `speakSet` is now exclusively the fan-out authorization surface and returns empty unless `genesis_binding === 'own-ack'`; `observeSet` is the separate inspection/repair surface for observer mode.
- Void-cycle escalation is delayed until a void state repeats, so a single retraction can reach the stable K7 answer. The remaining union escalation is explicitly a stopgap: in a real cycle it can keep a removal void and thereby restore the removed person; epochs must replace it. No probe through round 6 produced a real repeated-state cycle, and under the current `mayRemoveAdmin === false` seam the dangerous mutual-admin-removal shape cannot be constructed; the stopgap remains for the future seam answer, not as a witnessed behavior.


## ROUND-6 review addendum (2026-12-18) — stranger-credit wording superseded by round 7

- SUPERSEDED: stranger-parent holding is demand-driven and paid for: a delta from an issuer who is neither self, an admitted contact, nor a ring member is normally dropped as before, but if an already-waiting held delta names it as a missing parent it is held under `credit[digest] = payer`. The payer is the nearest known naming issuer; a stranger chain inherits the original payer through the waiting child's credit, and a namer with no credit entry pays for itself because it was introduced when first held. Each payer sponsors at most `VALID_CAP_PER_ISSUER` such stranger holds. This keeps K10/K15 convergence without letting one contact's 1,200-stranger reference flood exceed the 1,024 share (K17).
- `effect.self_in` records whether the contact-independent ring currently counts the local viewer as a live member. `speakSet` requires both own-ack genesis binding and `self_in`; after my own leave, or after answering an invitation that never had effect, there is nobody to send to. The local-view exception still means somebody else's kick of me does not silence me in my own view.
- SUPERSEDED: credit no longer exists. Round 7 makes causal introduction, rather than payer sponsorship, the admission-independent evidence test.
- Flint's two reading-level caveats are now explicit: below the caps effect is order-independent, but exactly at a full issuer cap the choice of that issuer's ordinary changes can be arrival-dependent; and the invite-acceptance path must refuse an invitation whose own ancestry already contains two beginnings, because answering it would permanently self-conflict the viewer.


**Branch:** `task/ring-channels-tier1-core-003` · **Supersedes the round-1 chain-hash design below** — Archie+Flint's round-2 review measured honest concurrent same-epoch issuance forking receivers permanently, and N3 (one stray delta makes a member unkickable). Both are structural consequences of judging validity against the receiver's set-at-arrival; both are designed out here. The round-1 notes below remain for history — where they conflict with this section, this section wins.

## The redesign in one paragraph

**(a) Validity** is a property of the delta plus its named parents ONLY — parents held (suppliable on request), epoch follows from parents (0 parentless, else 1 + max parent epoch), form and signature check. `prev_epoch_hash` is GONE: the `parents[]` Merkle-DAG carries strictly more ordering truth. A delta whose parents are missing WAITS — reported with the exact missing digests, never silent — and "held" counts at signature+form validity even when the issuer is not a contact (admission decides EFFECT, never validity). **(b) Effect** is a deterministic function of the whole SET of valid deltas, recomputed from scratch on every insert — never of arrival order. `computeEffect` is a pure exported function; the test suite pins insertion-order irrelevance directly.

## The effect rules a reviewer should scrutinize

1. **Concurrent removal wins.** Within one member's introduction/removal timeline, if a removal and an introduction neither reference each other, the removal stands — fail-closed on membership, per the review.
2. **Re-entry only via a fresh invite that REFERENCES the removal, issued by a live member.** Pinned both directions: a blind re-invite never re-admits (any order), a removal-referencing re-invite always does (any order).
3. **Everything a removed member signs after the covering removal is void** — unless the removal already named it (the pre-naming exception is what saves N3's victim: a removal that names the stray delta is a removal that has SEEN it, and the supply-parents path then converges). Voided honest acts are surfaced in `effect.voided` so remaining admins can see a kicked member's unheard last word. Pinned: retaliation kicks void in every order; a removed admin's post-removal acts void in every order.
4. **Admin policy (Peter's Signal logic, as relayed in the review) — AMENDED by Athena's round-2 correction (12-18 07:20Z):** the void rule and the acyclic rule are SEPARATE — voiding either side of a mutual admin-removal gives a different group, so correctness needs the acyclic guarantee independently. Removal OF an admin is one exported seam, `mayRemoveAdmin(remover, target, creator)`, which **refuses every admin removal** until Peter rules; the answer lands in that one place, and if admin standing ever depends on grants it must hold on EVERY chain of grants, not any one. Consequence, honestly surfaced: right now an admin is unkickable by anyone — self-removal (leave) is the only way an admin exits, and R2-3/R2-6 pin the void rule through self-removal shapes instead of admin-kicks. The original admin-kick shapes reactivate when the seam gets its answer. What follows in item 4 below is the pre-correction text, kept for the seam's answer:
    the creator is admin from genesis; grants/revocations are deltas (`grant_admin`/`revoke_admin`) under the same validity/effect rules; admins remove members; ordinary members only leave; only the creator removes or demotes admins — the acyclicity hole closed by construction. OPEN, flagged back to Peter in the re-review note: who may ADD (currently: any live admin may invite — the conservative reading), and creator-leave semantics (a creator CAN leave; their admin power does not survive their own leave).
5. **Creator-bound genesis.** Exactly one genesis, derived from the viewer's own invite chain — a forged parallel self-claim chain cannot fork the honest ring (pinned: the forgery validates as a delta — validity is admission-blind — but never effects anything).
6. **N4:** the shelf reports `dropped` with the digest so the caller can refetch; a waiting REMOVAL is never crowded out — at a full shelf it evicts the oldest non-removal tenant (eviction reported, victim leaves the pool safely since nothing valid can depend on a non-valid delta), and a non-removal arriving at a full shelf is itself dropped-and-reported. Pinned at the real 256-cap.
7. **N5:** signature verification is once-per-digest at intake, cached — the whole-shelf recompute never re-verifies.

## What the tests pin

`npx tsx --test src/lib/messaging/ring/ring.test.ts` green. The exact count moves as rounds land; the current count is reported in each round reply rather than frozen here. The review's seven pinning tests (concurrent same-epoch convergence in every order; no-omission re-entry; removed-member invite nullity; 300×6 random concurrent honest traffic convergence; waiting-removal-then-supplied-parents; retaliation voiding; removed-admin post-removal voiding in every order) plus: validity/admission separation, genesis creator-binding, N1 malformed rejection (self-invite, third-party leave), digest-dedup redelivery, wrong-ring rejection, honest compareViews, insertion-order-irrelevance of computeEffect, both directions of re-entry, N4 at the real cap, void-surfacing.

## Honestly open

- **R2-4's generator is honest but gentle** — invites are mostly creator-issued, actions are meta/leave-heavy. The adversarial concurrent-KICK interleavings are covered by the targeted pinning tests instead; strengthening the random generator toward multi-admin concurrent kicks is the next hardening step if the reviewers want it.
- Who-may-add and creator-leave semantics (item 4) await Peter.
- The shelf-eviction policy evicts OLDEST non-removal — a refetch-aware caller can always resurrect; a fancier policy (e.g. prefer evicting tenants whose missing parents are oldest) is possible but not obviously better.


---

## Review round 7 — causal introduction / stranger retention (2026-12-19)

Flint's round-7 probe measured three holes left by the round-4–6 resource seam and proposed the rule implemented here. This section supersedes the round-4/5/6 credit-holding wording.

### Rule

A non-genesis change is valid only if its issuer is introduced in the valid history **below** it. Introduction is not the receiver's contact list and not the whole-set effect: it is evidence carried by the change's own ancestry. The creator is introduced by the ring-bound parentless `join_ack`; the creator may introduce admins by `grant_admin`; the creator or an admin with causally live power below the invitation may introduce people by `invite`. The creator-bound genesis is the only parentless introduction. Every later validity verdict is therefore causal evidence already available to the signer when they signed, so it cannot depend on arrival order.

### Consequences

- A stranger's pre-invite change is not retained just because the sync layer happens to hold it. If Eve wants to enter, her post-invite change must name enough already-valid history to show the causal path. This deliberately breaks the old speculative stranger-holding behavior.
- A ring-flood id cannot launder itself into membership through contact knowledge. Contacts only shorten MY local effect list; they never manufacture introduction.
- Cap attribution no longer controls membership authority. The 1024-per-person bound is a receiver resource bound only. At a full issuer share, otherwise-unnamed ordinary flood changes need not all be retained; a change named by somebody else can still be rescued at the namer's cost. This is the explicit cap trilemma: monotone no-eviction, finite per-issuer share, and order-independent cap occupancy cannot all hold. The implemented choice keeps monotone no-eviction and bounds any order-dependent residue to cap occupancy rather than to introduction/removal authority.
- The cap-attribution regression test now contains an invitation below the joined party's early changes. Without that invitation those changes do not validate at all; sharing their cost would be measuring a chain the ring does not recognize.

### Attack found while attacking rule 1 — superseded by round 8

The first round-7 implementation tried to judge revocation/leave power inside validity. Round 8 showed both why that was necessary to think about and why it cannot live there: a stricter validity rule can strand somebody effect admits, while an attacker can omit the revocation anyway. The text is superseded by the round-8 section below; the local test now pins loose evidence validity plus effect denial instead.

### Honest cost paid for the rule

A stranger chain must arrive oldest-first. If a child arrives first, the reducer reports the missing parents and does not retain the stranger child. The sync layer must retry after fetching parents; it cannot rely on a stranger-side waiting shelf. That is the cost of making authority causal rather than arrival-temporal.

### A remaining sharp edge found while implementing

A parentless non-ack whose witness carries the correct card epoch is not valid merely because it is parentless. The ring id is bound to the creator's parentless `join_ack`; a zero-parent `meta`/`leave`/`kick` has no comparable ring binding and is terminally invalid. The probes did not cover that shape; `ring.test.ts` now does.



---

## Review round 8 — power alignment and payer shares (2026-12-19)

Flint's round-8 probes forced a correction to the round-7 sharpening. Validity must not decide current administrative power. It only asks whether causal appointment evidence exists below the change. Otherwise effect can admit a person while that person's own answer fails validity (G1). Revocation, leave, removal, and voiding remain effect rules.

Consequences now implemented:

- A revoked or departed admin's powerless invitation can still introduce evidence. That evidence may validate, but it has no membership effect when effect/voiding denies the invitation. The required invariant is one-way only: somebody counted in the ring must be able to validate their own answer.
- Effect-side causal power now ends when the holder's own leave is causally below the act and covers the grant. A grant causally after the leave is new power. This closes the ex-admin removal case (G2) without retroactively voiding acts signed before the leave.
- The creator-return question is deliberately not decided here. The probes currently pass because creator invitations count and invitee answers validate, while the displayed admin list and actual power are still a policy question for Peter/Flint.
- Named-over-cap retention is budgeted per namer across all that namer's changes, not per naming change (G5).
- Removals rescue named parents from a separate `removal:<issuer>` cost share, so a creator whose ordinary share is full can still remove a flooding member (G6). The removal itself still validates through the removal path; only the rescue cost is separated.

G4 is implemented as sponsor budgeting (Flint's untried idea, built here for the first time) — SUPERSEDED within a day by round 9 below: the transitive chain walk had five faults (K1-K6) and the mechanism now is the one-step guest share. The round-8 text is kept for the reasoning. Validity deliberately cannot use omitted revocations: an inviter who leaves a revocation out of the causal ancestry still has appointment evidence below the invite, so tightening validity re-creates G1 and does not stop the flood. Instead the RESOURCE side carries it: somebody the ring does not count as a member has no share of their own — their changes are held against the budget of the member who causally introduced them, transitively (`sponsorRoot`). The chain is read out of each change's own ancestry, making attribution a fixed function of the change itself rather than of arrival order; the walk is iterative and cycle-safe. Result: a minted-id flood lands in the introducing member's one share (G4: 1,049 held of a bound 1,088). Honest edges: (a) membership is read from the view's current effect, so pre-convergence intermediate states can attribute differently — drops are refetchable and final membership is fixed, so converged accounting agrees (order-independence suites stay green); (b) the recompute-side adoption accounting still keys raw issuers while enforcement is at the arrival path — the bound is sound but the two accountings can disagree in edge cases; (c) mutual-invite cycles among non-members terminate at the cycle entry, bounded but arbitrary.

A cache-completeness bug surfaced while landing sponsor budgeting: the cap check runs before the missing-parents clause, so the sponsor walk can meet a partial pool — and the object-keyed ancestry cache then poisoned every later validity/power check for that delta object with a truncated ancestry (order-dependent, showed up as R2-6/R2-7/W4 failures only in some arrival orders). The walk now propagates completeness and only complete ancestries are cached.

One further correction landed with round 8: the effect-side power check covers ALL effectual removals of the grant holder (kicks included), not only their own leave — otherwise a kicked-and-rejoined member would rejoin plain but silently recover the old grant's power. The check stays causal: the removal must sit in the act's own ancestry and cover the grant.



---

## Review round 9 — guest shares, one step only (2026-12-19)

Flint's round-9 probes found five faults in the round-8 sponsorRoot mechanism and the trial he sent (trial9) is taken verbatim:

- K6 (the important one, no attacker needed): an honest newcomer loading history oldest-first had effect.ring_members still empty when her answer arrived, so the chain walk pushed everything onto the creator's full share and her own join_ack went on hold forever. The mechanism now: on-hold (cap_deferred) is RE-DECIDED from what is present, in digest order, at every recompute — it is no longer a one-way door.
- K1: a guest's inert kicks counted in the inviter's REMOVAL share — guests now pay into `guests:<introducer>`, a share separate from the inviter's own, and a guest's kick is an ordinary change there. The inviter's own leave and voice stay their own.
- K3: the transitive chain walk could circle (mutual invitations among minted ids, digest-ground below the honest invitation). The payer is now ONE step away — whoever signed the invitation that introduced the guest — so there is no chain and no circle. This works because a minted id's own invitations carry no appointment evidence: they introduce nothing for validity and therefore nothing for the payer walk either. Chains deeper than one level cannot even validate; the flood is one-level by construction.
- K4: the recursive ancestry walk re-explored shared history exponentially. It is iterative now with one visited set per walk, still caching only complete answers.
- K5: what is on hold is not a drop — a second delivery is a duplicate, so "drops are refetchable" never applied. Re-decision in digest order fixes the two-phones-two-answers divergence.

The price of separating the inviter's budget from their guests' is deliberate: each inviter costs at most their own share plus one guests: share. Rule 4 (everybody pays for themselves while the ring is not yet known) leaves the K7/K8 window OPEN — and it is not small: the ring on the newcomer's phone is empty until her own answer validates (round-4 own-ack pinning), so the window lasts from the first change until she taps, which can be days, and whoever runs the relay decides what arrives inside it. Measured (Flint, zz-k8): before her answer everything a minted flood sends is in use, none on hold — 301/1,505/3,010/6,020 for 1/5/10/20 made-up people, no limit. After her answer the guests: shares bind normally and she gets in correctly everywhere. Round-10 lesson (Mneme, failed experiment, not committed): there is no chain/content separation pre-consent — chain ops cite metas as parents, so deferring metas wedges honest invitation chains (round7 L1 red at 20 changes); with loose validity the only discriminant between a minted ack and an honest one is power, and power is exactly what the empty ring cannot compute. The candidate direction is provisional membership computed from causal structure alone, neither side has built it. The round-9 probe keeps K7 red on purpose as the documentation of the open bound.


---

## --- ROUND-1 NOTES (superseded, kept for history) ---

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
