// src/lib/messaging/ring/ring.test.ts
// Tier-1 ring conformance — spec anchors A3 (invite→join_ack→leave convergence; prev_epoch_hash
// divergence surfaces) plus the order-independence the spec's union-convergence requires, the
// admission-gating evidence semantics, and the fork-surfacing honesty rules.
// Run: npx tsx --test src/lib/messaging/ring/ring.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  RingDeltaV1,
  buildRingDelta,
  epochSetHash,
  ringDeltaDigest,
  ringDeltaDigestHex,
  verifyRingDelta,
} from './ring-delta';
import {
  RingReducerPorts,
  compareViews,
  emptyRingView,
  promoteEvidence,
  reduceRingDelta,
  removalAtCurrentEpoch,
  speakSet,
  viewSetHashAtEpoch,
} from './ring-reducer';

// deterministic test identities — 64-hex-shaped, clearly synthetic.
const fp = (n: number) => n.toString(16).padStart(64, '0');
const ALICE = fp(0xaa);
const BOB = fp(0xbb);
const CAROL = fp(0xcc);
const DAVE = fp(0xdd);
const RING = 'cmluZzEwMDAwMDAwMDAwMDA'; // b64-shaped 16B local id, never a wire id

// deterministic fake hybrid signer/verifier — exercises the PORT, claims nothing about real crypto
// (production wiring binds verifyWithEnvelope; the reducer logic under test is crypto-agnostic).
const sign = (issuer: string) => (digest: Uint8Array) => `sig:${issuer}:${bytesToHex(digest).slice(0, 16)}`;
const verify = (issuerFp: string, digest: Uint8Array, sig: string) =>
  sig === `sig:${issuerFp}:${bytesToHex(digest).slice(0, 16)}`;

function ports(selfFp: string, admitted: Set<string>): RingReducerPorts {
  return { verify, isAdmitted: (f) => admitted.has(f), selfFp };
}

function delta(
  fields: Partial<RingDeltaV1> & Pick<RingDeltaV1, 'op' | 'subject_fp' | 'issuer_fp' | 'epoch'>,
  prev: RingDeltaV1[] = [],
): RingDeltaV1 {
  return buildRingDelta(
    {
      v: 1,
      ring_id_local: RING,
      prev_epoch_hash: undefined,
      witness: { card_epoch: 1, edge: 'mutual' },
      ...fields,
    } as Omit<RingDeltaV1, 'issuer_sig'> & { prev_epoch_hash?: string },
    prev,
    sign(fields.issuer_fp),
  );
}

function reduceAll(view: ReturnType<typeof emptyRingView>, deltas: RingDeltaV1[], p: RingReducerPorts) {
  for (const d of deltas) view = reduceRingDelta(view, d, p).view;
  return view;
}

// witness carrying the invite-binding digest (review #836 fix 1a): a non-genesis join_ack
// answers a specific invite, so a kick kills the invite and the ack with it.
function boundWitness(invite: RingDeltaV1) {
  return { card_epoch: 1, edge: 'mutual' as const, invite_digest: ringDeltaDigestHex(invite) };
}

// The canonical 3-member chain: alice's GENESIS self-introduction (the creator is a member by
// her own signed claim — never an inferred fact), then alice invites bob, bob join_acks BOUND
// to that invite, alice invites carol, carol join_acks bound, bob leaves. Chain hash threaded.
function threeMemberChain() {
  const d0 = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const d1 = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 }, [d0]);
  const d2 = delta({ op: 'join_ack', subject_fp: BOB, issuer_fp: BOB, epoch: 0, witness: boundWitness(d1) }, [d0, d1]);
  const d3 = delta({ op: 'invite', subject_fp: CAROL, issuer_fp: ALICE, epoch: 1 }, [d0, d1, d2]);
  const d4 = delta({ op: 'join_ack', subject_fp: CAROL, issuer_fp: CAROL, epoch: 1, witness: boundWitness(d3) }, [d0, d1, d2, d3]);
  const d5 = delta({ op: 'leave', subject_fp: BOB, issuer_fp: BOB, epoch: 2 }, [d0, d1, d2, d3, d4]);
  return [d0, d1, d2, d3, d4, d5];
}

test('A3a: invite→join_ack→leave chain converges on all members’ views', () => {
  const chain = threeMemberChain();
  // each member admits everyone else (full clique at N≤20) — views built independently.
  const everyone = new Set([ALICE, BOB, CAROL]);
  const va = reduceAll(emptyRingView(RING), chain, ports(ALICE, everyone));
  const vb = reduceAll(emptyRingView(RING), chain, ports(BOB, everyone));
  const vc = reduceAll(emptyRingView(RING), chain, ports(CAROL, everyone));

  // all three witness the same chain ⇒ same speak-set: bob left, alice+carol remain.
  for (const v of [va, vb, vc]) {
    assert.deepEqual(speakSet(v).sort(), [ALICE, CAROL].sort());
    assert.equal(v.epoch, 2);
    assert.equal(v.accepted.length, 6);
    assert.equal(v.evidence.length, 0);
    assert.equal(v.rejected_count, 0);
  }
  // and the convergence detector agrees pairwise.
  assert.equal(compareViews(va, vb).kind, 'converged');
  assert.equal(compareViews(va, vc).kind, 'converged');
  // removal at the current epoch is witnessed — the forced-bump fact (§5.5 guardrail 1).
  assert.equal(removalAtCurrentEpoch(va), true);
});

test('convergence is order-INDEPENDENT: shuffled delivery yields the same membership state', () => {
  const chain = threeMemberChain();
  const everyone = new Set([ALICE, BOB, CAROL]);
  const forward = reduceAll(emptyRingView(RING), chain, ports(ALICE, everyone));
  // adversarial order: leave before the invites it negates, join_acks before invites, genesis last.
  const shuffled = [chain[5], chain[3], chain[1], chain[4], chain[2], chain[0]];
  const backward = reduceAll(emptyRingView(RING), shuffled, ports(ALICE, everyone));

  assert.deepEqual(speakSet(backward).sort(), speakSet(forward).sort());
  // per-member state agrees: bob removed at epoch 2 in both.
  const fb = forward.members.get(BOB)!;
  const bb = backward.members.get(BOB)!;
  assert.equal(fb.removed?.epoch, 2);
  assert.equal(bb.removed?.epoch, 2);
  // the witnessed SETS are identical (order-independent hash), though application order differs.
  assert.equal(viewSetHashAtEpoch(forward, 2), viewSetHashAtEpoch(backward, 2));
});

test('tombstone: a kick witnessed before the invite it negates still wins', () => {
  const everyone = new Set([ALICE, BOB, CAROL, DAVE]);
  const inv = delta({ op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, epoch: 0 });
  const kick = delta({ op: 'kick', subject_fp: DAVE, issuer_fp: ALICE, epoch: 1 }, [inv]);
  // delivery order reversed: kick (epoch 1) lands first and shelves on the epoch-leap rule,
  // invite (epoch 0) arrives late — its accept re-evaluates the shelf and the kick promotes.
  const v = reduceAll(emptyRingView(RING), [kick, inv], ports(ALICE, everyone));
  assert.equal(speakSet(v).includes(DAVE), false);
  const m = v.members.get(DAVE)!;
  assert.equal(m.removed?.epoch, 1);
});

test('stale removal cannot erase a newer re-introduction', () => {
  const everyone = new Set([ALICE, DAVE]);
  const kick = delta({ op: 'kick', subject_fp: DAVE, issuer_fp: ALICE, epoch: 0 });
  const reinvite = delta({ op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, epoch: 1 }, [kick]);
  // correct order first…
  const v1 = reduceAll(emptyRingView(RING), [kick, reinvite], ports(ALICE, everyone));
  assert.equal(speakSet(v1).includes(DAVE), true);
  // …then reverse delivery — the re-introduction must still win because 1 > 0.
  const v2 = reduceAll(emptyRingView(RING), [reinvite, kick], ports(ALICE, everyone));
  assert.equal(speakSet(v2).includes(DAVE), true);
});

test('A3b: prev_epoch_hash divergence SURFACES — never silently merged', () => {
  const chain = threeMemberChain();
  const everyone = new Set([ALICE, BOB, CAROL]);
  const full = reduceAll(emptyRingView(RING), chain, ports(ALICE, everyone));
  // carol missed bob's leave (partition/offline) — a real fork in witnessed sets.
  const partial = reduceAll(emptyRingView(RING), chain.slice(0, 5), ports(CAROL, everyone));
  const cmp = compareViews(full, partial);
  assert.equal(cmp.kind, 'diverged');
  // the symmetric difference is surfaced exactly: bob speaks in carol's view, not in alice's.
  assert.deepEqual(cmp.onlyInB, [BOB]);
  assert.deepEqual(cmp.onlyInA, []);
});

test('bad signature: rejected, counted, no state change, never evidence', () => {
  const everyone = new Set([ALICE, BOB]);
  const good = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 });
  const forged: RingDeltaV1 = { ...good, issuer_sig: 'sig:forged:0000' };
  const v0 = emptyRingView(RING);
  const r = reduceRingDelta(v0, forged, ports(ALICE, everyone));
  assert.equal(r.outcome.kind, 'rejected');
  assert.equal(r.view.members.size, 0);
  assert.equal(r.view.evidence.length, 0);
  assert.equal(r.view.rejected_count, 1);
  assert.equal(verifyRingDelta(forged, verify), false);
});

test('unadmitted issuer: evidence only, never speak-set — even perfectly signed', () => {
  // alice does NOT admit dave; dave issues a kick. well-signed, well-formed — and inadmissible.
  const admit = new Set([ALICE, BOB]);
  const inv = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 });
  const daveKick = delta({ op: 'kick', subject_fp: BOB, issuer_fp: DAVE, epoch: 1 }, [inv]);
  const v = reduceAll(emptyRingView(RING), [inv, daveKick], ports(ALICE, admit));
  assert.equal(speakSet(v).includes(BOB), true); // the kick did NOT take effect
  assert.equal(v.evidence.length, 1);
  assert.equal(v.evidence[0].issuer_fp, DAVE);
  assert.equal(v.accepted.length, 1);
});

test('unadmitted subject: invite shelves as evidence until LOCAL admission completes', () => {
  // alice admits bob but not yet carol; the carol invite arrives.
  const admit = new Set([ALICE, BOB]);
  const p = ports(ALICE, admit);
  const inv = delta({ op: 'invite', subject_fp: CAROL, issuer_fp: ALICE, epoch: 0 });
  let v = reduceAll(emptyRingView(RING), [inv], p);
  assert.equal(speakSet(v).includes(CAROL), false);
  assert.equal(v.evidence.length, 1);
  assert.equal(v.accepted.length, 0); // evidence is not chain — it has not happened for me yet
  // local admission completes (the Know→Verify→Trust ceremony, owner-confirmed)…
  admit.add(CAROL);
  v = promoteEvidence(v, p);
  assert.equal(speakSet(v).includes(CAROL), true);
  assert.equal(v.evidence.length, 0);
  assert.equal(v.accepted.length, 1);
});

test('malformed shapes: self-kick and third-party leave are rejected outright', () => {
  const everyone = new Set([ALICE, BOB]);
  const p = ports(ALICE, everyone);
  const selfKick = delta({ op: 'kick', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const alienLeave = delta({ op: 'leave', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 });
  let v = emptyRingView(RING);
  assert.equal(reduceRingDelta(v, selfKick, p).outcome.kind, 'rejected');
  const r2 = reduceRingDelta(v, alienLeave, p);
  assert.equal(r2.outcome.kind, 'rejected');
  assert.equal((r2.outcome as { reason: string }).reason, 'malformed');
  v = r2.view;
  assert.equal(v.rejected_count, 1);
});

test('a kick naming ME never removes me from my own view', () => {
  // bob kicks alice; in ALICE's view she stays — membership is always a local view (§3.2).
  const everyone = new Set([ALICE, BOB]);
  const joinSelf = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const kickMe = delta({ op: 'kick', subject_fp: ALICE, issuer_fp: BOB, epoch: 1 }, [joinSelf]);
  const v = reduceAll(emptyRingView(RING), [joinSelf, kickMe], ports(ALICE, everyone));
  assert.equal(speakSet(v).includes(ALICE), true);
  // the claim IS chain evidence — alice witnessed what bob asserted; divergence with bob's view surfaces.
  assert.equal(v.accepted.length, 2);
});

test('epochSetHash is order-independent over the same set', () => {
  const chain = threeMemberChain();
  assert.equal(epochSetHash(chain), epochSetHash([...chain].reverse()));
  // and set-sensitive: dropping one element changes the hash.
  assert.notEqual(epochSetHash(chain), epochSetHash(chain.slice(0, 4)));
});

test('buildRingDelta threads the prev_epoch_hash chain', () => {
  const chain = threeMemberChain();
  // the epoch-1 carol invite (chain[3]) chains over the epoch-0 set the issuer holds [d0,d1,d2].
  assert.equal(chain[3].prev_epoch_hash, epochSetHash([chain[0], chain[1], chain[2]]));
  // tampering with the held set changes what the next delta commits to — cheap consistency detection.
  assert.notEqual(chain[3].prev_epoch_hash, epochSetHash([chain[0], chain[1]]));
  // every built delta verifies under its issuer's key.
  for (const d of chain) assert.equal(verifyRingDelta(d, verify), true);
});

test('ring-scoping: a delta for another ring is rejected without a count', () => {
  const everyone = new Set([ALICE, BOB]);
  const foreign = { ...delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 }), ring_id_local: 'b3RoZXJyaW5n' };
  const r = reduceRingDelta(emptyRingView(RING), foreign, ports(ALICE, everyone));
  assert.equal(r.outcome.kind, 'rejected');
  assert.equal((r.outcome as { reason: string }).reason, 'wrong-ring');
  assert.equal(r.view.rejected_count, 0); // not even counted — it was never ours to judge
});

// ── review #836 regression guards ─────────────────────────────────────────────

test('review-2: a redelivered delta is a no-op — 1001 deliveries equal one', () => {
  const everyone = new Set([ALICE, BOB]);
  const inv = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 });
  let once = reduceAll(emptyRingView(RING), [inv], ports(ALICE, everyone));
  let many = emptyRingView(RING);
  const p = ports(ALICE, everyone);
  for (let i = 0; i < 101; i++) many = reduceRingDelta(many, inv, p).view;
  assert.equal(many.accepted.length, 1);
  assert.equal(viewSetHashAtEpoch(many, 0), viewSetHashAtEpoch(once, 0));
  assert.equal(compareViews(once, many).kind, 'converged');
  // and the duplicate outcome is honest about what happened.
  const r = reduceRingDelta(once, inv, p);
  assert.equal(r.outcome.kind, 'duplicate');
  assert.equal(r.view.accepted.length, 1);
});

test('review-1a: the measured re-entry attack fails — a kick kills the invite AND the ack', () => {
  const everyone = new Set([ALICE, BOB]);
  const genesis = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const inv = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 }, [genesis]);
  const kick = delta({ op: 'kick', subject_fp: BOB, issuer_fp: ALICE, epoch: 1 }, [genesis, inv]);
  const p = ports(ALICE, everyone);
  let v = reduceAll(emptyRingView(RING), [genesis, inv, kick], p);
  assert.equal(speakSet(v).includes(BOB), false);
  // attack path 1: bob self-signs a digestless join_ack — the held removal refuses it forever.
  const forge1 = delta({ op: 'join_ack', subject_fp: BOB, issuer_fp: BOB, epoch: 1 }, [genesis, inv, kick]);
  const r1 = reduceRingDelta(v, forge1, p);
  assert.equal(r1.outcome.kind, 'evidence');
  assert.equal(speakSet(r1.view).includes(BOB), false);
  // attack path 2: bob acks binding the DEAD invite — negated, never effective.
  const forge2 = delta({ op: 'join_ack', subject_fp: BOB, issuer_fp: BOB, epoch: 1, witness: boundWitness(inv) }, [genesis, inv, kick]);
  const r2 = reduceRingDelta(v, forge2, p);
  assert.equal(speakSet(r2.view).includes(BOB), false);
  // control: a NEW invite after the kick genuinely re-admits him — the ack binds the new one.
  const inv2 = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 2 }, [genesis, inv, kick]);
  const ack2 = delta({ op: 'join_ack', subject_fp: BOB, issuer_fp: BOB, epoch: 2, witness: boundWitness(inv2) }, [genesis, inv, kick, inv2]);
  v = reduceAll(v, [inv2, ack2], p);
  assert.equal(speakSet(v).includes(BOB), true);
});

test('review-1b: a kick at MAX_SAFE_INTEGER shelves forever — the epoch leap never lands', () => {
  const everyone = new Set([ALICE, BOB]);
  const genesis = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const inv = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 }, [genesis]);
  const megaKick = delta({ op: 'kick', subject_fp: BOB, issuer_fp: ALICE, epoch: Number.MAX_SAFE_INTEGER }, [genesis, inv]);
  const p = ports(ALICE, everyone);
  const v = reduceAll(emptyRingView(RING), [genesis, inv, megaKick], p);
  assert.equal(speakSet(v).includes(BOB), true); // the jump did NOT take effect
  assert.equal(v.epoch, 0);                      // and the ring's epoch was not kidnapped
  // the mirror-image: a huge-epoch invite no removal can reach is equally inert.
  const megaInv = delta({ op: 'invite', subject_fp: CAROL, issuer_fp: ALICE, epoch: Number.MAX_SAFE_INTEGER }, [genesis, inv]);
  const v2 = reduceRingDelta(v, megaInv, ports(ALICE, new Set([ALICE, BOB, CAROL]))).view;
  assert.equal(speakSet(v2).includes(CAROL), false);
  // negative epochs are malformed outright.
  const neg = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: -1 });
  assert.equal(reduceRingDelta(emptyRingView(RING), neg, p).outcome.kind, 'rejected');
});

test('review-3: non-canonical fingerprints are malformed — no second spelling of a person', () => {
  const everyone = new Set([ALICE, BOB]);
  const p = ports(ALICE, everyone);
  const upper = delta({ op: 'invite', subject_fp: BOB.toUpperCase(), issuer_fp: ALICE, epoch: 0 });
  assert.equal(reduceRingDelta(emptyRingView(RING), upper, p).outcome.kind, 'rejected');
  const short = delta({ op: 'invite', subject_fp: BOB.slice(1), issuer_fp: ALICE, epoch: 0 });
  assert.equal(reduceRingDelta(emptyRingView(RING), short, p).outcome.kind, 'rejected');
});

test('review-4: the measured case — invite, re-invite higher, kick between — all six orders agree', () => {
  const everyone = new Set([ALICE, BOB]);
  const genesis = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const inv1 = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 }, [genesis]);
  const kick = delta({ op: 'kick', subject_fp: BOB, issuer_fp: ALICE, epoch: 1 }, [genesis, inv1]);
  const inv2 = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 2 }, [genesis, inv1, kick]);
  // the kick (epoch 1) lies BETWEEN the two introductions — with the since_epoch bump it can
  // never negate the epoch-2 re-introduction, whichever order delivery happens in.
  const parts = [genesis, inv1, kick, inv2];
  const perms: number[][] = [];
  const idx = [0, 1, 2, 3];
  const permute = (a: number[], l: number) => {
    if (l === a.length) { perms.push([...a]); return; }
    for (let i = l; i < a.length; i++) {
      [a[l], a[i]] = [a[i], a[l]];
      permute(a, l + 1);
      [a[l], a[i]] = [a[i], a[l]];
    }
  };
  permute([...idx], 0);
  const outcomes = new Set<string>();
  for (const order of perms) {
    const seq = order.map((i) => parts[i]);
    const v = reduceAll(emptyRingView(RING), seq, ports(ALICE, everyone));
    outcomes.add(JSON.stringify(speakSet(v).sort()));
  }
  assert.equal(outcomes.size, 1); // every delivery order converges on the same speak-set
  assert.equal(JSON.parse([...outcomes][0]).includes(BOB), true);
});

test('review-4 random: shuffled delivery of small random chains converges (500 sets × 8 shuffles)', () => {
  // deterministic LCG — the test is a conformance oracle, not a fuzzer; fixed seed, same
  // sets every run. Mirrors the reviewers' 3000×12 probe at conformance-test scale.
  let state = 0x5eed;
  // Park–Miller minimal standard — 48271·state stays exact in double precision (unlike the
  // classic 32-bit LCG, whose product overflows 2^53 and loses the low bits).
  const rnd = () => (state = (state * 48271) % 2147483647) / 2147483647;
  const pick = <T,>(arr: T[]) => arr[Math.floor(rnd() * arr.length)];
  const subjects = [BOB, CAROL, DAVE];
  const everyone = new Set([ALICE, BOB, CAROL, DAVE]);
  let checked = 0;
  for (let set = 0; set < 500; set++) {
    // COHERENT protocol traffic, threaded the way real issuers thread it: each delta commits
    // to the EFFECTIVE accepted chain of its issuer's own view, simulated in generation order —
    // never over the raw generation sequence, which would commit to deltas the authority gate
    // refuses and wedge the chain on a test artifact. Epochs dense (every epoch carries at
    // least one delta); join_acks bind the subject's live invite — the only honest entry.
    // Convergence is a claim about legitimate traffic under adversarial DELIVERY.
    const genesis = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
    const deltas: RingDeltaV1[] = [genesis];
    const p0 = ports(ALICE, everyone);
    let refView = reduceRingDelta(emptyRingView(RING), genesis, p0).view; // the issuer-side effective chain
    const invites = new Map<string, RingDeltaV1>();
    const removals = new Map<string, number>(); // subject -> highest removal epoch in the effective chain
    const maxEpoch = 1 + Math.floor(rnd() * 3); // epochs 1..3 beyond genesis
    for (let epoch = 0; epoch <= maxEpoch; epoch++) {
      const opsHere = 1 + Math.floor(rnd() * 2);
      for (let i = 0; i < opsHere; i++) {
        const subj = pick(subjects);
        let op = pick(['invite', 'join_ack', 'leave', 'kick'] as const);
        if (op === 'join_ack' && !invites.has(subj)) op = 'invite'; // no invite, no ack — fall back to the honest entry
        const issuer = op === 'join_ack' || op === 'leave' ? subj : ALICE;
        const fields: Partial<RingDeltaV1> & Pick<RingDeltaV1, 'op' | 'subject_fp' | 'issuer_fp' | 'epoch'> =
          { op, subject_fp: subj, issuer_fp: issuer, epoch };
        // honest traffic never acks a dead invite: if a removal postdates the subject's live
        // invite, the member waits for a NEW invite (review #836 1a — that is the whole point).
        if (op === 'join_ack') {
          const inv = invites.get(subj)!;
          const removedAt = removals.get(subj);
          if (removedAt !== undefined && removedAt > inv.epoch && removedAt <= epoch) op = 'meta' as typeof op;
        }
        let d: RingDeltaV1;
        if (op === 'invite') {
          d = delta(fields, refView.accepted);
          invites.set(subj, d);
        } else if (op === 'join_ack') {
          d = delta({ ...fields, witness: boundWitness(invites.get(subj)!) }, refView.accepted);
        } else {
          d = delta(fields, refView.accepted);
        }
        deltas.push(d);
        // advance the issuer-side reference view so the NEXT delta commits to the effective chain.
        const r = reduceRingDelta(refView, d, ports(issuer, everyone));
        if (r.outcome.kind === 'applied') {
          refView = r.view;
          if (op === 'leave' || op === 'kick') {
            const prev = removals.get(subj) ?? -1;
            if (epoch > prev) removals.set(subj, epoch);
          }
        }
      }
    }
    // reduce forward, then 8 deterministic shuffles — every order must agree on the speak-set.
    const forward = reduceAll(emptyRingView(RING), deltas, ports(ALICE, everyone));
    const want = JSON.stringify(speakSet(forward).sort());
    for (let s = 0; s < 8; s++) {
      const shuffled = [...deltas];
      for (let i = shuffled.length - 1; i > 0; i--) {
        const j = Math.floor(rnd() * (i + 1));
        [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
      }
      const v = reduceAll(emptyRingView(RING), shuffled, ports(ALICE, everyone));
      assert.equal(JSON.stringify(speakSet(v).sort()), want, `set ${set} shuffle ${s} diverged`);
      checked++;
    }
  }
  assert.equal(checked, 4000);
});
