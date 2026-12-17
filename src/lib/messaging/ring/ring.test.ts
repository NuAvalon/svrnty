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

// The canonical 3-member chain: alice's GENESIS self-introduction (the creator is a member by
// her own signed claim — never an inferred fact), then alice invites bob, bob join_acks, alice
// invites carol, carol join_acks, bob leaves. Built with the chain hash threaded through.
function threeMemberChain() {
  const d0 = delta({ op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, epoch: 0 });
  const d1 = delta({ op: 'invite', subject_fp: BOB, issuer_fp: ALICE, epoch: 0 }, [d0]);
  const d2 = delta({ op: 'join_ack', subject_fp: BOB, issuer_fp: BOB, epoch: 0 }, [d0, d1]);
  const d3 = delta({ op: 'invite', subject_fp: CAROL, issuer_fp: ALICE, epoch: 1 }, [d0, d1, d2]);
  const d4 = delta({ op: 'join_ack', subject_fp: CAROL, issuer_fp: CAROL, epoch: 1 }, [d0, d1, d2, d3]);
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
  const everyone = new Set([ALICE, BOB, CAROL]);
  const inv = delta({ op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, epoch: 3 });
  const kick = delta({ op: 'kick', subject_fp: DAVE, issuer_fp: ALICE, epoch: 4 }, [inv]);
  // delivery order reversed: kick (epoch 4) lands first, invite (epoch 3) arrives late.
  const v = reduceAll(emptyRingView(RING), [kick, inv], ports(ALICE, everyone));
  assert.equal(speakSet(v).includes(DAVE), false);
  const m = v.members.get(DAVE)!;
  assert.equal(m.removed?.epoch, 4);
});

test('stale removal cannot erase a newer re-introduction', () => {
  const everyone = new Set([ALICE, DAVE]);
  const kick = delta({ op: 'kick', subject_fp: DAVE, issuer_fp: ALICE, epoch: 2 });
  const reinvite = delta({ op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, epoch: 3 }, [kick]);
  // correct order first…
  const v1 = reduceAll(emptyRingView(RING), [kick, reinvite], ports(ALICE, everyone));
  assert.equal(speakSet(v1).includes(DAVE), true);
  // …then reverse delivery — the re-introduction must still win because 3 > 2.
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
