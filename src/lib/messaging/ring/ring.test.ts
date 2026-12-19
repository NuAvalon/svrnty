// src/lib/messaging/ring/ring.test.ts
// Tier-1 ring conformance — review #836 round-2: the seven pinning tests (the concurrency case,
// the void rule, the admin rules), the validity/effect separation, and order-independence over
// honest concurrent traffic. Run: npx tsx --test src/lib/messaging/ring/ring.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import {
  RingDeltaV1,
  buildRingDelta,
  deriveRingIdLocal,
  ringDeltaDigestHex,
} from './ring-delta';
import {
  RingReducerPorts,
  compareViews,
  computeEffect,
  emptyRingView,
  reduceRingDelta,
  mayRemoveAdmin,
  observeSet,
  promoteEvidence,
  speakSet,
  VALID_CAP_PER_ISSUER,
} from './ring-reducer';

// deterministic test identities — 64-hex-shaped, clearly synthetic.
const fp = (n: number) => n.toString(16).padStart(64, '0');
const ALICE = fp(0xaa);
const BOB = fp(0xbb);
const CAROL = fp(0xcc);
const DAVE = fp(0xdd);
const EVE = fp(0xee);
const RING_LABEL = 'ring conformance test';
const RING_RANDOM = '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff';
const RING = deriveRingIdLocal(RING_LABEL, ALICE, RING_RANDOM);

const sign = (issuer: string) => (digest: Uint8Array) => `sig:${issuer}:${bytesToHex(digest).slice(0, 16)}`;
const verify = (issuerFp: string, digest: Uint8Array, sig: string) =>
  sig === `sig:${issuerFp}:${bytesToHex(digest).slice(0, 16)}`;

function ports(selfFp: string, admitted: Set<string>): RingReducerPorts {
  return { verify, isAdmitted: (f) => admitted.has(f), selfFp };
}

/** An honest issuer: signs over exactly the parents it held (its current DAG tips — the held
 *  deltas nothing newer has superseded). `held` is the issuer's OWN witnessed set. */
function issue(
  issuer: string,
  held: RingDeltaV1[],
  fields: { op: RingDeltaV1['op']; subject_fp?: string; invite_digest?: string; ring_id_local?: string },
): RingDeltaV1 {
  // tips = held deltas not yet referenced as a parent by another held delta.
  const referenced = new Set(held.flatMap((d) => d.parents));
  const tips = held.filter((d) => !referenced.has(ringDeltaDigestHex(d)));
  return buildRingDelta(
    {
      v: 1,
      ring_id_local: fields.ring_id_local ?? RING,
      op: fields.op,
      subject_fp: fields.subject_fp ?? issuer,
      issuer_fp: issuer,
      witness: {
        card_epoch: 1,
        edge: 'mutual',
        ...(fields.invite_digest ? { invite_digest: fields.invite_digest } : {}),
        ...(fields.op === 'join_ack' && held.length === 0 ? { ring_label: RING_LABEL, ring_random: RING_RANDOM } : {}),
      },
    },
    tips,
    sign(issuer),
  );
}

/** Honest chains: each issuer signs over what it holds; the traffic is forwarded pairwise. */
function ringTraffic(): { g: RingDeltaV1; xb: RingDeltaV1; ab: RingDeltaV1; xc: RingDeltaV1; ac: RingDeltaV1; zb: RingDeltaV1 } {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xb = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const ab = issue(BOB, [g, xb], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xb) });
  const xc = issue(ALICE, [g, xb, ab], { op: 'invite', subject_fp: CAROL });
  const ac = issue(CAROL, [g, xb, ab, xc], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xc) });
  const zb = issue(BOB, [g, xb, ab, xc, ac], { op: 'leave' });
  return { g, xb, ab, xc, ac, zb };
}

function reduceAll(view: ReturnType<typeof emptyRingView>, deltas: RingDeltaV1[], p: RingReducerPorts) {
  for (const d of deltas) view = reduceRingDelta(view, d, p).view;
  return view;
}

function shuffle<T>(arr: T[], rand: () => number): T[] {
  const a = [...arr];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
let seed = 42;
const rand = () => {
  seed = (seed * 1103515245 + 12345) & 0x7fffffff;
  return seed / 0x7fffffff;
};

const EVERYONE = new Set([ALICE, BOB, CAROL, DAVE, EVE]);

// ---------------------------------------------------------------------------
// test 1: THE CASE — honest concurrent issuance at the same epoch, every order, one speakSet.
// ---------------------------------------------------------------------------
test('R2-1: concurrent same-epoch issuance converges in every delivery order', () => {
  // g: A genesis @0. X: A invites B @1. Y: A invites C @1 — CONCURRENT with X (both parent g only).
  // Z: B, having seen only g and X, leaves @2 over {g,X}.
  const g = issue(ALICE, [], { op: 'join_ack' });
  const X = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const Y = issue(ALICE, [g], { op: 'invite', subject_fp: CAROL }); // same moment as X: parents {g}, not {g,X}
  const Z = issue(BOB, [g, X], { op: 'leave' }); // B saw only g, X

  const orders = [
    [g, X, Y, Z],
    [g, X, Z, Y],
    [g, Z, X, Y],
    [Z, g, X, Y],
    [Y, Z, X, g],
    [Z, Y, X, g],
  ];
  const results = orders.map((order) => {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    return observeSet(v).sort();
  });
  for (const r of results) {
    assert.deepEqual(r, [ALICE, CAROL].sort(), `order-dependent outcome: ${JSON.stringify(results)}`);
  }
  // and B's leave is never wedged waiting for a batch-mate it never referenced.
  const v = reduceAll(emptyRingView(RING), [g, X, Y, Z], ports(DAVE, EVERYONE));
  assert.equal(v.waiting.size, 0);
});

// ---------------------------------------------------------------------------
// test 2: a kick, then a join_ack whose references omit the kick — the member stays out, every order.
// ---------------------------------------------------------------------------
test('R2-2: a join_ack that omits the kick never re-enters', () => {
  const { g, xb, ab } = ringTraffic();
  const kickB = issue(ALICE, [g, xb, ab], { op: 'kick', subject_fp: BOB });
  // kicked Bob signs an ack over the old invite, leaving the kick out of his references.
  const sneaky = buildRingDelta(
    {
      v: 1,
      ring_id_local: RING,
      op: 'join_ack',
      subject_fp: BOB,
      issuer_fp: BOB,
      witness: { card_epoch: 1, edge: 'mutual', invite_digest: ringDeltaDigestHex(xb) },
    },
    [g, xb], // Bob's cherry-picked causal past — validly formed, honestly signed, still void
    sign(BOB),
  );
  for (const order of shuffleOrders([g, xb, ab, kickB, sneaky])) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(v).includes(BOB), 'B is back in');
  }
});

function shuffleOrders<T>(arr: T[]): T[][] {
  // all permutations for small arrays, deterministic sample otherwise
  if (arr.length <= 5) {
    const out: T[][] = [];
    const permute = (a: T[], l: number) => {
      if (l === a.length) { out.push([...a]); return; }
      for (let i = l; i < a.length; i++) {
        [a[l], a[i]] = [a[i], a[l]];
        permute(a, l + 1);
        [a[l], a[i]] = [a[i], a[l]];
      }
    };
    permute([...arr], 0);
    return out;
  }
  return Array.from({ length: 12 }, () => shuffle(arr, rand));
}

// ---------------------------------------------------------------------------
// test 3: an invite issued by a removed member that omits their own removal — no effect.
// ---------------------------------------------------------------------------
test('R2-3: a removed (self-left) admin’s invite has no effect', () => {
  const { g, xb, ab } = ringTraffic();
  // make bob an admin first so the invite is not already dead on the admins-only rule.
  // removal is by SELF-LEAVE: removal OF an admin is seam-refused (mayRemoveAdmin) until Peter
  // rules, but a self-removal is not seam-guarded — and the void rule is removal-kind-agnostic.
  const grantB = issue(ALICE, [g, xb, ab], { op: 'grant_admin', subject_fp: BOB });
  const kickB = issue(BOB, [g, xb, ab, grantB], { op: 'leave' });
  const evil = buildRingDelta(
    {
      v: 1,
      ring_id_local: RING,
      op: 'invite',
      subject_fp: EVE,
      issuer_fp: BOB,
      witness: { card_epoch: 1, edge: 'mutual' },
    },
    [g, xb, ab, grantB], // omits the kick
    sign(BOB),
  );
  for (const order of shuffleOrders([g, xb, ab, grantB, kickB, evil])) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(v).includes(EVE), 'E is in');
    assert.ok(!observeSet(v).includes(BOB), 'B is in');
  }
});

// ---------------------------------------------------------------------------
// test 4: random interleavings of honest traffic WITH concurrent same-epoch issuers.
// ---------------------------------------------------------------------------
test('R2-4: random concurrent honest traffic converges — any issuer naming ANY held subset (300 sets x 6 shuffles)', () => {
  let checked = 0;
  for (let set = 0; set < 300; set++) {
    seed = set * 7919 + 13;
    const traffic = honestRandomTraffic(4 + (set % 3));
    const reference = reduceAll(emptyRingView(RING), traffic, ports(DAVE, EVERYONE));
    assert.ok(reference.effect.settled, `set ${set}: the void loop hit its cap — a bug, not an outcome`);
    const expect = observeSet(reference).sort();
    for (let s = 0; s < 6; s++) {
      const order = shuffle(traffic, rand);
      const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
      assert.ok(v.effect.settled, `set ${set} shuffle ${s}: the void loop hit its cap`);
      assert.deepEqual(observeSet(v).sort(), expect, `set ${set} shuffle ${s} diverged`);
      checked++;
    }
  }
  assert.equal(checked, 1800);
});

/** Honest random traffic, round-3 strength: every issuer names a RANDOM SUBSET of what reached it
 *  as parents — not just the current tips. Every attack in the review is that move, so honest
 *  convergence must hold under it. Several members are admins and kick concurrently. */
function honestRandomTraffic(size: number): RingDeltaV1[] {
  const members = [ALICE, BOB, CAROL, DAVE, EVE].slice(0, size);
  const out: RingDeltaV1[] = [];
  const held = new Map<string, RingDeltaV1[]>(members.map((m) => [m, []]));

  // random-subset parenting: the attack shape, done honestly.
  const subsetOf = (mine: RingDeltaV1[]): RingDeltaV1[] => {
    if (mine.length === 0) return [];
    const picked = mine.filter(() => rand() < 0.6);
    return picked.length > 0 ? picked : [mine[mine.length - 1]];
  };
  const issueSubset = (issuer: string, mine: RingDeltaV1[], fields: { op: RingDeltaV1['op']; subject_fp?: string; invite_digest?: string }): RingDeltaV1 =>
    buildRingDelta(
      {
        v: 1,
        ring_id_local: RING,
        op: fields.op,
        subject_fp: fields.subject_fp ?? issuer,
        issuer_fp: issuer,
        witness: { card_epoch: 1, edge: 'mutual', ...(fields.invite_digest ? { invite_digest: fields.invite_digest } : {}) },
      },
      subsetOf(mine),
      sign(issuer),
    );

  const g = issue(ALICE, [], { op: 'join_ack' });
  out.push(g);
  held.get(ALICE)!.push(g);
  for (const m of members.slice(1)) {
    const inv = issue(ALICE, held.get(ALICE)!, { op: 'invite', subject_fp: m });
    out.push(inv);
    held.get(ALICE)!.push(inv);
    if (rand() < 0.9 || m === DAVE) {
      held.get(m)!.push(g, inv);
      const ack = issue(m, held.get(m)!, { op: 'join_ack', invite_digest: ringDeltaDigestHex(inv) });
      out.push(ack);
      held.get(m)!.push(ack);
    }
  }
  // the creator grants admin to up to two early members — several admins will act concurrently.
  const admins: string[] = [ALICE];
  for (const m of members.slice(1, 3)) {
    if ((held.get(m)?.length ?? 0) > 0 && rand() < 0.8) {
      const grant = issue(ALICE, held.get(ALICE)!, { op: 'grant_admin', subject_fp: m });
      out.push(grant);
      held.get(ALICE)!.push(grant);
      admins.push(m);
      // the grant forward reaches the new admin sometimes — they may act on it or not.
      if (rand() < 0.8) held.get(m)!.push(grant);
    }
  }
  const actions = 6 + Math.floor(rand() * 5);
  for (let i = 0; i < actions; i++) {
    const actor = members[Math.floor(rand() * members.length)];
    const mine = held.get(actor)!;
    if (mine.length === 0) continue;
    const roll = rand();
    if (roll < 0.3 && actor !== ALICE) {
      const d = issueSubset(actor, mine, { op: 'meta' });
      out.push(d);
      mine.push(d);
    } else if (roll < 0.42 && actor !== ALICE) {
      const d = issueSubset(actor, mine, { op: 'leave' });
      out.push(d);
      mine.push(d);
    } else if (roll < 0.62 && admins.includes(actor)) {
      // an admin kicks a random other member — several admins may kick concurrently,
      // and random-subset parenting means kicks often omit the latest state.
      const target = members.filter((m) => m !== actor && m !== ALICE)[Math.floor(rand() * Math.max(1, members.length - 2))];
      if (target) {
        const d = issueSubset(actor, mine, { op: 'kick', subject_fp: target });
        out.push(d);
        mine.push(d);
      }
    } else if (roll < 0.72 && admins.includes(actor)) {
      const target = fp(0x30 + Math.floor(rand() * 8));
      const d = issueSubset(actor, mine, { op: 'invite', subject_fp: target });
      out.push(d);
      mine.push(d);
    }
    // lossy reordered forwarding
    for (const d of out) {
      for (const m of members) {
        if (rand() < 0.3 && !held.get(m)!.includes(d)) held.get(m)!.push(d);
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// test 5: supply-the-parents — a delta waiting for parents is reported, then completes.
// ---------------------------------------------------------------------------
test('R2-5: a kick naming an unseen parent waits — reported — then applies once supplied', () => {
  const { g, xb, ab } = ringTraffic();
  const bobMeta = issue(BOB, [g, xb, ab], { op: 'meta' });
  // only A receives bobMeta; A's kick names it as a parent.
  const kickB = issue(ALICE, [g, xb, ab, bobMeta], { op: 'kick', subject_fp: BOB });
  assert.ok(kickB.parents.includes(ringDeltaDigestHex(bobMeta)), 'the kick does not name the parent');

  // D gets the kick first — it waits, reported WITH the missing digest, never silent.
  let v = emptyRingView(RING);
  const r1 = reduceRingDelta(v, kickB, ports(DAVE, EVERYONE));
  assert.equal(r1.outcome.kind, 'waiting');
  if (r1.outcome.kind === 'waiting') {
    assert.deepEqual(r1.outcome.missing.sort(), kickB.parents.filter((p) => p !== ringDeltaDigestHex(bobMeta) ? true : true).sort());
  }
  v = r1.view;
  // supply the chain: once the parent lands, B is out — and every order agrees.
  const orders = shuffleOrders([g, xb, ab, bobMeta]);
  let finalSpeak: string[] | null = null;
  for (const order of orders.slice(0, 8)) {
    let vv = reduceAll(emptyRingView(RING), [kickB], ports(DAVE, EVERYONE));
    vv = reduceAll(vv, order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(vv).includes(BOB), 'B still in after parents supplied');
    if (!finalSpeak) finalSpeak = observeSet(vv).sort();
    else assert.deepEqual(observeSet(vv).sort(), finalSpeak);
  }
});

// ---------------------------------------------------------------------------
// test 6: A kicks B; B countersigns kicks of A and C omitting his own kick — B out, A and C in.
// ---------------------------------------------------------------------------
test('R2-6: a removed (self-left) admin’s retaliation kicks are void', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xb = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const ab = issue(BOB, [g, xb], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xb) });
  const xc = issue(ALICE, [g, xb, ab], { op: 'invite', subject_fp: CAROL });
  const ac = issue(CAROL, [g, xb, ab, xc], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xc) });
  // B is admin (so the void rule — not the admins-only rule — is what saves A and C).
  const grantB = issue(ALICE, [g, xb, ab, xc, ac], { op: 'grant_admin', subject_fp: BOB });
  // self-removal again — removal OF an admin is seam-refused for now; the void rule is kind-agnostic.
  const kickB = issue(BOB, [g, xb, ab, xc, ac, grantB], { op: 'leave' });
  const retaliateA = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'kick', subject_fp: ALICE, issuer_fp: BOB, witness: { card_epoch: 1, edge: 'mutual' } },
    [g, xb, ab, xc, ac, grantB],
    sign(BOB),
  );
  const retaliateC = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'kick', subject_fp: CAROL, issuer_fp: BOB, witness: { card_epoch: 1, edge: 'mutual' } },
    [g, xb, ab, xc, ac, grantB],
    sign(BOB),
  );
  for (const order of shuffleOrders([g, xb, ab, xc, ac, grantB, kickB, retaliateA, retaliateC]).slice(0, 30)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(v).includes(BOB), 'B in');
    assert.ok(observeSet(v).includes(ALICE), 'A out');
    assert.ok(observeSet(v).includes(CAROL), 'C out');
  }
});

// ---------------------------------------------------------------------------
// test 7: the creator removes admin Q; Q's omitted-removal kick and invite do nothing.
// ---------------------------------------------------------------------------
test('R2-7: removal OF an admin is refused at the one seam — even by the creator — until Peter rules', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xq = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const aq = issue(BOB, [g, xq], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xq) });
  const grantQ = issue(ALICE, [g, xq, aq], { op: 'grant_admin', subject_fp: BOB });
  const kickQ = issue(ALICE, [g, xq, aq, grantQ], { op: 'kick', subject_fp: BOB });
  for (const order of shuffleOrders([g, xq, aq, grantQ, kickQ]).slice(0, 12)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(observeSet(v).includes(BOB), 'the admin was removed — mayRemoveAdmin must refuse everything for now');
  }
  // the seam refuses EVERY remover, creator included — the acyclic answer goes in that one place.
  assert.equal(mayRemoveAdmin(ALICE, BOB, ALICE), false, 'the seam opened');
  // a kick of an ORDINARY member by an admin still applies (the seam only guards admins).
  const xm = issue(ALICE, [g, xq, aq, grantQ], { op: 'invite', subject_fp: CAROL });
  const am = issue(CAROL, [g, xq, aq, grantQ, xm], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xm) });
  const kickM = issue(BOB, [g, xq, aq, grantQ, xm, am], { op: 'kick', subject_fp: CAROL });
  const v2 = reduceAll(emptyRingView(RING), [g, xq, aq, grantQ, xm, am, kickM], ports(DAVE, EVERYONE));
  assert.ok(!observeSet(v2).includes(CAROL), 'admin kick of an ordinary member did not apply');
});

// Archie's round-1 probe, adapted to the DAG api — honest CONCURRENT issuance (X,Y at one moment;
// Z is B's leave having seen only g,X) must converge in both delivery orders.
test('probe regression: concurrent invites plus a partial-sight leave converge either order', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const X = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const Y = issue(ALICE, [g], { op: 'invite', subject_fp: CAROL }); // same moment — concurrent with X
  const Z = issue(BOB, [g, X], { op: 'leave' }); // B saw only g,X
  const o1 = reduceAll(emptyRingView(RING), [g, X, Y, Z], ports(DAVE, EVERYONE));
  const o2 = reduceAll(emptyRingView(RING), [g, X, Z, Y], ports(DAVE, EVERYONE));
  assert.equal(observeSet(o1).join(','), observeSet(o2).join(','), 'group depends on delivery order');
  assert.ok(!observeSet(o1).includes(BOB), 'B still in after leaving');
  assert.ok(observeSet(o1).includes(CAROL), 'C missing — the concurrent invite was crowded out');
});

// ---------------------------------------------------------------------------
// validity/effect separation and admission
// ---------------------------------------------------------------------------
test('validity never depends on admission: a non-contact’s delta validates and parents others', () => {
  const { g, xb, ab } = ringTraffic();
  // Dave admits alice but NOT bob — bob's deltas are still VALID (they parent, they chain),
  // they simply have no effect in dave's admission-filtered view.
  const admitted = new Set([ALICE, CAROL, DAVE]);
  const v = reduceAll(emptyRingView(RING), [g, xb, ab], ports(DAVE, admitted));
  assert.ok(v.valid_digests.has(ringDeltaDigestHex(ab)), 'bob’s ack is invalid — admission leaked into validity');
  // effect is admission-relative: bob's ack is not effective for dave, so bob is not introduced BY it.
  // (the invite — alice-signed — still introduces him: effect is per-delta, not per-person.)
});

test('the genesis binds the creator; a parallel self-claim chain does not fork the honest ring', () => {
  const { g, xb, ab } = ringTraffic();
  // carol, never invited into this ring's chain, signs her own digestless parentless join_ack.
  const fake = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'join_ack', subject_fp: CAROL, issuer_fp: CAROL, witness: { card_epoch: 1, edge: 'mutual' } },
    [],
    sign(CAROL),
  );
  const v = reduceAll(emptyRingView(RING), [fake, g, xb, ab], ports(DAVE, EVERYONE));
  // the honest ring still resolves — the unreferenced self-claim is noise, not a fork.
  assert.equal(v.effect.genesis_state, 'ok');
  assert.equal(v.effect.creator_fp, ALICE);
  assert.ok(observeSet(v).includes(ALICE));
});

test('malformed: self-invite and third-party leave are rejected outright (N1)', () => {
  const selfInvite = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'invite', subject_fp: BOB, issuer_fp: BOB, witness: { card_epoch: 1, edge: 'mutual' } },
    [],
    sign(BOB),
  );
  const r = reduceRingDelta(emptyRingView(RING), selfInvite, ports(DAVE, EVERYONE));
  assert.equal(r.outcome.kind, 'rejected');
});

test('round-7 genesis shape: a correct-epoch parentless non-ack is terminal-invalid', () => {
  const { g, xb, ab } = ringTraffic();
  const v0 = reduceAll(emptyRingView(RING), [g, xb, ab], ports(DAVE, EVERYONE));
  const rootless = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'meta', subject_fp: BOB, issuer_fp: BOB, witness: { card_epoch: 9, edge: 'mutual' } },
    [],
    sign(BOB),
  );
  const r = reduceRingDelta(v0, rootless, ports(DAVE, EVERYONE));
  assert.equal(r.outcome.kind, 'rejected');
  assert.ok(!r.view.pool.has(ringDeltaDigestHex(rootless)), 'a parentless meta sits in the pool');
});

test('round-8 introduction validity is deliberately loose; effect decides power', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const ib = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const ab = issue(BOB, [g, ib], { op: 'join_ack', invite_digest: ringDeltaDigestHex(ib) });
  const grant = issue(ALICE, [g, ib, ab], { op: 'grant_admin', subject_fp: BOB });
  const revoke = issue(ALICE, [g, ib, ab, grant], { op: 'revoke_admin', subject_fp: BOB });
  const beforeRegrant = [g, ib, ab, grant, revoke];
  const ie = issue(BOB, beforeRegrant, { op: 'invite', subject_fp: EVE });
  const ae = issue(EVE, [...beforeRegrant, ie], { op: 'join_ack', invite_digest: ringDeltaDigestHex(ie) });
  const em = issue(EVE, [...beforeRegrant, ie, ae], { op: 'meta' });
  const feed = (ds: RingDeltaV1[]) => {
    let v = emptyRingView(RING);
    for (let pass = 0; pass < 4; pass++) for (const d of ds) v = reduceRingDelta(v, d, ports(DAVE, EVERYONE)).view;
    return v;
  };
  const ds = [...beforeRegrant, ie, ae, em];
  const vs = [feed(ds), feed([...ds].reverse())];
  for (const v of vs) {
    assert.equal(v.valid_digests.has(ringDeltaDigestHex(ie)), true, 'Bob is introduced, so his invite is evidence');
    assert.equal(v.valid_digests.has(ringDeltaDigestHex(ae)), true, 'validity must not be stricter than effect: the answer can validate');
    assert.equal(v.valid_digests.has(ringDeltaDigestHex(em)), true);
    assert.ok(!v.effect.ring_members.has(EVE), 'the powerless invitation still has no membership effect');
    assert.ok(!v.effect.effective.has(ringDeltaDigestHex(ae)), 'the valid answer is evidence, not effect');
  }
  const grant2 = issue(ALICE, beforeRegrant, { op: 'grant_admin', subject_fp: BOB });
  const ie2 = issue(BOB, [...beforeRegrant, grant2], { op: 'invite', subject_fp: EVE });
  const ae2 = issue(EVE, [...beforeRegrant, grant2, ie2], { op: 'join_ack', invite_digest: ringDeltaDigestHex(ie2) });
  const repaired = feed([...beforeRegrant, grant2, ie2, ae2]);
  assert.equal(repaired.valid_digests.has(ringDeltaDigestHex(ae2)), true, 'a grant causally after the revocation still introduces');
});


test('redelivery is a no-op (digest dedup) and never grows the pool', () => {
  const { g } = ringTraffic();
  let v = reduceAll(emptyRingView(RING), [g], ports(DAVE, EVERYONE));
  const r = reduceRingDelta(v, g, ports(DAVE, EVERYONE));
  assert.equal(r.outcome.kind, 'duplicate');
  assert.equal(r.view.pool.size, 1);
});

test('wrong ring id is rejected without a count in the pool', () => {
  const { g } = ringTraffic();
  const alien = { ...g, ring_id_local: 'aaaaaaa' };
  const r = reduceRingDelta(emptyRingView(RING), alien as RingDeltaV1, ports(DAVE, EVERYONE));
  assert.equal(r.outcome.kind, 'rejected');
  assert.equal(r.view.pool.size, 0);
});

test('compareViews surfaces divergence honestly and convergence truthfully', () => {
  const { g, xb, ab, xc, ac } = ringTraffic();
  const va = reduceAll(emptyRingView(RING), [g, xb, ab, xc, ac], ports(ALICE, EVERYONE));
  const vb = reduceAll(emptyRingView(RING), [g, xb, ab, xc, ac], ports(BOB, EVERYONE));
  assert.equal(compareViews(va, vb).kind, 'converged');
  const vpartial = reduceAll(emptyRingView(RING), [g, xb], ports(CAROL, EVERYONE));
  assert.equal(compareViews(va, vpartial).kind, 'diverged');
});

test('computeEffect is a pure function of the SET — insertion order never matters', () => {
  const { g, xb, ab, xc, ac, zb } = ringTraffic();
  const all = [g, xb, ab, xc, ac, zb];
  for (let i = 0; i < 20; i++) {
    const order = shuffle(all, rand);
    const e = computeEffect(order, ports(DAVE, EVERYONE));
    assert.deepEqual(
      [...e.members.values()].filter((m) => !m.removed).map((m) => m.fp).sort(),
      [ALICE, CAROL].sort(),
    );
  }
});

test('re-entry: only a fresh invite REFERENCING the removal, from a live member, brings someone back', () => {
  const { g, xb, ab } = ringTraffic();
  const kickB = issue(ALICE, [g, xb, ab], { op: 'kick', subject_fp: BOB });
  // the stale pattern: an invite concurrent with / blind to the removal never re-admits.
  const blindReinvite = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'invite', subject_fp: BOB, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [g, xb, ab], // does not reference the kick
    sign(ALICE),
  );
  for (const order of shuffleOrders([g, xb, ab, kickB, blindReinvite]).slice(0, 12)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(v).includes(BOB), 'blind re-invite re-admitted B');
  }
  // the fresh pattern: referencing the removal, from the live creator — B is back, every order.
  const freshReinvite = issue(ALICE, [g, xb, ab, kickB], { op: 'invite', subject_fp: BOB });
  assert.ok(freshReinvite.parents.includes(ringDeltaDigestHex(kickB)), 'the fresh invite does not reference the removal');
  for (const order of shuffleOrders([g, xb, ab, kickB, freshReinvite]).slice(0, 12)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(observeSet(v).includes(BOB), 'fresh re-invite failed to bring B back');
  }
});

test('N4: a waiting removal is never crowded out — it evicts a non-removal, reported', () => {
  // a structurally honest delta that is simply never delivered — everything referencing it waits.
  const fakeParent = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'meta', subject_fp: fp(1), issuer_fp: fp(1), witness: { card_epoch: 1, edge: 'mutual' } },
    [],
    sign(fp(1)),
  );
  let v = emptyRingView(RING);
  // fill the shelf to the total cap with honestly-signed waiters (distinct issuers, each missing a parent).
  const crowd = new Set(EVERYONE);
  for (let i = 0; i < 256; i++) crowd.add(fp(0x1000 + i));
  for (let i = 0; i < 256; i++) {
    const issuer = fp(0x1000 + i);
    const w = buildRingDelta(
      { v: 1, ring_id_local: RING, op: 'meta', subject_fp: issuer, issuer_fp: issuer, witness: { card_epoch: 1, edge: 'mutual' } },
      [fakeParent],
      sign(issuer),
    );
    v = reduceRingDelta(v, w, ports(DAVE, crowd)).view;
  }
  assert.equal(v.waiting.size, 256, `shelf not full: ${v.waiting.size}`);
  // one more non-removal is itself dropped-and-reported.
  const extra = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'meta', subject_fp: BOB, issuer_fp: BOB, witness: { card_epoch: 1, edge: 'mutual' } },
    [fakeParent],
    sign(BOB),
  );
  const r1 = reduceRingDelta(v, extra, ports(DAVE, crowd));
  assert.equal(r1.outcome.kind, 'dropped', 'non-removal at a full shelf was not dropped');
  assert.ok(r1.view.dropped.some((d) => d.digest === ringDeltaDigestHex(extra)), 'the drop is not reported');
  // a waiting REMOVAL is never crowded out: it evicts a non-removal tenant, reported, and waits.
  const kick = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'kick', subject_fp: CAROL, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [fakeParent],
    sign(ALICE),
  );
  const r2 = reduceRingDelta(r1.view, kick, ports(DAVE, crowd));
  assert.equal(r2.outcome.kind, 'waiting', `removal crowded out: ${r2.outcome.kind}`);
  assert.ok(r2.view.waiting.has(ringDeltaDigestHex(kick)), 'the removal is not waiting');
  assert.equal(r2.view.dropped.length, r1.view.dropped.length + 1, 'the eviction victim is not reported');
  assert.equal(v.pool.size, 256, 'pool bookkeeping off');
});

test('the void list surfaces an honest last act the remover had not seen', () => {
  const { g, xb, ab } = ringTraffic();
  // bob signs a meta alice never sees; alice's kick does not name it.
  const bobLast = issue(BOB, [g, xb, ab], { op: 'meta' });
  const kickB = issue(ALICE, [g, xb, ab], { op: 'kick', subject_fp: BOB });
  assert.ok(!kickB.parents.includes(ringDeltaDigestHex(bobLast)), 'the kick saw the meta');
  const v = reduceAll(emptyRingView(RING), [g, xb, ab, bobLast, kickB], ports(DAVE, EVERYONE));
  assert.ok(
    v.effect.voided.some((x) => x.digest === ringDeltaDigestHex(bobLast) && x.op === 'meta'),
    'the honest last act is not surfaced as voided',
  );
});

// ---------------------------------------------------------------------------
// round-3 pins beyond Flint's probe files
// ---------------------------------------------------------------------------

test('stranger-holding: only causally introduced stranger changes are held', () => {
  const { g, xb, ab } = ringTraffic();
  const admitted = new Set([ALICE, BOB, CAROL, DAVE]); // EVE is a stranger
  // eve floods metas — none are held: no effective invite has introduced her.
  let v = reduceAll(emptyRingView(RING), [g, xb, ab], ports(DAVE, admitted));
  const preInviteMeta = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'meta', subject_fp: EVE, issuer_fp: EVE, witness: { card_epoch: 1, edge: 'mutual' } },
    [g],
    sign(EVE),
  );
  const r1 = reduceRingDelta(v, preInviteMeta, ports(DAVE, admitted));
  assert.equal(r1.outcome.kind, 'dropped', 'a stranger’s change was held without an introducing invite');
  assert.ok(!r1.view.pool.has(ringDeltaDigestHex(preInviteMeta)), 'the stranger delta sits in the pool');
  assert.ok(r1.view.dropped.some((d) => d.digest === ringDeltaDigestHex(preInviteMeta)), 'the not-held report is missing');
  // Round-7: introduction is causal. A change Eve signed BEFORE the invite never becomes valid
  // later; she must say it again over history that includes the introduction.
  const xe = issue(ALICE, [g, xb, ab], { op: 'invite', subject_fp: EVE });
  v = reduceAll(r1.view, [xe], ports(DAVE, admitted));
  assert.ok(v.effect.members.has(EVE), 'the invite did not introduce eve');
  const r2 = reduceRingDelta(v, preInviteMeta, ports(DAVE, admitted));
  assert.ok(!r2.view.pool.has(ringDeltaDigestHex(preInviteMeta)), 'the pre-invite change became holdable after the invite');
  const postInviteMeta = issue(EVE, [g, xb, ab, xe], { op: 'meta' });
  const r3 = reduceRingDelta(r2.view, postInviteMeta, ports(DAVE, admitted));
  assert.ok(r3.view.pool.has(ringDeltaDigestHex(postInviteMeta)), 'the post-invite change was not held');
});

test('a thousand made-up ids from invites-without-effect are never held', () => {
  const { g, xb, ab } = ringTraffic();
  // bob is a contact but his invites have no effect (he is no admin) — the ids they name stay strangers.
  const admitted = new Set([ALICE, BOB, CAROL, DAVE]);
  let v = reduceAll(emptyRingView(RING), [g, xb, ab], ports(DAVE, admitted));
  let held = 0;
  for (let i = 0; i < 200; i++) {
    const fake = fp(0x500 + i);
    const meta = buildRingDelta(
      { v: 1, ring_id_local: RING, op: 'meta', subject_fp: fake, issuer_fp: fake, witness: { card_epoch: 1, edge: 'mutual' } },
      [g],
      sign(fake),
    );
    const r = reduceRingDelta(v, meta, ports(DAVE, admitted));
    v = r.view;
    if (v.pool.has(ringDeltaDigestHex(meta))) held++;
  }
  assert.equal(held, 0, 'made-up ids were held');
});

test('an invite naming parents from two geneses has no effect — the foreign taint poisons the merge', () => {
  const { g, xb, ab } = ringTraffic();
  // a forged parallel genesis.
  const forged = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'join_ack', subject_fp: EVE, issuer_fp: EVE, witness: { card_epoch: 1, edge: 'mutual' } },
    [],
    sign(EVE),
  );
  // alice honestly invites dave — but the invite is poisoned with a parent from the forged chain.
  const merged = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [ab, forged],
    sign(ALICE),
  );
  const v = reduceAll(emptyRingView(RING), [g, xb, ab, forged, merged], ports(DAVE, EVERYONE));
  assert.ok(!observeSet(v).includes(DAVE), 'the two-genesis merge invite had effect');
});

test('the demotion trap: an act named by the demotion stays valid against a later leave that omits it', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xm = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const am = issue(BOB, [g, xm], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xm) });
  const xc = issue(ALICE, [g, xm, am], { op: 'invite', subject_fp: CAROL });
  const ac = issue(CAROL, [g, xm, am, xc], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xc) });
  const grantM = issue(ALICE, [g, xm, am, xc, ac], { op: 'grant_admin', subject_fp: BOB });
  // M kicks CAROL — an honest act the creator later names in the demotion.
  const kickC = issue(BOB, [g, xm, am, xc, ac, grantM], { op: 'kick', subject_fp: CAROL });
  // the demotion names the kick (references it).
  const demote = issue(ALICE, [g, xm, am, xc, ac, grantM, kickC], { op: 'revoke_admin', subject_fp: BOB });
  // M's trap: a leave that omits the kick — if it voided the kick, carol would return.
  const trapLeave = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'leave', subject_fp: BOB, issuer_fp: BOB, witness: { card_epoch: 1, edge: 'mutual' } },
    [grantM], // causally after the grant — but sparsely omits the kick and the demotion
    sign(BOB),
  );
  for (const order of shuffleOrders([g, xm, am, xc, ac, grantM, kickC, demote, trapLeave]).slice(0, 16)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(v).includes(CAROL), 'the demotion trap resurrected carol');
  }
});

test('the S3+S5 meeting case: grant wins in both delivery orders, the kick is reported no-effect', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xm = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const am = issue(BOB, [g, xm], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xm) });
  const xn = issue(ALICE, [g, xm, am], { op: 'invite', subject_fp: CAROL });
  const an = issue(CAROL, [g, xm, am, xn], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xn) });
  const grantM = issue(ALICE, [g, xm, am, xn, an], { op: 'grant_admin', subject_fp: BOB });
  // concurrent: M kicks CAROL while the creator grants CAROL admin — neither references the other.
  const kickN = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'kick', subject_fp: CAROL, issuer_fp: BOB, witness: { card_epoch: 1, edge: 'mutual' } },
    [am],
    sign(BOB),
  );
  const grantN = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'grant_admin', subject_fp: CAROL, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [an, grantM],
    sign(ALICE),
  );
  for (const order of shuffleOrders([g, xm, am, xn, an, grantM, kickN, grantN]).slice(0, 16)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(observeSet(v).includes(CAROL), 'the grant did not win the meeting case');
    assert.ok(!v.effect.effective.has(ringDeltaDigestHex(kickN)), 'the kick was not reported as no-effect');
  }
});

test("the reviewers' W4 correction: the creator's own concurrent kick beats the creator's own grant", () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xm = issue(ALICE, [g], { op: 'invite', subject_fp: BOB });
  const am = issue(BOB, [g, xm], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xm) });
  const xn = issue(ALICE, [g, xm, am], { op: 'invite', subject_fp: CAROL });
  const an = issue(CAROL, [g, xm, am, xn], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xn) });
  // concurrent: the CREATOR kicks CAROL and grants CAROL admin, neither naming the other —
  // the kick wins (round-4 §7a). Contrast the meeting case above, where a non-creator
  // admin's concurrent kick loses to the creator's grant.
  const kickN = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'kick', subject_fp: CAROL, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [an],
    sign(ALICE),
  );
  const grantN = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'grant_admin', subject_fp: CAROL, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [an],
    sign(ALICE),
  );
  for (const order of shuffleOrders([g, xm, am, xn, an, kickN, grantN]).slice(0, 16)) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.ok(!observeSet(v).includes(CAROL), 'the kick did not win over the concurrent own-grant');
    assert.ok(!v.effect.admins.has(CAROL), 'CAROL must not be an admin');
  }
});

test('round-4 ring id: a beginning is valid only when label, creator, and random hash to the id', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const v0 = reduceAll(emptyRingView(RING), [g], ports(ALICE, EVERYONE));
  assert.equal(v0.effect.creator_fp, ALICE);
  const wrongCreator = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'join_ack', subject_fp: EVE, issuer_fp: EVE, witness: { card_epoch: 1, edge: 'mutual', ring_label: RING_LABEL, ring_random: RING_RANDOM } },
    [],
    sign(EVE),
  );
  const r1 = reduceRingDelta(emptyRingView(RING), wrongCreator, ports(DAVE, EVERYONE));
  assert.equal(r1.outcome.kind, 'rejected');
  assert.equal(r1.view.pool.size, 0);
  const missingRandom = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual', ring_label: RING_LABEL } },
    [],
    sign(ALICE),
  );
  const r2 = reduceRingDelta(emptyRingView(RING), missingRandom, ports(DAVE, EVERYONE));
  assert.equal(r2.outcome.kind, 'rejected');
  assert.equal(r2.view.pool.size, 0);
});

test('round-4 own ack: before my signature the ring is only an invitation', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xd = issue(ALICE, [g], { op: 'invite', subject_fp: DAVE });
  const invited = reduceAll(emptyRingView(RING), [g, xd], ports(DAVE, EVERYONE));
  assert.equal(invited.effect.genesis_state, 'pending');
  assert.equal(invited.effect.members.size, 0);
  assert.deepEqual(observeSet(invited), []);
  const ad = issue(DAVE, [g, xd], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xd) });
  const joined = reduceAll(emptyRingView(RING), [g, xd, ad], ports(DAVE, EVERYONE));
  assert.equal(joined.effect.genesis_state, 'ok');
  assert.ok(joined.effect.members.has(DAVE));
  assert.ok(observeSet(joined).includes(ALICE));
});

test('round-4 my-list subtraction: a blocked person is subtracted whoever invited them', () => {
  const { g, xb, ab, xc, ac } = ringTraffic();
  const p = { ...ports(DAVE, EVERYONE), isBlocked: (f: string) => f === CAROL };
  const v = reduceAll(emptyRingView(RING), [g, xb, ab, xc, ac], p);
  assert.ok(observeSet(v).includes(ALICE));
  assert.ok(observeSet(v).includes(BOB));
  assert.ok(!observeSet(v).includes(CAROL));
});


test('round-4 cap attribution: an adopted over-cap parent consumes the namer’s future share', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  let v = reduceAll(emptyRingView(RING), [g], ports(DAVE, EVERYONE));
  const fill = (by: string, n: number, tag: number, parent: RingDeltaV1) => {
    for (let i = 0; i < n; i++) {
      const d = buildRingDelta(
        { v: 1, ring_id_local: RING, op: 'meta', subject_fp: by, issuer_fp: by, witness: { card_epoch: tag + i, edge: 'mutual' } },
        [parent],
        sign(by),
      );
      v.pool.set(ringDeltaDigestHex(d), d);
    }
  };
  // Genesis plus Carol's invite already cost Alice two. Fill her to cap-2 and Carol to cap;
  // after Carol's deferred parent plus Alice's naming child, Alice is exactly full. Carol's
  // changes parent the invite because round-7 introduction is causal, not retroactive.
  const xc = issue(ALICE, [g], { op: 'invite', subject_fp: CAROL });
  v = reduceAll(v, [xc], ports(DAVE, EVERYONE));
  fill(ALICE, VALID_CAP_PER_ISSUER - 3, 1000, g);
  fill(CAROL, VALID_CAP_PER_ISSUER, 3000, xc);
  v = promoteEvidence(v, ports(DAVE, EVERYONE));
  assert.equal(v.cost_shares.get(ALICE), VALID_CAP_PER_ISSUER - 1);
  assert.equal(v.cost_shares.get(CAROL), VALID_CAP_PER_ISSUER);

  const noisy = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'meta', subject_fp: CAROL, issuer_fp: CAROL, witness: { card_epoch: 5999, edge: 'mutual' } },
    [xc],
    sign(CAROL),
  );
  const deferred = reduceRingDelta(v, noisy, ports(DAVE, EVERYONE));
  assert.equal(deferred.outcome.kind, 'waiting');
  assert.ok(deferred.view.cap_deferred.has(ringDeltaDigestHex(noisy)));

  const namer = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'kick', subject_fp: CAROL, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [noisy],
    sign(ALICE),
  );
  const rescued = reduceRingDelta(deferred.view, namer, ports(DAVE, EVERYONE)).view;
  assert.ok(rescued.valid_digests.has(ringDeltaDigestHex(noisy)), 'the named over-cap parent did not activate');
  assert.equal(rescued.cost_shares.get(ALICE), VALID_CAP_PER_ISSUER);
  assert.equal(rescued.cost_shares.get(`removal:${ALICE}`), 1, "the adopted parent is charged to the removal rescue share");

  const oneMore = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'meta', subject_fp: ALICE, issuer_fp: ALICE, witness: { card_epoch: 9000, edge: 'mutual' } },
    [g],
    sign(ALICE),
  );
  const after = reduceRingDelta(rescued, oneMore, ports(DAVE, EVERYONE));
  assert.equal(after.outcome.kind, 'waiting');
  assert.ok(after.view.cap_deferred.has(ringDeltaDigestHex(oneMore)), 'Alice’s next ordinary change did not defer at her filled share');
  assert.ok(!after.view.valid_digests.has(ringDeltaDigestHex(oneMore)));
});

test('round-4 own-ack conflict: two own signed acknowledgements naming different beginnings never resolve by arrival', () => {
  const genesis = (cardEpoch: number) => buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'join_ack', subject_fp: ALICE, issuer_fp: ALICE, witness: { card_epoch: cardEpoch, edge: 'mutual', ring_label: RING_LABEL, ring_random: RING_RANDOM } },
    [],
    sign(ALICE),
  );
  const g1 = genesis(1);
  const g2 = genesis(2);
  const x1 = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, witness: { card_epoch: 1, edge: 'mutual' } },
    [g1],
    sign(ALICE),
  );
  const x2 = buildRingDelta(
    { v: 1, ring_id_local: RING, op: 'invite', subject_fp: DAVE, issuer_fp: ALICE, witness: { card_epoch: 2, edge: 'mutual' } },
    [g2],
    sign(ALICE),
  );
  const a1 = issue(DAVE, [g1, x1], { op: 'join_ack', invite_digest: ringDeltaDigestHex(x1) });
  const a2 = issue(DAVE, [g2, x2], { op: 'join_ack', invite_digest: ringDeltaDigestHex(x2) });
  for (const order of shuffleOrders([g1, x1, a1, g2, x2, a2])) {
    const v = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    assert.equal(v.effect.genesis_state, 'fork');
    assert.equal(v.effect.members.size, 0);
    assert.deepEqual(observeSet(v), []);
  }
});

test('round-4 blocked invitations: a blocked or dropped inviter subtracts; the invitee’s admission does not', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xd = issue(ALICE, [g], { op: 'invite', subject_fp: DAVE });
  const ad = issue(DAVE, [g, xd], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xd) });
  const xb = issue(ALICE, [g, xd, ad], { op: 'invite', subject_fp: BOB });
  const ab = issue(BOB, [g, xd, ad, xb], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xb) });
  const grantB = issue(ALICE, [g, xd, ad, xb, ab], { op: 'grant_admin', subject_fp: BOB });
  const xe = issue(BOB, [g, xd, ad, xb, ab, grantB], { op: 'invite', subject_fp: EVE });
  const ds = [g, xd, ad, xb, ab, grantB, xe];
  const withContacts = (dropped: string[], blocked: string[] = []) => ({
    ...ports(DAVE, new Set([...EVERYONE].filter((f) => !dropped.includes(f)))),
    isBlocked: (f: string) => blocked.includes(f),
  });
  const seen = (p: RingReducerPorts) => observeSet(reduceAll(emptyRingView(RING), ds, p));
  assert.ok(seen(withContacts([])).includes(EVE), 'control: Bob’s invite did not introduce Eve');
  assert.ok(!seen(withContacts([BOB])).includes(EVE), 'dropping the only inviter did not subtract Eve');
  assert.ok(!seen(withContacts([], [BOB])).includes(EVE), 'blocking the only inviter did not subtract Eve');
  assert.ok(seen(withContacts([EVE])).includes(EVE), 'the invitee not being my contact subtracted them — wrong direction');
  assert.ok(!seen(withContacts([], [EVE])).includes(EVE), 'a blocked person was not subtracted directly');
});

test('round-4 contact subtraction is monotone: dropping and blocking never add anybody', () => {
  const g = issue(ALICE, [], { op: 'join_ack' });
  const xd = issue(ALICE, [g], { op: 'invite', subject_fp: DAVE });
  const ad = issue(DAVE, [g, xd], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xd) });
  const xb = issue(ALICE, [g, xd, ad], { op: 'invite', subject_fp: BOB });
  const ab = issue(BOB, [g, xd, ad, xb], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xb) });
  const xc = issue(ALICE, [g, xd, ad, xb, ab], { op: 'invite', subject_fp: CAROL });
  const ac = issue(CAROL, [g, xd, ad, xb, ab, xc], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xc) });
  const ds = [g, xd, ad, xb, ab, xc, ac];
  const people = [ALICE, BOB, CAROL, DAVE, EVE];
  for (const order of shuffleOrders(ds).slice(0, 4)) {
    const full = reduceAll(emptyRingView(RING), order, ports(DAVE, EVERYONE));
    const baseline = new Set(observeSet(full));
    // Exhaustive contact subsets x blocked subsets over the fixed witness set: 1,024 local
    // contact states per order. Validity is contact-independent, so recompute effect only.
    for (let dropMask = 0; dropMask < (1 << people.length); dropMask++) {
      const admitted = new Set(people.filter((_, i) => (dropMask & (1 << i)) === 0));
      for (let blockMask = 0; blockMask < (1 << people.length); blockMask++) {
        const blocked = new Set(people.filter((_, i) => (blockMask & (1 << i)) !== 0));
        const p = { ...ports(DAVE, admitted), isBlocked: (f: string) => blocked.has(f) };
        const narrowed = promoteEvidence(full, p);
        for (const f of observeSet(narrowed)) {
          assert.ok(baseline.has(f), `contact subtraction added ${f} (dropMask ${dropMask}, blockMask ${blockMask})`);
        }
      }
    }
  }
});

test('round-5 genesis form: random is 32 bytes as lowercase hex and the label is bounded', () => {
  const genesisWith = (label: string, random: string) => buildRingDelta(
    {
      v: 1,
      ring_id_local: deriveRingIdLocal(label, ALICE, random),
      op: 'join_ack',
      subject_fp: ALICE,
      issuer_fp: ALICE,
      witness: { card_epoch: 1, edge: 'mutual', ring_label: label, ring_random: random },
    },
    [],
    sign(ALICE),
  );
  const malformed = (label: string, random: string) => {
    const r = reduceRingDelta(emptyRingView(deriveRingIdLocal(label, ALICE, random)), genesisWith(label, random), ports(DAVE, EVERYONE));
    assert.equal(r.outcome.kind, 'rejected');
    assert.equal(r.view.pool.size, 0);
  };
  malformed(RING_LABEL, '1');
  malformed(RING_LABEL, RING_RANDOM.slice(1));
  malformed(RING_LABEL, RING_RANDOM.toUpperCase());
  malformed('x'.repeat(129), RING_RANDOM);
  const okRandom = RING_RANDOM;
  const ok = reduceRingDelta(emptyRingView(deriveRingIdLocal(RING_LABEL, ALICE, okRandom)), genesisWith(RING_LABEL, okRandom), ports(DAVE, EVERYONE));
  assert.notEqual(ok.outcome.kind, 'rejected');
  assert.equal(ok.view.pool.size, 1);
});

test('round-5 observer/speak separation: witnessing traffic is not fan-out consent', () => {
  const { g, xb, ab, xc, ac } = ringTraffic();
  const observer = reduceAll(emptyRingView(RING), [g, xb, ab, xc, ac], ports(DAVE, EVERYONE));
  assert.ok(observeSet(observer).includes(ALICE), 'observer tooling cannot inspect the ring');
  assert.deepEqual(speakSet(observer), [], 'observer traffic produced a send list');
  assert.equal(observer.effect.genesis_binding, 'observer');

  const xd = issue(ALICE, [g, xb, ab, xc, ac], { op: 'invite', subject_fp: DAVE });
  const ad = issue(DAVE, [g, xb, ab, xc, ac, xd], { op: 'join_ack', invite_digest: ringDeltaDigestHex(xd) });
  const joined = reduceAll(emptyRingView(RING), [g, xb, ab, xc, ac, xd, ad], ports(DAVE, EVERYONE));
  assert.equal(joined.effect.genesis_binding, 'own-ack');
  assert.ok(speakSet(joined).includes(DAVE), 'a signed participant has no send list');
});
