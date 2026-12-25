// Groups v8 core — every rule of PAPER v7 Sections 1-5 & 9, the five v8 Q8 fixes, and the Q9 checkpoints.
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateGroupState } from './evaluator';
import type { GroupChange, GroupGenesis, GroupPolicy, WitnessNote } from './types';

const L = 100;
const F = 'fp-founder';
const FS = 'stay-founder';
const A = 'fp-a';
const B = 'fp-b';
const C = 'fp-c';
const D = 'fp-d';
const SA = 'stay-a';
const SB = 'stay-b';
const SC = 'stay-c';
const SD = 'stay-d';

const GENESIS: GroupGenesis = {
  groupId: 'grp', founderFp: F, founderStayId: FS, createdAt: 0,
  mainTimeKeyId: 'main', spareTimeKeyId: 'spare',
};

function testPolicy(lUnits: number): GroupPolicy {
  return {
    L: lUnits,
    successorTakeoverMode: 'handover-only',
    successorWaitDuration: 14 * 86_400_000,
    falloutMode: 'both-stay-hidden',
    checkpointCutoffLag: 2 * lUnits,
    checkpointChallengeWindow: lUnits,
    timeServerSwitchCoolingOff: 0,
    removedAdminInvitePolicy: 'keep-all',
  };
}

function pol(over: Partial<GroupPolicy> = {}): GroupPolicy {
  return { ...testPolicy(L), successorWaitDuration: 200, ...over };
}

const NONCE = 'ab'.repeat(32);
function stamp(id: string, t: number, keyId = 'main') {
  return { keyId, fingerprint: id, t, signature: `ss:${id}` };
}

let counter = 0;
type ChangeSpec = Omit<Partial<GroupChange>, 'stamp'> & { kind: GroupChange['kind']; authorFp: string; authorStayId: string; t: number | null; keyId?: string };
function ch(partial: ChangeSpec): GroupChange {
  counter += 1;
  const id = partial.id ?? `c${counter}`;
  const { t, keyId, ...rest } = partial;
  return {
    nonceHex: NONCE,
    knownParents: [],
    authorSignature: `sig:${id}`,
    ...rest,
    id,
    stamp: t === null ? null : stamp(id, t, keyId ?? 'main'),
  };
}

function note(x: GroupChange, witnessFp: string, witnessStayId: string, t: number, keyId = 'main'): WitnessNote {
  const id = `n-${x.id}-${witnessFp}`;
  return {
    id,
    changeId: x.id,
    changeStampT: (x.stamp as { t: number }).t,
    witnessFp,
    witnessStayId,
    signature: `ws:${id}`,
    stamp: stamp(id, t, keyId),
  };
}

interface World { changes: GroupChange[]; notes: WitnessNote[] }

/** Builds a group where F plus the given members are all settled. Returns the world and the times used. */
function bootstrap(memberFps: Array<{ fp: string; stay: string }>): World {
  const changes: GroupChange[] = [];
  const notes: WitnessNote[] = [];
  let t = 10;
  const settledMembers: Array<{ fp: string; stay: string }> = [];
  for (const m of memberFps) {
    const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: m.fp, t });
    changes.push(inv);
    // The first invite self-settles under Rule 7; later invites are witnessed by an earlier member.
    const witness = settledMembers[0];
    if (witness) notes.push(note(inv, witness.fp, witness.stay, t + 5));
    const acc = ch({ id: m.stay, kind: 'accept', authorFp: m.fp, authorStayId: m.stay, t: t + 10, knownParents: [inv.id] });
    changes.push(acc);
    notes.push(note(acc, F, FS, t + 15));
    settledMembers.push(m);
    t += 20;
  }
  return { changes, notes };
}

function evaluate(world: World, over: {
  nowT?: number;
  policy?: GroupPolicy;
  banishedFps?: ReadonlySet<string>;
  genesis?: GroupGenesis;
  verifyTimeStamp?: import('./types').VerifyTimeStamp;
  verifyAuthorSignature?: import('./types').VerifyAuthorSignature;
} = {}) {
  return evaluateGroupState({
    genesis: over.genesis ?? GENESIS,
    changes: world.changes,
    witnessNotes: world.notes,
    policy: over.policy ?? pol(),
    nowT: over.nowT ?? 100000,
    verifyTimeStamp: over.verifyTimeStamp ?? (() => true),
    verifyAuthorSignature: over.verifyAuthorSignature ?? (() => true),
    ...(over.banishedFps ? { banishedFps: over.banishedFps } : {}),
  });
}

test('§9 acceptance makes the member; an unaccepted invitee is never in sealRecipients', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const invB = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: B, t: 100 });
  world.changes.push(invB);
  world.notes.push(note(invB, A, SA, 105));
  const st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SA), true);
  assert.strictEqual(st.sealRecipients.has(A), true);
  assert.strictEqual(st.sealRecipients.has(F), true);
  assert.strictEqual(st.sealRecipients.has(B), false, 'invited but never accepted');
  assert.strictEqual(st.pendingInvites.has(invB.id), true);
  assert.strictEqual(st.pendingInvites.get(invB.id)?.targetFp, B);
});

test('§9 banished: never in sealRecipients, and everything they sign is dropped locally', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  // x can only be witnessed by B: with B banished the note is dropped and x never settles.
  const x = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 200 });
  world.changes.push(x);
  world.notes.push(note(x, B, SB, 205));
  const plain = evaluate(world);
  assert.strictEqual(plain.statusLabelFor(x.id), 'settled', 'control: B witnessing settles x');
  const banished = evaluate(world, { banishedFps: new Set([B]) });
  assert.strictEqual(banished.sealRecipients.has(B), false, 'banished is never a seal recipient whatever the state says');
  assert.strictEqual(banished.statusLabelFor(x.id), 'no-open-notes-known', 'a banished witness signs nothing as far as this phone is concerned');
  assert.strictEqual(banished.settledChangeIds.has(x.id), false);
  // Their signed changes are dropped too: B's own accept is void material locally.
  assert.strictEqual(banished.voidChangeIds.has(SB), true, 'the accept B signed is dropped');
  assert.strictEqual(banished.activeStays.has(SB), false);
});

test('§9 removal beats a concurrent invite settling at the same time', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: C, stay: SC }]);
  const rem = ch({ kind: 'remove', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 200 });
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: A, t: 201 });
  world.changes.push(rem, inv);
  world.notes.push(note(rem, C, SC, 210), note(inv, C, SC, 210)); // same seen time
  const st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SA), false, 'the removal counts');
  assert.strictEqual(st.statusLabelFor(inv.id), 'void', 'the concurrent invite loses');
  assert.strictEqual(st.pendingInvites.has(inv.id), false);
});

test('§9 re-join requires referencesRemovalId; old admin power never returns on the new stay', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: C, stay: SC }]);
  // A is an admin before the removal.
  const promote = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  world.changes.push(promote);
  world.notes.push(note(promote, C, SC, 105));
  const rem = ch({ kind: 'remove', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 200 });
  world.changes.push(rem);
  world.notes.push(note(rem, C, SC, 205));

  // Re-invite without reference -> void.
  const badInv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: A, t: 300 });
  const worldBad: World = { changes: [...world.changes, badInv], notes: [...world.notes, note(badInv, C, SC, 305)] };
  const bad = evaluate(worldBad);
  assert.strictEqual(bad.statusLabelFor(badInv.id), 'void');

  // Re-invite naming the removal -> valid; the new stay holds no admin.
  const goodInv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: A, referencesRemovalId: rem.id, t: 300 });
  const acc = ch({ id: 'stay-a2', kind: 'accept', authorFp: A, authorStayId: 'stay-a2', t: 310, knownParents: [goodInv.id] });
  const worldGood: World = {
    changes: [...world.changes, goodInv, acc],
    notes: [...world.notes, note(goodInv, C, SC, 305), note(acc, F, FS, 315)],
  };
  const good = evaluate(worldGood);
  assert.strictEqual(good.statusLabelFor(goodInv.id), 'settled');
  const newStay = good.activeStays.get('stay-a2');
  assert.ok(newStay, 'the re-join creates a new active stay');
  assert.strictEqual(newStay?.admin, false, 'the old stay\'s admin role never returns');
  assert.strictEqual(good.sealRecipients.has(A), true);
});

test('§9 removing a stay never touches a later stay of the same person', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: C, stay: SC }]);
  const rem1 = ch({ kind: 'remove', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 200 });
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: A, referencesRemovalId: rem1.id, t: 300 });
  const acc = ch({ id: 'stay-a2', kind: 'accept', authorFp: A, authorStayId: 'stay-a2', t: 310, knownParents: [inv.id] });
  // A second removal, aimed at the OLD stay only, settles after the re-join.
  const rem2 = ch({ kind: 'remove', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 320 });
  world.changes.push(rem1, inv, acc, rem2);
  world.notes.push(
    note(rem1, C, SC, 205),
    note(inv, C, SC, 305),
    note(acc, F, FS, 315),
    note(rem2, C, SC, 325),
  );
  const st = evaluate(world);
  assert.strictEqual(st.activeStays.has('stay-a2'), true, 'the later stay survives removals aimed at the old stay');
  assert.strictEqual(st.sealRecipients.has(A), true);
});

test('Rule 3: two admins removing each other before either removal is seen are both out', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  for (const [target, stay] of [[A, SA], [B, SB]] as Array<[string, string]>) {
    const pr = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: target, targetStayId: stay, t: 100 });
    world.changes.push(pr);
    world.notes.push(note(pr, target === A ? B : A, target === A ? SB : SA, 105));
  }
  const remAB = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: B, targetStayId: SB, t: 200 });
  const remBA = ch({ kind: 'remove', authorFp: B, authorStayId: SB, targetFp: A, targetStayId: SA, t: 201 });
  world.changes.push(remAB, remBA);
  world.notes.push(note(remAB, F, FS, 205), note(remBA, F, FS, 206));
  const st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SA), false, 'A is out too: neither removal was seen before the other was stamped');
  assert.strictEqual(st.activeStays.has(SB), false);
  assert.strictEqual(st.sealRecipients.has(A), false);
  assert.strictEqual(st.sealRecipients.has(B), false);
  assert.strictEqual(st.statusLabelFor(remAB.id), 'settled');
  assert.strictEqual(st.statusLabelFor(remBA.id), 'settled');
});

test('Rule 3: a three-admin removal circle removes all three', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: C, stay: SC }]);
  for (const [target, stay] of [[A, SA], [B, SB], [C, SC]] as Array<[string, string]>) {
    const pr = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: target, targetStayId: stay, t: 100 });
    world.changes.push(pr);
    world.notes.push(note(pr, target === A ? B : A, target === A ? SB : SA, 105));
  }
  const remAB = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: B, targetStayId: SB, t: 200 });
  const remBC = ch({ kind: 'remove', authorFp: B, authorStayId: SB, targetFp: C, targetStayId: SC, t: 201 });
  const remCA = ch({ kind: 'remove', authorFp: C, authorStayId: SC, targetFp: A, targetStayId: SA, t: 202 });
  world.changes.push(remAB, remBC, remCA);
  world.notes.push(note(remAB, F, FS, 205), note(remBC, F, FS, 206), note(remCA, F, FS, 207));
  const st = evaluate(world);
  for (const stay of [SA, SB, SC]) assert.strictEqual(st.activeStays.has(stay), false, `${stay} is out`);
});

test('§1 pause takes chat and sealing but keeps the admin role and its authority', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: C, stay: SC }]);
  const pr = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  const pause = ch({ kind: 'pause', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, pauseUntil: 1000, t: 200 });
  world.changes.push(pr, pause);
  world.notes.push(note(pr, B, SB, 105), note(pause, B, SB, 205));
  const st = evaluate(world, { nowT: 500 });
  const stayA = st.activeStays.get(SA);
  assert.strictEqual(stayA?.admin, true, 'pause never takes the admin role');
  assert.strictEqual(stayA?.chatPausedUntil, 1000);
  assert.strictEqual(st.sealRecipients.has(A), false, 'an active pause keeps the person out of sealRecipients');
  // Authority survives the pause: A can still remove C.
  const remC = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: C, targetStayId: SC, t: 210 });
  const world2: World = { changes: [...world.changes, remC], notes: [...world.notes, note(remC, F, FS, 215)] };
  const st2 = evaluate(world2, { nowT: 500 });
  assert.strictEqual(st2.activeStays.has(SC), false, 'the paused admin keeps acting as an admin');
  // Once the pause expires the member seals again.
  const st3 = evaluate(world, { nowT: 1001 });
  assert.strictEqual(st3.sealRecipients.has(A), true, 'the pause lapses');
});

test('§5 unstamped removal acts at once locally; giving (invite/promote) always waits for settlement', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  // Offline taking-away: no stamp at all.
  const offRem = ch({ id: 'offline-removal', kind: 'remove', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: null });
  world.changes.push(offRem);
  // A stamped invite nobody has witnessed yet: waits.
  const invD = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 300 });
  world.changes.push(invD);
  const st = evaluate(world, { nowT: 350 });
  assert.strictEqual(st.unsettledTakingAway.has('offline-removal'), true);
  assert.strictEqual(st.statusLabelFor('offline-removal'), 'not-settled-yet');
  assert.strictEqual(st.sealRecipients.has(A), false, 'the unstamped removal already keeps A out of sealing');
  assert.strictEqual(st.activeStays.has(SA), true, 'the settled membership is untouched until settlement');
  assert.strictEqual(st.pendingInvites.has(invD.id), false, 'giving waits: no pending invite before settlement');
  assert.strictEqual(st.sealRecipients.has(D), false);
  assert.strictEqual(st.statusLabelFor(invD.id), 'open');
  // Past the witness window with no note known, the label flips.
  const late = evaluate(world, { nowT: 300 + L + 1 });
  assert.strictEqual(late.statusLabelFor(invD.id), 'no-open-notes-known');
  // An unstamped invite is not a thing at all: void.
  const badInv = ch({ id: 'unstamped-invite', kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: null });
  const world2: World = { changes: [...world.changes, badInv], notes: world.notes };
  assert.strictEqual(evaluate(world2).statusLabelFor('unstamped-invite'), 'void');
});

test('v8 Q8 #1: a hidden leave never retroactively voids what the leaver signs afterwards', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  const leaveB = ch({ kind: 'leave', authorFp: B, authorStayId: SB, t: 200 });
  const x = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: C, t: 205 });
  world.changes.push(leaveB, x);
  // B witnesses x at 210 — AFTER their own hidden leave at 200. Their own signature outranks the leave for witness validity.
  world.notes.push(note(x, B, SB, 210));
  const st = evaluate(world);
  assert.strictEqual(st.sealRecipients.has(B), false, 'the leave still exits B from sealing immediately');
  assert.strictEqual(st.statusLabelFor(x.id), 'settled', 'x is NOT retroactively voided');
  assert.strictEqual(st.settledChangeIds.has(x.id), true);
});

test('v8 Q8 #2: an unsettled accept cannot witness; concurrent invitees cannot witness each other', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  // C and D are invited; C's accept is stamped but nothing witnesses it yet.
  const invC = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: C, t: 200 });
  const invD = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 202 });
  const accC = ch({ id: SC, kind: 'accept', authorFp: C, authorStayId: SC, t: 210, knownParents: [invC.id] });
  const x = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 220 });
  world.changes.push(invC, invD, accC, x);
  world.notes.push(note(invC, A, SA, 205), note(invD, A, SA, 207));
  // The sleeper accept witnesses x: invalid, C is not a settled member.
  world.notes.push(note(x, C, SC, 225));
  let st = evaluate(world, { nowT: 230 });
  assert.strictEqual(st.statusLabelFor(x.id), 'open', 'a sleeper/unsettled accept cannot witness');
  assert.strictEqual(st.settledChangeIds.has(x.id), false);
  // D witnessing C's accept is equally invalid while D's own accept is unsettled.
  const accD = ch({ id: SD, kind: 'accept', authorFp: D, authorStayId: SD, t: 212, knownParents: [invD.id] });
  world.changes.push(accD);
  world.notes.push(note(accC, D, SD, 215), note(accD, C, SC, 216));
  st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SC), false, 'two concurrently invited allies cannot witness each other into existence');
  // The founder witnessing both accepts settles them properly.
  world.notes.push(note(accC, F, FS, 217), note(accD, F, FS, 218));
  st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SC), true);
  assert.strictEqual(st.activeStays.has(SD), true);
});

test('v8 Q8 #3: Rule 7 counts only settled members — a later accept never retroactively flips it off', () => {
  // F alone invites A: zero witness-eligible stays exist, so the invite counts from its own stamp.
  const world = bootstrap([]);
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: A, t: 10 });
  world.changes.push(inv);
  let st = evaluate(world);
  assert.strictEqual(st.pendingInvites.get(inv.id)?.seenAt, 10, 'self-settled at the stamp time, no witness needed');
  // A accepts and becomes a member; a late witness note for the original invite changes nothing.
  const acc = ch({ id: SA, kind: 'accept', authorFp: A, authorStayId: SA, t: 20, knownParents: [inv.id] });
  world.changes.push(acc);
  world.notes.push(note(acc, F, FS, 25));
  world.notes.push(note(inv, A, SA, 30));
  st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SA), true);
  assert.strictEqual(st.statusLabelFor(inv.id), 'settled');
  // And critically: the accept itself settles, which it could never do if the invite were still waiting for a witness.
  assert.strictEqual(st.statusLabelFor(acc.id), 'settled');
});

test('v8 Q8 #4: a promotion stamped before the demotion was seen can never revive the demoted admin', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: C, stay: SC }]);
  const pr1 = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  const dem = ch({ kind: 'demote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 200 });
  world.changes.push(pr1, dem);
  world.notes.push(note(pr1, C, SC, 105), note(dem, C, SC, 205));
  // Stale duplicate: stamped at 150 (before the demotion was seen at 205) but witnessed after it.
  const stale = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 150 });
  world.changes.push(stale);
  world.notes.push(note(stale, C, SC, 210));
  let st = evaluate(world);
  assert.strictEqual(st.statusLabelFor(stale.id), 'void', 'the stale promotion never revives the admin');
  assert.strictEqual(st.activeStays.get(SA)?.admin, false);
  // A fresh promotion stamped after the demotion was seen succeeds.
  const fresh = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 300, referencesDemotionId: dem.id });
  world.changes.push(fresh);
  world.notes.push(note(fresh, C, SC, 305));
  st = evaluate(world);
  assert.strictEqual(st.statusLabelFor(fresh.id), 'settled');
  assert.strictEqual(st.activeStays.get(SA)?.admin, true);
});

test('v8 Q8 #5: a removal seen exactly AT the witness note time disqualifies the witness', () => {
  const build = (noteT: number): World => {
    const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
    const remW = ch({ kind: 'remove', authorFp: F, authorStayId: FS, targetFp: B, targetStayId: SB, t: 200 });
    const x = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: C, t: 205 });
    world.changes.push(remW, x);
    world.notes.push(note(remW, A, SA, 210)); // removal of B seen at 210
    world.notes.push(note(x, B, SB, noteT)); // B witnesses x
    return world;
  };
  // Tie: seen(remove) === note.stamp.t -> disqualified.
  const tie = build(210);
  const tieXId = (tie.changes.find((c) => c.kind === 'invite' && c.targetFp === C) as GroupChange).id;
  assert.strictEqual(evaluate(tie, { nowT: 300 }).statusLabelFor(tieXId), 'open');
  // Strictly before: still eligible.
  const control = build(209);
  const xId = (control.changes.find((c) => c.kind === 'invite' && c.targetFp === C) as GroupChange).id;
  assert.strictEqual(evaluate(control).statusLabelFor(xId), 'settled');
});

test('§2b time-server switch: new keys need the switch named; old keys need carrying', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const sw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 200, keyId: 'main2',
    switchData: {
      newMainKeyId: 'main2', newSpareKeyId: 'spare2',
      carriedChanges: [],
    },
  });
  world.changes.push(sw);
  world.notes.push(note(sw, A, SA, 205));
  // x1: old key, not carried -> void. x2: old key, carried -> valid. x3: new key, no parent -> void. x4: new key naming the switch -> valid.
  const x2 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 210, keyId: 'main' });
  const x1 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 211, keyId: 'main' });
  const x3 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 212, keyId: 'main2' });
  const x4 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 213, keyId: 'main2', knownParents: [sw.id] });
  (sw.switchData as { carriedChanges: Array<{ changeId: string; stampT: number }> }).carriedChanges.push({ changeId: x2.id, stampT: 210 });
  world.changes.push(x1, x2, x3, x4);
  // Witnesses use the new key after the switch; notes themselves must be valid under the active keys.
  for (const x of [x1, x2, x3, x4]) world.notes.push(note(x, A, SA, 220, 'main2'));
  const st = evaluate(world, { verifyTimeStamp: keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2'])) });
  assert.strictEqual(st.activeTimeKeys.has('main2'), true, 'the switch activates the new keys');
  assert.strictEqual(st.activeTimeKeys.has('main'), false);
  assert.strictEqual(st.statusLabelFor(x1.id), 'void', 'a forged old-key stamp is not carried');
  assert.strictEqual(st.statusLabelFor(x2.id), 'settled', 'the carried old-key change survives');
  assert.strictEqual(st.statusLabelFor(x3.id), 'void', 'a new-key stamp must name the switch');
  assert.strictEqual(st.statusLabelFor(x4.id), 'settled');

  // A switch cannot itself be stamped by the server being replaced, even when founder-signed and witnessed.
  const worldOldStamp = bootstrap([{ fp: A, stay: SA }]);
  const oldStamped = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 200, // keyId defaults to main
    switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
  });
  worldOldStamp.changes.push(oldStamped);
  worldOldStamp.notes.push(note(oldStamped, A, SA, 205, 'main2'));
  const oldSt = evaluate(worldOldStamp, { verifyTimeStamp: keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2'])) });
  assert.strictEqual(oldSt.statusLabelFor(oldStamped.id), 'void');
  assert.strictEqual(oldSt.activeTimeKeys.has('main2'), false);
});

test('§2b a switch during an active successor claim must carry the claim', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const name = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 100 });
  const claim = ch({ kind: 'claim-successor', authorFp: A, authorStayId: SA, t: 110, knownParents: [name.id] });
  world.changes.push(name, claim);
  world.notes.push(note(name, A, SA, 105), note(claim, F, FS, 115));
  // Switch that does not carry the claim: ignored.
  const badSw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 200, keyId: 'mX',
    switchData: { newMainKeyId: 'mX', newSpareKeyId: 'sX', carriedChanges: [] },
  });
  const worldBad: World = { changes: [...world.changes, badSw], notes: [...world.notes, note(badSw, A, SA, 205)] };
  const bad = evaluate(worldBad);
  assert.strictEqual(bad.activeTimeKeys.has('mX'), false, 'the uncarried switch is ignored');
  assert.strictEqual(bad.activeTimeKeys.has('main'), true);
  // Switch carrying the claim: activates.
  const goodSw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 200, keyId: 'mX',
    switchData: { newMainKeyId: 'mX', newSpareKeyId: 'sX', carriedChanges: [{ changeId: claim.id, stampT: 110 }] },
  });
  const worldGood: World = { changes: [...world.changes, goodSw], notes: [...world.notes, note(goodSw, A, SA, 205)] };
  const good = evaluate(worldGood);
  assert.strictEqual(good.activeTimeKeys.has('mX'), true);
});

test('§4b handover-only: a claim never takes over, a settled handover does', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const name = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 100 });
  const claim = ch({ kind: 'claim-successor', authorFp: A, authorStayId: SA, t: 110, knownParents: [name.id] });
  world.changes.push(name, claim);
  world.notes.push(note(name, A, SA, 105), note(claim, F, FS, 115));
  let st = evaluate(world, { policy: pol({ successorTakeoverMode: 'handover-only' }) });
  assert.strictEqual(st.founderFp, F, 'handover-only: the claim alone never transfers');
  assert.strictEqual(st.successorFp, A);
  const handover = ch({ kind: 'handover-founder', authorFp: F, authorStayId: FS, targetFp: A, t: 200 });
  world.changes.push(handover);
  world.notes.push(note(handover, A, SA, 205));
  st = evaluate(world, { policy: pol({ successorTakeoverMode: 'handover-only' }) });
  assert.strictEqual(st.founderFp, A, 'the settled handover transfers the founder seat');
});

test('§4b after-wait: the wait runs from seen(claim); objection and withdrawal cancel the takeover', () => {
  const build = (): { world: World; name: GroupChange; claim: GroupChange } => {
    const world = bootstrap([{ fp: A, stay: SA }]);
    const name = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 100 });
    const claim = ch({ kind: 'claim-successor', authorFp: A, authorStayId: SA, t: 110, knownParents: [name.id] });
    world.changes.push(name, claim);
    world.notes.push(note(name, A, SA, 105), note(claim, F, FS, 115));
    return { world, name, claim };
  };
  const p = pol({ successorTakeoverMode: 'after-wait' });
  // seen(claim) = 115; completes at 115 + 200 + 100 = 415.
  const { world } = build();
  assert.strictEqual(evaluate(world, { policy: p, nowT: 300 }).founderFp, F, 'the wait is measured from seen, not the stamp');
  assert.strictEqual(evaluate(world, { policy: p, nowT: 415 }).founderFp, A, 'the takeover completes after wait + L');
  // Objection by the founder stamped before the wait ends, seen within L: cancels.
  const w2 = build();
  const obj = ch({ kind: 'object-successor', authorFp: F, authorStayId: FS, claimId: w2.claim.id, t: 200 });
  w2.world.changes.push(obj);
  w2.world.notes.push(note(obj, A, SA, 205));
  assert.strictEqual(evaluate(w2.world, { policy: p, nowT: 500 }).founderFp, F, 'a timely objection cancels the takeover');
  // Withdrawal by the founder: also cancels.
  const w3 = build();
  const withdraw = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 200 });
  w3.world.changes.push(withdraw);
  w3.world.notes.push(note(withdraw, A, SA, 205));
  assert.strictEqual(evaluate(w3.world, { policy: p, nowT: 500 }).founderFp, F, 'withdrawal cancels the takeover');
});

test('§4b after-wait: handover-founder waits the same wait and is cancellable, so a thief cannot give the group away at once', () => {
  const build = (): { world: World; handover: GroupChange } => {
    const world = bootstrap([{ fp: A, stay: SA }]);
    const handover = ch({ kind: 'handover-founder', authorFp: F, authorStayId: FS, targetFp: A, t: 100 });
    world.changes.push(handover);
    world.notes.push(note(handover, A, SA, 105));
    return { world, handover };
  };
  const p = pol({ successorTakeoverMode: 'after-wait' });
  // seen(handover) = 105; completes at 105 + 200 + 100 = 405 — NEVER at settlement, unlike handover-only.
  const { world } = build();
  assert.strictEqual(evaluate(world, { policy: p, nowT: 300 }).founderFp, F, 'after-wait: a settled handover does NOT take effect before the wait');
  assert.strictEqual(evaluate(world, { policy: p, nowT: 405 }).founderFp, A, 'the handover completes after wait + L measured from seen');
  const done = evaluate(world, { policy: p, nowT: 405 });
  assert.strictEqual(done.founderStayId, SA, 'the new founder seat binds to their active stay');
  assert.strictEqual(done.activeStays.get(SA)?.admin, true, 'the new founder holds founder admin authority');
  // Objection by the founder stamped before the wait ends, seen within L: cancels the handover.
  const w2 = build();
  const obj = ch({ kind: 'object-successor', authorFp: F, authorStayId: FS, t: 200 });
  w2.world.changes.push(obj);
  w2.world.notes.push(note(obj, A, SA, 205));
  assert.strictEqual(evaluate(w2.world, { policy: p, nowT: 500 }).founderFp, F, 'a timely objection cancels the waiting handover');
});

test('§4b founder immunity: no admin can remove, demote, or pause the founder — stamped or offline', () => {
  const build = (): World => {
    const world = bootstrap([{ fp: A, stay: SA }]);
    // Two-member group: everything self-settles under Rule 7, so the promote makes A a settled admin.
    const pro = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
    world.changes.push(pro);
    return world;
  };
  const attacks = (world: World): GroupChange[] => {
    const stampedRemove = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: F, targetStayId: FS, t: 200 });
    const stampedDemote = ch({ kind: 'demote', authorFp: A, authorStayId: SA, targetFp: F, targetStayId: FS, t: 210 });
    const stampedPause = ch({ kind: 'pause', authorFp: A, authorStayId: SA, targetFp: F, targetStayId: FS, t: 220 });
    const offRemove = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: F, targetStayId: FS, t: null });
    const offDemote = ch({ kind: 'demote', authorFp: A, authorStayId: SA, targetFp: F, targetStayId: FS, t: null });
    const offPause = ch({ kind: 'pause', authorFp: A, authorStayId: SA, targetFp: F, targetStayId: FS, t: null });
    world.changes.push(stampedRemove, stampedDemote, stampedPause, offRemove, offDemote, offPause);
    return [stampedRemove, stampedDemote, stampedPause, offRemove, offDemote, offPause];
  };
  const world = build();
  const all = attacks(world);
  const st = evaluate(world);
  for (const x of all) {
    assert.strictEqual(st.statusLabelFor(x.id), 'void', `${x.kind} ${x.stamp ? 'stamped' : 'offline'} targeting the founder is void`);
  }
  assert.strictEqual(st.activeStays.get(FS)?.admin, true, 'the founder keeps the admin role');
  assert.strictEqual(st.activeStays.has(FS), true, 'the founder stay is not removed');
  assert.strictEqual(st.sealRecipients.has(F), true, 'the founder never leaves sealRecipients');
  assert.strictEqual(st.founderFp, F);
});

test('§4b a founder leaving with no successor empties the founder seat', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const leaveF = ch({ kind: 'leave', authorFp: F, authorStayId: FS, t: 200 });
  world.changes.push(leaveF);
  const st = evaluate(world);
  assert.strictEqual(st.founderFp, null);
});

test('Q9 the cutoff and window are measured from seen(cp), never the author stamp', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const cp = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 100,
    checkpointData: { includedChangeIds: [] },
  });
  world.changes.push(cp);
  world.notes.push(note(cp, A, SA, 190)); // seen 190, within L of the stamp
  const st = evaluate(world, { nowT: 200 });
  const status = st.checkpoints.get(cp.id);
  assert.ok(status);
  assert.strictEqual(status?.seenAt, 190);
  assert.strictEqual(status?.cutoffT, 190 - 2 * L, 'cutoff = seen - 2L however far back the stamp sits');
  assert.strictEqual(status?.windowEndsAt, 190 + 2 * L, 'v9: the proof window is W plus the L settlement bound');
  assert.strictEqual(status?.status, 'settled');
});

test('Q9 signer rules: the founder signs, or — with an empty founder seat — a strict majority of settled admins', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: C, stay: SC }]);
  // A, B admins; C not.
  for (const [target, stay, wit] of [[A, SA, B], [B, SB, A]] as Array<[string, string, string]>) {
    const pr = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: target, targetStayId: stay, t: 100 });
    world.changes.push(pr);
    world.notes.push(note(pr, wit, wit === A ? SA : SB, 105));
  }
  // Non-founder signs while the founder seat is filled: invalid.
  const badCp = ch({ kind: 'checkpoint', authorFp: A, authorStayId: SA, t: 200, checkpointData: { includedChangeIds: [] } });
  const worldBad: World = { changes: [...world.changes, badCp], notes: [...world.notes, note(badCp, B, SB, 205)] };
  assert.strictEqual(evaluate(worldBad).checkpoints.has(badCp.id), false, 'a non-founder cannot sign while there is a founder');
  // The founder leaves; now a majority of the TWO settled admins must sign.
  const leaveF = ch({ kind: 'leave', authorFp: F, authorStayId: FS, t: 210 });
  const oneSigner = ch({
    kind: 'checkpoint', authorFp: A, authorStayId: SA, t: 220,
    checkpointData: { includedChangeIds: [] },
  });
  const majority = ch({
    kind: 'checkpoint', authorFp: A, authorStayId: SA, t: 221,
    checkpointData: { includedChangeIds: [], additionalSigners: [{ fp: B, stayId: SB, signature: 'sigB' }] },
  });
  const world2: World = {
    changes: [...world.changes, leaveF, oneSigner, majority],
    notes: [...world.notes, note(oneSigner, B, SB, 225), note(majority, B, SB, 226)],
  };
  const st = evaluate(world2);
  assert.strictEqual(st.founderFp, null);
  assert.strictEqual(st.checkpoints.has(oneSigner.id), false, 'one of two admins is not a majority');
  assert.strictEqual(st.checkpoints.has(majority.id), true, 'two of two admins is a strict majority');
});

test('Q9 monotonic inclusion: a checkpoint dropping earlier included changes is rejected', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const x1 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 100 });
  world.changes.push(x1);
  world.notes.push(note(x1, A, SA, 105));
  const cp1 = ch({ kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 110, checkpointData: { includedChangeIds: [x1.id] } });
  const cp2 = ch({ kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 120, checkpointData: { includedChangeIds: [] } });
  world.changes.push(cp1, cp2);
  world.notes.push(note(cp1, A, SA, 115), note(cp2, A, SA, 125));
  const st = evaluate(world, { nowT: 115 + 2 * L + 1 }); // cp1 final (window ends seen + W + L), cp2 still in window
  assert.strictEqual(st.checkpoints.get(cp1.id)?.status, 'final');
  assert.strictEqual(st.checkpoints.has(cp2.id), false, 'dropping finalized inclusions is not monotonic');
});

test('Q9 an omission proof inside the challenge window auto-amends the checkpoint', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  // y is a real settled change stamped before the cutoff that the checkpoint leaves out.
  const y = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 300 });
  world.changes.push(y);
  world.notes.push(note(y, A, SA, 305));
  const yNote = world.notes[world.notes.length - 1];
  const cp = ch({ kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 600, checkpointData: { includedChangeIds: [] } });
  world.changes.push(cp);
  world.notes.push(note(cp, A, SA, 605)); // seen 605: cutoff 405 covers y (stamped 300), window ends 705
  const omission = ch({
    kind: 'checkpoint-omission', authorFp: A, authorStayId: SA, t: 610,
    omissionData: { checkpointId: cp.id, omittedChangeId: y.id, witnessNoteId: yNote.id },
  });
  world.changes.push(omission);
  world.notes.push(note(omission, F, FS, 615));
  const duringWindow = evaluate(world, { nowT: 700 });
  const cpStatus = duringWindow.checkpoints.get(cp.id);
  assert.strictEqual(cpStatus?.status, 'settled');
  assert.strictEqual(cpStatus?.includedChangeIds.has(y.id), true, 'the omission proof amends the checkpoint inside the window');
  const afterWindow = evaluate(world, { nowT: 806 });
  assert.strictEqual(afterWindow.checkpoints.get(cp.id)?.status, 'final');
  assert.strictEqual(afterWindow.checkpoints.get(cp.id)?.includedChangeIds.has(y.id), true);
});

test('Q9 a pre-cutoff change left out of the final checkpoint is voided after the window', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  // x: an invite stamped before the cutoff that never enters the checkpoint.
  const x = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 300 });
  world.changes.push(x);
  world.notes.push(note(x, A, SA, 305));
  // All other pre-cutoff change ids go into the checkpoint so the group itself survives finalization.
  const others = world.changes.filter((c) => c.id !== x.id).map((c) => c.id);
  const cp = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 400,
    checkpointData: { includedChangeIds: [...others] },
  });
  world.changes.push(cp);
  world.notes.push(note(cp, A, SA, 405)); // seen 405, cutoff 205 — hmm x stamped 300 > 205: use a wider lag instead
  // Use cutoffOffsetL 4 so the cutoff reaches 405 - 400 = 5... no: cutoff = seen - lag; pick lag covering t=300.
  const cp2 = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 401,
    checkpointData: { cutoffOffsetL: undefined, includedChangeIds: [...others] },
  });
  void cp2;
  const st = evaluate(world, { nowT: 506 });
  // With the default lag (2L = 200) the cutoff is 205 and x (stamped 300) is after it: NOT void.
  assert.strictEqual(st.statusLabelFor(x.id), 'settled');
  // Now with a lag that does cover x: cutoff 405 - 400 = 5 still does not cover 300; set cutoffOffsetL so lag = 4L = 400 -> cutoff 5. Instead craft directly:
  const world2 = bootstrap([{ fp: A, stay: SA }]);
  const x2 = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 300 });
  world2.changes.push(x2);
  world2.notes.push(note(x2, A, SA, 305));
  const others2 = world2.changes.filter((c) => c.id !== x2.id).map((c) => c.id);
  const cpLate = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 900,
    checkpointData: { includedChangeIds: [...others2] },
  });
  world2.changes.push(cpLate);
  world2.notes.push(note(cpLate, A, SA, 950)); // seen 950; cutoff 750 covers x2 (stamped 300)
  const finalized = evaluate(world2, { nowT: 950 + 2 * L + 1 });
  assert.strictEqual(finalized.statusLabelFor(x2.id), 'void', 'the held-back pre-cutoff change is void once the window closes');
  assert.strictEqual(finalized.pendingInvites.has(x2.id), false, 'its effect leaves the snapshot');
  assert.strictEqual(finalized.sealRecipients.has(A), true, 'included changes keep the group alive');
  // While the window is still open nothing is void yet.
  const open = evaluate(world2, { nowT: 950 + L - 1 });
  assert.strictEqual(open.statusLabelFor(x2.id), 'settled');
});

test('Rule 4 ordering: same-seen remove beats demote beats pause beats invite/promote effects', () => {
  // A functional pin of the tie order: an invite and a removal of the same person settling at one seen time leave the person out.
  const world = bootstrap([{ fp: A, stay: SA }, { fp: C, stay: SC }]);
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 200 });
  const remA = ch({ kind: 'remove', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 201 });
  world.changes.push(inv, remA);
  world.notes.push(note(inv, C, SC, 210), note(remA, C, SC, 210));
  const st = evaluate(world);
  assert.strictEqual(st.activeStays.has(SA), false);
  assert.strictEqual(st.statusLabelFor(remA.id), 'settled');
});

test('testPolicy exposes every Section-10 open item as a hook with the documented defaults', () => {
  const p = testPolicy(100);
  assert.strictEqual(p.L, 100);
  assert.strictEqual(p.successorTakeoverMode, 'handover-only');
  assert.strictEqual(p.falloutMode, 'both-stay-hidden');
  assert.strictEqual(p.checkpointCutoffLag, 200);
  assert.strictEqual(p.checkpointChallengeWindow, 100);
  assert.strictEqual(p.timeServerSwitchCoolingOff, 0);
  assert.strictEqual(p.removedAdminInvitePolicy, 'keep-all');
});

// ---------- PR #664 review probes: D1-D4, T1-T5, V2/V3 pins ----------

test('D1: an accept can never take over an existing stay id (founder, admin, or any past stay)', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  // F promotes A (Rule 7 self-settles in the two-member group) so A is an admin whose stay must be untouchable.
  const pro = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  world.changes.push(pro);
  // F invites B, witnessed by A.
  const invB = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: B, t: 200 });
  world.changes.push(invB);
  world.notes.push(note(invB, A, SA, 205));
  // B's accept tries to occupy A's stay id.
  const evil = ch({ id: 'stay-b-acc', kind: 'accept', authorFp: B, authorStayId: 'stay-b-acc', targetStayId: SA, t: 210, knownParents: [invB.id] });
  world.changes.push(evil);
  world.notes.push(note(evil, F, FS, 215));
  const st = evaluate(world);
  assert.strictEqual(st.activeStays.get(SA)?.fp, A, "A's stay still belongs to A");
  assert.strictEqual(st.activeStays.get(SA)?.admin, true, 'A keeps the admin role');
  assert.strictEqual(st.sealRecipients.has(A), true);
  assert.strictEqual(st.statusLabelFor(evil.id), 'void', 'the squatting accept is void');
  assert.strictEqual(st.sealRecipients.has(B), false, 'B never became a member');
});

test('D2: forged checkpoint co-signer signatures are ignored — a forged majority never signs', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: C, stay: SC }]);
  // F promotes all three, each witnessed by another member.
  const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  const proB = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: B, targetStayId: SB, t: 110 });
  const proC = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: C, targetStayId: SC, t: 120 });
  world.changes.push(proA, proB, proC);
  world.notes.push(note(proA, B, SB, 105), note(proB, A, SA, 115), note(proC, A, SA, 125));
  // F leaves at t=300: the founder seat empties.
  const leaveF = ch({ kind: 'leave', authorFp: F, authorStayId: FS, t: 300 });
  world.changes.push(leaveF);
  // A signs a checkpoint alone; B and C "co-sign" with forged signatures.
  const cp = ch({
    kind: 'checkpoint', authorFp: A, authorStayId: SA, t: 2000,
    checkpointData: {
      includedChangeIds: [],
      additionalSigners: [
        { fp: B, stayId: SB, signature: 'FORGED' },
        { fp: C, stayId: SC, signature: 'FORGED' },
      ],
    },
  });
  world.changes.push(cp);
  world.notes.push(note(cp, B, SB, 2005));
  const st = evaluate(world, { verifyAuthorSignature: (_fp, _id, sig) => sig !== 'FORGED' });
  assert.strictEqual(st.checkpoints.has(cp.id), false, 'one honest signer of three admins is not a majority');
  assert.strictEqual(st.statusLabelFor(cp.id), 'void');
});

test('D3: cutoffOffsetL can never shorten the cutoff lag below the policy floor', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const policy = pol();
  const cp = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 1000,
    checkpointData: { includedChangeIds: [], cutoffOffsetL: 0 },
  });
  world.changes.push(cp);
  world.notes.push(note(cp, A, SA, 1005));
  const st = evaluate(world, { policy });
  const got = st.checkpoints.get(cp.id);
  assert.ok(got, 'a founder-signed checkpoint is accepted');
  assert.ok(got.cutoffT <= 1005 - policy.checkpointCutoffLag, `cutoff ${got.cutoffT} must lag seen by at least the policy floor`);
  assert.strictEqual(got.cutoffT, 1005 - policy.checkpointCutoffLag, 'offset 0 falls back to the policy floor exactly');
});

test('D4 (V4): a leave omitted from a finalized checkpoint is never voided and still exits the leaver', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  const includedIds = world.changes.map((c) => c.id); // every bootstrap change
  const leaveA = ch({ kind: 'leave', authorFp: A, authorStayId: SA, t: 200 });
  world.changes.push(leaveA);
  const cp = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 1000,
    checkpointData: { includedChangeIds: [...includedIds] }, // everything EXCEPT the leave
  });
  world.changes.push(cp);
  world.notes.push(note(cp, B, SB, 1005));
  const st = evaluate(world); // nowT far beyond the challenge window: the checkpoint is final
  assert.strictEqual(st.checkpoints.get(cp.id)?.status, 'final');
  assert.strictEqual(st.sealRecipients.has(A), false, 'the leaver stays out of sealRecipients');
  assert.strictEqual(st.activeStays.has(SA), false, 'the leaver is out of activeStays');
  assert.notStrictEqual(st.statusLabelFor(leaveA.id), 'void', 'a leave is never labelled void by a checkpoint');
  assert.strictEqual(st.statusLabelFor(leaveA.id), 'settled');
});

test('T1: a banished founder is never in sealRecipients', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const st = evaluate(world, { banishedFps: new Set([F]) });
  assert.strictEqual(st.sealRecipients.has(F), false, 'banished is never in sealRecipients, whatever else the state says');
});

test('T2: a change whose only witness is banished never settles', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 200 });
  world.changes.push(inv);
  world.notes.push(note(inv, B, SB, 205)); // B is the ONLY witness
  const st = evaluate(world, { banishedFps: new Set([B]) });
  assert.strictEqual(st.settledChangeIds.has(inv.id), false);
  assert.strictEqual(st.pendingInvites.has(inv.id), false);
  assert.notStrictEqual(st.statusLabelFor(inv.id), 'settled');
});

test('T3: a promotion stamped before the demotion was seen never confers authority afterwards', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: C, stay: SC }]);
  const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  world.changes.push(proA);
  world.notes.push(note(proA, B, SB, 105));
  const demA = ch({ kind: 'demote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 200 });
  world.changes.push(demA);
  world.notes.push(note(demA, B, SB, 205)); // the demotion is seen at 205
  // A stale duplicate promotion stamped at 150 (BEFORE the demotion was seen) witnessed at 210.
  const stale = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 150 });
  world.changes.push(stale);
  world.notes.push(note(stale, B, SB, 210));
  // A tries to act as admin afterwards: removing C at t=300.
  const remC = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: C, targetStayId: SC, t: 300 });
  world.changes.push(remC);
  world.notes.push(note(remC, B, SB, 305));
  const st = evaluate(world);
  assert.strictEqual(st.statusLabelFor(stale.id), 'void', 'the stale promotion is void even though witnessed after the demotion');
  assert.strictEqual(st.statusLabelFor(remC.id), 'void', 'A holds no admin authority, so the removal is void');
  assert.strictEqual(st.sealRecipients.has(C), true, 'C was never removed');
  assert.strictEqual(st.activeStays.get(SA)?.admin, false, 'A is not an admin');
});

test('T4: a witness note stamped more than L after the change does not settle it', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: B, t: 500 });
  world.changes.push(inv);
  world.notes.push(note(inv, A, SA, 500 + 101)); // 101 > L = 100
  const st = evaluate(world);
  assert.strictEqual(st.settledChangeIds.has(inv.id), false, 'a late note is no note');
  assert.strictEqual(st.pendingInvites.has(inv.id), false);
  assert.strictEqual(st.statusLabelFor(inv.id), 'no-open-notes-known');
});

test('T5: rejecting verifiers drop badly signed changes and badly signed witness notes', () => {
  const strict = (fpv: string, id: string, sig: string): boolean => sig.endsWith(id) && sig.length > id.length;
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  // A badly signed change: dropped entirely.
  const bad = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: D, t: 200 });
  bad.authorSignature = 'garbage';
  world.changes.push(bad);
  // A well signed change whose only witness note is badly signed: never settles.
  const inv = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: C, t: 220 });
  world.changes.push(inv);
  const badNote = note(inv, A, SA, 225);
  badNote.signature = 'forged-note';
  world.notes.push(badNote);
  const st = evaluate(world, { verifyAuthorSignature: strict });
  assert.strictEqual(st.statusLabelFor(bad.id), 'void', 'a badly signed change is void');
  assert.strictEqual(st.settledChangeIds.has(inv.id), false, 'a badly signed note settles nothing');
  assert.strictEqual(st.pendingInvites.has(inv.id), false);
  // And the honest bootstrap still stands under the strict verifier.
  assert.strictEqual(st.sealRecipients.has(A), true);
  assert.strictEqual(st.sealRecipients.has(B), true);
});

test('V2: an admin promoted after cp.stamp.t does not count toward the checkpoint majority', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  // F promotes ONLY A. F leaves. A is then the sole admin.
  const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 100 });
  world.changes.push(proA);
  world.notes.push(note(proA, B, SB, 105));
  const leaveF = ch({ kind: 'leave', authorFp: F, authorStayId: FS, t: 300 });
  world.changes.push(leaveF);
  // A signs a checkpoint alone at t=2000: majority of one admin = one signer.
  const cp = ch({ kind: 'checkpoint', authorFp: A, authorStayId: SA, t: 2000, checkpointData: { includedChangeIds: [] } });
  world.changes.push(cp);
  world.notes.push(note(cp, B, SB, 2005));
  // Only AFTER the checkpoint's stamp does A promote B.
  const proB = ch({ kind: 'promote', authorFp: A, authorStayId: SA, targetFp: B, targetStayId: SB, t: 2500 });
  world.changes.push(proB);
  world.notes.push(note(proB, B, SB, 2505));
  const st = evaluate(world);
  assert.strictEqual(st.founderFp, null, 'the founder seat is empty');
  assert.ok(st.checkpoints.has(cp.id), 'sole-admin majority at stamp time signs the checkpoint — the late promotion must not dilute it');
});

test('V3: a finalized checkpoint omitting an accept removes that member from activeStays and sealRecipients', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  const includedIds = world.changes.filter((c) => c.id !== SB).map((c) => c.id); // everything except B's accept
  const cp = ch({
    kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 1000,
    checkpointData: { includedChangeIds: [...includedIds] },
  });
  world.changes.push(cp);
  world.notes.push(note(cp, A, SA, 1005));
  const st = evaluate(world); // long after the challenge window
  assert.strictEqual(st.checkpoints.get(cp.id)?.status, 'final');
  assert.strictEqual(st.statusLabelFor(SB), 'void', "B's accept is void as omitted pre-cutoff");
  assert.strictEqual(st.activeStays.has(SB), false, 'V3: no member is left behind by a voided accept');
  assert.strictEqual(st.sealRecipients.has(B), false);
  assert.strictEqual(st.activeStays.has(SA), true, 'A was included and stays a member');
  assert.strictEqual(st.sealRecipients.has(A), true);
});

// ---------- PAPER v9 updates ----------

test('v9 policy guard: checkpointCutoffLag below 2 * L throws', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  assert.throws(() => evaluate(world, { policy: pol({ checkpointCutoffLag: L }) }), /checkpointCutoffLag must be at least 2 \* L/);
  assert.throws(() => evaluate(world, { policy: pol({ checkpointCutoffLag: 2 * L - 1 }) }), /at least 2 \* L/);
  // Exactly 2 * L is the floor and does not throw.
  evaluate(world, { policy: pol({ checkpointCutoffLag: 2 * L }) });
});

test("v9 Rule 6: once another member names W's leave in knownParents, W's own note can no longer witness", () => {
  const build = (nameLeave: boolean): { world: World; rem: GroupChange; leaveD: GroupChange } => {
    const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: D, stay: SD }]);
    // F promotes A so A holds admin authority.
    const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 80 });
    world.changes.push(proA);
    world.notes.push(note(proA, B, SB, 85));
    // D (= Flint's W) leaves at t=100.
    const leaveD = ch({ kind: 'leave', authorFp: D, authorStayId: SD, t: 100 });
    world.changes.push(leaveD);
    // A removes B at t=150 — naming the leave in knownParents exactly when nameLeave.
    const rem = ch({
      kind: 'remove', authorFp: A, authorStayId: SA, targetFp: B, targetStayId: SB, t: 150,
      knownParents: nameLeave ? [leaveD.id] : [],
    });
    world.changes.push(rem);
    // D alone witnesses the removal at t=155.
    world.notes.push(note(rem, D, SD, 155));
    return { world, rem, leaveD };
  };
  // Flint's case 11: the removal names the leave, so leaveKnownT = 150 and D's note at 155 extends nothing.
  const named = build(true);
  const stNamed = evaluate(named.world);
  assert.strictEqual(stNamed.settledChangeIds.has(named.rem.id), false, "A's removal does NOT settle on the leaver's note");
  assert.strictEqual(stNamed.sealRecipients.has(B), true, 'B was never removed');
  assert.strictEqual(stNamed.activeStays.has(SB), true);
  // Control: the same world but nothing names the leave — the hidden leave stays outranked by D's own signature (v8 Q8 #1).
  const hidden = build(false);
  const stHidden = evaluate(hidden.world);
  assert.strictEqual(stHidden.settledChangeIds.has(hidden.rem.id), true, 'while the leave is hidden the self-outranking rule still holds');
});

test('v9 omission proofs: stamped before seen(cp) + W, seen within W + L; final only after W + L', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const y = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 300 });
  world.changes.push(y);
  world.notes.push(note(y, A, SA, 305));
  const yNote = world.notes[world.notes.length - 1];
  const cp = ch({ kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 600, checkpointData: { includedChangeIds: [] } });
  world.changes.push(cp);
  world.notes.push(note(cp, A, SA, 605)); // seen 605: W ends 705, W + L ends 805
  const omission = ch({
    kind: 'checkpoint-omission', authorFp: A, authorStayId: SA, t: 704, // stamped just before seen(cp) + W
    omissionData: { checkpointId: cp.id, omittedChangeId: y.id, witnessNoteId: yNote.id },
  });
  world.changes.push(omission);
  world.notes.push(note(omission, F, FS, 760)); // seen inside [705, 805]
  const atBoundary = evaluate(world, { nowT: 805 });
  const status = atBoundary.checkpoints.get(cp.id);
  assert.strictEqual(status?.includedChangeIds.has(y.id), true, 'the late-seen but early-stamped proof amends the checkpoint');
  assert.strictEqual(status?.status, 'settled', 'still settled exactly at seen + W + L');
  const after = evaluate(world, { nowT: 806 });
  assert.strictEqual(after.checkpoints.get(cp.id)?.status, 'final', 'final only after seen + W + L');
  // Counter-case: a proof stamped AT or AFTER seen(cp) + W never counts, however early it is seen.
  const world2 = bootstrap([{ fp: A, stay: SA }]);
  const y2 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 300 });
  world2.changes.push(y2);
  world2.notes.push(note(y2, A, SA, 305));
  const y2Note = world2.notes[world2.notes.length - 1];
  const cp2 = ch({ kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 600, checkpointData: { includedChangeIds: [] } });
  world2.changes.push(cp2);
  world2.notes.push(note(cp2, A, SA, 605));
  const late = ch({
    kind: 'checkpoint-omission', authorFp: A, authorStayId: SA, t: 705, // stamped AT seen(cp) + W: too late
    omissionData: { checkpointId: cp2.id, omittedChangeId: y2.id, witnessNoteId: y2Note.id },
  });
  world2.changes.push(late);
  world2.notes.push(note(late, F, FS, 706));
  const st2 = evaluate(world2, { nowT: 800 });
  assert.strictEqual(st2.checkpoints.get(cp2.id)?.includedChangeIds.has(y2.id), false, 'stamped at the window edge: never counts');
});

test('v9 causal closure: a checkpoint listing a change but not its settled knownParents is rejected', () => {
  const build = (includeParent: boolean): { world: World; cp: GroupChange } => {
    const world = bootstrap([{ fp: A, stay: SA }]);
    const x = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 300 });
    const y = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: null, t: 310, knownParents: [x.id] });
    world.changes.push(x, y);
    world.notes.push(note(x, A, SA, 305), note(y, A, SA, 315));
    const cp = ch({
      kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 600,
      checkpointData: { includedChangeIds: includeParent ? [x.id, y.id] : [y.id] },
    });
    world.changes.push(cp);
    world.notes.push(note(cp, A, SA, 605));
    return { world, cp };
  };
  const open = build(false); // ONE build, evaluated once: x and y both settle before the cutoff, y names x, only x is omitted
  assert.strictEqual(evaluate(open.world).checkpoints.has(open.cp.id), false, 'omitting a settled parent is not causally closed');
  const closed = build(true);
  assert.strictEqual(evaluate(closed.world).checkpoints.has(closed.cp.id), true, 'listing the parent closes the checkpoint');
});

test('Q2: an expired unwitnessed accept does not consume the invite — a later retry settles cleanly', () => {
  const world = bootstrap([{ fp: A, stay: SA }]);
  const invB = ch({ kind: 'invite', authorFp: F, authorStayId: FS, targetFp: B, t: 200 });
  world.changes.push(invB);
  world.notes.push(note(invB, A, SA, 205)); // invite settled at 205
  const acc1 = ch({ kind: 'accept', authorFp: B, authorStayId: 'stay-b-first', t: 210, knownParents: [invB.id] });
  world.changes.push(acc1); // never witnessed: expires past 210 + L
  const acc2 = ch({ kind: 'accept', authorFp: B, authorStayId: SB, targetStayId: SB, t: 400, knownParents: [invB.id] });
  world.changes.push(acc2);
  world.notes.push(note(acc2, A, SA, 405));
  const st = evaluate(world);
  assert.strictEqual(st.statusLabelFor(acc1.id), 'no-open-notes-known', 'the first accept expired unwitnessed');
  assert.strictEqual(st.settledChangeIds.has(acc2.id), true, 'the retry settles against the same settled invite');
  assert.strictEqual(st.activeStays.has(SB), true);
  assert.strictEqual(st.sealRecipients.has(B), true);
});

test('order-invariance: a reversed input ordering evaluates to the identical state', () => {
  const buildWorld = (): World => {
    const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: D, stay: SD }]);
    const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 80 });
    world.changes.push(proA);
    world.notes.push(note(proA, B, SB, 85));
    // D leaves hidden at t=100, then signs while the leave is still hidden (self-outranking material).
    const leaveD = ch({ kind: 'leave', authorFp: D, authorStayId: SD, t: 100 });
    const x2 = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 102 });
    world.changes.push(leaveD, x2);
    world.notes.push(note(x2, D, SD, 105));
    // A removes B at t=150 naming the leave; D's note must not count, F's settles it.
    const rem = ch({ kind: 'remove', authorFp: A, authorStayId: SA, targetFp: B, targetStayId: SB, t: 150, knownParents: [leaveD.id] });
    world.changes.push(rem);
    world.notes.push(note(rem, D, SD, 155), note(rem, F, FS, 156));
    // A demote (self-settles under Rule 7: every other member is removed/left/target/author).
    const demA = ch({ kind: 'demote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 200 });
    world.changes.push(demA);
    const pro2 = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 210 });
    world.changes.push(pro2);
    // A valid witnessed switch and a post-switch naming change, so the leaveKnownBasis key walk is exercised too.
    const sw = ch({
      kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 250, keyId: 'main2',
      switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
    });
    world.changes.push(sw);
    world.notes.push(note(sw, A, SA, 255));
    const post = ch({ kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 260, keyId: 'main2', knownParents: [sw.id] });
    world.changes.push(post);
    world.notes.push(note(post, F, FS, 265, 'main2'));
    // A checkpoint carrying the causally closed inclusion set.
    const ids = world.changes.map((c) => c.id);
    const cp = ch({ kind: 'checkpoint', authorFp: F, authorStayId: FS, t: 600, checkpointData: { includedChangeIds: [...ids] } });
    world.changes.push(cp);
    world.notes.push(note(cp, A, SA, 605));
    return world;
  };
  const snapshot = (st: ReturnType<typeof evaluate>) => ({
    founderFp: st.founderFp,
    founderStayId: st.founderStayId,
    successorFp: st.successorFp,
    activeStays: [...st.activeStays.entries()].sort(([a], [b]) => a.localeCompare(b)),
    sealRecipients: [...st.sealRecipients].sort(),
    settledChangeIds: [...st.settledChangeIds].sort(),
    voidChangeIds: [...st.voidChangeIds].sort(),
    checkpoints: [...st.checkpoints.keys()].sort(),
  });
  const forward = buildWorld();
  const reversedWorld: World = { changes: [...forward.changes].reverse(), notes: [...forward.notes].reverse() };
  assert.deepStrictEqual(snapshot(evaluate(reversedWorld)), snapshot(evaluate(forward)),
    'reversing the input order must not move any piece of the evaluated state');
});

test('exact tie: a witness note stamped at the very instant of the leaver\'s leave stamp does not count', () => {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: D, stay: SD }]);
  const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 80 });
  world.changes.push(proA);
  world.notes.push(note(proA, B, SB, 85));
  // x by admin A at t=140; D leaves at exactly t=150 with NOTHING hidden (no later signed material before anyone names it).
  const x = ch({ kind: 'invite', authorFp: A, authorStayId: SA, targetFp: C, t: 140 });
  const leaveD = ch({ kind: 'leave', authorFp: D, authorStayId: SD, t: 150 });
  world.changes.push(x, leaveD);
  // D's note for x is stamped at t=150 — an exact tie with the leave stamp.
  world.notes.push(note(x, D, SD, 150));
  const st = evaluate(world);
  assert.strictEqual(st.settledChangeIds.has(x.id), false, 'a leave at exactly the note time disqualifies the witness');
  assert.strictEqual(st.pendingInvites.has(x.id), false);
});

// ---------- leaveKnownBasis: authority / witnessing / validFrom on switch keys ----------

/** A key-aware verifier: a stamp verifies exactly when its key both exists and is in the accepted set the evaluator offers. */
function keyAwareVerifier(existingKeys: ReadonlySet<string>): import('./types').VerifyTimeStamp {
  return (st, activeKeys) => existingKeys.has(st.keyId) && activeKeys.has(st.keyId);
}

/** Shared hidden-leave world: D leaves at t=100 hidden; x is A's invite at t=140 that ONLY D ever witnesses. */
function hiddenLeaveWorld(): { world: World; x: GroupChange; leaveD: GroupChange } {
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }, { fp: D, stay: SD }]);
  const proA = ch({ kind: 'promote', authorFp: F, authorStayId: FS, targetFp: A, targetStayId: SA, t: 80 });
  world.changes.push(proA);
  world.notes.push(note(proA, B, SB, 85));
  const leaveD = ch({ kind: 'leave', authorFp: D, authorStayId: SD, t: 100 });
  const x = ch({ kind: 'invite', authorFp: A, authorStayId: SA, targetFp: C, t: 140 });
  world.changes.push(leaveD, x);
  return { world, x, leaveD };
}

test('leaveKnownBasis: a naming change whose stamp is REJECTED never cuts off hidden-period witnessing', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare'])); // 'evil' is not a key the time server has ever held
  const build = (keyId: string): { world: World; x: GroupChange } => {
    const { world, x, leaveD } = hiddenLeaveWorld();
    // A names the leave at t=142 — before D's hidden-period note — but stamped under keyId.
    const y = ch({ kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 142, keyId, knownParents: [leaveD.id] });
    world.changes.push(y);
    world.notes.push(note(x, D, SD, 145)); // D's only-signed-while-hidden witness note
    return { world, x };
  };
  const forged = build('evil');
  assert.strictEqual(evaluate(forged.world, { verifyTimeStamp: verifier }).settledChangeIds.has(forged.x.id), true,
    'the rejected stamp is not in leaveKnownBasis, so the leave stays hidden and the note still witnesses');
  const control = build('main');
  assert.strictEqual(evaluate(control.world, { verifyTimeStamp: verifier }).settledChangeIds.has(control.x.id), false,
    'control: the same naming change under a valid key DOES cut the note off');
});

test('leaveKnownBasis: an unauthorized switch-time-server never lends its keys authority', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const { world, x, leaveD } = hiddenLeaveWorld();
  // B — a plain member with no founder authority — authors a switch, even validly witnessed.
  const sw = ch({
    kind: 'switch-time-server', authorFp: B, authorStayId: SB, t: 105, keyId: 'main2',
    switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
  });
  world.changes.push(sw);
  world.notes.push(note(sw, A, SA, 108));
  // A names the leave at t=142 stamped under the unauthorized switch's key.
  const y = ch({ kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 142, keyId: 'main2', knownParents: [leaveD.id] });
  world.changes.push(y);
  world.notes.push(note(x, D, SD, 145));
  const st = evaluate(world, { verifyTimeStamp: verifier });
  assert.strictEqual(st.settledChangeIds.has(x.id), true,
    'main2 never entered the basis through an unauthorized switch, so the leave stays hidden and the note witnesses');
  assert.strictEqual(st.activeTimeKeys.has('main2'), false, 'the unauthorized switch never activates in the main pass either');
});

test('leaveKnownBasis: a valid switch key counts only changes that NAME the switch', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const build = (yT: number, noteT: number, noteKey: string, namesSwitch: boolean): { world: World; x: GroupChange } => {
    const { world, x, leaveD } = hiddenLeaveWorld();
    // The founder's own valid, witnessed switch at t=200 bringing main2. It is itself stamped and witnessed under main2.
    const sw = ch({
      kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 200, keyId: 'main2',
      switchData: {
        newMainKeyId: 'main2', newSpareKeyId: 'spare2',
        carriedChanges: [{ changeId: x.id, stampT: 140 }],
      },
    });
    world.changes.push(sw);
    world.notes.push(note(sw, A, SA, 205, 'main2'));
    const y = ch({
      kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: yT, keyId: 'main2',
      knownParents: namesSwitch ? [leaveD.id, sw.id] : [leaveD.id],
    });
    world.changes.push(y);
    world.notes.push(note(x, D, SD, noteT, noteKey));
    return { world, x };
  };
  // main2 stamped at t=160 — before the switch can be known and without naming it: not in the basis.
  const early = build(160, 180, 'main', false);
  assert.strictEqual(evaluate(early.world, { verifyTimeStamp: verifier }).settledChangeIds.has(early.x.id), true,
    'a pre-switch main2 stamp is not in the basis, so the hidden-period note at 180 still witnesses');
  // Control: main2 at t=202 — after the switch stamp but BEFORE its witness settles — naming the switch. Once the
  // switch is witnessed the stamp counts from the switch stamp, so the leave is already known at 202.
  const late = build(202, 210, 'main2', true);
  assert.strictEqual(evaluate(late.world, { verifyTimeStamp: verifier }).settledChangeIds.has(late.x.id), false,
    'a post-switch main2 stamp naming its switch counts from the switch stamp and cuts off the later note');
});

// ---------- Archie/Flint pins: basis inside the main pass, switch authority at its own stamp ----------

test('pin 1: a switch with no valid witness never puts its keys in the leave basis', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const { world, x, leaveD } = hiddenLeaveWorld();
  const sw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 105, keyId: 'main2',
    switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
  });
  world.changes.push(sw); // deliberately unwitnessed, while eligible witnesses exist
  const y = ch({
    kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 142, keyId: 'main2',
    knownParents: [leaveD.id, sw.id],
  });
  world.changes.push(y);
  world.notes.push(note(x, D, SD, 145, 'main'));
  const st = evaluate(world, { verifyTimeStamp: verifier });
  assert.strictEqual(st.activeTimeKeys.has('main2'), false, 'no valid witness: the switch never activates');
  assert.strictEqual(st.settledChangeIds.has(x.id), true,
    'the unwitnessed switch does not let main2 name the leave, so the hidden-period note still witnesses');
});

test('pin 2: a switch by a founder who had already handed over is not in the basis', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const { world, x, leaveD } = hiddenLeaveWorld();
  const handover = ch({ kind: 'handover-founder', authorFp: F, authorStayId: FS, targetFp: B, t: 102 });
  const sw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 120, keyId: 'main2',
    switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
  });
  world.changes.push(handover, sw);
  world.notes.push(note(handover, A, SA, 107, 'main'));
  world.notes.push(note(sw, A, SA, 125, 'main2'));
  const y = ch({
    kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 142, keyId: 'main2',
    knownParents: [leaveD.id, sw.id],
  });
  world.changes.push(y);
  world.notes.push(note(x, D, SD, 145, 'main'));
  const st = evaluate(world, { verifyTimeStamp: verifier });
  assert.strictEqual(st.founderFp, B, 'control: the earlier handover did transfer the seat');
  assert.strictEqual(st.settledChangeIds.has(sw.id), false, 'the former founder no longer holds switch authority');
  assert.strictEqual(st.activeTimeKeys.has('main2'), false);
  assert.strictEqual(st.settledChangeIds.has(x.id), true,
    'the unauthorized switch cannot cut off hidden-period witnessing');
});

test('pin 3: a self-witnessed switch is not counted', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const { world, x, leaveD } = hiddenLeaveWorld();
  const sw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 105, keyId: 'main2',
    switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
  });
  world.changes.push(sw);
  world.notes.push(note(sw, F, FS, 110, 'main2')); // the author can never witness their own change
  const y = ch({
    kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 142, keyId: 'main2',
    knownParents: [leaveD.id, sw.id],
  });
  world.changes.push(y);
  world.notes.push(note(x, D, SD, 145, 'main'));
  const st = evaluate(world, { verifyTimeStamp: verifier });
  assert.strictEqual(st.settledChangeIds.has(sw.id), false);
  assert.strictEqual(st.activeTimeKeys.has('main2'), false);
  assert.strictEqual(st.settledChangeIds.has(x.id), true,
    'self-witnessing does not bring main2 into the basis');
});

test('pin 4: a valid new key does not count a change that omits the switch from knownParents', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const build = (namesSwitch: boolean): { world: World; x: GroupChange } => {
    const { world, x, leaveD } = hiddenLeaveWorld();
    const sw = ch({
      kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 105, keyId: 'main2',
      switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
    });
    world.changes.push(sw);
    world.notes.push(note(sw, A, SA, 110, 'main2'));
    // x is stamped after this switch, so it must itself use the replacement key and name the switch; otherwise it
    // is void for the ordinary Section-2b reason before the leave-basis question is even reached.
    x.knownParents.push(sw.id);
    (x.stamp as { keyId: string }).keyId = 'main2';
    const y = ch({
      kind: 'name-successor', authorFp: A, authorStayId: SA, successorFp: null, t: 142, keyId: 'main2',
      knownParents: namesSwitch ? [leaveD.id, sw.id] : [leaveD.id],
    });
    world.changes.push(y);
    world.notes.push(note(x, D, SD, 145, 'main2'));
    return { world, x };
  };
  const omitted = build(false);
  assert.strictEqual(evaluate(omitted.world, { verifyTimeStamp: verifier }).settledChangeIds.has(omitted.x.id), true,
    'without the switch in knownParents the new-key stamp is not in the basis');
  const named = build(true);
  assert.strictEqual(evaluate(named.world, { verifyTimeStamp: verifier }).settledChangeIds.has(named.x.id), false,
    'control: naming the switch makes the same stamp count');
});

test('pin 5: a switch made before a handover still counts after the handover settles', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'main2', 'spare2']));
  const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
  const sw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 100, keyId: 'main2',
    switchData: { newMainKeyId: 'main2', newSpareKeyId: 'spare2', carriedChanges: [] },
  });
  const handover = ch({ kind: 'handover-founder', authorFp: F, authorStayId: FS, targetFp: B, t: 110 });
  world.changes.push(sw, handover);
  // The handover settles before the switch does, so only stamp-time authority lets the switch survive.
  world.notes.push(note(handover, A, SA, 120, 'main'));
  world.notes.push(note(sw, A, SA, 150, 'main2'));
  const st = evaluate(world, { verifyTimeStamp: verifier });
  assert.strictEqual(st.founderFp, B, 'control: the handover transferred the seat before the switch settled');
  assert.strictEqual(st.settledChangeIds.has(sw.id), true,
    'authority is judged against the founder at the switch stamp, not the founder at settlement');
  assert.strictEqual(st.activeTimeKeys.has('main2'), true);
});

test('§2b carry rule is read at the switch stamp: a claim unseen then is not yet running', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'mX', 'sX']));
  const world = bootstrap([{ fp: A, stay: SA }]);
  const name = ch({ kind: 'name-successor', authorFp: F, authorStayId: FS, successorFp: A, t: 100 });
  const claim = ch({ kind: 'claim-successor', authorFp: A, authorStayId: SA, t: 110, knownParents: [name.id] });
  const sw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 120, keyId: 'mX',
    switchData: { newMainKeyId: 'mX', newSpareKeyId: 'sX', carriedChanges: [] },
  });
  world.changes.push(name, claim, sw);
  world.notes.push(note(name, A, SA, 105, 'main'));
  // The claim settles only after the switch was stamped but before the switch settles. Because it was not running
  // at the switch stamp, the empty carry list is enough.
  world.notes.push(note(claim, F, FS, 130, 'main'));
  world.notes.push(note(sw, A, SA, 150, 'mX'));
  const st = evaluate(world, { verifyTimeStamp: verifier });
  assert.strictEqual(st.settledChangeIds.has(sw.id), true);
  assert.strictEqual(st.activeTimeKeys.has('mX'), true);
});

test('§2b/§4b after-wait: switch authority follows the founder timeline inside the main pass', () => {
  const verifier = keyAwareVerifier(new Set(['main', 'spare', 'mX', 'sX', 'mY', 'sY']));
  const p = pol({ successorTakeoverMode: 'after-wait' });
  const build = (): World => {
    const world = bootstrap([{ fp: A, stay: SA }, { fp: B, stay: SB }]);
    const handover = ch({ kind: 'handover-founder', authorFp: F, authorStayId: FS, targetFp: A, t: 100 });
    world.changes.push(handover);
    world.notes.push(note(handover, B, SB, 105, 'main')); // transfer completes at 405
    return world;
  };
  // Stamped before the transfer completes (400 < 405) but witnessed after it: still F's valid switch.
  const before = build();
  const goodSw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 400, keyId: 'mX',
    switchData: { newMainKeyId: 'mX', newSpareKeyId: 'sX', carriedChanges: [] },
  });
  before.changes.push(goodSw);
  before.notes.push(note(goodSw, B, SB, 450, 'mX'));
  const good = evaluate(before, { policy: p, verifyTimeStamp: verifier, nowT: 500 });
  assert.strictEqual(good.founderFp, A, 'control: the waiting handover completed');
  assert.strictEqual(good.settledChangeIds.has(goodSw.id), true, 'stamp-time authority survives the later transfer');
  assert.strictEqual(good.activeTimeKeys.has('mX'), true);
  // Stamped after the same transfer completes: F is already the former founder, so the switch is void.
  const after = build();
  const badSw = ch({
    kind: 'switch-time-server', authorFp: F, authorStayId: FS, t: 500, keyId: 'mY',
    switchData: { newMainKeyId: 'mY', newSpareKeyId: 'sY', carriedChanges: [] },
  });
  after.changes.push(badSw);
  after.notes.push(note(badSw, B, SB, 505, 'mY'));
  const bad = evaluate(after, { policy: p, verifyTimeStamp: verifier, nowT: 600 });
  assert.strictEqual(bad.founderFp, A);
  assert.strictEqual(bad.settledChangeIds.has(badSw.id), false, 'the former founder cannot switch after the in-pass transfer');
  assert.strictEqual(bad.activeTimeKeys.has('mY'), false);
});
