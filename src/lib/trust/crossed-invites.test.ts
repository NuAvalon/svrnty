// src/lib/trust/crossed-invites.test.ts
// Two people accept each other's invites, and letters arrive late: both phones must end on the SAME link without asking each other (plan v10, CROSSED_INVITES_RULE_v3). Two phones on the
// real store (fake-indexeddb, a test double: one database, each phone's rows under its own owner), the real set functions, the real letter body. The rule itself was searched with a
// program over all orders (model4.py, about 732,000 states); here the CODE runs through every order of two crossed invites, and through the orders the program found to matter.
// Found in review: on the rule before v10, two crossed invites ended on two different keys, and nothing the two sent each other could be opened.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { casRetry } from '@/lib/identity/contact-cas';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, commitExtra, readSecondSets, readIssuedGatePasses, getOutboundGatePass, getPairKey, isLinked,
  joinerSetRows, makeFreshJoinerSet, giverSetRows, giverSetToSend, giverSetAnswered, readUnansweredSets, setOutranks, _writeGateBookForTests, _writeSecondSetsForTests, type JoinerSetDecision,
  createCarrierKeyPorts,
} from '@/lib/identity/client-store';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import { knowSlotsFor } from './know-slot-sets';
import { knowPlaceKey } from './know-tables';
import { encodeGiverSet, parseGiverSetWire } from './giver-set-wire';
import { acceptGiverSetWire } from './giver-set-accept';

type Phone = { r: HybridRecipient; name: string };
let A: Phone; let B: Phone;
before(async () => { [A, B] = (await Promise.all([mintHybridRecipient(), mintHybridRecipient()])).map((r, i) => ({ r, name: 'AB'[i] })); });
const card = (p: Phone) => ({
  name: p.name, email: '', fingerprint: p.r.fingerprint, public_key: p.r.publicKeyArmored, pq_kem_public_key: p.r.pqKemPublicKey, pq_sig_public_key: p.r.pqSigPublicKey, trust_level: 'known', metadata: {},
}) as never;
const fresh = async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  for (const [me, peer] of [[A, B], [B, A]]) {
    await storeKey(me.r.fingerprint, me.r.privateKeyArmored, me.r.passphrase);
    await setActiveFingerprint(me.r.fingerprint);
    await addContact(me.r.fingerprint, card(peer));
  }
};
beforeEach(fresh);

const ORIGIN = 'https://relay.example';
const mbx = (p: Phone) => 'mbx2_' + p.r.fingerprint;
type Letter = NonNullable<ReturnType<typeof parseGiverSetWire>>;
const on = <T>(me: Phone, f: (owner: string, peer: string) => Promise<T>): Promise<T> => setActiveFingerprint(me.r.fingerprint).then(() => f(me.r.fingerprint, (me === A ? B : A).r.fingerprint));
let nonce = 0;
/** `me` accepts an invite of the other one. */
const join = (me: Phone, invite = `i${nonce++}`) => on(me, async (owner, peer) => {
  let d: JoinerSetDecision | null = null;
  await casRetry('join', () => commitExtra(() => joinerSetRows(owner, peer, makeFreshJoinerSet(), (x) => { d = x; }, undefined, undefined, false, invite)));
  return d as unknown as JoinerSetDecision;
});
/** `me` admits the other one's answer, and makes the letter that goes back. */
const admit = (me: Phone, s: JoinerSetDecision) => on(me, async (owner, peer) => {
  const other = me === A ? B : A;
  let road = '';
  await casRetry('admit', () => commitExtra(() => giverSetRows(owner, { fingerprint: peer, inviteNonce: `n${nonce++}`, publicKeyArmored: other.r.publicKeyArmored },
    { pass: s.pass, passId: s.passId, seq: s.seq, mailboxId: mbx(other), pairKey: s.key }, (x) => { road = x; })));
  const g = await giverSetToSend(owner, peer);
  assert.ok(g, 'the set I just admitted is the one to send');
  const wire = parseGiverSetWire(encodeGiverSet({ setPassId: g.setPassId, giverPassId: g.passId, giverPass: g.pass, giverPassSeq: g.seq, giverMailboxId: mbx(me), relayOrigin: ORIGIN, giverFingerprint: owner, joinerFingerprint: peer }, g.pairKey));
  assert.ok(wire);
  return { road, letter: wire };
});
const take = (me: Phone, l: Letter) => on(me, (owner) => acceptGiverSetWire(owner, l, () => ORIGIN));
/** What one phone holds for the other: the current key, the pass it sends under, the passes it opens, and its waiting and leaving sets. */
const view = (me: Phone) => on(me, async (owner, peer) => {
  const [issued, sets, marks] = [await readIssuedGatePasses(owner), await readSecondSets(owner), await readUnansweredSets(owner)];
  for (const r of [issued, sets, marks]) assert.notEqual(r.state, 'unreadable');
  return {
    k: await getPairKey(owner, peer), out: (await getOutboundGatePass(owner, peer))?.passId ?? null, linked: await isLinked(owner, peer),
    opens: issued.state === 'ok' ? issued.value.filter((p) => p.peer === peer).map((p) => p.passId) : [],
    sets: sets.state === 'ok' ? sets.value.filter((s) => s.peer === peer) : [],
    marks: marks.state === 'ok' ? marks.value.map((m) => m.passId) : [],
  };
});
async function sameLink(what: string): Promise<void> {
  const [a, b] = [await view(A), await view(B)];
  assert.ok(a.k !== null && a.k === b.k, `${what}: one key`);
  assert.ok(b.opens.includes(a.out!) && a.opens.includes(b.out!), `${what}: each opens what the other sends`);
  assert.ok(a.linked && b.linked, `${what}: linked`);
}
/** An ordinary message from `me`: it goes under the pass I hold, and the other one opens it. */
async function message(me: Phone): Promise<void> {
  const { out } = await view(me);
  const other = me === A ? B : A;
  assert.ok((await view(other)).opens.includes(out!), 'the message is opened');
  await on(other, (owner) => giverSetAnswered(owner, out!));
}
/** After an ordinary message each way: the link that won and nothing else. */
async function onlyTheLinkIsLeft(what: string): Promise<void> {
  await message(A);
  await message(B);
  for (const p of [A, B]) {
    const v = await view(p);
    assert.deepEqual([v.sets.filter((s) => s.state === 'leaving').length, v.sets.filter((s) => s.endsAt).length, v.marks.length, v.opens.length], [0, 0, 0, 1 + v.sets.length], `${what}: ${p.name}`);
  }
}
/** A whole new link, from an invite of `giver`. */
async function nextLink(giver: Phone, what: string): Promise<void> {
  const joiner = giver === A ? B : A;
  const s = await join(joiner);
  const { road, letter } = await admit(giver, s);
  assert.equal(road, 'new-leaving', `${what}: the next link is a new one`);
  assert.deepEqual(await take(joiner, letter), { taken: 'completed' }, `${what}: it completes`);
  assert.equal((await view(joiner)).k, s.key, `${what}: on the new key`);
  await sameLink(`${what}, the next link from ${giver.name}`);
}

/** Every way to run two lists of steps, each in its own order. */
function merges<T>(x: T[], y: T[]): T[][] {
  if (x.length === 0) return [y];
  if (y.length === 0) return [x];
  return [...merges(x.slice(1), y).map((r) => [x[0], ...r]), ...merges(x, y.slice(1)).map((r) => [y[0], ...r])];
}
const ORDERS = merges(['B accepts', 'A admits', 'B takes'], ['A accepts', 'B admits', 'A takes']);
/** One order of two crossed invites. The result of the two letters is returned. */
async function crossed(order: string[]): Promise<string[]> {
  const made: Record<string, JoinerSetDecision> = {};
  const sent: Record<string, Letter> = {};
  const taken: string[] = [];
  for (const step of order) {
    const me = step[0] === 'A' ? A : B;
    if (step.endsWith('accepts')) made[me.name] = await join(me);
    else if (step.endsWith('admits')) sent[me === A ? 'B' : 'A'] = (await admit(me, made[me === A ? 'B' : 'A'])).letter;
    else taken.push(String((await take(me, sent[me.name])).taken));
  }
  return taken;
}

test('C0 control: twenty orders of two crossed invites', () => {
  assert.equal(ORDERS.length, 20);
  assert.equal(new Set(ORDERS.map((o) => o.join())).size, 20);
});

for (const linked of [false, true]) {
  test(`C1 two people accept each other's invite, in every order, ${linked ? 'already linked' : 'not linked yet'}: one link on both phones; a message each way leaves nothing else; the next link works from either side`, async () => {
    const results = new Set<string>();
    for (const [i, order] of ORDERS.entries()) {
      const what = order.join(', ');
      await fresh();
      if (linked) await take(B, (await admit(A, await join(B))).letter);
      (await crossed(order)).forEach((r) => results.add(r));
      await sameLink(what);
      if (i % 2) await onlyTheLinkIsLeft(what); // half of them make the next link while the old sets still leave
      for (const giver of i % 4 < 2 ? [A, B] : [B, A]) await nextLink(giver, what);
      await onlyTheLinkIsLeft(what);
    }
    assert.deepEqual([...results].sort(), ['completed', 'lost'], 'control: some letters came for the set that lost, and none was refused');
  });
}

test('C2 one letter is very late: that link loses on arrival, and neither phone moves', async () => {
  const late = (await admit(A, await join(B))).letter;
  await take(A, (await admit(B, await join(A))).letter);
  await sameLink('before the late letter');
  const [a, b] = [await view(A), await view(B)];
  assert.deepEqual(await take(B, late), { taken: 'lost' });
  assert.deepEqual([(await view(A)).k, (await view(B)).k, (await view(B)).out], [a.k, b.k, b.out]);
  await onlyTheLinkIsLeft('after it');
});

test('C3 a set that lost goes on receiving until an ordinary message comes under the one that won; the giver\'s letter, or a message under the old one, ends nothing', async () => {
  await take(B, (await admit(A, await join(B))).letter);
  const old = await view(A);
  const s = await join(B);
  const { letter } = await admit(A, s);
  assert.equal((await take(B, letter)).taken, 'completed');
  const v = await view(B);
  assert.deepEqual(v.sets.map((x) => [x.passId, x.key, x.state]), [[old.out, old.k, 'leaving']]);
  assert.ok(v.opens.includes(old.out!), 'what A sent under the old set is still opened');
  await on(B, (owner) => giverSetAnswered(owner, old.out!));
  assert.equal((await view(B)).sets.length, 1, 'a message under the old set proves nothing');
  await message(A);
  assert.deepEqual([(await view(B)).sets, (await view(B)).opens], [[], [s.passId]]);
});

test('C4 a waiting set ends once a LATER link that I joined is proved (rule 15 b), and not before; a newer waiting one stays', async () => {
  const [s1, s2] = [await join(B), await join(B)];
  const { letter } = await admit(A, s2);
  const s3 = await join(B);
  assert.equal((await take(B, letter)).taken, 'completed');
  assert.deepEqual((await view(B)).sets.map((x) => [x.passId, x.state, x.endsAt]), [[s1.passId, 'waiting', s2.passId], [s3.passId, 'waiting', undefined]]);
  await message(A);
  assert.deepEqual([(await view(B)).sets.map((x) => x.passId), (await view(B)).opens.sort()], [[s3.passId], [s2.passId, s3.passId].sort()], 's1 is gone with its pass: its key is good for nothing any more');
  assert.equal((await take(B, (await admit(A, s3)).letter)).taken, 'completed');
  await sameLink('the newer one');
});

test('C4b an earlier waiting set also ends when the later one that I joined was itself replaced, or lost, before an ordinary message came: its key is good for nothing after that', async () => {
  for (const road of ['replaced', 'lost'] as const) {
    await fresh();
    const w1 = await join(B);
    const w2 = await join(B);
    const { letter } = await admit(A, w2);
    if (road === 'replaced') assert.equal((await take(B, letter)).taken, 'completed');
    const s3 = await join(A);
    const mine = await admit(B, s3); // B admits A's own answer: the newest link
    if (road === 'lost') assert.equal((await take(B, letter)).taken, 'lost');
    assert.equal((await view(B)).sets.find((x) => x.passId === w1.passId)?.endsAt, w2.passId, road);
    assert.equal((await take(A, mine.letter)).taken, 'completed');
    await onlyTheLinkIsLeft(road);
    assert.ok(!(await view(B)).opens.includes(w1.passId), `${road}: its pass opens nothing`);
    const forged = parseGiverSetWire(encodeGiverSet({
      setPassId: w1.passId, giverPassId: 'ef'.repeat(16), giverPass: 'ef'.repeat(32), giverPassSeq: 0xf0000000, giverMailboxId: mbx(A), relayOrigin: ORIGIN, giverFingerprint: A.r.fingerprint, joinerFingerprint: B.r.fingerprint,
    }, w1.key))!;
    assert.deepEqual(await take(B, forged), { taken: null, why: 'unknown-set' }, `${road}: a letter made with nothing but its key is refused`);
    await sameLink(road);
  }
});

test('C5 a waiting set is NOT ended by a link I GAVE: they may be admitting it right now, and then it still counts', async () => {
  const s1 = await join(B);
  await take(A, (await admit(B, await join(A))).letter);
  await message(A);
  assert.deepEqual((await view(B)).sets.map((x) => [x.passId, x.state, x.endsAt]), [[s1.passId, 'waiting', undefined]]);
  assert.equal((await take(B, (await admit(A, s1)).letter)).taken, 'completed', 'A admits it now: the newest link, on both phones');
  await sameLink('after the late Admit');
});

test('C6 a phone whose clock is years behind, or years ahead: both still end on one link, and the next one works', async () => {
  for (const [me, hwm] of [[A, 0xf0000040], [B, 0xf0000040]] as const) {
    await fresh();
    await on(me, (owner) => _writeGateBookForTests(owner, { hwm, passes: [] })); // its numbers are far above the other one's
    for (const order of [ORDERS[0], ORDERS[9], ORDERS[19]]) await crossed(order);
    await sameLink(`${me.name} is ahead`);
    for (const giver of [A, B, A]) await nextLink(giver, `${me.name} is ahead`);
  }
});

test('C7 a number out of range in a letter with a good tag is refused with its own reason, and nothing is written', async () => {
  const s = await join(B);
  const { letter } = await admit(A, s);
  const before = JSON.stringify(await view(B));
  const forged = parseGiverSetWire(encodeGiverSet({
    setPassId: s.passId, giverPassId: 'ab'.repeat(16), giverPass: 'cd'.repeat(32), giverPassSeq: 0xf0100001, giverMailboxId: mbx(A), relayOrigin: ORIGIN, giverFingerprint: A.r.fingerprint, joinerFingerprint: B.r.fingerprint,
  }, s.key))!;
  assert.deepEqual(await take(B, forged), { taken: null, why: 'number-out-of-range' });
  assert.equal(JSON.stringify(await view(B)), before);
  assert.deepEqual(await take(B, letter), { taken: 'completed' }, 'control: the real letter');
});

test('C8 setOutranks: the same answer from both sides, never both, and only the number, then the higher id, then the lower id decide', () => {
  const p = (passId: string, seq: number) => ({ passId: passId.repeat(32), seq });
  const list = [1, 2].flatMap((x) => [1, 2].flatMap((y) => [['a', 'b'], ['a', 'c'], ['b', 'c'], ['c', 'a']].map(([i, j]) => [p(i, x), p(j, y)] as const)));
  for (const [a1, a2] of list) for (const [b1, b2] of list) {
    const r = setOutranks(a1, a2, b1, b2);
    assert.equal(setOutranks(a2, a1, b2, b1), r, 'my pass first or theirs first: the same');
    const same = Math.max(a1.seq, a2.seq) === Math.max(b1.seq, b2.seq) && [a1.passId, a2.passId].sort().join() === [b1.passId, b2.passId].sort().join();
    assert.equal(setOutranks(b1, b2, a1, a2), same ? false : !r);
  }
  assert.equal(setOutranks(p('a', 2), p('b', 1), p('c', 1), p('d', 1)), true, 'the number first');
  assert.equal(setOutranks(p('a', 1), p('d', 1), p('b', 1), p('c', 1)), true, 'then the higher id');
  assert.equal(setOutranks(p('b', 1), p('d', 1), p('a', 1), p('d', 1)), true, 'then the lower id');
});

test('C9 fail closed: a second-set list its own reader would refuse is never sealed', async () => {
  const e = { peer: B.r.fingerprint, passId: 'ab'.repeat(16), key: 'cd'.repeat(32), state: 'waiting' as const };
  await assert.rejects(on(A, (owner) => _writeSecondSetsForTests(owner, [e, e])), /not a valid second-set list/);
  assert.equal((await on(A, (owner) => readSecondSets(owner))).state, 'absent');
});

test('C10 (Know) three re-links leave three sets on B; ONE ordinary message under the newest ends all three at once, and the Know slots read from the carrier keys then hold no leaving place', async () => {
  const viewer = 'c'.repeat(64);
  const slots = () => on(B, async (owner, peer) => {
    const ks = await createCarrierKeys(createCarrierKeyPorts(owner))(peer);
    assert.ok(ks, 'B holds sets for A');
    return [...knowSlotsFor({ sets: ks, myFp: owner, peerFp: peer, viewerFp: viewer }).keys()];
  });
  const leavingSets = async () => (await view(B)).sets.filter((x) => x.state === 'leaving').length;
  await take(B, (await admit(A, await join(B))).letter);
  for (let i = 0; i < 3; i++) assert.equal((await take(B, (await admit(A, await join(B))).letter)).taken, 'completed', `re-link ${i + 1}`);
  assert.equal(await leavingSets(), 3, 'control: three leaving sets');
  assert.equal((await slots()).filter((k) => k.startsWith('know-leaving-')).length, 3, 'control: three leaving places are sent');
  await message(A);
  assert.equal(await leavingSets(), 0, 'one message ended all three');
  const after = await slots();
  assert.deepEqual(after.filter((k) => k.startsWith('know-leaving-')), [], 'no leaving place is sent again');
  assert.ok(after.includes(knowPlaceKey('know', A.r.fingerprint)), 'the current place stays');
});
