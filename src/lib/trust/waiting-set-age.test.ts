// src/lib/trust/waiting-set-age.test.ts
// A waiting set that nobody answers ends by age: with its pass, in one commit, and nothing completes it, carries it or brings it back afterwards.
// The real store on fake-indexeddb (a test double), the real hybrid seal and open, and a mocked clock. Bob is the joiner and owns this device; Alice is the giver; Carol is a third contact.
// Run: npx tsx --test src/lib/trust/waiting-set-age.test.ts

import 'fake-indexeddb/auto';
import { test, before, beforeEach, afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { openMailboxEnvelope } from '@/lib/crypto/mailbox-envelope';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import { casRetry } from '@/lib/identity/contact-cas';
import { RELAY_ENVELOPE_HOLD_MS } from '@/lib/relay/relay-hold';
import { createCarrierKeys } from '@/lib/carrier/carrier-keys';
import * as store from '@/lib/identity/client-store';
import type { JoinerSetDecision, SecondSetEntry } from '@/lib/identity/client-store';
import { encodeGiverSet } from './giver-set-wire';
import { acceptGiverSet } from './giver-set-accept';
import { inviteEndedUnanswered } from './invite-ended';
import { inviteEndedLine } from '@/components/contacts/link-unfinished-copy';

let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient;
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });

const T0 = 1_800_000_000; // seconds
const LIFE = 60 * 24 * 60 * 60; // written out here on purpose: 30 days of an invite and 30 days of the mailbox
const DAY = 24 * 60 * 60;
const at = (seconds: number): void => mock.timers.setTime(seconds * 1000);
const card = (r: HybridRecipient, name: string) => ({ name, email: '', fingerprint: r.fingerprint, public_key: r.publicKeyArmored, pq_kem_public_key: r.pqKemPublicKey, pq_sig_public_key: r.pqSigPublicKey, trust_level: 'known', metadata: {} }) as never;
const emptyPhone = async (): Promise<void> => {
  store.lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await store.initSessionKey('session-pass');
  await store.storeKey(bob.fingerprint, bob.privateKeyArmored, bob.passphrase);
  await store.setActiveFingerprint(bob.fingerprint);
  await store.addContact(bob.fingerprint, card(alice, 'Alice'));
  await store.addContact(bob.fingerprint, card(carol, 'Carol'));
};
beforeEach(async () => { mock.timers.enable({ apis: ['Date'], now: T0 * 1000 }); await emptyPhone(); });
afterEach(() => mock.timers.reset());

/** Bob's Accept of an invite, as his sheet commits it. */
async function makeSet(peer = alice.fingerprint, invite: string | null = null): Promise<JoinerSetDecision> {
  let last: JoinerSetDecision | null = null;
  await casRetry('waiting-age-test', () => store.commitExtra(() => store.joinerSetRows(bob.fingerprint, peer, store.makeFreshJoinerSet(), (d) => { last = d; }, undefined, undefined, false, invite)));
  return last as unknown as JoinerSetDecision;
}
const sets = async (): Promise<SecondSetEntry[]> => { const r = await store.readSecondSets(bob.fingerprint); assert.notEqual(r.state, 'unreadable'); return r.state === 'ok' ? r.value : []; };
const passIds = async (): Promise<string[]> => { const r = await store.readIssuedGatePasses(bob.fingerprint); return r.state === 'ok' ? r.value.map((p) => p.passId) : []; };
const rows = async () => ({ sets: await sets(), passes: await passIds(), hwm: await store.readGateHighWater(bob.fingerprint) });
const sweep = () => store.endWaitingSetsForOwner(bob.fingerprint);
/** Alice's letter for one of Bob's sets, sealed and taken on the real road. */
async function letter(d: JoinerSetDecision, fill = 'c', seq = 7, relayOrigin = 'https://relay.example') {
  const body = { setPassId: d.passId, giverPassId: fill.repeat(32), giverPass: fill.repeat(64), giverPassSeq: seq, giverMailboxId: 'mbx2_' + fill.repeat(64), relayOrigin, giverFingerprint: alice.fingerprint, joinerFingerprint: bob.fingerprint };
  const blob = await sealLivingBookHybrid(new TextEncoder().encode(encodeGiverSet(body, d.key)), bob.publicKeyArmored, bob.pqKemPublicKey);
  return acceptGiverSet(bob.fingerprint, blob, (pkg) => openMailboxEnvelope(pkg, bob.hybrid.secrets, bob.hybrid.myFp), () => 'https://relay.example',
    { rows: store.giverSetAcceptRows, commit: store.commitExtra, commitEnding: store.endVerifyAndTrustWithin, evidenceChanged: () => {}, contactChanged: () => {}, elsewhere: store.markWaitingSetElsewhere });
}
const carrierKeys = () => createCarrierKeys(store.createCarrierKeyPorts(bob.fingerprint))(alice.fingerprint);
const plant = async (change: (e: SecondSetEntry) => SecondSetEntry) => store._writeSecondSetsForTests(bob.fingerprint, (await sets()).map(change));
const ended = async (): Promise<string[]> => { const r = await store.readEndedInvites(bob.fingerprint); return r.state === 'ok' ? r.value : []; };
const says = (peer = alice.fingerprint) => inviteEndedUnanswered(bob.fingerprint, peer, () => true);
const withoutDate = (e: SecondSetEntry): SecondSetEntry => { const x = { ...e }; delete x.until; return x; };

test('W1 an Accept dates its set: the longest life of an invite plus the hold of the mailbox', async () => {
  await makeSet();
  assert.equal(store.WAITING_SET_LIFE_S, LIFE);
  assert.equal(store.LONGEST_INVITE_S + RELAY_ENVELOPE_HOLD_MS / 1000, LIFE);
  assert.equal((await sets())[0].until, T0 + LIFE);
});

test('W7 one second before its end the letter completes the set; from that second on it is refused and nothing is written, also when no sweep has run', async () => {
  const s = await makeSet();
  at(T0 + LIFE);
  const before = await rows();
  assert.deepEqual(await letter(s), { taken: null, why: 'unknown-set' });
  assert.deepEqual(await rows(), before);
  at(T0 + LIFE - 1);
  assert.deepEqual(await letter(s), { taken: 'completed' });
  at(T0 + 10 * LIFE);
  assert.deepEqual(await letter(s), { taken: 'unchanged' }, 'the current set has no age');
  assert.deepEqual(await passIds(), [s.passId]);
  assert.equal((await sweep()).outcome, 'nothing-to-do');
  assert.deepEqual(await passIds(), [s.passId]);
});

test('W6 the sweep takes the set and its pass together, leaves everybody else and the number mark alone, and does nothing the second time', async () => {
  const old = await makeSet();
  at(T0 + 10);
  const other = await makeSet(carol.fingerprint);
  const hwm = await store.readGateHighWater(bob.fingerprint);
  at(T0 + LIFE);
  assert.deepEqual(await sweep(), { outcome: 'ended', ended: 1 });
  const after = await rows();
  assert.deepEqual([after.sets.map((e) => e.passId), after.passes, after.hwm], [[other.passId], [other.passId], hwm]);
  assert.ok(!after.passes.includes(old.passId));
  assert.deepEqual(await sweep(), { outcome: 'nothing-to-do', ended: 0 });
});

test('W5 after the sweep the carrier sees one current set again, never an ended pass beside it', async () => {
  const s1 = await makeSet();
  assert.deepEqual(await letter(s1), { taken: 'completed' });
  await makeSet(alice.fingerprint, 'invite-2');
  at(T0 + LIFE);
  await sweep();
  const ks = await carrierKeys();
  assert.equal(ks!.current!.passId, s1.passId);
  assert.deepEqual(await passIds(), [s1.passId]);
});

test('W5 a backup made before any sweep carries neither the ended set nor its pass; restored on an empty phone, the current set is the right one', async () => {
  const s1 = await makeSet();
  await letter(s1);
  const s2 = await makeSet(alice.fingerprint, 'invite-2');
  at(T0 + LIFE);
  const m = await store.readLinksForVault(bob.fingerprint);
  assert.deepEqual([m.links!.second, m.links!.issued.map((p) => p.passId)], [[], [s1.passId]]);
  assert.ok(!JSON.stringify(m).includes(s2.key), 'the old key is in no backup');
  await emptyPhone();
  assert.equal((await store.restoreCarriedLinks(bob.fingerprint, m.links, m.gate_outbound, new Set())).state, 'restored');
  assert.equal((await store.giverSetToSend(bob.fingerprint, alice.fingerprint))?.passId, s1.passId, 'the pass sent is the one of the current key');
  assert.equal((await carrierKeys())!.current!.passId, s1.passId);
});

test('W5 an old backup: a set that is over by now is not put back, one that is alive comes back with its own date, one without a date gets a whole life', async () => {
  const gone = await makeSet();
  at(T0 + 5 * DAY);
  const alive = await makeSet(carol.fingerprint);
  const m = await store.readLinksForVault(bob.fingerprint);
  at(T0 + LIFE);
  await emptyPhone();
  await store.restoreCarriedLinks(bob.fingerprint, m.links, m.gate_outbound, new Set());
  assert.deepEqual((await sets()).map((e) => [e.passId, e.until]), [[alive.passId, T0 + 5 * DAY + LIFE]]);
  assert.deepEqual(await passIds(), [alive.passId]);
  assert.notEqual(gone.passId, alive.passId);
  await emptyPhone();
  await store.restoreCarriedLinks(bob.fingerprint, { ...m.links!, second: m.links!.second.map(withoutDate) }, m.gate_outbound, new Set());
  assert.deepEqual((await sets()).map((e) => e.until), [T0 + 2 * LIFE, T0 + 2 * LIFE]);
});

test('W4 the same invite before the end is the same set with a new date; after the end, not swept yet, it gets a fresh pass and key and the old pass is gone', async () => {
  const first = await makeSet(alice.fingerprint, 'invite-1');
  at(T0 + 10 * DAY);
  const again = await makeSet(alice.fingerprint, 'invite-1');
  assert.deepEqual([again.passId, again.key, again.reused], [first.passId, first.key, true]);
  assert.deepEqual((await sets()).map((e) => e.until), [T0 + 10 * DAY + LIFE]);
  at(T0 + 10 * DAY + LIFE);
  const late = await makeSet(alice.fingerprint, 'invite-1');
  assert.equal(late.reused, false);
  assert.notEqual(late.passId, first.passId);
  assert.notEqual(late.key, first.key);
  assert.deepEqual([(await sets()).map((e) => e.passId), await passIds()], [[late.passId], [late.passId]]);
});

test("W4 an Accept ends only this person's own sets; somebody else's waits for the sweep, which leaves their mark", async () => {
  const hers = await makeSet(carol.fingerprint);
  at(T0 + LIFE);
  const mine = await makeSet();
  assert.deepEqual((await passIds()).sort(), [hers.passId, mine.passId].sort());
  await sweep();
  assert.deepEqual([await passIds(), await ended()], [[mine.passId], [carol.fingerprint]]);
});

test('W8 a set without a date gets a whole life from the sweep and does not end', async () => {
  const s = await makeSet();
  await plant(withoutDate);
  at(T0 + 5 * LIFE);
  assert.deepEqual(await sweep(), { outcome: 'dated', ended: 0 });
  assert.deepEqual((await sets()).map((e) => [e.passId, e.until]), [[s.passId, T0 + 6 * LIFE]]);
  assert.deepEqual(await letter(s), { taken: 'completed' });
});

test('W9 a date made while the clock ran years ahead is pulled down to one whole life', async () => {
  at(T0 + 20 * LIFE);
  await makeSet();
  at(T0);
  assert.deepEqual(await sweep(), { outcome: 'dated', ended: 0 });
  assert.equal((await sets())[0].until, T0 + LIFE);
});

test('W10 the strict reader takes a date on a waiting set only, and only a whole positive number; a leaving set has no age', async () => {
  const e = { peer: 'ab'.repeat(32), passId: '1'.repeat(32), key: '2'.repeat(64) };
  assert.deepEqual(store.parseSecondSets([{ ...e, state: 'waiting', until: T0 }]), [{ ...e, state: 'waiting', until: T0 }]);
  assert.equal(store.parseSecondSets([{ ...e, state: 'leaving', until: T0 }]), null);
  for (const until of [0, -1, 1.5, '5', null, NaN, 2 ** 60]) assert.equal(store.parseSecondSets([{ ...e, state: 'waiting', until }]), null, String(until));
  const s = await makeSet();
  await store._writeSecondSetsForTests(bob.fingerprint, [{ peer: alice.fingerprint, passId: s.passId, key: s.key, state: 'leaving' }]);
  at(T0 + 100 * LIFE);
  assert.equal((await sweep()).outcome, 'nothing-to-do');
  assert.deepEqual(await passIds(), [s.passId]);
});

test('W6 locked: it throws and writes nothing; a write that lands in between makes it decide again', async () => {
  await makeSet();
  at(T0 + LIFE);
  store.lockSession();
  await assert.rejects(sweep());
  await store.initSessionKey('session-pass');
  const [a, , late] = await Promise.all([sweep(), sweep(), makeSet(carol.fingerprint)]);
  assert.notEqual(a.outcome, 'unreadable');
  await sweep();
  assert.deepEqual([(await sets()).map((e) => e.passId), await passIds()], [[late.passId], [late.passId]]);
});

// ── "This invite has ended" ──

test('M1 the page says it after the sweep and not before; a new Accept, a link, a Block and a Remove each end it; off while pass exchange is off', async () => {
  assert.equal(inviteEndedLine('Ana'), 'No answer came in time, so this invite has ended. Ask Ana for a new invite.');
  await makeSet();
  assert.equal(await says(), false);
  at(T0 + LIFE);
  await sweep();
  assert.equal(await says(), true);
  assert.equal(await inviteEndedUnanswered(bob.fingerprint, alice.fingerprint, () => false), false);
  assert.equal(await says(carol.fingerprint), false);
  const s = await makeSet();
  assert.equal(await says(), false, 'a newer invite waits');
  await sweep();
  assert.deepEqual(await ended(), [], 'and the sweep clears the mark');
  await letter(s);
  assert.equal(await says(), false, 'linked');
});

test('M2 a linked contact whose older waiting set ends gets no mark; two waiting sets, one ends: no mark', async () => {
  const s1 = await makeSet();
  await letter(s1);
  await makeSet(alice.fingerprint, 'invite-2');
  await makeSet(carol.fingerprint, 'invite-3');
  at(T0 + DAY);
  await makeSet(carol.fingerprint, 'invite-4');
  at(T0 + LIFE);
  assert.equal((await sweep()).ended, 2);
  assert.deepEqual(await ended(), []);
  assert.deepEqual([await says(), await says(carol.fingerprint)], [false, false]);
});

test('M3 somebody blocked, latched or not in the contacts gets no mark, and a mark that is there says nothing for them; the person leaves the record with a Block or Remove', async () => {
  await makeSet();
  await makeSet(carol.fingerprint);
  await store.updateContact((await store.getContactByFingerprint(bob.fingerprint, alice.fingerprint))!.id, { blocked: true } as never);
  at(T0 + LIFE);
  assert.equal((await sweep()).ended, 2);
  assert.deepEqual([await ended(), await says()], [[carol.fingerprint], false]);
  await casRetry('leave', () => store.commitExtra((snap) => store.personSetsLeaveRows(bob.fingerprint, carol.fingerprint, undefined, snap)));
  assert.deepEqual(await ended(), []);
  await store.restoreEndedInvites(bob.fingerprint, [alice.fingerprint, 'ab'.repeat(32), carol.fingerprint], undefined);
  assert.deepEqual(await ended(), [carol.fingerprint]);
});

test('M9 a mark that is already there says nothing once the person is blocked, or latched without the flag, and somebody latched gets none', async () => {
  const latch = async (peer: string) => { const p = store.blockLatchPortsFor(bob.fingerprint); await p.latch.setLatched(await p.pairIdFor(peer), 'local'); };
  for (const shut of [
    async () => { await store.updateContact((await store.getContactByFingerprint(bob.fingerprint, alice.fingerprint))!.id, { blocked: true } as never); },
    () => latch(alice.fingerprint),
  ]) {
    at(T0);
    await emptyPhone();
    await makeSet();
    at(T0 + LIFE);
    await sweep();
    assert.equal(await says(), true);
    await shut();
    assert.deepEqual([await ended(), await says()], [[alice.fingerprint], false]);
  }
  await latch(carol.fingerprint);
  await store.restoreEndedInvites(bob.fingerprint, [carol.fingerprint], undefined);
  assert.deepEqual(await ended(), [alice.fingerprint]);
});

test('M4 the backup carries the mark beside the links, never inside them; restored where the person is linked it is not taken; malformed = none', async () => {
  await makeSet();
  at(T0 + LIFE);
  await sweep();
  const m = await store.readLinksForVault(bob.fingerprint);
  assert.deepEqual([m.ended_invites, Object.keys(m.links!).sort()], [[alice.fingerprint], ['hwm', 'issued', 'pair', 'second', 'v']]);
  assert.ok(store.OWNER_SEALED_SETTINGS.some((r) => r.name === 'ended-invites'), 'listed: such a record is never in a plain export');
  await emptyPhone();
  for (const bad of [undefined, 'x', [1], [alice.fingerprint, alice.fingerprint], Array(201).fill('a')]) await store.restoreEndedInvites(bob.fingerprint, bad, undefined);
  assert.equal(await says(), false);
  await store.restoreEndedInvites(bob.fingerprint, m.ended_invites, m.links);
  assert.equal(await says(), true);
  await emptyPhone();
  await letter(await makeSet());
  await store.restoreEndedInvites(bob.fingerprint, m.ended_invites, m.links);
  assert.deepEqual(await ended(), []);
});

test('M5 a set that ended between the backup and the restore leaves its mark on the new phone', async () => {
  await makeSet();
  const m = await store.readLinksForVault(bob.fingerprint);
  at(T0 + LIFE);
  await emptyPhone();
  await store.restoreCarriedLinks(bob.fingerprint, m.links, m.gate_outbound, new Set());
  await store.restoreEndedInvites(bob.fingerprint, m.ended_invites, m.links);
  assert.deepEqual([await sets(), await passIds(), await says()], [[], [], true]);
});

test('M8 an answer that came from another server was an answer: when that set ends the page does not say that none came, after the sweep and after a restore', async () => {
  const s = await makeSet();
  assert.deepEqual(await letter(s, 'c', 7, 'https://other.example'), { taken: null, why: 'other-relay' });
  assert.equal((await sets())[0].elsewhere, true);
  const m = await store.readLinksForVault(bob.fingerprint);
  at(T0 + LIFE);
  assert.deepEqual(await sweep(), { outcome: 'ended', ended: 1 });
  assert.deepEqual([await ended(), await says()], [[], false]);
  await emptyPhone();
  await store.restoreCarriedLinks(bob.fingerprint, m.links, m.gate_outbound, new Set());
  await store.restoreEndedInvites(bob.fingerprint, m.ended_invites, m.links);
  assert.deepEqual([await sets(), await ended(), await says()], [[], [], false]);
});

test('M6 an unreadable mark record never stops the sweep and claims nothing; it is not written over', async () => {
  await makeSet();
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: `ended_invites:${bob.fingerprint}`, value: { damaged: true } }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  at(T0 + LIFE);
  assert.deepEqual(await sweep(), { outcome: 'ended', ended: 1 });
  assert.deepEqual([await passIds(), await says(), (await store.readEndedInvites(bob.fingerprint)).state], [[], false, 'unreadable']);
});

test('P1 the mailbox round ends old links before it opens a letter, and a failing sweep does not stop the round', () => {
  const src = readFileSync('src/lib/sync/live-book-poll.ts', 'utf8');
  const sweepAt = src.indexOf('await (opts.endWaiting ?? endWaitingSetsForOwner)(built.owner.fingerprint)');
  assert.ok(sweepAt > 0 && sweepAt < src.indexOf('await consumeInboundContactUpdates(built)', sweepAt));
  assert.match(src.slice(sweepAt - 10, sweepAt + 130), /try \{ await .*\} catch \{/);
});

// ── Every road that has to ask is named ──

test('W4 the same invite again while ANOTHER of this person\'s sets is over: that one goes with its pass, the live one stays', async () => {
  await makeSet(alice.fingerprint, 'invite-1');
  at(T0 + 10 * DAY);
  const live = await makeSet(alice.fingerprint, 'invite-2');
  at(T0 + LIFE);
  assert.equal((await makeSet(alice.fingerprint, 'invite-2')).passId, live.passId);
  assert.deepEqual([(await sets()).map((e) => e.passId), await passIds()], [[live.passId], [live.passId]]);
});

test('W6 every row the sweep decides on is pinned: a change of the sets, the passes, the marks or the keys after the read makes that commit lose', () => {
  const src = readFileSync('src/lib/identity/client-store.ts', 'utf8');
  const i = src.indexOf('export async function endWaitingSetsForOwner(');
  const fn = src.slice(i, src.indexOf('\n}\n', i));
  for (const [key, row] of [['setsKey', 'setsRow'], ['passBookKey', 'bookRow'], ['marksKey', 'marksRow'], ['pairKey', 'pairRow']]) {
    assert.ok(fn.includes(`{ store: 'settings', key: ${key}, expected: ${row} as StoredRow }`), `${key} is pinned`);
  }
});

test('W6 an unreadable pass book is reported, and neither record is written over', async () => {
  await makeSet();
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: `gate_passes:${bob.fingerprint}`, value: { damaged: true } }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  at(T0 + LIFE);
  assert.deepEqual(await sweep(), { outcome: 'unreadable', ended: 0 });
  assert.equal((await sets()).length, 1);
  assert.equal((await store.readIssuedGatePasses(bob.fingerprint)).state, 'unreadable');
});

test('M7 a full list of marks lets the oldest one go, and the sweep still ends the set', async () => {
  const many = Array.from({ length: store.ENDED_INVITES_MAX }, (_, i) => i.toString(16).padStart(64, '0'));
  await store._writeEndedInvitesForTests(bob.fingerprint, many);
  await makeSet();
  at(T0 + LIFE);
  assert.deepEqual(await sweep(), { outcome: 'ended', ended: 1 });
  assert.deepEqual(await ended(), [...many.slice(1), alice.fingerprint]);
});

test('P2 unlocking ends old links, a restore brings the marks back after the links and the latches, and the contact page shows the line', () => {
  const src = readFileSync('src/lib/identity/client-store.ts', 'utf8');
  const repair = src.slice(src.indexOf('async function repairBlocksOnUnlock('), src.indexOf('\n}\n', src.indexOf('async function repairBlocksOnUnlock(')));
  assert.ok(repair.includes('await endWaitingSetsForOwner(owner).catch('));
  const restore = src.indexOf('await restoreEndedInvites(fp, carriedKeys?.ended_invites, carriedKeys?.links)');
  assert.ok(restore > src.indexOf('await restoreCarriedLinks(fp,') && restore > src.lastIndexOf('await relatchBlocksForOwner(fp)', restore) && src.lastIndexOf('await relatchBlocksForOwner(fp)', restore) > 0);
  const notice = readFileSync('src/components/contacts/LinkUnfinishedNotice.tsx', 'utf8');
  assert.ok(notice.includes('void inviteEndedUnanswered(owner, peer).then((e) => { if (live) setEnded(e); });'));
  assert.ok(notice.includes('if (elsewhere || (ended && !shown)) {') && notice.includes('{elsewhere ? LINK_ELSEWHERE : inviteEndedLine(name)}'));
});
