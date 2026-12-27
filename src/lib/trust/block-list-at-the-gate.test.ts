// src/lib/trust/block-list-at-the-gate.test.ts
// The Gate and every Admit ask the owner's block list, inside the commit that would let somebody in. Somebody on it doesn't arrive and can't be admitted, with a link or without; somebody removed once and
// invited again comes back WITH the link. The real client-store on fake-indexeddb (a test double: real-browser behaviour is not covered here), the real Gate, Block, Remove and Admit.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, recordIssuedGrowCode, getGateArrival, readHeldAnswers, getContactByFingerprint, getPairKey, getOutboundGatePass, isLinked, isPeerLatched, addContact,
  updateSuppressionRecord, heldSetAdmitRows, fireTrustEvidenceChange, onTrustEvidenceChange, blockStanding, loadIssuedCodeMap, commitExtra, admitStanding, updateContact, createBeaconPorts, AdmitBlockedError, type GateArrival, type GiverSetDecision,
  knowViewerPassSettled,
} from '@/lib/identity/client-store';
import { admitWithVisibility } from '@/lib/contacts/pending-visibility';
import { acceptJoinerAtGate, dismissGateArrival } from './grow-gate';
import { admitWithGiverSet, type GiverAdmitDeps } from './giver-admit';
import { clearAllHolds, takeGateReports } from './carried-pass-hold';
import { decideGenesisInit } from './piece2-genesis';
import { applyBlockSuppression } from './block-suppression';
import { ADMIT_BLOCK_COPY, admitBlockedMessage } from './block-list-error';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from './block-latch-wiring';
import type { JoinerCarriedPass, PendingJoiner } from './joiner-response';

let me: HybridRecipient; let bob: HybridRecipient; let eve: HybridRecipient;
before(async () => { [me, bob, eve] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });
const PASS = 'session-pass';
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey(PASS);
  await storeKey(me.fingerprint, me.privateKeyArmored, me.passphrase);
  await setActiveFingerprint(me.fingerprint);
  for (const c of ['i1', 'i2', 'i3']) await recordIssuedGrowCode(me.fingerprint, c, 3);
  await recordIssuedGrowCode(me.fingerprint, 'one', 1);
  await updateSuppressionRecord(me.fingerprint)(decideGenesisInit); // the empty block list a new identity is meant to start with; N26 is about a phone without one
  clearAllHolds();
});

const hx = (n: number, bytes: number) => n.toString(16).padStart(2, '0').repeat(bytes);
/** Set number n (its id, pass, mailbox and key are all told apart), with its own sequence number. */
const set = (n: number, seq = n): JoinerCarriedPass => ({ pass: hx(n, 32), passId: hx(n, 16), seq, mailboxId: 'mbx2_' + hx(n + 64, 32), pairKey: hx(n + 128, 32) });
const bytes = (b64: string) => new Uint8Array(Buffer.from(b64, 'base64'));
const answer = (who: HybridRecipient, invite: string, s?: JoinerCarriedPass, pin?: string): PendingJoiner => ({
  fingerprint: who.fingerprint, epoch: 0, publicKeyArmored: who.publicKeyArmored, pqKemPublicKey: bytes(who.pqKemPublicKey), pqSigningPublicKey: bytes(who.pqSigPublicKey), displayName: 'Bob', inviteNonce: invite,
  ts: '2026-12-26T00:00:00.000Z', ...(s ? { carriedPass: s } : {}), ...(pin ? { authorityPin: pin } : {}),
});
const come = (invite: string, s?: JoinerCarriedPass, repeat = false, who = bob) => acceptJoinerAtGate(me.fingerprint, answer(who, invite, s), {}, undefined, undefined, repeat);
const kinds = () => takeGateReports().map((r) => r.kind);
async function held(who = bob): Promise<[string, string] | null> {
  const h = await readHeldAnswers(me.fingerprint);
  assert.notEqual(h.state, 'unreadable');
  const e = h.state === 'ok' ? h.value.filter((x) => x.peer === who.fingerprint) : [];
  assert.ok(e.length <= 1);
  return e.length ? [e[0].invite, e[0].passId] : null;
}
const entry = (who = bob) => getGateArrival(me.fingerprint, who.fingerprint);
const fields = { name: 'Bob', tags: [], notes: '' };
async function admit(who = bob, rows: GiverAdmitDeps['rows'] = heldSetAdmitRows): Promise<GiverSetDecision | null> {
  const a = (await entry(who)) as GateArrival;
  assert.ok(a, 'they wait at the Gate');
  return admitWithGiverSet(me.fingerprint, { fingerprint: a.fingerprint, publicKeyArmored: a.publicKeyArmored }, (more) => admitWithVisibility(a, true, fields, 'none', { answered: true }, more).then(() => undefined),
    { rows, evidenceChanged: fireTrustEvidenceChange });
}
async function linkedOn(s: JoinerCarriedPass, who = bob): Promise<void> {
  assert.equal(await getPairKey(me.fingerprint, who.fingerprint), s.pairKey);
  assert.equal((await getOutboundGatePass(me.fingerprint, who.fingerprint))?.passId, s.passId);
  assert.equal(await isLinked(me.fingerprint, who.fingerprint), true);
  assert.deepEqual([await entry(who), await held(who)], [null, null], 'and nothing is left at the Gate');
}
async function db<T>(f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try { return await new Promise<T>((res, rej) => { const t = d.transaction('settings', 'readwrite'); const q = f(t.objectStore('settings')); t.oncomplete = () => res(q.result); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
const allRows = async () => JSON.stringify(await db((s) => s.getAll()));

const contactOf = (who: HybridRecipient) => addContact(me.fingerprint, { name: 'x', fingerprint: who.fingerprint, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey } as never);
const block = async (id: string, who = bob) => assert.equal((await setContactBlocked(me.fingerprint, who.fingerprint, true, () => blockContactWithSets(me.fingerprint, id, who.fingerprint))).finished, true);
const remove = (id: string, who = bob) => removeContactWithLatch(me.fingerprint, id, who.fingerprint);
async function blockedAndGone(who = bob): Promise<void> { const c = await contactOf(who); await block(c.id, who); await remove(c.id, who); }
async function removedOnly(who = bob): Promise<void> { const c = await contactOf(who); await remove(c.id, who); }
const unlist = (who = bob) => applyBlockSuppression(me.fingerprint, who.fingerprint, false);
const place = async (code: string) => { const e = (await loadIssuedCodeMap(me.fingerprint))[me.fingerprint][code]; assert.ok((e.turnedAway?.length ?? 0) <= (e.consumed ?? 0)); return [e.accepted.length, e.consumed ?? 0, e.turnedAway?.length ?? 0]; };
async function damageList(): Promise<void> {
  const row = (await db((s) => s.getAll()) as Array<{ key: string }>).find((r) => r.key.includes('suppression') && r.key.includes(me.fingerprint));
  assert.ok(row, 'control: there is a list to damage');
  await db((s) => s.put({ ...row, value: { broken: true } }));
}
async function damageEntry(id: string): Promise<void> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = d.transaction('contacts', 'readwrite'); const st = t.objectStore('contacts'); const g = st.get(id); g.onsuccess = () => { const v = g.result as { iv?: string }; st.put({ ...v, iv: Buffer.from(new Uint8Array(12)).toString('base64') }); }; t.oncomplete = () => res(); t.onabort = () => rej(t.error); });
  d.close();
}
const refusedAs = (standing: string) => (e: unknown) => e instanceof AdmitBlockedError && e.standing === standing;
const noListNow = async (who = bob) => (await blockStanding(me.fingerprint, who.fingerprint)).noList;
const kindNow = async (who = bob) => { const s = await blockStanding(me.fingerprint, who.fingerprint); return [s.kind, s.latch]; };

test('B1 blocked, then removed, then answering a new invite, with a link and without one: nothing arrives, one place is counted, nothing is reported', async () => {
  for (const [code, s] of [['i1', set(1)], ['i2', undefined]] as const) {
    if (code === 'i1') await blockedAndGone();
    assert.equal(await come(code, s), null);
    assert.deepEqual([await entry(), await held(), await place(code), kinds()], [null, null, [0, 1, 1], []]);
  }
  assert.deepEqual(await come('i1', set(3), false, eve), { ignited: true }, 'somebody else still arrives');
});

test('B2 still in the book and blocked: the same, and never named as accepted', async () => {
  const c = await contactOf(bob);
  await block(c.id);
  assert.equal(await come('i1', set(1)), null);
  assert.deepEqual([await entry(), await place('i1'), kinds()], [null, [0, 1, 1], []]);
});

test('B3 five answers, with a lock and an unlock in between: one place, and a second person still gets in', async () => {
  await blockedAndGone();
  for (let n = 1; n <= 5; n++) {
    await come('i1', set(n));
    if (n === 3) { lockSession(); await initSessionKey(PASS); }
  }
  assert.deepEqual(await place('i1'), [0, 1, 1]);
  assert.deepEqual(await come('i1', set(9), false, eve), { ignited: true });
});

test('B4 a No and a Block leave the same number of places', async () => {
  await come('i1', set(1), false, eve);
  await dismissGateArrival(me.fingerprint, eve.fingerprint);
  await blockedAndGone();
  await come('i2', set(1));
  assert.equal((await place('i1'))[1], (await place('i2'))[1]);
});

test('B5 the Block lands DURING the answer\'s commit: the commit runs again and nothing arrives', async () => {
  const c = await contactOf(eve); void c;
  const real = globalThis.crypto.subtle.encrypt.bind(globalThis.crypto.subtle);
  let hit = false;
  (globalThis.crypto.subtle as { encrypt: unknown }).encrypt = async (...a: Parameters<typeof real>) => {
    if (!hit) { hit = true; await applyBlockSuppression(me.fingerprint, bob.fingerprint, true); }
    return real(...a);
  };
  try { await come('i1', set(1)); } finally { (globalThis.crypto.subtle as { encrypt: unknown }).encrypt = real; }
  assert.equal(hit, true, 'control: the Block landed inside');
  assert.deepEqual([await entry(), await held(), await place('i1')], [null, null, [0, 1, 1]]);
});

test('B6 still in the book, and the Unblock lands DURING the commit that would turn them away: it runs again, and they are accepted like anybody', async () => {
  await contactOf(bob);
  await applyBlockSuppression(me.fingerprint, bob.fingerprint, true);
  const real = globalThis.crypto.subtle.encrypt.bind(globalThis.crypto.subtle);
  let hit = false;
  (globalThis.crypto.subtle as { encrypt: unknown }).encrypt = async (...a: Parameters<typeof real>) => {
    if (!hit) { hit = true; await unlist(); }
    return real(...a);
  };
  try { await come('i1', set(1)); } finally { (globalThis.crypto.subtle as { encrypt: unknown }).encrypt = real; }
  assert.equal(hit, true, 'control: the Unblock landed inside');
  assert.deepEqual([await place('i1'), kinds()], [[1, 0, 0], ['existing-contact']]);
});

test('B7 a Remove of somebody whose entry carries the flag, with no Block of its own that released them: the place stays named, so an answer of theirs takes no second one', async () => {
  await come('i1', set(1));
  assert.equal(await admit(), 'new');
  assert.deepEqual(await place('i1'), [1, 0, 0]);
  const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
  assert.ok(c);
  await updateContact(c.id, { blocked: true } as never);
  await remove(c.id);
  assert.deepEqual(await place('i1'), [0, 1, 1]);
  assert.deepEqual(await kindNow(), ['on-list', 'removed'], 'control: the Remove put them on the list');
  assert.equal(await come('i1', set(2)), null);
  assert.deepEqual(await place('i1'), [0, 1, 1]);
});

test('A1 on the list by the time of the tap: refused with a link and without, nothing written', async () => {
  for (const s of [set(1), undefined]) {
    await come('i1', s);
    await applyBlockSuppression(me.fingerprint, bob.fingerprint, true);
    const was = await allRows();
    await assert.rejects(admit(), refusedAs('on-list'));
    assert.equal(await allRows(), was);
    assert.equal(await getContactByFingerprint(me.fingerprint, bob.fingerprint), null);
    await unlist();
    await dismissGateArrival(me.fingerprint, bob.fingerprint);
  }
});

test('A2 the Block lands DURING the Admit: the commit runs again and refuses', async () => {
  await come('i1', set(1));
  let runs = 0;
  await assert.rejects(admit(bob, async (...a) => {
    const rows = await heldSetAdmitRows(...a);
    if (runs++ === 0) await applyBlockSuppression(me.fingerprint, bob.fingerprint, true);
    return rows;
  }), refusedAs('on-list'));
  assert.equal(runs, 1, 'the second attempt stopped at the question');
  assert.equal(await getContactByFingerprint(me.fingerprint, bob.fingerprint), null);
});

test('A3 a flag set on their own entry between the read and the commit changes no manifest, and is still seen', async () => {
  const c = await contactOf(bob);
  let runs = 0;
  const once = () => commitExtra(async () => {
    const s = await admitStanding(me.fingerprint, bob.fingerprint);
    if (runs++ === 0) await updateContact(c.id, { blocked: true } as never);
    return { expects: s.pins, ops: [{ store: 'settings', value: { key: 'probe', value: 1 } }] };
  });
  assert.equal(await once(), false, 'the entry it read has changed: not committed');
  await assert.rejects(once(), refusedAs('on-list'));
});

/** One Admit-like commit that rests on nothing but the block question; `meanwhile` lands between the question and the commit of the first try. */
async function askThenCommit(meanwhile: () => Promise<unknown>): Promise<() => Promise<boolean>> {
  let runs = 0;
  return () => commitExtra(async () => {
    const s = await admitStanding(me.fingerprint, bob.fingerprint);
    if (runs++ === 0) await meanwhile();
    return { expects: s.pins, ops: [{ store: 'settings', value: { key: 'probe', value: 1 } }] };
  });
}

test('A3b a latch set between the read and the commit is seen, with no set and no other row changed', async () => {
  const ports = createBeaconPorts(me.fingerprint);
  const once = await askThenCommit(async () => ports.latch.setLatched(await ports.pairIdFor(bob.fingerprint), 'local'));
  assert.equal(await once(), false, 'the latch it read has changed: not committed');
  assert.deepEqual(await kindNow(), ['clear', 'removed'], 'control: only the latch is new');
});

test('A3c a blocked entry of theirs that is ADDED between the read and the commit is seen: it was no row that could be compared', async () => {
  const once = await askThenCommit(() => addContact(me.fingerprint, { name: 'x', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey, pq_sig_public_key: bob.pqSigPublicKey, metadata: { blocked: true } } as never));
  assert.equal(await once(), false, 'the book has another entry: not committed');
  await assert.rejects(once(), refusedAs('on-list'));
});

test('A4 a damaged held record never gets a blocked person in', async () => {
  await come('i1', set(1));
  const row = await db((s) => s.get(`held_answers:${me.fingerprint}`)) as object;
  await db((s) => s.put({ ...row, value: { broken: true } }));
  await applyBlockSuppression(me.fingerprint, bob.fingerprint, true);
  await assert.rejects(admit(), refusedAs('on-list'));
});

test('A5 the list doesn\'t open: a stranger is let in with the link; somebody removed before is refused, and their latch stays', async () => {
  await damageList();
  assert.deepEqual([await kindNow(), await noListNow()], [['cannot-tell', 'none'], false]);
  await come('i1', set(1));
  assert.equal(await admit(), 'new');
  await linkedOn(set(1));
  await removedOnly(eve);
  assert.deepEqual(await kindNow(eve), ['cannot-tell', 'removed']);
  await come('i2', set(2), false, eve);
  assert.ok(await entry(eve), 'they arrive');
  await assert.rejects(admit(eve), refusedAs('cannot-tell'));
  assert.equal(await isPeerLatched(me.fingerprint, eve.fingerprint), true);
});

test('A6 a contact entry that doesn\'t open is a doubt, never an error: the answer is taken and doesn\'t wait on the relay', async () => {
  const c = await contactOf(eve);
  await damageEntry(c.id);
  assert.deepEqual(await kindNow(), ['cannot-tell', 'none']);
  assert.deepEqual(await come('i1', set(1)), { ignited: true });
  assert.deepEqual(await held(), ['i1', set(1).passId]);
  // The Admit is not refused by the block list. The BOOK refuses it, as it refuses every new contact while one of its entries doesn't open; they go on waiting, link and all.
  await assert.rejects(admit(), (e: unknown) => !(e instanceof AdmitBlockedError));
  assert.deepEqual([(await entry())?.fingerprint, await held(), await getContactByFingerprint(me.fingerprint, bob.fingerprint)], [bob.fingerprint, ['i1', set(1).passId], null]);
});

test('A7 no block list on this device at all: a stranger is let in with the link; somebody removed before is refused with a line of its own, until a first Block has made a list', async () => {
  const key = `suppression:${me.fingerprint}`;
  assert.ok(await db((s) => s.get(key)), 'control: this is the list');
  await db((s) => s.delete(key) as unknown as IDBRequest<undefined>);
  assert.deepEqual([await kindNow(), await noListNow()], [['cannot-tell', 'none'], true]);
  await come('i1', set(1));
  assert.equal(await admit(), 'new');
  await linkedOn(set(1));
  await removedOnly(eve);
  assert.equal(await db((s) => s.get(key)), undefined, 'a Remove makes no list');
  await come('i2', set(2), false, eve);
  await knowViewerPassSettled(me.fingerprint); // the Remove/Block above started the viewer clearing pass; the snapshot waits for it
  const before = await allRows();
  await assert.rejects(admit(eve), refusedAs('no-list'));
  assert.equal(await allRows(), before, 'nothing written');
  const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
  assert.ok(c);
  await damageEntry(c.id);
  // Asked directly: with an entry that doesn't open the book refuses the Admit before this question (A6).
  await assert.rejects(admitStanding(me.fingerprint, eve.fingerprint), refusedAs('cannot-tell'), 'something is damaged as well: that line, because it may be the reason');
  assert.equal(await noListNow(), false);
});

test('A8 the first Block of anybody makes the list, and then the person who was only removed comes back with the link', async () => {
  await db((s) => s.delete(`suppression:${me.fingerprint}`) as unknown as IDBRequest<undefined>);
  await removedOnly(eve);
  await come('i2', set(2), false, eve);
  await assert.rejects(admit(eve), refusedAs('no-list'));
  const c = await contactOf(bob);
  await block(c.id);
  assert.deepEqual([await kindNow(eve), await kindNow(bob)], [['clear', 'removed'], ['on-list', 'removed']]);
  assert.equal(await admit(eve), 'new');
  await linkedOn(set(2), eve);
});

test('A9 a flagged old entry that holds only the beginning of an id, and no key, still keeps that person out, the second time too; somebody else is not touched by it', async () => {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => {
    const t = d.transaction('contacts', 'readwrite');
    t.objectStore('contacts').put({ id: 'part', owner_fingerprint: me.fingerprint, name: 'x', fingerprint: bob.fingerprint.slice(0, 20), public_key: '', blocked: true, added_at: '2026-01-01T00:00:00.000Z' });
    t.oncomplete = () => res(); t.onabort = () => rej(t.error);
  });
  d.close();
  assert.deepEqual([await kindNow(), await kindNow(), await kindNow(eve)], [['on-list', 'none'], ['on-list', 'none'], ['clear', 'none']]);
  assert.equal(await come('i1', set(1)), null);
  assert.equal(await entry(), null, 'nothing arrives');
  assert.deepEqual(await come('i2', set(2), false, eve), { ignited: true });
});

test('each refusal has its own sentence', () => {
  const said = (['on-list', 'cannot-tell', 'no-list'] as const).map((x) => admitBlockedMessage(new AdmitBlockedError(x)));
  assert.deepEqual(said, [ADMIT_BLOCK_COPY.onList, ADMIT_BLOCK_COPY.cannotTell, ADMIT_BLOCK_COPY.noList]);
  assert.equal(new Set(said).size, 3);
  assert.equal(admitBlockedMessage(new Error('x')), null);
});

test('D1 removed, invited, answered, admitted: linked, and the latch is gone; the answer alone never lifts it', async () => {
  await removedOnly();
  assert.deepEqual(await kindNow(), ['clear', 'removed']);
  await come('i1', set(1));
  assert.equal(await isPeerLatched(me.fingerprint, bob.fingerprint), true, 'an answer lifts nothing');
  assert.equal(await admit(), 'new');
  await linkedOn(set(1));
  assert.equal(await isPeerLatched(me.fingerprint, bob.fingerprint), false);
  assert.deepEqual(kinds(), [], 'and nothing about a missing link');
});

test('D2 the same without a link in the answer: let in, and the latch is gone', async () => {
  await removedOnly();
  await come('i1');
  const told: string[] = [];
  onTrustEvidenceChange((o) => { told.push(o); });
  assert.equal(await admit(), 'no-set');
  assert.equal(await isPeerLatched(me.fingerprint, bob.fingerprint), false);
  assert.deepEqual(told, [me.fingerprint], 'whoever draws trust hears that a latch went, although no pass was written');
});

test('D5 a frozen latch, which nothing in the app writes today: let in, without the link, and it is never lifted', async () => {
  await come('i1', set(1));
  const s = await admitStanding(me.fingerprint, bob.fingerprint);
  const a = (await entry()) as GateArrival;
  for (const [latch, wrote] of [['none', true], ['frozen', false]] as const) {
    const said: unknown[] = [];
    const rows = await heldSetAdmitRows(me.fingerprint, { fingerprint: a.fingerprint, publicKeyArmored: a.publicKeyArmored }, (road, why) => { said.push([road, why]); }, undefined, undefined, { ...s, latch });
    assert.deepEqual([said.at(-1), rows.ops.length > 0], [wrote ? ['new', undefined] : ['no-set', 'latched'], wrote], latch);
  }
});

test('D3 a latch that doesn\'t open could be any kind, so no Admit lifts it: let in, without the link, and it is said', async () => {
  await removedOnly();
  await come('i1', set(1));
  const key = `beacon_latch:${me.fingerprint}:local:${await createBeaconPorts(me.fingerprint).pairIdFor(bob.fingerprint)}`;
  assert.ok(await db((s) => s.get(key)), 'control: there is a latch to damage');
  await db((s) => s.put({ key, value: '{"iv":"AAAA","ciphertext":"AAAA"}' }));
  assert.deepEqual(await kindNow(), ['clear', 'unreadable'], 'control');
  assert.equal(await admit(), 'no-set');
  assert.deepEqual([(await db((s) => s.get(key)) as { value: string }).value, kinds()], ['{"iv":"AAAA","ciphertext":"AAAA"}', ['no-link-unreadable']]);
});

test('D4 blocked, answered, unblocked, answered again on the same single-use invite, admitted: one place, and linked', async () => {
  await blockedAndGone();
  await come('one', set(1));
  assert.deepEqual(await place('one'), [0, 1, 1]);
  await unlist();
  assert.deepEqual(await come('one', set(2)), { ignited: true });
  assert.deepEqual(await place('one'), [1, 0, 0]);
  await assert.rejects(come('one', set(3), false, eve), /full/, 'a stranger still finds it full');
  assert.equal(await admit(), 'new');
  await linkedOn(set(2));
});

/** How many sealed things the block question about this person opens. Opening comes before reading any key, so an entry that isn't opened costs nothing. */
async function openedBy(who: HybridRecipient): Promise<number> {
  const real = crypto.subtle.decrypt;
  let n = 0;
  crypto.subtle.decrypt = function (this: SubtleCrypto, ...a: Parameters<typeof real>) { n++; return real.apply(crypto.subtle, a); } as typeof real;
  try { await blockStanding(me.fingerprint, who.fingerprint); } finally { crypto.subtle.decrypt = real; }
  return n;
}

test('M1 a second question opens nobody else\'s entry; one that changed is opened again; a lock forgets it all', async () => {
  const dan = await mintHybridRecipient();
  const none = await openedBy(bob);
  const c = await contactOf(eve);
  await contactOf(dan);
  assert.equal(await openedBy(bob), none + 2, 'the first time each entry is opened once');
  assert.equal(await openedBy(bob), none, 'then none of them');
  assert.equal(await openedBy(eve), none + 1, 'and for somebody in the book only their own');
  await updateContact(c.id, { notes: 'another word' } as never);
  assert.equal(await openedBy(bob), none + 1, 'other bytes are read again');
  assert.equal(await openedBy(bob), none);
  lockSession();
  await initSessionKey(PASS);
  assert.equal(await openedBy(bob), none + 2, 'nothing is remembered over a lock');
});

test('M2 what is remembered is whose entry it is, never whether it is blocked: a flag set or lifted between two questions counts at once', async () => {
  const c = await contactOf(eve);
  assert.deepEqual([await kindNow(eve), await kindNow(eve)], [['clear', 'none'], ['clear', 'none']]);
  await updateContact(c.id, { blocked: true } as never);
  assert.deepEqual([(await kindNow(eve))[0], (await kindNow())[0]], ['on-list', 'clear']);
  await updateContact(c.id, { blocked: false } as never);
  assert.equal((await kindNow(eve))[0], 'clear');
});

test('S1 a locked session is an error, never "cannot tell"', async () => {
  lockSession();
  await assert.rejects(blockStanding(me.fingerprint, bob.fingerprint));
});

test('S2 a lock that lands during the reads is an error too, also when the session is open again before they end', async () => {
  await blockedAndGone();
  const real = globalThis.crypto.subtle.decrypt.bind(globalThis.crypto.subtle);
  for (const reopen of [false, true]) {
    let hit = false;
    (globalThis.crypto.subtle as { decrypt: unknown }).decrypt = async (...a: Parameters<typeof real>) => {
      if (!hit) { hit = true; lockSession(); if (reopen) await initSessionKey(PASS); }
      return real(...a);
    };
    try { await assert.rejects(blockStanding(me.fingerprint, bob.fingerprint), `reopened: ${reopen}`); } finally { (globalThis.crypto.subtle as { decrypt: unknown }).decrypt = real; }
    assert.equal(hit, true, 'control: the lock landed inside');
    if (!reopen) await initSessionKey(PASS);
  }
  assert.deepEqual(await kindNow(), ['on-list', 'removed'], 'control: asked again with the session open, the answer is there');
});
