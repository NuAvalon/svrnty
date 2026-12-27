// src/lib/trust/held-answers-store.test.ts
// While a person waits at the Gate their NEWEST answer counts, and the set it carried is kept owner-sealed until the Admit, so a lock in between loses nothing.
// The real client-store on fake-indexeddb (a test double: real-browser behaviour is not covered here), the real Gate, the real Admit commit.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { casRetry } from '@/lib/identity/contact-cas';
import {
  getSuppressionRecord, initSessionKey, lockSession, storeKey, setActiveFingerprint, recordIssuedGrowCode, getGateArrival, readHeldAnswers, getContactByFingerprint, getPairKey, getOutboundGatePass,
  isLinked, isPeerLatched, createBeaconPorts, removeContact, updateSuppressionRecord, exportAll, commitExtra, giverSetRows, heldSetAdmitRows, fireTrustEvidenceChange, personSetsLeaveRows, takeAnswerAtGate, AnswerAlreadyUsed, type GateArrival, type GiverSetDecision,
  knowViewerPassSettled,
} from '@/lib/identity/client-store';
import { admitWithVisibility } from '@/lib/contacts/pending-visibility';
import { acceptJoinerAtGate, dismissGateArrival } from './grow-gate';
import { admitWithGiverSet, type GiverAdmitDeps } from './giver-admit';
import { clearAllHolds, takeGateReports } from './carried-pass-hold';
import { decideGenesisInit } from './piece2-genesis';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from './block-latch-wiring';

import type { JoinerCarriedPass, PendingJoiner } from './joiner-response';
import { BrowserIdentity } from '@/lib/identity/browser-identity';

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
const heldKey = () => `held_answers:${me.fingerprint}`;
/** The sealed row is damaged on disk while the session stays open. */
async function damage(): Promise<void> {
  const row = await db((s) => s.get(heldKey())) as { key: string };
  assert.ok(row, 'control: there is a row to damage');
  await db((s) => s.put({ ...row, value: { broken: true } }));
  assert.equal((await readHeldAnswers(me.fingerprint)).state, 'unreadable', 'control: it does not open');
}

test('N1 an answer, a lock, an unlock, and the Admit an hour later: linked', async () => {
  assert.deepEqual(await come('i1', set(1)), { ignited: true });
  lockSession();
  await initSessionKey(PASS);
  assert.deepEqual(await held(), ['i1', set(1).passId]);
  assert.equal(await admit(), 'new');
  await linkedOn(set(1));
});

test('N2 two answers by two invites, one Admit: the newer one is the link; the older one, played back, is blocked by its set', async () => {
  await come('i1', set(1));
  assert.equal(await come('i2', set(2)), null, 'they waited already: no second arrival is announced');
  assert.deepEqual([await held(), (await entry())?.inviteNonce, kinds()], [['i2', set(2).passId], 'i2', []]);
  assert.equal(await come('i3', set(1)), null);
  assert.deepEqual([await held(), kinds()], [['i2', set(2).passId], ['other-arrival']]);
  assert.equal(await admit(), 'new');
  await linkedOn(set(2));
});

test('N3 the older of two answers comes last, and equal numbers in both orders: the higher number, then the higher id', async () => {
  await come('i1', set(5));
  await come('i2', set(4));
  assert.deepEqual([await held(), (await entry())?.inviteNonce, kinds()], [['i1', set(5).passId], 'i1', ['other-arrival']]);
  await come('i1', set(6, 9), false, eve);
  await come('i2', set(7, 9), false, eve);
  assert.deepEqual(await held(eve), ['i2', set(7).passId]);
  await come('i3', set(3, 9), false, eve);
  assert.deepEqual([await held(eve), await held()], [['i2', set(7).passId], ['i1', set(5).passId]], 'and nobody else\'s set moves');
});

test('N4 the SAME invite again while they wait (their phone was wiped): the newer set counts, and the replaced one does not block it at the Admit', async () => {
  await come('i1', set(1));
  assert.equal(await come('i1', set(2), true), null);
  assert.deepEqual(await held(), ['i1', set(2).passId]);
  assert.equal(await come('i1', set(2), true), null, 'the same set again changes nothing');
  assert.deepEqual(kinds(), []);
  assert.equal(await admit(), 'new', 'the used-answer entry is by set, not by invite');
  await linkedOn(set(2));
});

test('N5 a repeat never brings anybody back: after an Admit and after a Dismiss it changes nothing and is not reported', async () => {
  await come('i1', set(1));
  await admit();
  const admitted = await allRows();
  assert.equal(await come('i1', set(2), true), null);
  assert.equal(await allRows(), admitted);
  await come('i1', set(3), false, eve);
  await dismissGateArrival(me.fingerprint, eve.fingerprint);
  const dismissed = await allRows();
  assert.equal(await come('i1', set(4), true, eve), null);
  assert.deepEqual([await allRows() === dismissed, await entry(eve), await held(eve), kinds()], [true, null, null, []]);
});

test('N6 a Dismiss at the same moment as a repeat: they are never back at the Gate', async () => {
  for (const first of ['dismiss', 'repeat']) {
    await come('i1', set(1));
    const both = [() => dismissGateArrival(me.fingerprint, bob.fingerprint), () => come('i1', set(2), true)];
    if (first === 'repeat') both.reverse();
    await Promise.all(both.map((f) => f()));
    assert.deepEqual([await entry(), await held()], [null, null], first);
  }
});

test('N7 dismissed, then the same person on the same invite with the same set: they wait again, and the Admit links', async () => {
  await come('i1', set(1));
  await dismissGateArrival(me.fingerprint, bob.fingerprint);
  assert.deepEqual([await entry(), await held()], [null, null], 'a No keeps nothing');
  assert.deepEqual(await come('i1', set(1)), { ignited: true });
  assert.equal(await admit(), 'new');
  await linkedOn(set(1));
});

test('N8 a replaced set never comes back: after a Dismiss the person waits again, but without it', async () => {
  await come('i1', set(1));
  await come('i2', set(2));
  await dismissGateArrival(me.fingerprint, bob.fingerprint);
  assert.deepEqual(await come('i1', set(1)), { ignited: true });
  assert.equal(await held(), null);
  assert.equal(await admit(), 'no-set');
  assert.equal(await isLinked(me.fingerprint, bob.fingerprint), false);
});

test('N9 a number out of range: a good set that waits stays, and it is reported; from somebody new they wait without a set', async () => {
  const wild = set(9, 0xf0100001);
  await come('i1', set(1));
  await come('i2', wild);
  assert.deepEqual([await held(), (await entry())?.inviteNonce, kinds()], [['i1', set(1).passId], 'i1', ['out-of-range']]);
  await come('i1', wild, false, eve);
  assert.deepEqual([(await entry(eve))?.inviteNonce, await held(eve)], ['i1', null]);
  assert.equal(await admit(), 'new');
});

test('N10 an answer without a set never replaces one that has it; a first answer without one is filled by the next, and that one can be replaced', async () => {
  await come('i1');
  assert.equal(await held(), null);
  await come('i2', set(1));
  assert.deepEqual([await held(), (await entry())?.inviteNonce], [['i2', set(1).passId], 'i2']);
  await come('i3');
  assert.deepEqual([await held(), (await entry())?.inviteNonce], [['i2', set(1).passId], 'i2']);
  await come('i3', set(2), true);
  assert.deepEqual([await held(), kinds()], [['i3', set(2).passId], []]);
  assert.equal(await admit(), 'new');
  await linkedOn(set(2));
});

test('N11 a newer answer lands DURING the Admit: the commit runs again and admits that one', async () => {
  await come('i1', set(1));
  let runs = 0;
  const road = await admit(bob, async (...a) => {
    const rows = await heldSetAdmitRows(...a);
    if (runs++ === 0) await come('i2', set(2));
    return rows;
  });
  assert.deepEqual([road, runs], ['new', 2]);
  await linkedOn(set(2));
});

test('N11b the Admit\'s set rows pin the held record THEMSELVES, whatever else is in the commit: a first set that lands meanwhile is not missed', async () => {
  await come('i1'); // no set yet: the rows would say "no-set", and touch none of the lists a replacement also writes
  let road: GiverSetDecision | null = null;
  let runs = 0;
  await casRetry('n11b', () => commitExtra(async (snap) => {
    const rows = await heldSetAdmitRows(me.fingerprint, { fingerprint: bob.fingerprint, publicKeyArmored: bob.publicKeyArmored }, (d) => { road = d; }, undefined, snap);
    if (runs++ === 0) await come('i2', set(1));
    return rows;
  }));
  assert.deepEqual([road, runs], ['new', 2]);
  assert.equal(await getPairKey(me.fingerprint, bob.fingerprint), set(1).pairKey);
});

test('N12 the damaged record: an Admit works without a link, a Dismiss works, a Block\'s rows work, and the next answer starts it afresh and says so', async () => {
  await come('i1', set(1));
  await come('i1', set(3), false, eve);
  await damage();
  assert.equal(await admit(), 'no-set');
  assert.deepEqual(takeGateReports(), [{ person: bob.fingerprint, kind: 'no-link-unreadable' }]);
  assert.ok(await getContactByFingerprint(me.fingerprint, bob.fingerprint));
  assert.equal((await readHeldAnswers(me.fingerprint)).state, 'absent');
  // Eve still waits, her set went with the record; the same one again fills it.
  await come('i1', set(3), true, eve);
  assert.deepEqual([await held(eve), kinds()], [['i1', set(3).passId], []]);
  await damage();
  await come('i1', set(3), true, eve);
  assert.deepEqual([await held(eve), kinds()], [['i1', set(3).passId], ['held-restarted']]);
  await damage();
  await dismissGateArrival(me.fingerprint, eve.fingerprint);
  assert.deepEqual([await entry(eve), (await readHeldAnswers(me.fingerprint)).state], [null, 'absent']);
  await come('i2', set(5), false, eve);
  await damage();
  await commitExtra((snap) => personSetsLeaveRows(me.fingerprint, eve.fingerprint, undefined, snap));
  assert.notEqual((await readHeldAnswers(me.fingerprint)).state, 'unreadable');
});

test('N13 locked is never "damaged": nothing is written, and the record is whole after the unlock', async () => {
  await come('i1', set(1));
  const before = await allRows();
  lockSession();
  await assert.rejects(come('i2', set(2)));
  await assert.rejects(takeAnswerAtGate(me.fingerprint, { fingerprint: bob.fingerprint, publicKeyArmored: 'K', inviteNonce: 'i2' } as never, 'i2', bob.fingerprint, set(2)));
  assert.equal(await allRows(), before);
  await initSessionKey(PASS);
  assert.deepEqual([await held(), kinds()], [['i1', set(1).passId], []]);
});

test('N14 a write that fails at any of the four rows of a replacement leaves every row as it was', async () => {
  await come('i1', set(1));
  const before = await allRows();
  const proto = Object.getPrototypeOf(await new Promise<IDBObjectStore>((res) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => { res(r.result.transaction('settings').objectStore('settings')); r.result.close(); }; })) as { put: (...a: unknown[]) => unknown };
  const real = proto.put;
  for (const row of ['atrest:codes:', 'atrest:gate', 'held_answers:', 'consumed_answers:']) {
    let hit = 0;
    proto.put = function (this: unknown, ...a: unknown[]) {
      if (String((a[0] as { key?: unknown })?.key).startsWith(row)) { hit++; throw new Error('planted'); }
      return real.apply(this, a);
    };
    try { await assert.rejects(come('i2', set(2)), row); } finally { proto.put = real; }
    assert.ok(hit > 0, `control: ${row} is written by a replacement`);
    assert.equal(await allRows(), before, row);
  }
  await come('i2', set(2));
  assert.deepEqual(await held(), ['i2', set(2).passId], 'control: without the fault it goes through');
});

test('N15 the used answers: twelve replaced ones are kept, and they never push out an admitted one', async () => {
  const admitOnce = (s: JoinerCarriedPass) => casRetry('n15', () => commitExtra((snap) => giverSetRows(me.fingerprint, { fingerprint: bob.fingerprint, inviteNonce: 'old', publicKeyArmored: bob.publicKeyArmored }, s, () => undefined, undefined, snap)));
  await admitOnce(set(40));
  for (let n = 1; n <= 14; n++) await come('i1', set(n), n > 1); // set 14 is held, 1 to 13 were replaced
  assert.deepEqual(await held(), ['i1', set(14).passId]);
  await assert.rejects(admitOnce(set(41)), AnswerAlreadyUsed);
  for (const [n, kept] of [[2, false], [13, false], [1, true]] as const) {
    await dismissGateArrival(me.fingerprint, bob.fingerprint);
    await come('i2', set(n));
    assert.equal((await held()) !== null, kept, `set ${n}`);
  }
});

test('N16 the first authority pin stays, whatever a newer answer names', async () => {
  const [p1, p2] = ['1a'.repeat(32), '2b'.repeat(32)];
  const withPin = (invite: string, s: JoinerCarriedPass, pin?: string) => acceptJoinerAtGate(me.fingerprint, answer(bob, invite, s, pin), {});
  await withPin('i1', set(1), p1);
  const first = (await entry())?.nextAuthorityCommitment;
  assert.ok(first, 'control: the pin is kept with the arrival');
  await withPin('i2', set(2), p2);
  assert.deepEqual([(await entry())?.nextAuthorityCommitment, await held()], [first, ['i2', set(2).passId]]);
  await withPin('i3', set(3));
  assert.equal((await entry())?.nextAuthorityCommitment, first);
});

test('N17 a Block or a Remove takes the held set of that person only', async () => {
  await come('i1', set(1));
  await come('i1', set(2), false, eve);
  await commitExtra((snap) => personSetsLeaveRows(me.fingerprint, bob.fingerprint, undefined, snap));
  assert.deepEqual([await held(), await held(eve)], [null, ['i1', set(2).passId]]);
});

test('N18 nothing of the set is readable outside its sealed row: not in the Gate entry, not on disk in the clear, not in an export, not on the console', async () => {
  // An export needs a whole identity, so this one has its own.
  const bi = new BrowserIdentity();
  const own = (await bi.generateIdentity({ name: 'Ha', email: 'ha@example.com' } as never, { unlockPassphrase: PASS })).fingerprint;
  await initSessionKey(PASS);
  for (const c of ['i1', 'i2', 'i3']) await recordIssuedGrowCode(own, c, 3);
  const said: string[] = [];
  const names = ['log', 'info', 'warn', 'error', 'debug'] as const;
  const real = names.map((n) => console[n]);
  names.forEach((n) => { console[n] = (...a: unknown[]) => { said.push(a.map(String).join(' ')); }; });
  const reports: unknown[] = [];
  try {
    for (const [invite, n] of [['i1', 1], ['i2', 2], ['i3', 1]] as const) await acceptJoinerAtGate(own, answer(bob, invite, set(n)), {});
    reports.push(...takeGateReports());
  } finally { names.forEach((n, i) => { console[n] = real[i]; }); }
  assert.equal(reports.length, 1, 'control: something was reported');
  const gate = JSON.stringify(await getGateArrival(own, bob.fingerprint));
  assert.ok(gate.includes(bob.fingerprint), 'control: they wait');
  const out = JSON.stringify([await exportAll(own, false), await exportAll(own, true), await bi.exportSovereignBackup(own, true)]);
  const disk = await allRows();
  assert.ok(disk.includes(`held_answers:${own}`), 'control: the sealed row is on disk');
  for (const s of [set(1), set(2)]) for (const v of [s.pass, s.passId, s.mailboxId, s.pairKey]) {
    for (const [where, text] of [['gate entry', gate], ['export', out], ['disk', disk], ['console', said.join('\n')], ['reports', JSON.stringify(reports)]]) assert.equal(text.includes(v), false, where);
  }
  assert.equal(/held_answers|gate:held-answers/.test(out), false);
});

// ── The set never stops an Admit for good (five cases that once did) ──
const blockList = async (persons: string[]) => { await updateSuppressionRecord(me.fingerprint)((r) => { assert.ok(r.state === 'ok'); return { write: { ...r.value, persons }, result: null }; }); };
const inBook = async (who = bob) => (await getContactByFingerprint(me.fingerprint, who.fingerprint)) !== null;
async function removeBob(): Promise<void> {
  const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
  assert.ok(c);
  await removeContactWithLatch(me.fingerprint, c.id, bob.fingerprint);
  assert.deepEqual([await inBook(), await isPeerLatched(me.fingerprint, bob.fingerprint)], [false, true], 'control: removed and latched');
}

test('N19 removed once and invited again, an answer with a set: a NEW invite brings them back with the link, and nothing is reported; the invite they were already admitted by lets them in without one, and that is reported', async () => {
  await come('i1', set(1));
  assert.equal(await admit(), 'new');
  for (const [n, invite, road, linked, said] of [[2, 'i2', 'new', true, []], [3, 'i1', 'no-set', false, [{ person: bob.fingerprint, kind: 'no-link-refused' }]], [4, 'i3', 'new', true, []]] as const) {
    await removeBob();
    assert.deepEqual(await come(invite, set(n)), { ignited: true });
    assert.deepEqual(await held(), [invite, set(n).passId]);
    takeGateReports();
    assert.equal(await admit(), road, invite);
    assert.deepEqual([await inBook(), await isLinked(me.fingerprint, bob.fingerprint), await entry(), await held()], [true, linked, null, null]);
    assert.deepEqual(takeGateReports(), said);
    assert.equal(await isPeerLatched(me.fingerprint, bob.fingerprint), false, 'and the latch is gone either way');
  }
});

test('N20 somebody on the BLOCK list stays refused with a set, also after their contact is gone, and while the list cannot be read; nothing is written', async () => {
  await come('i1', set(1));
  await admit();
  const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
  assert.ok(c);
  await setContactBlocked(me.fingerprint, bob.fingerprint, true, () => blockContactWithSets(me.fingerprint, c.id, bob.fingerprint));
  await removeBob();
  assert.equal(await come('i2', set(2)), null, 'on the list: they do not even arrive');
  assert.equal(await entry(), null);
  const key = `suppression:${me.fingerprint}`;
  const row = await db((s) => s.get(key)) as { key: string };
  assert.ok(row, 'control: the block list is on disk');
  await db((s) => s.put({ ...row, value: { broken: true } }));
  await come('i3', set(3));
  await knowViewerPassSettled(me.fingerprint); // the Remove/Block above started the viewer clearing pass; the snapshot waits for it
  const before = await allRows();
  await assert.rejects(admit(), /block list \(cannot-tell\)/, 'not readable: they arrive, and are refused');
  assert.deepEqual([await allRows() === before, await inBook()], [true, false]);
  await db((s) => s.put(row));
  await assert.rejects(admit(), /block list \(on-list\)/, 'readable again: refused for what it says');
});

test('N21 during the tap: a Remove in another tab is undone by the Admit, link and all; a Block is refused, nothing written', async () => {
  const ports = createBeaconPorts(me.fingerprint);
  const race = async (act: () => Promise<void>) => {
    let runs = 0;
    return admit(bob, async (...a) => {
      const rows = await heldSetAdmitRows(...a);
      if (runs++ === 0) await act();
      return rows;
    });
  };
  const latch = async () => { await ports.latch.setLatched(await ports.pairIdFor(bob.fingerprint), 'local'); };
  await come('i1', set(1));
  await assert.rejects(race(async () => {
    await latch();
    await blockList([bob.fingerprint]);
  }), /block list/);
  assert.deepEqual([await inBook(), await getPairKey(me.fingerprint, bob.fingerprint), await held()], [false, null, ['i1', set(1).passId]]);
  await blockList([]);
  assert.equal(await race(latch), 'new', 'off the list, only removed: the owner\'s own Admit is the later act, so it lifts the latch and links');
  assert.deepEqual([await inBook(), await getPairKey(me.fingerprint, bob.fingerprint), await isPeerLatched(me.fingerprint, bob.fingerprint)], [true, set(1).pairKey, false]);
});

test('N22 ONE damaged neighbour record, each in turn, stops nobody: the Admit lets them in without a link, says so, and does not write over the record', async () => {
  await come('i1', set(1));
  assert.equal(await admit(), 'new');
  const names = ['gate_passes', 'gate_outbound', 'pair_keys', 'second_sets', 'consumed_answers', 'unanswered_sets'];
  for (const name of names) {
    const key = (await db((s) => s.getAllKeys())).map(String).find((k) => k.startsWith(`${name}:`)) ?? `${name}:${me.fingerprint}`;
    const row = (await db((s) => s.get(key))) as { key: string } | undefined;
    await recordIssuedGrowCode(me.fingerprint, `v-${name}`, 3); // an invite of its own: a place once used stays used
    await come(`v-${name}`, set(5), false, eve);
    await db((s) => s.put({ key, value: { broken: true } }));
    takeGateReports();
    assert.equal(await admit(eve), 'no-set', name);
    assert.deepEqual(takeGateReports(), [{ person: eve.fingerprint, kind: 'no-link-unreadable' }], name);
    assert.deepEqual([await inBook(eve), (await db((s) => s.get(key))) as unknown], [true, { key, value: { broken: true } }], name);
    // Back to a whole record and Eve out of the book, for the next one.
    if (row) await db((s) => s.put(row)); else await db((s) => s.delete(key) as unknown as IDBRequest<undefined>);
    const c = await getContactByFingerprint(me.fingerprint, eve.fingerprint);
    assert.ok(c);
    await removeContact(c.id, { releaseJoinerFp: eve.fingerprint });
  }
});

test('N23 an answer already used by its invite, and a key left behind without a contact: let in without a link, never stuck', async () => {
  const rows = (nonce: string, s: JoinerCarriedPass) => casRetry('n23', () => commitExtra((snap) => giverSetRows(me.fingerprint, { fingerprint: bob.fingerprint, inviteNonce: nonce, publicKeyArmored: bob.publicKeyArmored }, s, () => undefined, undefined, snap)));
  await rows('i1', set(1)); // a link without a contact
  await come('i1', set(2));
  assert.equal(await admit(), 'no-set');
  assert.deepEqual([await inBook(), kinds()], [true, ['no-link-refused']]);
  const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
  assert.ok(c);
  await removeContact(c.id, { releaseJoinerFp: bob.fingerprint });
  await come('i2', set(3));
  assert.equal(await admit(), 'no-set', 'the left-behind key is not replaced for somebody who is not in the book');
  assert.deepEqual([await inBook(), kinds(), await getPairKey(me.fingerprint, bob.fingerprint)], [true, ['no-link-leftover'], set(1).pairKey], 'its own kind: a new invite does not repair it');
});

test('N24 only THAT refusal is turned into "no link": a lock during the Admit still stops it, nothing is written, and they wait with their set after the unlock', async () => {
  await come('i1', set(1));
  const before = await allRows();
  await assert.rejects(admit(bob, async (...a) => { lockSession(); return heldSetAdmitRows(...a); }));
  await assert.rejects(heldSetAdmitRows(me.fingerprint, { fingerprint: bob.fingerprint, publicKeyArmored: bob.publicKeyArmored }, () => assert.fail('no road is decided')));
  assert.equal(await allRows(), before);
  await initSessionKey(PASS);
  await setActiveFingerprint(me.fingerprint);
  assert.deepEqual([await held(), await inBook(), kinds()], [['i1', set(1).passId], false, []]);
  // Another identity opened during the Admit: the same.
  await assert.rejects(admit(bob, async (...a) => { await db((s) => s.put({ key: 'active_fingerprint', value: eve.fingerprint })); return heldSetAdmitRows(...a); }), /not this owner/);
  await setActiveFingerprint(me.fingerprint);
  assert.deepEqual([await held(), await inBook(), kinds()], [['i1', set(1).passId], false, []]);
});

test('N25 the "no link" road pins what it was decided on: somebody only latched is put on the Block list during the tap, and the next attempt refuses', async () => {
  await come('i1', set(1));
  await admit();
  await removeBob();
  await come('i2', set(2));
  let runs = 0;
  await assert.rejects(admit(bob, async (...a) => {
    runs += 1; // the second attempt stops at the question, before these rows
    const rows = await heldSetAdmitRows(...a);
    if (runs === 1) await blockList([bob.fingerprint]);
    return rows;
  }), /block list/);
  assert.deepEqual([runs, await inBook(), await held()], [1, false, ['i2', set(2).passId]]);
});

for (const erase of [false, true]) test('a blocked and removed person stays refused ' + (erase ? 'after loss of the list' : 'with the newly created list'), async () => {
  await db((s) => s.delete(`suppression:${me.fingerprint}`) as unknown as IDBRequest<undefined>);
  await come('i1', set(1));
  assert.equal(await admit(), 'new', 'never latched: the missing list is not asked');
  const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
  assert.ok(c);
  await setContactBlocked(me.fingerprint, bob.fingerprint, true, () => blockContactWithSets(me.fingerprint, c.id, bob.fingerprint));
  await removeBob();
  const saved = await getSuppressionRecord(me.fingerprint);
  assert.ok(saved?.global && saved.persons.includes(bob.fingerprint));
  if (erase) {
    await db(s => s.delete(`suppression:${me.fingerprint}`) as unknown as IDBRequest<undefined>);
    assert.equal(await db(s => s.get(`suppression:${me.fingerprint}`)), undefined);
  }
  if (!erase) {
    assert.equal(await come('i2', set(2)), null);
    assert.deepEqual([await entry(), await inBook()], [null, false]);
    return;
  }
  await come('i2', set(2));
  await knowViewerPassSettled(me.fingerprint); // the Remove/Block above started the viewer clearing pass; the snapshot waits for it
  const before = await allRows();
  await assert.rejects(admit(), /block list \(no-list\)/);
  assert.deepEqual([await allRows() === before, await inBook()], [true, false]);
});

// ── The answer's own commit against an act that lands inside it ──
/** Runs `act` once, inside takeAnswerAtGate's attempt: after its last read (the used answers) and before its first seal. Says whether it ran. */
async function during<T>(work: () => Promise<T>, act: () => Promise<unknown>): Promise<{ result: T; ran: boolean }> {
  const store = IDBObjectStore.prototype;
  const get = store.get;
  const encrypt = crypto.subtle.encrypt;
  let armed = false;
  let ran = false;
  store.get = function (this: IDBObjectStore, key: IDBValidKey | IDBKeyRange) {
    if (key === `consumed_answers:${me.fingerprint}`) armed = true;
    return get.call(this, key);
  };
  crypto.subtle.encrypt = async function (...a: Parameters<SubtleCrypto['encrypt']>) {
    if (armed && !ran) { ran = true; await act(); }
    return encrypt.apply(crypto.subtle, a);
  };
  try { return { result: await work(), ran }; } finally { store.get = get; crypto.subtle.encrypt = encrypt; }
}

test('N27 an Admit or a Dismiss lands DURING a repeat with a newer set: they are not written back to the Gate, whichever other rows the act changed', async () => {
  const cases: Array<[string, JoinerCarriedPass | undefined, () => Promise<unknown>]> = [
    ['an Admit without a set, against the first set', undefined, () => admit()], // changes the Gate's row and none of the invite, held or used rows
    ['a Dismiss, against the first set', undefined, () => dismissGateArrival(me.fingerprint, bob.fingerprint)],
    ['a Dismiss, against a newer set', set(1), () => dismissGateArrival(me.fingerprint, bob.fingerprint)],
  ];
  for (const [i, [name, first, act]] of cases.entries()) {
    const invite = ['i1', 'i2', 'i3'][i];
    const c = await getContactByFingerprint(me.fingerprint, bob.fingerprint);
    if (c) await removeContact(c.id, { releaseJoinerFp: bob.fingerprint });
    await come(invite, first);
    assert.ok(await entry(), `control: they wait (${name})`);
    const { result, ran } = await during(() => come(invite, set(2), true), act);
    assert.deepEqual([ran, result, await entry(), await held()], [true, null, null, null], name);
  }
});

test('N28 the old unsealed Gate row grows DURING an answer: whoever was added to it is not lost', async () => {
  await come('i1', undefined, false, eve);
  const a = (await entry(eve)) as GateArrival;
  await dismissGateArrival(me.fingerprint, eve.fingerprint);
  const first = 'ab'.repeat(32);
  const legacy = (fps: string[]) => db((s) => s.put({ key: 'grow_gate_arrivals', value: JSON.stringify({ [me.fingerprint]: Object.fromEntries(fps.map((fp) => [fp, { ...a, fingerprint: fp }])) }) }));
  await legacy([first]);
  const { ran } = await during(() => come('i1', set(1)), () => legacy([first, eve.fingerprint]));
  assert.equal(ran, true);
  for (const fp of [bob.fingerprint, first, eve.fingerprint]) assert.ok(await getGateArrival(me.fingerprint, fp), fp);
});
