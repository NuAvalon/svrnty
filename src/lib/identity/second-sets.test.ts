// src/lib/identity/second-sets.test.ts
// The joiner's SET (a pass issued to the giver + K) is made at the joiner's own Accept and committed in the SAME transaction as the contact; K lives in
// the owner-sealed second-set record as 'waiting' until M3 proves it (plan v8 "Two sets for a while" and "Several Grows in a row"; plan v9/v9b).
// Runs the real client-store against fake-indexeddb (a test double: real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/second-sets.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hexToBytes } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  lockSession,
  exportAll,
  commitExtra,
  OWNER_SEALED_SETTINGS,
  parseSecondSets,
  readSecondSets,
  readIssuedGatePasses,
  readGateHighWater,
  issueGatePass,
  removeGatePassesOfPeer,
  joinerSetRows,
  joinerSetIsStored,
  makeFreshJoinerSet,
  _writeSecondSetsForTests,
  hasWaitingSet,
  type JoinerSetDecision,
  type SecondSetEntry,
} from '@/lib/identity/client-store';
import { casRetry } from '@/lib/identity/contact-cas';
import { passExchangeState } from '@/lib/trust/pass-exchange-state';
import { BrowserIdentity } from '@/lib/identity/browser-identity';

const PASS = 'second-sets-test-passphrase';
let n = 0;
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const hex64 = (c: string): string => c.repeat(64).slice(0, 64);
const unlocked = async (): Promise<void> => { await initSessionKey(PASS); };

async function rawSettingsRows(): Promise<Array<{ key: string; value: unknown }>> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  } finally { db.close(); }
}
async function putRawSetting(key: string, value: unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
const rowOf = async (key: string) => (await rawSettingsRows()).find((r) => r.key === key);

/** The entry without its end date, which must be there and one whole life away (the date itself: trust/waiting-set-age.test.ts). */
function undated(e: SecondSetEntry): SecondSetEntry {
  const x = { ...e };
  if (x.state === 'waiting') assert.ok(Number.isSafeInteger(x.until), 'a set made by an Accept has an end date');
  delete x.until;
  return x;
}
/** Commit the joiner's set on its own (what admitWithVisibility's `more` adds to its commit), retrying a lost race like the real callers do. The last decision is returned. */
async function commitSet(o: string, peer: string, fresh = makeFreshJoinerSet(), nowSeconds?: number, invite: string | null = null): Promise<JoinerSetDecision> {
  let last: JoinerSetDecision | null = null;
  await casRetry('second-sets-test', () => commitExtra(() => joinerSetRows(o, peer, fresh, (d) => { last = d; }, nowSeconds, undefined, false, invite)));
  assert.ok(last, 'a set was decided');
  return last as JoinerSetDecision;
}

test('J1 the strict reader: exactly {peer, passId, key, state}, plus anew, elsewhere, invite and endsAt on a waiting one, exact widths, no pass twice, at most four of each state per person; anything else is null', () => {
  const good: SecondSetEntry = { peer: peerOf(1), passId: 'ab'.repeat(16), key: hex64('c'), state: 'waiting' };
  const theirs: SecondSetEntry = { ...good, peer: peerOf(2), passId: 'cd'.repeat(16), state: 'leaving' };
  assert.deepEqual(parseSecondSets([good, theirs]), [good, theirs]);
  assert.deepEqual(parseSecondSets([{ ...good, anew: true }]), [{ ...good, anew: true }], 'the link is made anew: said on a waiting set only');
  assert.deepEqual(parseSecondSets([{ ...good, anew: true, elsewhere: true }]), [{ ...good, anew: true, elsewhere: true }]);
  assert.deepEqual(parseSecondSets([{ ...good, elsewhere: true }]), [{ ...good, elsewhere: true }]);
  assert.deepEqual(parseSecondSets([]), []);
  const full = { ...good, invite: 'i1', endsAt: 'ef'.repeat(16) };
  assert.deepEqual(parseSecondSets([full]), [full]);
  const many = (n: number, state: SecondSetEntry['state']) => Array.from({ length: n }, (_, i) => ({ ...good, state, passId: (state === 'waiting' ? 'a' : 'b').repeat(31) + i }));
  const most = [...many(4, 'waiting'), ...many(4, 'leaving')];
  assert.deepEqual(parseSecondSets(most), most, 'four waiting and four leaving');
  const bad: unknown[] = [
    null, {}, 'x', [null], [[]], [{ ...good, extra: 1 }], [{ peer: good.peer, passId: good.passId, key: good.key }],
    [{ ...good, peer: good.peer.toUpperCase().replace(/[0-9]/g, 'A') }], [{ ...good, peer: good.peer.slice(2) }],
    [{ ...good, passId: good.passId.slice(2) }], [{ ...good, passId: good.passId.toUpperCase() }],
    [{ ...good, key: good.key.slice(2) }], [{ ...good, key: 'C'.repeat(64) }], [{ ...good, key: 'g'.repeat(64) }],
    [{ ...good, state: 'current' }], [{ ...good, state: '' }], [{ ...good, state: null }],
    many(5, 'waiting'), many(5, 'leaving'), [good, good], [good, { ...good, peer: peerOf(2) }], // a fifth, and one pass named twice
    ...['invite', 'endsAt'].flatMap((k) => [[{ ...good, state: 'leaving', [k]: 'ef'.repeat(16) }], [{ ...good, [k]: '' }], [{ ...good, [k]: 1 }], [{ ...good, [k]: undefined }], [{ ...good, [k]: 'x'.repeat(257) }]]),
    [{ ...good, anew: false }], [{ ...good, anew: 1 }], [{ ...good, anew: undefined }], [{ ...good, state: 'leaving', anew: true }], [{ ...good, anew: true, extra: 1 }],
    [{ ...good, elsewhere: false }], [{ ...good, state: 'leaving', elsewhere: true }], [{ ...good, anew: true, elsewhere: 1 }],
  ];
  for (const [i, b] of bad.entries()) assert.equal(parseSecondSets(b), null, `bad shape #${i} refused`);
});

test('J2 a first set: the pass goes into the book for this person with a seq above the book\'s mark, K into the second-set record as WAITING; the read-back says stored', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(1);
  await issueGatePass(o, peerOf(9)); // another person's pass first: the set's seq must land above the mark
  const mark = await readGateHighWater(o);
  const fresh = makeFreshJoinerSet();
  const d = await commitSet(o, p, fresh, mark + 5);
  assert.equal(d.reused, false);
  assert.equal(d.pass, fresh.pass);
  assert.equal(d.key, fresh.key);
  assert.ok(d.seq > mark, 'the seq is above the book\'s mark');
  const book = await readIssuedGatePasses(o);
  assert.ok(book.state === 'ok');
  assert.deepEqual(book.value.filter((e) => e.peer === p), [{ passId: d.passId, pass: fresh.pass, peer: p, seq: d.seq }], 'exactly one pass for this person, the fresh one');
  assert.equal(book.value.filter((e) => e.peer === peerOf(9)).length, 1, 'control: the other person\'s pass is untouched');
  assert.equal(await readGateHighWater(o), d.seq, 'the mark moved to the new seq');
  const stored = await readSecondSets(o);
  assert.ok(stored.state === 'ok');
  assert.deepEqual(stored.value.map(undated), [{ peer: p, passId: d.passId, key: fresh.key, state: 'waiting' }]);
  assert.equal(await joinerSetIsStored(o, p, d), true);
  assert.equal(await joinerSetIsStored(o, p, { ...d, key: hex64('e') }), false, 'NEG: another K is not this set');
  assert.equal(await joinerSetIsStored(o, peerOf(2), d), false, 'NEG: not stored for another person');
});

test('J3 the SAME invite accepted again carries THAT SAME set and writes nothing (later: only its new end date); another invite, or none named, gets a set of its own and the older one goes on waiting (plan v10, rule 9); another person gets their own', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(1);
  const now = Math.floor(Date.now() / 1000);
  const first = await commitSet(o, p, undefined, now, 'invite-1');
  const before = JSON.stringify(await rawSettingsRows());
  const again = await commitSet(o, p, makeFreshJoinerSet(), now, 'invite-1');
  assert.deepEqual({ ...again, reused: false }, first, 'the same pass, id, seq and K');
  assert.equal(again.reused, true);
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'nothing was written');
  const dateOf = async () => { const r = await readSecondSets(o); return r.state === 'ok' ? r.value[0].until! : 0; };
  const date = await dateOf();
  assert.equal((await commitSet(o, p, makeFreshJoinerSet(), now + 5, 'invite-1')).passId, first.passId);
  assert.equal(await dateOf(), date + 5, 'later, only the end date moves');
  const other = await commitSet(o, peerOf(2));
  assert.notEqual(other.passId, first.passId);
  assert.notEqual(other.key, first.key);
  const sets = await readSecondSets(o);
  assert.ok(sets.state === 'ok' && sets.value.length === 2);
  const second = await commitSet(o, p, undefined, undefined, 'invite-2');
  const third = await commitSet(o, p);
  assert.equal(new Set([first, second, third].flatMap((d) => [d.passId, d.key])).size, 6, 'three sets, nothing shared');
  assert.deepEqual([second.reused, third.reused], [false, false]);
  const all = await readSecondSets(o);
  assert.ok(all.state === 'ok');
  assert.deepEqual(all.value.filter((e) => e.peer === p).map((e) => [e.passId, e.state, e.invite]), [[first.passId, 'waiting', 'invite-1'], [second.passId, 'waiting', 'invite-2'], [third.passId, 'waiting', undefined]]);
  assert.equal((await commitSet(o, p, undefined, undefined, 'invite-1')).passId, first.passId, 'the first invite still finds its own set');
});

test('J3b the cap: a fifth waiting set lets the OLDEST go with its pass; the four newer ones stay', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(1);
  const made = [];
  for (let i = 0; i < 5; i++) made.push((await commitSet(o, p, undefined, undefined, `i${i}`)).passId);
  const [sets, book] = [await readSecondSets(o), await readIssuedGatePasses(o)];
  assert.ok(sets.state === 'ok' && book.state === 'ok');
  assert.deepEqual([sets.value.map((e) => e.passId), book.value.map((e) => e.passId)], [made.slice(1), made.slice(1)]);
});

test('J4 R3: two Accepts of one invite at once (two taps, two tabs) end with ONE set; both callers end up holding that same set', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(3);
  const [a, b] = await Promise.all([1, 2].map(() => commitSet(o, p, undefined, undefined, 'invite-1')));
  assert.equal(a.passId, b.passId);
  assert.equal(a.key, b.key);
  assert.equal(a.pass, b.pass);
  assert.equal([a.reused, b.reused].filter((x) => !x).length, 1, 'exactly one of them made the set');
  const book = await readIssuedGatePasses(o);
  assert.ok(book.state === 'ok' && book.value.filter((e) => e.peer === p).length === 1, 'ONE pass for this person');
  const sets = await readSecondSets(o);
  assert.ok(sets.state === 'ok' && sets.value.length === 1);
});

test('J5 a waiting entry whose pass is gone from the book (a Block took the passes) is replaced by a fresh set; the old K is gone', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(4);
  const old = await commitSet(o, p);
  assert.equal(await removeGatePassesOfPeer(o, p), 1);
  const fresh = makeFreshJoinerSet();
  const d = await commitSet(o, p, fresh);
  assert.equal(d.reused, false);
  assert.equal(d.key, fresh.key);
  const sets = await readSecondSets(o);
  assert.ok(sets.state === 'ok');
  assert.deepEqual(sets.value.map(undated), [{ peer: p, passId: d.passId, key: fresh.key, state: 'waiting' }]);
  assert.equal(sets.value.some((e) => e.key === old.key), false, 'NEG: the old K is gone');
});

test('J6 fail closed: locked refuses before anything is read; an unreadable book or second-set record THROWS and nothing is written over it', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(5);
  lockSession();
  await assert.rejects(joinerSetRows(o, p, { pass: hex64('a'), key: hex64('b') }, () => {}), /locked/i);
  await assert.rejects(joinerSetIsStored(o, p, { passId: 'ab'.repeat(16), pass: hex64('a'), seq: 1, key: hex64('b') }), /locked/i);
  await unlocked();
  // A row sealed for ANOTHER owner, planted under this owner's key: unreadable here.
  const other = owner();
  await commitSet(other, p);
  for (const prefix of ['gate_passes', 'second_sets']) {
    const o2 = owner();
    await putRawSetting(`${prefix}:${o2}`, (await rowOf(`${prefix}:${other}`))!.value);
    const planted = JSON.stringify(await rawSettingsRows());
    await assert.rejects(commitSet(o2, p), /unreadable/i, `${prefix}: an unreadable record is never written over`);
    assert.equal(JSON.stringify(await rawSettingsRows()), planted, `${prefix}: nothing was written`);
    await assert.rejects(joinerSetIsStored(o2, p, { passId: 'ab'.repeat(16), pass: hex64('a'), seq: 1, key: hex64('b') }), /unreadable/i, `${prefix}: the read-back never says "not stored" for an unreadable record`);
  }
});

test('J7 a bad person or a bad fresh set is refused before anything is read, and the error never carries K or the pass', async () => {
  await unlocked();
  const o = owner();
  const k = hex64('d');
  const pass = hex64('7');
  const cases: Array<[string, { pass: string; key: string }]> = [
    ['AB'.repeat(32), { pass, key: k }], [peerOf(1).slice(4), { pass, key: k }],
    [peerOf(1), { pass, key: k.toUpperCase() }], [peerOf(1), { pass: pass.slice(2), key: k }], [peerOf(1), { pass, key: 'zz'.repeat(32) }],
  ];
  for (const [peer, fresh] of cases) {
    await assert.rejects(joinerSetRows(o, peer, fresh, () => {}), (e: Error) => {
      for (const s of [k, k.toUpperCase(), pass]) assert.equal(e.message.includes(s), false, 'no secret in the message');
      return true;
    });
  }
  assert.equal(await rowOf(`gate_passes:${o}`), undefined);
  assert.equal(await rowOf(`second_sets:${o}`), undefined);
});

test('J8 a LEAVING set for this person (I am their giver too) no longer blocks my Accept (plan v10): a fresh set waits beside it, and the leaving one stays as it was', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(6);
  const leaving: SecondSetEntry = { peer: p, passId: 'c1'.repeat(16), key: hex64('e'), state: 'leaving' };
  const waitingOther = await commitSet(o, peerOf(7)); // another person's waiting set: must survive untouched
  const list = await readSecondSets(o);
  assert.ok(list.state === 'ok');
  await _writeSecondSetsForTests(o, [...list.value, leaving]);
  const d = await commitSet(o, p);
  assert.equal(await joinerSetIsStored(o, p, d), true);
  const after = await readSecondSets(o);
  assert.ok(after.state === 'ok');
  assert.deepEqual(after.value.filter((e) => e.peer === p).map(undated), [leaving, { peer: p, passId: d.passId, key: d.key, state: 'waiting' }]);
  assert.equal(after.value.find((e) => e.peer !== p)?.passId, waitingOther.passId, 'the other person\'s set is untouched');
});

test('J9 sealed and listed: no stored row holds K, the pass or the person in any form; second-sets is in OWNER_SEALED_SETTINGS; NO export carries K', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Ss', email: 'ss@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  const p = peerOf(8);
  const fresh = { pass: hex64('5a'), key: hex64('6b') };
  await commitSet(fp, p, fresh);
  const forms = (h: string): string[] => [h, h.toUpperCase(), Buffer.from(hexToBytes(h)).toString('base64').replace(/=+$/, '')];
  const rows = JSON.stringify(await rawSettingsRows());
  for (const secret of [fresh.key, fresh.pass, p]) for (const f of forms(secret)) assert.equal(rows.includes(f), false, 'no form of ' + secret.slice(0, 6) + ' at rest');
  assert.ok(rows.includes('second_sets:' + fp), 'control: the row exists');
  const rec = OWNER_SEALED_SETTINGS.find((s) => s.name === 'second-sets');
  assert.ok(rec);
  assert.equal(rec!.settingKey(fp), `second_sets:${fp}`);
  const exported = JSON.stringify([await exportAll(fp, false), await exportAll(fp, true), await bi.exportSovereignBackup(fp, true)]);
  for (const f of forms(fresh.key)) assert.equal(exported.includes(f), false, 'no export carries K');
  assert.ok(JSON.stringify({ k: fresh.key }).includes(fresh.key), 'control: the search finds a planted K');
});
