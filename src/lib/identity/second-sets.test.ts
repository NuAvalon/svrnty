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

/** Commit the joiner's set on its own (what admitWithVisibility's `more` adds to its commit), retrying a lost race like the real callers do. The last decision is returned. */
async function commitSet(o: string, peer: string, fresh = makeFreshJoinerSet(), nowSeconds?: number): Promise<JoinerSetDecision> {
  let last: JoinerSetDecision | 'leaving' | null = null;
  await casRetry('second-sets-test', () => commitExtra(() => joinerSetRows(o, peer, fresh, (d) => { last = d; }, nowSeconds)));
  assert.ok(last && last !== 'leaving', 'a set was decided');
  return last as JoinerSetDecision;
}

test('J1 the strict reader: exactly {peer, passId, key, state}, exact widths, waiting|leaving, one entry per person; anything else is null', () => {
  const good: SecondSetEntry = { peer: peerOf(1), passId: 'ab'.repeat(16), key: hex64('c'), state: 'waiting' };
  assert.deepEqual(parseSecondSets([good, { ...good, peer: peerOf(2), state: 'leaving' }]), [good, { ...good, peer: peerOf(2), state: 'leaving' }]);
  assert.deepEqual(parseSecondSets([]), []);
  const bad: unknown[] = [
    null, {}, 'x', [null], [[]], [{ ...good, extra: 1 }], [{ peer: good.peer, passId: good.passId, key: good.key }],
    [{ ...good, peer: good.peer.toUpperCase().replace(/[0-9]/g, 'A') }], [{ ...good, peer: good.peer.slice(2) }],
    [{ ...good, passId: good.passId.slice(2) }], [{ ...good, passId: good.passId.toUpperCase() }],
    [{ ...good, key: good.key.slice(2) }], [{ ...good, key: 'C'.repeat(64) }], [{ ...good, key: 'g'.repeat(64) }],
    [{ ...good, state: 'current' }], [{ ...good, state: '' }], [{ ...good, state: null }],
    [good, { ...good, passId: 'cd'.repeat(16) }], // two entries for one person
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
  assert.deepEqual(await readSecondSets(o), { state: 'ok', value: [{ peer: p, passId: d.passId, key: fresh.key, state: 'waiting' }] });
  assert.equal(await joinerSetIsStored(o, p, d), true);
  assert.equal(await joinerSetIsStored(o, p, { ...d, key: hex64('e') }), false, 'NEG: another K is not this set');
  assert.equal(await joinerSetIsStored(o, peerOf(2), d), false, 'NEG: not stored for another person');
});

test('J3 while a set WAITS for this person, another Accept carries THAT SAME set and writes nothing (plan v8 "Several Grows in a row"); another person gets their own', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(1);
  const first = await commitSet(o, p);
  const before = JSON.stringify(await rawSettingsRows());
  const again = await commitSet(o, p, makeFreshJoinerSet());
  assert.deepEqual({ ...again, reused: false }, first, 'the same pass, id, seq and K');
  assert.equal(again.reused, true);
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'nothing was written');
  const other = await commitSet(o, peerOf(2));
  assert.notEqual(other.passId, first.passId);
  assert.notEqual(other.key, first.key);
  const sets = await readSecondSets(o);
  assert.ok(sets.state === 'ok' && sets.value.length === 2);
});

test('J4 R3: two Accepts at once (two taps, two tabs) end with ONE set; both callers end up holding that same set', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(3);
  const [a, b] = await Promise.all([commitSet(o, p), commitSet(o, p)]);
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
  assert.deepEqual(sets.value, [{ peer: p, passId: d.passId, key: fresh.key, state: 'waiting' }]);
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

test('J8 a LEAVING entry for this person (I am their giver, M2) = the no-root road: decided \'leaving\', the commit writes no pass row and no set, and drops nothing', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(6);
  const other = peerOf(7);
  const leaving: SecondSetEntry = { peer: p, passId: 'c1'.repeat(16), key: hex64('e'), state: 'leaving' };
  const waitingOther = await commitSet(o, other); // another person's waiting set: must survive untouched
  const list = await readSecondSets(o);
  assert.ok(list.state === 'ok');
  await _writeSecondSetsForTests(o, [...list.value, leaving]);
  const before = JSON.stringify(await rawSettingsRows());
  let last: JoinerSetDecision | 'leaving' | null = null;
  await casRetry('second-sets-test', () => commitExtra(() => joinerSetRows(o, p, makeFreshJoinerSet(), (d) => { last = d; })));
  assert.equal(last, 'leaving');
  const direct = await joinerSetRows(o, p, makeFreshJoinerSet(), () => {});
  assert.deepEqual([direct.ops.length, direct.expects.map((e) => e.key)], [0, [`gate_passes:${o}`, `second_sets:${o}`]], 'no op, and both rows stay pinned');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'no row changed: no pass row, no set written, nothing dropped');
  const book = await readIssuedGatePasses(o);
  assert.ok(book.state === 'ok' && !book.value.some((e) => e.peer === p), 'no pass for this person');
  const after = await readSecondSets(o);
  assert.ok(after.state === 'ok');
  assert.deepEqual(after.value.find((e) => e.peer === p), leaving, 'the leaving set is kept as it was');
  assert.equal(after.value.find((e) => e.peer === other)?.passId, waitingOther.passId, 'the other person\'s set is untouched');
  assert.equal(await hasWaitingSet(o, p), false);
  assert.equal(await passExchangeState(o, p, { offered: () => false, waiting: hasWaitingSet }), 'none', 'reads none');
});

test('J8b the road is not dead: once the leaving set has gone, the next Grow makes the exchange (a fresh waiting set + its pass)', async () => {
  await unlocked();
  const o = owner();
  const p = peerOf(8);
  await _writeSecondSetsForTests(o, [{ peer: p, passId: 'c2'.repeat(16), key: hex64('f'), state: 'leaving' }]);
  let first: JoinerSetDecision | 'leaving' | null = null;
  await casRetry('second-sets-test', () => commitExtra(() => joinerSetRows(o, p, makeFreshJoinerSet(), (d) => { first = d; })));
  assert.equal(first, 'leaving');
  await _writeSecondSetsForTests(o, []); // M2 drops the leaving set once the new one is proved
  const fresh = makeFreshJoinerSet();
  const d = await commitSet(o, p, fresh);
  assert.equal(d.reused, false);
  assert.equal(await joinerSetIsStored(o, p, d), true, 'the exchange happened: a waiting set and its pass are stored');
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
