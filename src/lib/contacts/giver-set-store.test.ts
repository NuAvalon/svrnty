// src/lib/contacts/giver-set-store.test.ts: M2, the giver's Admit. The joiner's carried set is committed THROUGH admitWithVisibility's one commit
// (its `more` = giverSetRows), on the real store: roads a-d, the stored-key check, the used-answer refusal, and strict callers stay strict.
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, getContactByFingerprint, createBeaconPorts,
  readSecondSets, readIssuedGatePasses, getOutboundGatePass, getPairKey, setPairKey,
  giverSetRows, AnswerAlreadyUsed, secondSetsFor, type GiverSetDecision,
} from '@/lib/identity/client-store';
import type { JoinerCarriedPass } from '@/lib/trust/joiner-response';
import { admitWithVisibility } from './pending-visibility';

let alice: HybridRecipient; // the giver (the owner of this device)
let bob: HybridRecipient; // the joiner
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const hex = (n: number, fill: string) => fill.repeat(n);
const carried = (k: string, nonceSeq = 1): JoinerCarriedPass => ({
  pass: hex(64, k), passId: hex(32, k), seq: nonceSeq, mailboxId: 'mbx2_' + hex(64, k), pairKey: hex(63, k) + '0', // each set its own K
});
const arrival = (nonce = 'nonce-1') => ({
  fingerprint: bob.fingerprint, displayName: 'Bob', publicKeyArmored: bob.publicKeyArmored, pqKemPublicKey: bob.pqKemPublicKey, pqSigPublicKey: bob.pqSigPublicKey,
  epoch: 0, inviteNonce: nonce, mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner',
}) as never;
const fields = { name: 'Bob', tags: [], notes: '' };
const answered = { answered: true, defaultState: 'on' } as never;
const ok = <T>(r: { state: string; value?: T }): T | [] => (r.state === 'ok' ? (r.value as T) : []);

async function admit(set: JoinerCarriedPass | null, nonce = 'nonce-1'): Promise<GiverSetDecision[]> {
  const seen: GiverSetDecision[] = [];
  const a = arrival(nonce);
  await admitWithVisibility(a, true, fields, 'none', answered, (snap) => giverSetRows(alice.fingerprint, a, set, (d) => seen.push(d), undefined, snap));
  return seen;
}
async function issuedTo(peer: string) { return (ok(await readIssuedGatePasses(alice.fingerprint)) as Array<{ peer: string; passId: string }>).filter((p) => p.peer === peer); }
async function sets() { return ok(await readSecondSets(alice.fingerprint)) as Array<{ peer: string; passId: string; key: string; state: string }>; }

test('road b: no K held -> contact + one issued pass + their pass + K, in one admit', async () => {
  const s = carried('c');
  assert.deepEqual(await admit(s), ['new']);
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint));
  assert.equal((await issuedTo(bob.fingerprint)).length, 1);
  const out = await getOutboundGatePass(alice.fingerprint, bob.fingerprint);
  assert.deepEqual(out && { passId: out.passId, pass: out.pass, seq: out.seq, mbx: out.peerMailboxId }, { passId: s.passId, pass: s.pass, seq: s.seq, mbx: s.mailboxId });
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), s.pairKey);
  assert.deepEqual(await sets(), []);
});

test('road a: the hold was lost -> the contact only, no pass row, no K', async () => {
  assert.deepEqual(await admit(null), ['no-set']);
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint));
  assert.equal((await issuedTo(bob.fingerprint)).length, 0);
  assert.equal(await getOutboundGatePass(alice.fingerprint, bob.fingerprint), null);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), null);
});

test('road c: the same set again (a new nonce) -> nothing written', async () => {
  const s = carried('c');
  await admit(s, 'nonce-1');
  const before = await issuedTo(bob.fingerprint);
  assert.deepEqual(await admit(s, 'nonce-2'), ['same']);
  assert.deepEqual(await issuedTo(bob.fingerprint), before);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), s.pairKey);
});

test('road d: a NEW set -> the old one LEAVING (its pass + K), K and outbound replaced, a fresh pass issued; an older leaving one goes on receiving beside it (plan v10, rule 4)', async () => {
  const s1 = carried('c'); const s2 = carried('d', 0); const s3 = carried('e', 0);
  await admit(s1, 'nonce-1');
  const [p1] = await issuedTo(bob.fingerprint);
  assert.deepEqual(await admit(s2, 'nonce-2'), ['new-leaving']);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), s2.pairKey);
  assert.equal((await getOutboundGatePass(alice.fingerprint, bob.fingerprint))?.pass, s2.pass); // across sets a LOWER seq is taken
  assert.deepEqual((await sets()).map((e) => [e.peer, e.passId, e.key, e.state]), [[bob.fingerprint, p1.passId, s1.pairKey, 'leaving']]);
  const after2 = await issuedTo(bob.fingerprint);
  assert.equal(after2.length, 2);
  const p2 = after2.find((p) => p.passId !== p1.passId)!;
  assert.deepEqual(await admit(s3, 'nonce-3'), ['new-leaving']);
  assert.deepEqual((await sets()).map((e) => [e.passId, e.key, e.state]), [[p1.passId, s1.pairKey, 'leaving'], [p2.passId, s2.pairKey, 'leaving']]);
  const after3 = (await issuedTo(bob.fingerprint)).map((p) => p.passId);
  assert.equal(after3.length, 3, 'the current set and both older ones: what he sent under either may still be on its way');
  assert.ok(after3.includes(p2.passId) && after3.includes(p1.passId));
});

test('the cap: a sixth set lets the OLDEST leaving one go with its book pass; the four newer ones stay', async () => {
  const passes: string[] = [];
  for (const [i, k] of [...'cdef98'].entries()) {
    await admit(carried(k, 0), `nonce-${i}`);
    passes.push((await issuedTo(bob.fingerprint)).at(-1)!.passId);
  }
  assert.deepEqual((await sets()).map((e) => [e.passId, e.state]), passes.slice(1, 5).map((p) => [p, 'leaving']));
  assert.deepEqual((await issuedTo(bob.fingerprint)).map((p) => p.passId), passes.slice(1));
});

test('one set is admitted once (plan v10, rule 6): an older set that comes again under a new invite changes nothing, whichever set is current', async () => {
  const s1 = carried('c'); const s2 = carried('d', 0);
  await admit(s1, 'nonce-1');
  await admit(s2, 'nonce-2');
  const before = [await sets(), await issuedTo(bob.fingerprint), await getPairKey(alice.fingerprint, bob.fingerprint), await getOutboundGatePass(alice.fingerprint, bob.fingerprint)];
  assert.deepEqual(await admit(s1, 'nonce-3'), ['same']);
  assert.deepEqual([await sets(), await issuedTo(bob.fingerprint), await getPairKey(alice.fingerprint, bob.fingerprint), await getOutboundGatePass(alice.fingerprint, bob.fingerprint)], before);
});

test('my number is above the current set, whatever they sent; a number out of range is refused and nothing is written', async () => {
  await admit(carried('c', 0xf0000100), 'nonce-1');
  const seqs = async () => (ok(await readIssuedGatePasses(alice.fingerprint)) as Array<{ seq: number }>).map((p) => p.seq);
  const [first] = await seqs();
  assert.ok(first < 0xf0000100, 'a first set has no current one to be above');
  await admit(carried('d', 1), 'nonce-2');
  assert.equal((await seqs())[1], 0xf0000101);
  await assert.rejects(admit(carried('e', 0xf0100001), 'nonce-3'), /out of range/);
  assert.equal((await seqs()).length, 2);
});

test('an answer already used (same invite nonce + joiner) is refused before any road: nothing written', async () => {
  const s1 = carried('c'); const s2 = carried('d', 0);
  await admit(s1, 'nonce-1');
  await admit(s2, 'nonce-2');
  const k = await getPairKey(alice.fingerprint, bob.fingerprint);
  const book = await issuedTo(bob.fingerprint);
  await assert.rejects(admit(s1, 'nonce-1'), AnswerAlreadyUsed); // the OLD signed answer delivered again
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), k);
  assert.deepEqual(await issuedTo(bob.fingerprint), book);
});

test('road d only when the answer key is the stored contact key; a different key -> refused, nothing written', async () => {
  await admit(carried('c'), 'nonce-1'); // road b: Bob is stored with his own key, K held
  const k = await getPairKey(alice.fingerprint, bob.fingerprint);
  const book = await issuedTo(bob.fingerprint);
  // An answer for Bob's fingerprint carrying ANOTHER key (an odd or legacy row; the store's binding check refuses it at the add, so it is asked of giverSetRows directly).
  const odd = { fingerprint: bob.fingerprint, inviteNonce: 'nonce-9', publicKeyArmored: alice.publicKeyArmored };
  await assert.rejects(giverSetRows(alice.fingerprint, odd, carried('d', 0), () => {}), /stored key/);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), k);
  assert.deepEqual(await issuedTo(bob.fingerprint), book);
});

test('strict callers stay strict: setPairKey with a different K after road b = conflict, K unchanged', async () => {
  const s = carried('c');
  await admit(s);
  assert.equal(await setPairKey(alice.fingerprint, bob.fingerprint, hex(64, '7')), 'conflict');
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), s.pairKey);
});

test('an owner who is not the active identity -> refused, nothing written', async () => {
  await storeKey(bob.fingerprint, bob.privateKeyArmored, bob.passphrase);
  await setActiveFingerprint(bob.fingerprint); // another identity is open now
  await initSessionKey('session-pass');
  const a = { fingerprint: bob.fingerprint, inviteNonce: 'nonce-1', publicKeyArmored: bob.publicKeyArmored };
  await assert.rejects(giverSetRows(alice.fingerprint, a, carried('c'), () => {}), /open identity/);
});

test('a LATCHED person (Blocked/Removed) -> refused, nothing written', async () => {
  const ports = createBeaconPorts(alice.fingerprint);
  await ports.latch.setLatched(await ports.pairIdFor(bob.fingerprint), 'local');
  const a = { fingerprint: bob.fingerprint, inviteNonce: 'nonce-1', publicKeyArmored: bob.publicKeyArmored };
  await assert.rejects(giverSetRows(alice.fingerprint, a, carried('c'), () => {}), /latched/);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), null);
  assert.equal((await issuedTo(bob.fingerprint)).length, 0);
});

// A failure planted at EACH single write: a value IndexedDB can't store, put at every position among giverSetRows' own writes, inside the same transaction. The commit
// must leave the contact and every pass row exactly as they were. Road b (new contact) and road d (contact already here), so both admit roads are covered.
async function snapshotAll(): Promise<string> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    const all = async (store: string) => new Promise<unknown[]>((res, rej) => { const q = db.transaction(store, 'readonly').objectStore(store).getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    return JSON.stringify([await all('settings'), await all('contacts')]);
  } finally { db.close(); }
}
let lastWrites = 0;
async function admitPoisoned(set: JoinerCarriedPass, nonce: string, at: number): Promise<void> {
  const a = arrival(nonce);
  await admitWithVisibility(a, true, fields, (await getContactByFingerprint(alice.fingerprint, bob.fingerprint)) ? 'on' as never : 'none', answered, async () => {
    const x = await giverSetRows(alice.fingerprint, a, set, () => {});
    lastWrites = x.ops.length;
    const ops = [...x.ops];
    ops.splice(Math.min(at, ops.length), 0, { store: 'settings', value: { key: 'planted-poison', value: () => 1 } } as never);
    return { expects: x.expects, ops };
  });
}

for (const road of ['b', 'd'] as const) {
  test(`planted failure at each single write leaves everything as it was (road ${road})`, async () => {
    if (road === 'd') await admit(carried('c'), 'nonce-1');
    const set = road === 'b' ? carried('c') : carried('d', 0);
    let writes = 1;
    for (let at = 0; at <= writes; at += 1) {
      const before = await snapshotAll();
      try { await admitPoisoned(set, `nonce-p${at}`, at); assert.fail('the poisoned commit must not land'); } catch (e) { assert.notEqual((e as Error).message, 'the poisoned commit must not land'); }
      writes = lastWrites;
      assert.equal(await snapshotAll(), before, `poison at write ${at}: nothing changed`);
    }
    assert.ok(writes >= (road === 'b' ? 4 : 5), `road ${road} writes ${writes} rows`);
    const before = await snapshotAll();
    assert.deepEqual(await admit(set, 'nonce-clean'), [road === 'b' ? 'new' : 'new-leaving'], 'control: the same admit without the poison commits');
    assert.notEqual(await snapshotAll(), before, 'control: and changes the rows');
  });
}

test('secondSetsFor: empty before road d; after road d the LEAVING set (the pass I issued for it + its K); locked -> throws', async () => {
  const s1 = carried('c');
  await admit(s1, 'nonce-1');
  assert.deepEqual(await secondSetsFor(alice.fingerprint, bob.fingerprint), []);
  const [p1] = await issuedTo(bob.fingerprint);
  await admit(carried('d', 0), 'nonce-2');
  assert.deepEqual(await secondSetsFor(alice.fingerprint, bob.fingerprint), [{ passId: p1.passId, key: s1.pairKey, state: 'leaving' }]);
  lockSession();
  await assert.rejects(secondSetsFor(alice.fingerprint, bob.fingerprint));
});

// The card's state, on the real store and the real mirror: after road a the person reads 'none' (no passes: the card shows the line); after road b, 'mutual'
// (I issued them a pass and hold theirs: no line). The mirror is loaded from the store, as the app does.
test("passExchangeState on the real store: road a -> 'none'; road b -> 'mutual'", async () => {
  const { refreshTrustMirror } = await import('@/lib/trust/effective-trust-store');
  const { passExchangeState } = await import('@/lib/trust/pass-exchange-state');
  const { clearTrustMirror, trustMirrorLoaded } = await import('@/lib/trust/effective-trust');
  clearTrustMirror();
  await admit(null, 'nonce-a');
  assert.equal(await refreshTrustMirror(alice.fingerprint), true);
  assert.equal(trustMirrorLoaded(alice.fingerprint), true);
  assert.equal(await passExchangeState(alice.fingerprint, bob.fingerprint), 'none');
  await admit(carried('c'), 'nonce-b'); // the same person again, now with a carried set
  assert.equal(await refreshTrustMirror(alice.fingerprint), true);
  assert.equal(await passExchangeState(alice.fingerprint, bob.fingerprint), 'mutual');
  clearTrustMirror();
  assert.equal(trustMirrorLoaded(alice.fingerprint), false, 'cleared: unknown, not "no"');
});

// While the pass exchange is dark no set is ever carried, so EVERY Gate admit is road a. It must behave exactly as before M2: no record is read or pinned, so an
// unreadable pass book (or any other pass record) cannot block admitting someone.
test('road a reads nothing: an unreadable pass book does not block the admit', async () => {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: `gate_passes:${alice.fingerprint}`, value: 'garbage' }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  assert.deepEqual(await admit(null, 'nonce-dark'), ['no-set']);
  assert.ok(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), 'admitted');
  await assert.rejects(admit(carried('c'), 'nonce-live'), /unreadable/, 'control: with a set, the unreadable book refuses');
});

// The commit is compare-and-swap: giverSetRows reads first, then the commit checks every pinned row is unchanged, and a change makes the admit try again.
// So the two pins that guard a refusal must hold against a RACE, not only a static state: a Block, or another identity opened, landing between the read and
// the commit makes the retry read again and refuse, and nothing is written.
async function putRaw(key: string, value: unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
async function admitWithRace(set: JoinerCarriedPass, nonce: string, race: () => Promise<void>): Promise<number> {
  let calls = 0;
  const a = arrival(nonce);
  await admitWithVisibility(a, true, fields, 'none', answered, async () => {
    calls += 1;
    const x = await giverSetRows(alice.fingerprint, a, set, () => {});
    if (calls === 1) await race(); // lands after the read, before the commit checks it
    return x;
  });
  return calls;
}

test('RACE: a Block landing between the read and the commit -> the retry refuses, nothing written', async () => {
  const ports = createBeaconPorts(alice.fingerprint);
  await assert.rejects(admitWithRace(carried('c'), 'nonce-r1', async () => { await ports.latch.setLatched(await ports.pairIdFor(bob.fingerprint), 'local'); }), /block list/);
  assert.equal(await getContactByFingerprint(alice.fingerprint, bob.fingerprint), null);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), null);
  assert.equal((await issuedTo(bob.fingerprint)).length, 0);
});

test('RACE: another identity opened between the read and the commit -> the retry refuses, nothing written', async () => {
  await assert.rejects(admitWithRace(carried('c'), 'nonce-r2', async () => { await putRaw('active_fingerprint', bob.fingerprint); }), /open identity|no active identity|not this owner/);
  await putRaw('active_fingerprint', alice.fingerprint);
  assert.equal(await getPairKey(alice.fingerprint, bob.fingerprint), null);
  assert.equal((await issuedTo(bob.fingerprint)).length, 0);
});

test('RACE: another Admit marking ONLY a used answer between the read and the commit -> the retry keeps BOTH marks (no lost update)', async () => {
  // Carol is already linked (her set committed). Another tab admits her answer again with the SAME key: the 'same' road writes only the used-answers row. That lands
  // while this Admit (Bob) is between its read and its commit, so the used row is the ONLY pinned row that changed: its pin alone must make Bob's commit retry.
  const carol = await mintHybridRecipient();
  const carolArrival = (nonce: string) => ({ fingerprint: carol.fingerprint, displayName: 'Carol', publicKeyArmored: carol.publicKeyArmored, pqKemPublicKey: carol.pqKemPublicKey,
    pqSigPublicKey: carol.pqSigPublicKey, epoch: 0, inviteNonce: nonce, mintChannel: 'remote', arrivedAt: new Date().toISOString(), direction: 'inbound_joiner' }) as never;
  const carolSet = carried('e');
  await admitWithVisibility(carolArrival('nonce-carol1'), true, { name: 'Carol', tags: [], notes: '' }, 'none', answered, (snap) => giverSetRows(alice.fingerprint, carolArrival('nonce-carol1'), carolSet, () => {}, undefined, snap));
  let road: string | null = null;
  const sameAgain = async () => {
    const x = await giverSetRows(alice.fingerprint, carolArrival('nonce-carol2'), carolSet, (d) => { road = d; });
    assert.equal(x.ops.length, 1, 'the same road writes only the used-answers row');
    const { commitExtra } = await import('@/lib/identity/client-store');
    await commitExtra(async () => x);
  };
  await admitWithRace(carried('c'), 'nonce-bob', sameAgain);
  assert.equal(road, 'same');
  await assert.rejects(admit(carried('c'), 'nonce-bob'), AnswerAlreadyUsed);
  const ca = { fingerprint: carol.fingerprint, inviteNonce: 'nonce-carol2', publicKeyArmored: carol.publicKeyArmored };
  await assert.rejects(giverSetRows(alice.fingerprint, ca, carolSet, () => {}), AnswerAlreadyUsed, "Carol's mark written in the race survived");
});

test('the used marks per person are capped: a fifth answer from one person keeps the newest four', async () => {
  for (let i = 1; i <= 5; i += 1) await admit(carried(i % 2 ? 'c' : 'd', 0), `nonce-cap${i}`);
  const a = (n: number) => ({ fingerprint: bob.fingerprint, inviteNonce: `nonce-cap${n}`, publicKeyArmored: bob.publicKeyArmored });
  for (const n of [2, 3, 4, 5]) await assert.rejects(giverSetRows(alice.fingerprint, a(n), carried('c'), () => {}), AnswerAlreadyUsed, `cap${n} kept`);
  await giverSetRows(alice.fingerprint, a(1), carried('c'), () => {}); // the oldest mark fell off the cap: not refused as used
});
