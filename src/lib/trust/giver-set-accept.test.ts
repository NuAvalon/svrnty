// src/lib/trust/giver-set-accept.test.ts
// The joiner takes the giver's set: one function, one commit, on the real store (fake-indexeddb, a test double: real-browser behaviour is not covered here) with
// the real hybrid seal and open. Bob is the joiner and owns this device; Alice is the giver; Carol is a third contact.
// Run: npx tsx --test src/lib/trust/giver-set-accept.test.ts

import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { openMailboxEnvelope } from '@/lib/crypto/mailbox-envelope';
import { sealLivingBookHybrid } from '@/lib/crypto/living-book-sleeve';
import type { EnvelopeOpener } from '@/lib/sync/hybrid-dual-read';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { casRetry } from '@/lib/identity/contact-cas';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, updateContact, removeContact, getContactByFingerprint, createBeaconPorts, commitExtra,
  readSecondSets, readIssuedGatePasses, getOutboundGatePass, getPairKey, isLinked, joinerSetRows, makeFreshJoinerSet, giverSetRows, giverSetAcceptRows,
  leavingSetRetireRows, fireTrustEvidenceChange, GiverSetRefused, endVerifyAndTrustWithin, ownerVerifyContact, grantTrust, readTrustGrants, _writeSecondSetsForTests, markWaitingSetElsewhere, type ContactWriteExtra, type SecondSetEntry, type GiverSetMessage, type JoinerSetDecision,
} from '@/lib/identity/client-store';
import { refreshTrustMirror } from './effective-trust-store';
import { clearTrustMirror } from './effective-trust';
import { passExchangeState } from './pass-exchange-state';
import { linkIsElsewhere } from './link-elsewhere';
import { LINK_ELSEWHERE } from '@/components/contacts/link-unfinished-copy';
import { encodeGiverSet, parseGiverSetWire, GIVER_SET_MAC_DOMAIN, GIVER_SET_WIRE_BYTES, type GiverSetBody } from './giver-set-wire';
import { acceptGiverSet, acceptGiverSetWire, GIVER_SET_BLOB_MAX, type GiverSetAcceptDeps, type GiverSetAcceptResult } from './giver-set-accept';

let alice: HybridRecipient; // the giver
let bob: HybridRecipient; // the joiner: the owner of this device
let carol: HybridRecipient; // a third contact
before(async () => { [alice, bob, carol] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });

const card = (r: HybridRecipient, name: string) => ({
  name, email: '', fingerprint: r.fingerprint, public_key: r.publicKeyArmored, pq_kem_public_key: r.pqKemPublicKey, pq_sig_public_key: r.pqSigPublicKey, trust_level: 'known', metadata: {},
}) as never;

beforeEach(async () => {
  lockSession();
  clearTrustMirror();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(bob.fingerprint, bob.privateKeyArmored, bob.passphrase);
  await setActiveFingerprint(bob.fingerprint);
  await addContact(bob.fingerprint, card(alice, 'Alice'));
});

const hex = (n: number, fill: string) => fill.repeat(n);
/** The relay both people are on, and another one. Bob's device says its own origin through the function the accept is handed. */
const ORIGIN = 'https://relay.example';
const OTHER_ORIGIN = 'https://other.example';
const own = (): string | null => ORIGIN;
const open: EnvelopeOpener = (pkg) => openMailboxEnvelope(pkg, bob.hybrid.secrets, bob.hybrid.myFp);
const realDeps: GiverSetAcceptDeps = { rows: giverSetAcceptRows, commit: commitExtra, commitEnding: endVerifyAndTrustWithin, evidenceChanged: fireTrustEvidenceChange, contactChanged: () => {}, elsewhere: markWaitingSetElsewhere };

/** Bob's Accept for one person: the set is committed WAITING (what the joiner's sheet does), and the decision is returned. */
async function makeSet(peer: string = alice.fingerprint, saidAnew = false, invite: string | null = null): Promise<JoinerSetDecision> {
  let last: JoinerSetDecision | null = null;
  await casRetry('giver-set-accept-test', () => commitExtra(() => joinerSetRows(bob.fingerprint, peer, makeFreshJoinerSet(), (d) => { last = d; }, undefined, undefined, saidAnew, invite)));
  assert.ok(last, 'a set was decided');
  return last as JoinerSetDecision;
}
/** The giver's message for one of Bob's sets: Alice's pass `fill` with sequence `seq`. */
const bodyFor = (d: { passId: string }, fill: string, seq: number, over: Partial<GiverSetBody> = {}): GiverSetBody => ({
  setPassId: d.passId, giverPassId: hex(32, fill), giverPass: hex(64, fill), giverPassSeq: seq, giverMailboxId: 'mbx2_' + hex(64, fill),
  relayOrigin: ORIGIN, giverFingerprint: alice.fingerprint, joinerFingerprint: bob.fingerprint, ...over,
});
const sealTo = (to: HybridRecipient, inner: string) => sealLivingBookHybrid(new TextEncoder().encode(inner), to.publicKeyArmored, to.pqKemPublicKey);
const blobOf = (body: GiverSetBody, key: string, to: HybridRecipient = bob) => sealTo(to, encodeGiverSet(body, key));
const accept = (blob: string, deps: GiverSetAcceptDeps = realDeps) => acceptGiverSet(bob.fingerprint, blob, open, own, deps);

const ok = <T>(r: { state: string; value?: T }): T | [] => (r.state === 'ok' ? (r.value as T) : []);
/** The entry without its end date, which an Accept always gives it (trust/waiting-set-age.test.ts checks the date). */
function undated(e: SecondSetEntry): SecondSetEntry { const x = { ...e }; assert.ok(Number.isSafeInteger(x.until)); delete x.until; return x; }
async function issuedTo(peer: string) { return (ok(await readIssuedGatePasses(bob.fingerprint)) as Array<{ peer: string; passId: string }>).filter((p) => p.peer === peer).map((p) => p.passId); }
async function sets() { return (ok(await readSecondSets(bob.fingerprint)) as Array<{ peer: string; passId: string; key: string; state: string }>).map((e) => [e.peer, e.passId, e.key, e.state]); }
const outPass = async (peer: string = alice.fingerprint) => (await getOutboundGatePass(bob.fingerprint, peer))?.pass ?? null;
async function rawAll(): Promise<string> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    const all = async (store: string) => new Promise<unknown[]>((res, rej) => { const q = db.transaction(store, 'readonly').objectStore(store).getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    return JSON.stringify(await Promise.all([...db.objectStoreNames].sort().map(all)));
  } finally { db.close(); }
}
async function putRaw(key: string, value: unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
/** The pass from the giver is missing here, while the set it belongs to is my current one (a record that was reset). */
async function loseOutbound(): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').delete(`gate_outbound:${bob.fingerprint}`); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
/** The accept must leave every stored row as it was. */
async function refusedUnchanged(blob: string, why: string, deps: GiverSetAcceptDeps = realDeps): Promise<void> {
  const before = await rawAll();
  assert.deepEqual(await accept(blob, deps), { taken: null, why });
  assert.equal(await rawAll(), before, `${why}: nothing was written`);
}
/** The tag key of a set (HKDF of its pair key under the domain string), as hex: it must be said and stored nowhere either. */
const macKeyOf = (pairKey: string) => bytesToHex(hkdf(sha256, hexToBytes(pairKey), undefined, utf8ToBytes(GIVER_SET_MAC_DOMAIN), 32));
/** A secret in the spellings a careless log or row could hold it in: hex, upper-case hex and base64. */
const spellings = (hexSecret: string) => [hexSecret, hexSecret.toUpperCase(), Buffer.from(hexSecret, 'hex').toString('base64')];
const state = async () => { await refreshTrustMirror(bob.fingerprint); return passExchangeState(bob.fingerprint, alice.fingerprint); };
/** One finished set with Alice (the pass `c`, sequence 50) and a second one waiting beside it. */
async function oldSetAndWaitingSet(): Promise<{ s1: JoinerSetDecision; s2: JoinerSetDecision }> {
  const s1 = await makeSet();
  assert.deepEqual(await accept(await blobOf(bodyFor(s1, 'c', 50), s1.key)), { taken: 'completed' });
  const s2 = await makeSet();
  assert.notEqual(s2.passId, s1.passId);
  assert.notEqual(s2.key, s1.key);
  return { s1, s2 };
}

test('A1 a first Grow: the message on the waiting set stores the giver\'s pass, makes the set current and drops the waiting entry, in one commit; the stored pass is one a v2 send can use', async () => {
  const s = await makeSet();
  assert.deepEqual(await sets(), [[alice.fingerprint, s.passId, s.key, 'waiting']]);
  assert.equal(await getPairKey(bob.fingerprint, alice.fingerprint), null);
  assert.equal(await isLinked(bob.fingerprint, alice.fingerprint), false);
  const body = bodyFor(s, 'c', 7);
  assert.deepEqual(await accept(await blobOf(body, s.key)), { taken: 'completed' });
  assert.deepEqual(await getOutboundGatePass(bob.fingerprint, alice.fingerprint), { peer: alice.fingerprint, passId: body.giverPassId, pass: body.giverPass, peerMailboxId: body.giverMailboxId, seq: 7 });
  assert.equal(await getPairKey(bob.fingerprint, alice.fingerprint), s.key);
  assert.deepEqual(await sets(), []);
  assert.deepEqual(await issuedTo(alice.fingerprint), [s.passId]);
  assert.equal(await isLinked(bob.fingerprint, alice.fingerprint), true, 'their pass and mailbox are held and mine is issued: the pair is linked');
});

test('A2 a message seen before a reload is not applied again after it; an old message played back changes nothing', async () => {
  const s = await makeSet();
  const blob = await blobOf(bodyFor(s, 'c', 7), s.key);
  assert.deepEqual(await accept(blob), { taken: 'completed' });
  lockSession();
  await initSessionKey('session-pass'); // a reload: a new session over the stored rows
  const after = await rawAll();
  assert.deepEqual(await accept(blob), { taken: 'unchanged' });
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 6), s.key)), { taken: 'unchanged' }, 'an older sequence on the same set');
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 7), s.key)), { taken: 'unchanged' }, 'the same sequence with another pass');
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 8), s.key)), { taken: 'unchanged' }, 'a higher one too: both phones rank a complete set by its numbers, so they are frozen (plan v10, rule 7)');
  assert.equal(await rawAll(), after, 'no row was rewritten');
  await loseOutbound();
  assert.deepEqual(await accept(blob), { taken: 'stored' }, 'control: a pass that is missing here is filled in');
  assert.equal(await outPass(), hex(64, 'c'));
});

test('A3 a message made by Carol under her own set, sent in as Alice\'s, is refused and nothing is written, also when Carol has a live set of her own', async () => {
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  const mine = await makeSet(alice.fingerprint);
  const hers = await makeSet(carol.fingerprint);
  // Carol names Alice as the giver and Alice's set, with the tag under the key Carol holds.
  await refusedUnchanged(await blobOf(bodyFor(mine, 'c', 7), hers.key), 'bad-mac');
  // Carol names herself as the giver, and Alice's set.
  await refusedUnchanged(await blobOf(bodyFor(mine, 'c', 7, { giverFingerprint: carol.fingerprint }), hers.key), 'unknown-set');
  // Carol names Alice as the giver, and her own set.
  await refusedUnchanged(await blobOf(bodyFor(hers, 'c', 7), hers.key), 'unknown-set');
  assert.deepEqual(await accept(await blobOf(bodyFor(hers, 'e', 7, { giverFingerprint: carol.fingerprint }), hers.key)), { taken: 'completed' }, 'control: Carol\'s own set, as herself');
  assert.equal(await outPass(carol.fingerprint), hex(64, 'e'));
  assert.equal(await outPass(alice.fingerprint), null, 'Alice\'s side is untouched');
  assert.deepEqual(await sets(), [[alice.fingerprint, mine.passId, mine.key, 'waiting']]);
});

test('A4 a message on the OLD set while one waits fills in a missing pass for the old set only; the waiting set stays waiting', async () => {
  const { s1, s2 } = await oldSetAndWaitingSet();
  await loseOutbound();
  assert.deepEqual(await accept(await blobOf(bodyFor(s1, 'd', 51), s1.key)), { taken: 'stored' });
  assert.equal(await outPass(), hex(64, 'd'));
  assert.equal(await getPairKey(bob.fingerprint, alice.fingerprint), s1.key, 'the old set\'s key is still the pair key');
  assert.deepEqual(await sets(), [[alice.fingerprint, s2.passId, s2.key, 'waiting']]);
  assert.deepEqual((await issuedTo(alice.fingerprint)).sort(), [s1.passId, s2.passId].sort());
});

test('A5 a newer set whose giver number is LOWER still wins, because my own number in it is above the old set: the swap, and the old set goes on receiving, in the same commit', async () => {
  const { s1, s2 } = await oldSetAndWaitingSet();
  assert.deepEqual(await accept(await blobOf(bodyFor(s2, 'd', 3), s2.key)), { taken: 'completed' });
  const out = await getOutboundGatePass(bob.fingerprint, alice.fingerprint);
  assert.deepEqual([out?.pass, out?.seq], [hex(64, 'd'), 3], 'their number came as it was sent');
  assert.equal(await getPairKey(bob.fingerprint, alice.fingerprint), s2.key, 'the new set\'s key replaced the old one');
  assert.deepEqual(await sets(), [[alice.fingerprint, s1.passId, s1.key, 'leaving']]);
  assert.deepEqual(await issuedTo(alice.fingerprint), [s1.passId, s2.passId], 'the old set\'s pass still opens what is on its way');
  // The old set only receives now: a giver's message on it completes nothing.
  await refusedUnchanged(await blobOf(bodyFor(s1, 'e', 99), s1.key), 'unknown-set');
});

test('A6 a set is one unit: the waiting set\'s id with the old set\'s key, and the old set\'s id with the waiting set\'s key, write nothing', async () => {
  const { s1, s2 } = await oldSetAndWaitingSet();
  await refusedUnchanged(await blobOf(bodyFor(s2, 'd', 60), s1.key), 'bad-mac');
  await refusedUnchanged(await blobOf(bodyFor(s1, 'd', 60), s2.key), 'bad-mac');
  await refusedUnchanged(await blobOf(bodyFor({ passId: hex(32, '9') }, 'd', 60), s1.key), 'unknown-set');
  // A pass this owner issued to SOMEONE ELSE is not one of the sender's sets, even with the sender's own key.
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  const hers = await makeSet(carol.fingerprint);
  await refusedUnchanged(await blobOf(bodyFor(hers, 'd', 60), s1.key), 'unknown-set');
  assert.equal(await outPass(), hex(64, 'c'));
});

test('A6b a race on the lists: a newer pass, or the waiting set completed, between this message\'s read and its commit makes it decide again on the newer rows', async () => {
  const { s1, s2 } = await oldSetAndWaitingSet();
  await loseOutbound(); // the old set's pass is missing here, so a message on it is stored
  const racing = (inBetween: () => Promise<unknown>): GiverSetAcceptDeps => {
    let attempts = 0;
    return { ...realDeps, rows: async (...a) => {
      const x = await giverSetAcceptRows(...a);
      if ((attempts += 1) === 1) await inBetween(); // after this message's read, before its commit compares
      return x;
    } };
  };
  // Sequence 60 is read first; 70 commits in between: 60 must not land over it.
  const seventy = await blobOf(bodyFor(s1, 'e', 70), s1.key);
  assert.deepEqual(await accept(await blobOf(bodyFor(s1, 'd', 60), s1.key), racing(async () => assert.deepEqual(await accept(seventy), { taken: 'stored' }))), { taken: 'unchanged' });
  assert.equal(await outPass(), hex(64, 'e'));
  // A message on the old set is read first; the waiting set is completed in between: the old set only receives now, so the message is refused and the new pass stays.
  const completes = await blobOf(bodyFor(s2, 'f', 1), s2.key);
  assert.deepEqual(await accept(await blobOf(bodyFor(s1, 'd', 80), s1.key), racing(async () => assert.deepEqual(await accept(completes), { taken: 'completed' }))), { taken: null, why: 'unknown-set' });
  assert.equal(await outPass(), hex(64, 'f'));
  assert.equal(await getPairKey(bob.fingerprint, alice.fingerprint), s2.key);
});

test('A7 the sender blocked, latched or removed between send and receive: refused, nothing written', async () => {
  const s = await makeSet();
  const blob = await blobOf(bodyFor(s, 'c', 7), s.key); // sent while Alice was a contact
  const row = await getContactByFingerprint(bob.fingerprint, alice.fingerprint);
  assert.ok(row);
  await updateContact(row.id, { blocked: true } as never);
  await refusedUnchanged(blob, 'blocked');
  await updateContact(row.id, { blocked: false } as never);
  const ports = createBeaconPorts(bob.fingerprint);
  const pair = await ports.pairIdFor(alice.fingerprint);
  await ports.latch.setLatched(pair, 'local');
  await refusedUnchanged(blob, 'latched');
  await ports.latch.clearLatched(pair, 'local');
  assert.deepEqual(await accept(blob), { taken: 'completed' }, 'control: the same blob, once she is an open contact again');
});

test('A7b a sender who is not in the book at all (removed, or never added) is refused; a Block that lands between the read and the commit makes the retry refuse', async () => {
  const s = await makeSet();
  const blob = await blobOf(bodyFor(s, 'c', 7), s.key);
  const ports = createBeaconPorts(bob.fingerprint);
  let attempts = 0;
  const racing: GiverSetAcceptDeps = { ...realDeps, rows: async (...a) => {
    const x = await giverSetAcceptRows(...a);
    if ((attempts += 1) === 1) await ports.latch.setLatched(await ports.pairIdFor(alice.fingerprint), 'local'); // after the read, before the commit compares
    return x;
  } };
  assert.deepEqual(await accept(blob, racing), { taken: null, why: 'latched' });
  assert.equal(attempts, 1, 'the commit lost to the Block, and the second attempt refused before it built any row');
  assert.equal(await outPass(), null);
  assert.deepEqual(await sets(), [[alice.fingerprint, s.passId, s.key, 'waiting']]);
  // Never added: a message from Carol, who has no contact row, under a set planted for her.
  const hers = await makeSet(carol.fingerprint);
  await refusedUnchanged(await blobOf(bodyFor(hers, 'e', 7, { giverFingerprint: carol.fingerprint }), hers.key), 'not-a-contact');
  // Removed: Alice's row is deleted.
  await ports.latch.clearLatched(await ports.pairIdFor(alice.fingerprint), 'local');
  const row = await getContactByFingerprint(bob.fingerprint, alice.fingerprint);
  await removeContact((row as { id: string }).id);
  const refused = await accept(blob);
  assert.equal(refused.taken, null);
  assert.equal(await outPass(), null, 'nothing stored for a removed person');
});

test('A8 another identity opened before the commit: nothing written, in the static case and when the switch lands between the read and the commit', async () => {
  const s = await makeSet();
  const blob = await blobOf(bodyFor(s, 'c', 7), s.key);
  let attempts = 0;
  const racing: GiverSetAcceptDeps = { ...realDeps, rows: async (...a) => {
    const x = await giverSetAcceptRows(...a);
    if ((attempts += 1) === 1) await putRaw('active_fingerprint', carol.fingerprint); // another tab switched
    return x;
  } };
  assert.deepEqual(await accept(blob, racing), { taken: null, why: 'not-active-identity' });
  assert.equal(attempts, 1, 'the second attempt refused before it read the lists');
  await refusedUnchanged(blob, 'not-active-identity');
  await putRaw('active_fingerprint', bob.fingerprint);
  assert.equal(await outPass(), null);
  assert.equal(await getPairKey(bob.fingerprint, alice.fingerprint), null);
  assert.deepEqual(await sets(), [[alice.fingerprint, s.passId, s.key, 'waiting']]);
  assert.deepEqual(await accept(blob), { taken: 'completed' }, 'control: the owner is the active identity again');
});

test('A9 "not mutual" goes away in the commit that completes the set and only there: every refusal and every message on the old set leaves the state as it was', async () => {
  const s = await makeSet();
  assert.equal(await state(), 'waiting-for-their-pass');
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  const hers = await makeSet(carol.fingerprint);
  for (const blob of [
    await blobOf(bodyFor(s, 'c', 7), hers.key), // a tag under another key
    await blobOf(bodyFor({ passId: hex(32, '9') }, 'c', 7), s.key), // a set this owner does not hold
    await blobOf(bodyFor(s, 'c', 7, { joinerFingerprint: carol.fingerprint }), s.key), // addressed to someone else
  ]) {
    assert.equal((await accept(blob)).taken, null);
    assert.equal(await state(), 'waiting-for-their-pass');
  }
  let told = 0;
  const counting: GiverSetAcceptDeps = { ...realDeps, evidenceChanged: (o) => { told += 1; fireTrustEvidenceChange(o); } };
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key), counting), { taken: 'completed' });
  assert.equal(told, 1, 'the trust mirror is told once, after the commit');
  assert.equal(await state(), 'mutual');
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key), counting), { taken: 'unchanged' });
  assert.equal(told, 1, 'a duplicate tells nobody');
  // A second Grow waits beside the finished set: still mutual, and a message on the old set does not complete the new one.
  const s2 = await makeSet();
  assert.equal(await state(), 'mutual');
  await loseOutbound();
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 8), s.key), counting), { taken: 'stored' });
  assert.equal(told, 2);
  assert.deepEqual((await sets()).sort(), [[alice.fingerprint, s2.passId, s2.key, 'waiting'], [carol.fingerprint, hers.passId, hers.key, 'waiting']].sort());
});

test('A10 a body re-deposited to a third contact is refused there: it is addressed to the joiner, and both fingerprints are inside the tag', async () => {
  const s = await makeSet();
  const inner = encodeGiverSet(bodyFor(s, 'c', 7), s.key);
  // Carol's device: she holds Alice as a contact and a waiting set for her, and gets Bob's body sealed to HER.
  const openAsCarol: EnvelopeOpener = (pkg) => openMailboxEnvelope(pkg, carol.hybrid.secrets, carol.hybrid.myFp);
  await storeKey(carol.fingerprint, carol.privateKeyArmored, carol.passphrase);
  await setActiveFingerprint(carol.fingerprint);
  await initSessionKey('session-pass');
  await addContact(carol.fingerprint, card(alice, 'Alice'));
  const before = await rawAll();
  assert.deepEqual(await acceptGiverSet(carol.fingerprint, await sealTo(carol, inner), openAsCarol, own), { taken: null, why: 'not-for-me' });
  assert.equal(await rawAll(), before);
  // The same fields renamed to Carol cannot be made without the key: the tag no longer verifies under the set it names.
  let carols: JoinerSetDecision | 'leaving' | null = null;
  await commitExtra(() => joinerSetRows(carol.fingerprint, alice.fingerprint, makeFreshJoinerSet(), (d) => { carols = d; }));
  const set = carols as unknown as JoinerSetDecision;
  const renamed = encodeGiverSet(bodyFor(set, 'c', 7, { joinerFingerprint: carol.fingerprint }), s.key); // Bob's key, the only one the re-depositor could know
  assert.deepEqual(await acceptGiverSet(carol.fingerprint, await sealTo(carol, renamed), openAsCarol, own), { taken: null, why: 'bad-mac' });
  assert.equal(await getOutboundGatePass(carol.fingerprint, alice.fingerprint), null);
});

test('A11 the pair key, the tag key made from it and the pass appear in no log, no error, no result and no plain row', async () => {
  const s = await makeSet();
  const body = bodyFor(s, 'c', 7);
  const logged: string[] = [];
  const names = ['log', 'info', 'warn', 'error', 'debug'] as const;
  const real = names.map((n) => console[n]);
  names.forEach((n) => { console[n] = (...a: unknown[]) => { logged.push(a.map((x) => (x instanceof Error ? `${x.message} ${x.stack}` : typeof x === 'string' ? x : JSON.stringify(x))).join(' ')); }; });
  const results: GiverSetAcceptResult[] = [];
  const errors: string[] = [];
  try {
    results.push(await accept(await blobOf(body, hex(64, '5')))); // bad tag
    results.push(await accept(await blobOf(bodyFor({ passId: hex(32, '9') }, 'c', 7), s.key))); // unknown set
    results.push(await accept(await blobOf(body, s.key), { ...realDeps, commit: async () => { throw new Error('the store failed'); } })); // a store fault
    results.push(await accept(await blobOf(body, s.key))); // taken
    const message: GiverSetMessage = { peer: alice.fingerprint, setPassId: s.passId, passId: body.giverPassId, pass: body.giverPass, seq: 7, mailboxId: body.giverMailboxId };
    for (const bad of [{ ...message, pass: body.giverPass + 'zz' }, { ...message, peer: 'not-a-person' }, { ...message, setPassId: hex(32, '9') }]) {
      await giverSetAcceptRows(bob.fingerprint, bad, () => false, () => {}).then(() => assert.fail('refused'), (e) => errors.push(`${(e as Error).message} ${JSON.stringify(e)}`));
    }
    await giverSetAcceptRows(bob.fingerprint, { ...message, seq: 8 }, () => false, () => {}).then(() => assert.fail('refused'), (e) => errors.push(`${(e as Error).message} ${JSON.stringify(e)}`));
  } finally { names.forEach((n, i) => { console[n] = real[i]; }); }
  assert.deepEqual(results.map((r) => ('why' in r ? r.why : r.taken)), ['bad-mac', 'unknown-set', 'store-fault', 'completed']);
  const said = [...logged, ...errors, JSON.stringify(results)].join('\n');
  const secrets = [s.key, macKeyOf(s.key), s.pass, body.giverPass].flatMap(spellings);
  assert.equal(secrets.length, 12);
  for (const secret of secrets) assert.equal(said.includes(secret), false, 'a key or a pass was said');
  const rows = await rawAll();
  for (const secret of secrets) assert.equal(rows.includes(secret), false, 'a key or a pass is in a row outside a seal');
  assert.ok(errors.length === 4 && errors.every((e) => /nothing was (written|changed)/.test(e)), 'control: the four store refusals were collected');
  assert.ok(rows.includes(`gate_outbound:${bob.fingerprint}`), 'control: the rows that were read include the sealed outbound record');
});

// A failure planted at EACH single write: a value IndexedDB cannot store, at every position among the commit's own writes, inside the same transaction.
for (const road of ['completed', 'stored'] as const) {
  test(`A12 a planted failure at each single write leaves everything as it was (${road})`, async () => {
    let blob: string;
    if (road === 'completed') {
      const { s2 } = await oldSetAndWaitingSet();
      blob = await blobOf(bodyFor(s2, 'd', 3), s2.key);
    } else {
      const s = await makeSet();
      assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key)), { taken: 'completed' });
      await loseOutbound();
      blob = await blobOf(bodyFor(s, 'd', 8), s.key);
    }
    let writes = 1;
    for (let at = 0; at <= writes; at += 1) {
      const poisoned: GiverSetAcceptDeps = { ...realDeps, rows: async (...a): Promise<ContactWriteExtra> => {
        const x = await giverSetAcceptRows(...a);
        writes = x.ops.length;
        const ops = [...x.ops];
        ops.splice(Math.min(at, ops.length), 0, { store: 'settings', value: { key: 'planted-poison', value: () => 1 } } as never);
        return { expects: x.expects, ops };
      } };
      await refusedUnchanged(blob, 'store-fault', poisoned);
    }
    assert.equal(writes, road === 'completed' ? 3 : 1, `${road} writes ${writes} rows`);
    assert.deepEqual(await accept(blob), { taken: road }, 'control: the same message without the poison commits');
  });
}

test('A13 what is not a giver\'s set at all: another deposit, a blob for someone else, a blob over the size cap (never opened), a body of another size', async () => {
  const s = await makeSet();
  const good = await blobOf(bodyFor(s, 'c', 7), s.key);
  assert.ok(good.length < GIVER_SET_BLOB_MAX, `a real blob (${good.length} characters) is under the cap`);
  let opened = 0;
  const counting: EnvelopeOpener = async (pkg) => { opened += 1; return open(pkg); };
  const run = (blob: string) => acceptGiverSet(bob.fingerprint, blob, counting, own);
  const inner = encodeGiverSet(bodyFor(s, 'c', 7), s.key);
  const over = JSON.stringify({ ...JSON.parse(good), ct: 'A'.repeat(GIVER_SET_BLOB_MAX) });
  assert.deepEqual(await run(over), { taken: null, why: 'not-this-type' });
  assert.deepEqual(await run('-----BEGIN PGP MESSAGE-----'), { taken: null, why: 'not-this-type' });
  assert.deepEqual(await run(123 as never), { taken: null, why: 'not-this-type' });
  assert.equal(opened, 0, 'none of those reached the opener');
  for (const [what, blob] of [
    ['sealed to someone else', await blobOf(bodyFor(s, 'c', 7), s.key, carol)],
    ['one byte longer inside the seal', await sealTo(bob, inner + ' ')],
    ['one byte shorter inside the seal', await sealTo(bob, inner.slice(0, -1))],
    ['a later version', await sealTo(bob, inner.replace('svrnty-giver-set-v1', 'svrnty-giver-set-v2'))],
    ['a tampered ciphertext', good.replace(/"ct":"(.)/, (_m, c: string) => `"ct":"${c === 'A' ? 'B' : 'A'}`)],
    ['another deposit', await sealTo(bob, JSON.stringify({ type: 'svrnty-receipt-v1', note_id: 'n', code: 'delivered', tag: hex(64, 'a') }))],
  ] as const) assert.deepEqual(await run(blob), { taken: null, why: 'not-this-type' }, what);
  assert.equal(inner.length, GIVER_SET_WIRE_BYTES);
  assert.equal(await outPass(), null);
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, good, async () => { throw new Error('the opener failed'); }, own), { taken: null, why: 'not-this-type' }, 'a throwing opener is not a throw');
  assert.deepEqual(await run(good), { taken: 'completed' }, 'control');
});

test('A13b the same accept from a body that is already opened: the address check, the refusals and the one commit are the same; nothing is opened here', async () => {
  const s = await makeSet();
  const wireOf = (body: GiverSetBody, key: string) => { const w = parseGiverSetWire(encodeGiverSet(body, key)); assert.ok(w); return w; };
  const take = (body: GiverSetBody, key: string) => acceptGiverSetWire(bob.fingerprint, wireOf(body, key), own, realDeps);
  const before = await rawAll();
  assert.deepEqual(await take(bodyFor(s, 'c', 7, { joinerFingerprint: carol.fingerprint }), s.key), { taken: null, why: 'not-for-me' });
  assert.deepEqual(await take(bodyFor(s, 'c', 7), hex(64, '5')), { taken: null, why: 'bad-mac' });
  assert.deepEqual(await take(bodyFor({ passId: hex(32, '9') }, 'c', 7), s.key), { taken: null, why: 'unknown-set' });
  assert.deepEqual(await take(bodyFor(s, 'c', 7, { giverFingerprint: carol.fingerprint }), s.key), { taken: null, why: 'not-a-contact' });
  assert.equal(await rawAll(), before, 'no refusal wrote a row');
  // One field changed after the parse (what a caller could do by mistake): the tag no longer covers it.
  assert.deepEqual(await acceptGiverSetWire(bob.fingerprint, { ...wireOf(bodyFor(s, 'c', 7), s.key), giverPass: hex(64, 'd') }, own, realDeps), { taken: null, why: 'bad-mac' });
  // The origin changed after the parse is the same mistake: it is inside the tag, so this reads as a bad tag, never as "another relay".
  assert.deepEqual(await acceptGiverSetWire(bob.fingerprint, { ...wireOf(bodyFor(s, 'c', 7), s.key), relayOrigin: OTHER_ORIGIN }, own, realDeps), { taken: null, why: 'bad-mac' });
  assert.equal(await rawAll(), before);
  assert.deepEqual(await take(bodyFor(s, 'c', 7), s.key), { taken: 'completed' });
  assert.deepEqual(await take(bodyFor(s, 'c', 7), s.key), { taken: 'unchanged' });
  assert.equal(await outPass(), hex(64, 'c'));
});

test('A14 the store refuses on its own: a locked session, a malformed message and an unreadable record throw; a refusal is a GiverSetRefused; none writes', async () => {
  const s = await makeSet();
  const message: GiverSetMessage = { peer: alice.fingerprint, setPassId: s.passId, passId: hex(32, 'c'), pass: hex(64, 'c'), seq: 7, mailboxId: 'mbx2_' + hex(64, 'c') };
  const before = await rawAll();
  let asked: string[] = [];
  const no = (k: string) => { asked.push(k); return false; };
  await assert.rejects(giverSetAcceptRows(bob.fingerprint, message, no, () => {}), (e: unknown) => e instanceof GiverSetRefused && e.why === 'bad-mac');
  assert.deepEqual(asked, [s.key], 'the tag check is asked once, with the named set\'s key');
  for (const bad of [{ ...message, mailboxId: 'mbx_' + hex(64, 'c') }, { ...message, seq: -1 }, { ...message, setPassId: 'x' }, { ...message, passId: hex(31, 'c') }]) {
    asked = [];
    await assert.rejects(giverSetAcceptRows(bob.fingerprint, bad, no, () => {}), /not a giver's set/);
    assert.deepEqual(asked, []);
  }
  assert.equal(await rawAll(), before, 'no refusal wrote a row');
  await putRaw(`second_sets:${bob.fingerprint}`, 'garbage');
  const planted = await rawAll();
  await assert.rejects(giverSetAcceptRows(bob.fingerprint, message, () => true, () => {}), /unreadable/);
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key)), { taken: null, why: 'store-fault' });
  assert.equal(await rawAll(), planted, 'an unreadable record is never written over');
  lockSession();
  await assert.rejects(giverSetAcceptRows(bob.fingerprint, message, () => true, () => {}), /locked/i);
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key)), { taken: null, why: 'store-fault' });
  assert.equal(await rawAll(), planted, 'a locked session writes nothing');
});

// ── The relay origin: a set from another relay is refused, and says so ─────────────────────────────────────────────────────────────────────────────────────
test('A15 a set whose tag verifies but whose sender is on ANOTHER relay is refused with its own reason and nothing of it is stored: on the waiting set, on the current set, as a duplicate; the compare is exact and is against this device\'s own origin', async () => {
  const s = await makeSet();
  const from = (relayOrigin: string, fill: string, seq: number) => blobOf(bodyFor(s, fill, seq, { relayOrigin }), s.key);
  const waiting = async () => (ok(await readSecondSets(bob.fingerprint)) as SecondSetEntry[]).map(undated);
  await refusedUnchanged(await from(OTHER_ORIGIN, 'c', 7), 'other-relay', { ...realDeps, elsewhere: async () => { throw new Error('disk'); } });
  assert.deepEqual(await waiting(), [{ peer: alice.fingerprint, passId: s.passId, key: s.key, state: 'waiting' }]);
  assert.deepEqual(await accept(await from(OTHER_ORIGIN, 'c', 7)), { taken: null, why: 'other-relay' });
  assert.deepEqual(await waiting(), [{ peer: alice.fingerprint, passId: s.passId, key: s.key, state: 'waiting', elsewhere: true }], 'one word is kept, on the set that waits');
  await refusedUnchanged(await from(OTHER_ORIGIN, 'c', 7), 'other-relay'); // said once
  assert.deepEqual(await sets(), [[alice.fingerprint, s.passId, s.key, 'waiting']], 'the set still waits');
  assert.equal(await outPass(), null);
  assert.deepEqual(await accept(await from(ORIGIN, 'c', 7)), { taken: 'completed' }, 'the same set from this relay is taken');
  await refusedUnchanged(await from(OTHER_ORIGIN, 'd', 8), 'other-relay'); // a newer pass on the current set
  await refusedUnchanged(await from(OTHER_ORIGIN, 'c', 7), 'other-relay'); // what would be a duplicate from this relay
  // Exact: another scheme, another port, a sub-domain, a longer and a shorter host are each another relay.
  for (const near of ['http://relay.example', 'https://relay.example:8443', 'https://www.relay.example', 'https://relay.example.org', 'https://relay.exampl', 'https://relay.example.']) {
    await refusedUnchanged(await from(near, 'd', 8), 'other-relay');
  }
  assert.equal(await outPass(), hex(64, 'c'), 'none of them replaced the pass');
  // The origin compared with is the one THIS device gives: on a device that is on the other relay the two answers swap.
  const elsewhere = (blob: string) => acceptGiverSet(bob.fingerprint, blob, open, () => OTHER_ORIGIN);
  const before = await rawAll();
  assert.deepEqual(await elsewhere(await from(ORIGIN, 'd', 8)), { taken: null, why: 'other-relay' });
  assert.equal(await rawAll(), before);
  await loseOutbound();
  assert.deepEqual(await elsewhere(await from(OTHER_ORIGIN, 'd', 8)), { taken: 'stored' });
  assert.equal(await outPass(), hex(64, 'd'));
});

test('A15b "another relay" is said only for a body whose tag VERIFIED: an unverified body naming another relay gets the ordinary refusal; the store is told no, and the trust mirror nothing', async () => {
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  const s = await makeSet();
  const other = bodyFor(s, 'c', 7, { relayOrigin: OTHER_ORIGIN });
  // Every refusal here runs over the real deps: a word kept for one of them would show as a changed row.
  await refusedUnchanged(await blobOf(other, hex(64, '5')), 'bad-mac'); // a key the sender does not hold
  await refusedUnchanged(await blobOf(bodyFor({ passId: hex(32, '9') }, 'c', 7, { relayOrigin: OTHER_ORIGIN }), s.key), 'unknown-set');
  await refusedUnchanged(await blobOf({ ...other, giverFingerprint: carol.fingerprint }, s.key), 'unknown-set'); // Carol is a contact, the set is not hers
  await refusedUnchanged(await blobOf({ ...other, giverFingerprint: hex(64, '4') }, s.key), 'not-a-contact');
  const row = await getContactByFingerprint(bob.fingerprint, alice.fingerprint);
  assert.ok(row);
  await updateContact(row.id, { blocked: true } as never);
  await refusedUnchanged(await blobOf(other, s.key), 'blocked'); // a good tag, but who sent it is judged first
  await updateContact(row.id, { blocked: false } as never);
  // The good tag: the tag check itself answers yes, the store is told NO (so it writes nothing), and the reason is the relay.
  const answers: boolean[] = [];
  let told = 0;
  const watching: GiverSetAcceptDeps = {
    ...realDeps,
    rows: (o, m, macOk, decided) => giverSetAcceptRows(o, m, (k) => { const yes = macOk(k); answers.push(yes); return yes; }, decided),
    evidenceChanged: () => { told += 1; },
  };
  const kept: unknown[][] = [];
  await refusedUnchanged(await blobOf(other, s.key), 'other-relay', { ...watching, elsewhere: async (...a) => { kept.push(a); } });
  assert.deepEqual(kept, [[bob.fingerprint, alice.fingerprint, s.passId]], 'the word is kept for this set, and for none of the refusals above');
  assert.deepEqual(answers, [false], 'asked once, with the named set\'s key, and answered no');
  assert.equal(told, 0, 'nothing changed, so the mirror is told nothing');
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key), watching), { taken: 'completed' }, 'control: the same set from this relay');
  assert.deepEqual(answers, [false, true]);
  assert.equal(told, 1);
});

test('A15c a device that does not know its own relay origin (none, not in the one spelling, or its source throws) decides nothing: the store is not asked and nothing is written', async () => {
  const s = await makeSet();
  const blob = await blobOf(bodyFor(s, 'c', 7), s.key);
  let asked = 0;
  const counting: GiverSetAcceptDeps = { ...realDeps, rows: (...a) => { asked += 1; return giverSetAcceptRows(...a); } };
  const before = await rawAll();
  const sources: Array<[string, () => string | null]> = [
    ['none', () => null], ['empty', () => ''], ['with a path', () => ORIGIN + '/'], ['in capitals', () => 'HTTPS://RELAY.EXAMPLE'], ['no scheme', () => 'relay.example'],
    ['not a string', () => 7 as never], ['a source that throws', () => { throw new Error('no window'); }],
  ];
  for (const [what, source] of sources) {
    assert.deepEqual(await acceptGiverSet(bob.fingerprint, blob, open, source, counting), { taken: null, why: 'own-origin-unknown' }, what);
  }
  // Also for a set that names another relay: with no origin of its own the device cannot say "another", so it says it does not know.
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, await blobOf(bodyFor(s, 'c', 7, { relayOrigin: OTHER_ORIGIN }), s.key), open, () => null, counting), { taken: null, why: 'own-origin-unknown' });
  assert.equal(asked, 0, 'the store was never asked');
  assert.equal(await rawAll(), before, 'nothing was written');
  // What is not for this owner stays "not for me" whatever the device knows.
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, await blobOf(bodyFor(s, 'c', 7, { joinerFingerprint: carol.fingerprint }), s.key), open, () => null, counting), { taken: null, why: 'not-for-me' });
  let asks = 0;
  assert.deepEqual(await acceptGiverSet(bob.fingerprint, blob, open, () => { asks += 1; return ORIGIN; }, counting), { taken: 'completed' }, 'control: the same blob once the origin is known');
  assert.equal(asks, 1, 'the origin is asked once per message');
  assert.equal(asked, 1);
});

// ── The giver's leaving set (this device is the GIVER here: Bob admitted Carol's first set, then her second) ──────────────────────────────────────────────
const carried = (k: string) => ({ pass: hex(64, k), passId: hex(32, k), seq: 1, mailboxId: 'mbx2_' + hex(64, k), pairKey: hex(63, k) + '0' });
async function giverWithLeavingSet(): Promise<{ oldPass: string; newPass: string; oldKey: string; newKey: string }> {
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  const arrival = (nonce: string) => ({ fingerprint: carol.fingerprint, inviteNonce: nonce, publicKeyArmored: carol.publicKeyArmored });
  const roads: string[] = [];
  await commitExtra(() => giverSetRows(bob.fingerprint, arrival('nonce-1'), carried('c'), (d) => roads.push(d)));
  const [oldPass] = await issuedTo(carol.fingerprint);
  await commitExtra(() => giverSetRows(bob.fingerprint, arrival('nonce-2'), carried('d'), (d) => roads.push(d)));
  assert.deepEqual(roads, ['new', 'new-leaving']);
  const newPass = (await issuedTo(carol.fingerprint)).find((p) => p !== oldPass) as string;
  return { oldPass, newPass, oldKey: carried('c').pairKey, newKey: carried('d').pairKey };
}
const retire = async (passId: string, poisonAt?: number): Promise<boolean | null> => {
  let last: boolean | null = null;
  await commitExtra(async () => {
    const x = await leavingSetRetireRows(bob.fingerprint, passId, (r) => { last = r; });
    if (poisonAt === undefined) return x;
    const ops = [...x.ops];
    ops.splice(poisonAt, 0, { store: 'settings', value: { key: 'planted-poison', value: () => 1 } } as never);
    return { expects: x.expects, ops };
  });
  return last;
};

/** What the owner made for this person: a stamp in either place, the level, and whether a grant names them. */
async function ownerMade(peer: HybridRecipient) {
  const c = (await getContactByFingerprint(bob.fingerprint, peer.fingerprint)) as unknown as Record<string, unknown>;
  const g = await readTrustGrants(bob.fingerprint);
  return { stamp: [c.owner_verify, (c.metadata as Record<string, unknown>)?.owner_verify].some((x) => x != null), level: c.trust_level, trusted: c.trusted ?? null, grant: g.state === 'ok' && g.value.includes(peer.fingerprint) };
}
const ALL = { stamp: true, level: 'trusted', trusted: null, grant: true };
const NONE = { stamp: false, level: 'known', trusted: null, grant: false };
/** Alice and Carol are both linked, verified and trusted. */
async function linkedVerifiedTrusted(): Promise<void> {
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  for (const [p, fill] of [[alice, 'c'], [carol, '7']] as const) {
    const s = await makeSet(p.fingerprint);
    assert.deepEqual(await accept(await blobOf(bodyFor(s, fill, 50, { giverFingerprint: p.fingerprint }), s.key)), { taken: 'completed' });
    const id = (await getContactByFingerprint(bob.fingerprint, p.fingerprint))!.id;
    await ownerVerifyContact(id, 'in_person', p.fingerprint);
    await updateContact(id, { trust_level: 'trusted' } as never);
    await grantTrust(bob.fingerprint, p.fingerprint);
  }
  assert.deepEqual([await ownerMade(alice), await ownerMade(carol)], [ALL, ALL], 'control: both were made');
}

test('V1 the sheet said the link is made anew: the set that completes it takes off Verify and Trust in the same commit, for this person only, and the rest of the row stays', async () => {
  await linkedVerifiedTrusted();
  await updateContact((await getContactByFingerprint(bob.fingerprint, alice.fingerprint))!.id, (c) => ({ metadata: { ...c.metadata, notes: 'met at the lake' } }) as never);
  const before = (await getContactByFingerprint(bob.fingerprint, alice.fingerprint))!;
  const [old] = await issuedTo(alice.fingerprint);
  const s = await makeSet(alice.fingerprint, true);
  assert.deepEqual(await ownerMade(alice), ALL, 'the Accept alone ends nothing: the old link still works');
  const told: string[] = [];
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 3), s.key), { ...realDeps, contactChanged: (id) => { told.push(id); } }), { taken: 'completed' });
  assert.deepEqual([await ownerMade(alice), await ownerMade(carol)], [NONE, ALL]);
  assert.equal(await outPass(), hex(64, 'd'));
  assert.deepEqual([(await sets()).map((e) => [e[1], e[3]]), await issuedTo(alice.fingerprint)], [[[old, 'leaving']], [old, s.passId]]);
  const after = (await getContactByFingerprint(bob.fingerprint, alice.fingerprint))!;
  assert.deepEqual([after.id, after.name, after.public_key, (after.metadata as { notes?: string }).notes], [before.id, 'Alice', before.public_key, 'met at the lake']);
  assert.deepEqual(told, [before.id]);
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 3), s.key)), { taken: 'unchanged' }, 'the same message again');
});

test('V2 not told, nothing ends: a set accepted without the line only swaps; another message on the current set ends nothing either', async () => {
  await linkedVerifiedTrusted();
  const s = await makeSet();
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 3), s.key)), { taken: 'completed' });
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'e', 4), s.key)), { taken: 'unchanged' });
  assert.deepEqual(await ownerMade(alice), ALL);
});

test('V3 the line said at a second Accept of the same invite marks the set that waits already; an Accept without it never takes the mark off; the set itself stays the same', async () => {
  await linkedVerifiedTrusted();
  const first = await makeSet(alice.fingerprint, false, 'i1');
  const again = await makeSet(alice.fingerprint, true, 'i1');
  const third = await makeSet(alice.fingerprint, false, 'i1');
  assert.deepEqual([again.passId, again.reused, third.passId, third.reused], [first.passId, true, first.passId, true]);
  assert.deepEqual(await accept(await blobOf(bodyFor(first, 'd', 3), first.key)), { taken: 'completed' });
  assert.deepEqual(await ownerMade(alice), NONE);
});

test('V4 a wrong tag, a block, or a failed commit on a marked set ends nothing; an unreadable grants record goes', async () => {
  await linkedVerifiedTrusted();
  const s = await makeSet(alice.fingerprint, true);
  const good = await blobOf(bodyFor(s, 'd', 3), s.key);
  await refusedUnchanged(await blobOf(bodyFor(s, 'd', 3), hex(64, '1')), 'bad-mac');
  await refusedUnchanged(good, 'store-fault', { ...realDeps, commitEnding: (o, p, b) => endVerifyAndTrustWithin(o, p, async () => { await b(); throw new Error('disk'); }) });
  assert.deepEqual(await ownerMade(alice), ALL);
  await putRaw(`trust_grants:${bob.fingerprint}`, 'not a sealed record');
  assert.deepEqual(await accept(good), { taken: 'completed' });
  assert.equal((await readTrustGrants(bob.fingerprint)).state, 'absent');
  assert.equal((await ownerMade(alice)).stamp, false);
});

test('V5 the mark lives and dies with its set: a fresh set in the place of one whose pass is gone does not take it over', async () => {
  await linkedVerifiedTrusted();
  await _writeSecondSetsForTests(bob.fingerprint, [{ peer: alice.fingerprint, passId: hex(32, '9'), key: hex(64, '9'), state: 'waiting', anew: true }]);
  const s = await makeSet();
  assert.notEqual(s.passId, hex(32, '9'));
  assert.deepEqual((ok(await readSecondSets(bob.fingerprint)) as SecondSetEntry[]).map(undated), [{ peer: alice.fingerprint, passId: s.passId, key: s.key, state: 'waiting' }]);
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'd', 3), s.key)), { taken: 'completed' });
  assert.deepEqual(await ownerMade(alice), ALL);
});

test('V6 the page says "another server" only for the person whose proven answer came from there, only while pass exchange is on, and no longer once the link completes', async () => {
  await addContact(bob.fingerprint, card(carol, 'Carol'));
  await makeSet(carol.fingerprint);
  const s = await makeSet();
  const says = (peer: string, live = true) => linkIsElsewhere(bob.fingerprint, peer, () => live);
  assert.equal(await says(alice.fingerprint), false);
  await accept(await blobOf(bodyFor(s, 'c', 7, { relayOrigin: OTHER_ORIGIN }), s.key));
  assert.deepEqual([await says(alice.fingerprint), await says(carol.fingerprint), await says(alice.fingerprint, false), await linkIsElsewhere(bob.fingerprint, alice.fingerprint)], [true, false, false, false]);
  assert.deepEqual(await accept(await blobOf(bodyFor(s, 'c', 7), s.key)), { taken: 'completed' });
  assert.equal(await says(alice.fingerprint), false);
  // Two invites: the older one's answer came from another server. The newer Accept, waiting or completed, takes the sentence off the page.
  const older = await makeSet();
  await accept(await blobOf(bodyFor(older, 'd', 7, { relayOrigin: OTHER_ORIGIN }), older.key));
  assert.equal(await says(alice.fingerprint), true);
  const newer = await makeSet();
  assert.equal(await says(alice.fingerprint), false, 'the newer one waits, and nothing is known about it yet');
  assert.deepEqual(await accept(await blobOf(bodyFor(newer, 'e', 7), newer.key)), { taken: 'completed' });
  assert.equal(await says(alice.fingerprint), false, 'the older set is still there until her first message, and says nothing');
  assert.deepEqual((await sets()).filter((e) => e[1] === older.passId).length, 1, 'control: it is still there');
  lockSession();
  assert.equal(await says(alice.fingerprint), false, 'locked: nothing is claimed');
  assert.equal(LINK_ELSEWHERE, "This link came from a different svrnty server, so it couldn't be finished. For now this app can only link with people on its own server.");
});

test('L1 the giver\'s leaving set goes with the first ordinary message under the pass of the NEW set: its entry and its pass, in one commit; under the old pass, or one I never issued, it stays', async () => {
  const g = await giverWithLeavingSet();
  assert.deepEqual(await sets(), [[carol.fingerprint, g.oldPass, g.oldKey, 'leaving']]);
  const before = await rawAll();
  assert.equal(await retire(g.oldPass), false, 'a message under the leaving set\'s own pass proves nothing');
  assert.equal(await retire(hex(32, '9')), false);
  assert.equal(await rawAll(), before, 'nothing was written');
  for (const at of [0, 1, 2]) {
    await assert.rejects(retire(g.newPass, at));
    assert.equal(await rawAll(), before, `poison at write ${at}: nothing changed`);
  }
  assert.equal(await retire(g.newPass), true);
  assert.deepEqual(await sets(), []);
  assert.deepEqual(await issuedTo(carol.fingerprint), [g.newPass], 'the leaving set\'s pass left the book; the new one stays');
  assert.equal(await getPairKey(bob.fingerprint, carol.fingerprint), g.newKey);
  assert.equal(await outPass(carol.fingerprint), carried('d').pass, 'the outbound pass is untouched');
  const after = await rawAll();
  assert.equal(await retire(g.newPass), false, 'no leaving set: nothing to retire');
  assert.equal(await rawAll(), after);
});

test('L3 a set that is leaving is neither waiting nor current: a message that names it is refused under either key; the current set beside it still knows its own', async () => {
  const g = await giverWithLeavingSet();
  const from = (passId: string, fill: string, seq: number, key: string) => blobOf(bodyFor({ passId }, fill, seq, { giverFingerprint: carol.fingerprint }), key);
  await refusedUnchanged(await from(g.oldPass, 'e', 9, g.newKey), 'unknown-set');
  await refusedUnchanged(await from(g.oldPass, 'e', 9, g.oldKey), 'unknown-set');
  assert.deepEqual(await accept(await from(g.newPass, 'e', 9, g.newKey)), { taken: 'unchanged' }, 'control: the current set, under its key');
  assert.deepEqual(await sets(), [[carol.fingerprint, g.oldPass, g.oldKey, 'leaving']], 'the leaving entry is untouched by an accept');
});

test('L2 retiring refuses an owner who is not the active identity and a locked session; a message under the pass of a waiting set retires nothing', async () => {
  const g = await giverWithLeavingSet();
  const before = await rawAll();
  await putRaw('active_fingerprint', carol.fingerprint);
  await assert.rejects(retire(g.newPass), /open identity/);
  await putRaw('active_fingerprint', bob.fingerprint);
  assert.equal(await rawAll(), before);
  const waiting = await makeSet(alice.fingerprint);
  let last: boolean | null = null;
  await commitExtra(() => leavingSetRetireRows(bob.fingerprint, waiting.passId, (r) => { last = r; }));
  assert.equal(last, false);
  assert.deepEqual((await sets()).filter((e) => e[0] === alice.fingerprint), [[alice.fingerprint, waiting.passId, waiting.key, 'waiting']]);
  lockSession();
  await assert.rejects(leavingSetRetireRows(bob.fingerprint, g.newPass, () => {}), /locked/i);
});

// ── Dark: nothing shipped calls any of this ───────────────────────────────────────────────────────────────────────────────────────────────────────────────
const ROOT = join(__dirname, '..', '..', '..');
/** Every source file of the repository that is not a test: the app's pages and routes, src, scripts and the root files. */
function shipped(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) shipped(p, out);
    else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(name) && !/\.(test|spec)\.[a-z]+$/.test(name)) out.push(p);
  }
  return out;
}

test('D1 no shipped file imports the new modules except each other, and no shipped file names the new store functions except the store and the accept', () => {
  const all = shipped(ROOT);
  const importers = (base: string) => {
    const re = new RegExp(`(?:from|import|require\\()\\s*\\(?\\s*['"\`][^'"\`]*${base}['"\`]`);
    return all.filter((f) => re.test(readFileSync(f, 'utf8'))).map((f) => relative(ROOT, f)).sort();
  };
  assert.deepEqual(importers('giver-set-wire'), ['src/lib/sync/consume-mailbox.ts', 'src/lib/sync/live-book-poll.ts', 'src/lib/sync/send-giver-set.ts', 'src/lib/trust/giver-set-accept.ts'], 'consume: the type only');
  assert.deepEqual(importers('giver-set-accept'), ['src/lib/sync/live-book-poll.ts'], 'the seam of the v2 cycle, built only with a gate; the v2 flag is a constant false');
  assert.deepEqual(importers('send-giver-set'), ['src/lib/trust/giver-set-again.ts'], 'the one door to the send, behind isPassExchangeLive');
  const naming = (word: string) => all.filter((f) => new RegExp(`\\b${word}\\b`).test(readFileSync(f, 'utf8'))).map((f) => relative(ROOT, f)).sort();
  assert.deepEqual(naming('giverSetAcceptRows'), ['src/lib/identity/client-store.ts', 'src/lib/trust/giver-set-accept.ts']);
  assert.deepEqual(naming('leavingSetRetireRows'), ['src/lib/identity/client-store.ts']);
  assert.deepEqual(naming('giverSetToSend'), ['src/lib/identity/client-store.ts', 'src/lib/sync/send-giver-set.ts', 'src/lib/trust/giver-set-again.ts'], 'the send names it in a comment and takes it injected; the door hands it over');
  // The body has ONE writer, and only the dark send calls it; the type's name is spelled in the wire module alone, so no other file can build such a body by hand.
  assert.deepEqual(naming('encodeGiverSet'), ['src/lib/sync/send-giver-set.ts', 'src/lib/trust/giver-set-wire.ts']);
  assert.deepEqual(all.filter((f) => readFileSync(f, 'utf8').includes('svrnty-giver-set')).map((f) => relative(ROOT, f)).sort(), ['src/lib/sync/wire-types.ts', 'src/lib/trust/giver-set-wire.ts'], 'wire-types: a comment that says why the type is not routed on the v1 mailbox');
  assert.deepEqual(naming('acceptGiverSet'), ['src/lib/trust/giver-set-accept.ts']);
  assert.deepEqual(naming('acceptGiverSetWire'), ['src/lib/sync/live-book-poll.ts', 'src/lib/trust/giver-set-accept.ts']);
  assert.ok(importers('claim-gates').length > 0, 'control: the scan finds importers when there are some');
  assert.ok(all.some((f) => relative(ROOT, f).startsWith('app/')) && all.some((f) => relative(ROOT, f).startsWith('scripts/')), 'control: the pages and the scripts are scanned too');
});
