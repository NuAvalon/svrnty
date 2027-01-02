// src/lib/identity/reseal-real-phone.test.ts
// A phone filled by the app's OWN code: sign-up, people, stops, passes. The plan of a password change (reseal-plan.ts) is carried out on its storage, the app is locked and unlocked with the new
// password, and every reader must answer what it answered before. The old password opens nothing any more.
// BOUND: what this phone holds is in `readAll`; the kinds it has no row of are held by reseal-plan.test.ts. The commit here is a plain write: locks, fence and epoch belong to the change itself.
// Run: npx tsx --test src/lib/identity/reseal-real-phone.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { browser, password, setup } from './own-document-test-kit';
import { deriveContactCryptoKeys } from './contact-crypto';
import { personIdsOfRow } from '../trust/admit-person';
import { mintFixtureOwner } from './owner-keys-test-fixture';
import { planReseal, type PasswordKeys, type PlanRow } from './reseal-plan';

const NEW = 'another synthetic passphrase';
const hex = (c: string) => c.repeat(64);
const GONE = hex('3'), PAIRED = hex('4');
let ANN = '', BEN = ''; // two people with real keys: the store keeps an id only when the keys prove it

const withDb = async <T>(run: (d: IDBDatabase) => Promise<T>): Promise<T> => {
  const d = await new Promise<IDBDatabase>((ok, no) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
  try { return await run(d); } finally { d.close(); }
};
const everyRow = () => withDb(async (d) => {
  const out: PlanRow[] = [];
  for (const name of Array.from(d.objectStoreNames)) {
    const s = d.transaction(name).objectStore(name);
    const [keys, rows] = await Promise.all([s.getAllKeys(), s.getAll()].map((q) => new Promise<unknown[]>((ok, no) => { q.onsuccess = () => ok(q.result as unknown[]); q.onerror = () => no(q.error); })));
    keys.forEach((key, i) => out.push({ store: name, key: String(key), row: rows[i] as Record<string, unknown> }));
  }
  return out;
});
async function keysFrom(passphrase: string, salt: Uint8Array): Promise<PasswordKeys> {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const session = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salt as BufferSource, iterations: 600_000, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const label = new TextEncoder().encode('svrnty/enc-b/hmac-master-salt/v1');
  const names = await deriveContactCryptoKeys(passphrase, new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...label, ...salt]))));
  return { session, names };
}

/** What the app's readers say, in a form that can be compared. */
async function readAll(fp: string) {
  const people = (await store.getAllContacts(fp)).sort((a, b) => a.id.localeCompare(b.id));
  const latch = store.blockLatchPortsFor(fp);
  const root = await store.loadMailboxAuthRoot(fp);
  return structuredClone({
    people,
    found: [(await store.getContactByFingerprint(fp, ANN))?.id, (await store.getContactByFingerprint(fp, BEN))?.id],
    book: await store.getContactBookIntegrity(fp),
    key: await store.loadKey(fp),
    pq: await store.loadPQKeys(fp),
    vault: await store.loadVault(fp),
    shards: await store.loadShards(fp),
    mailbox: await store.loadDeviceMailbox(fp),
    root,
    fileKey: await store.loadFileKey(fp),
    beaconKey: await store.readBeaconKeyRecord(fp),
    document: await store.ownDocument(fp),
    blocked: await store.getSuppressionRecord(fp),
    stops: await Promise.all([ANN, BEN, GONE, PAIRED].map(async (p) => latch.latch.kindOf(await latch.pairIdFor(p), 'local'))),
    pairKeys: await Promise.all([ANN, PAIRED].map((p) => store.getPairKey(fp, p))),
    passes: await store.readIssuedGatePasses(fp),
    outbound: await store.getOutboundGatePass(fp, ANN),
    confirmed: Object.values(await store.readBeaconConfirmed(fp)),
    lens: await store.readLensGrantBook(fp),
    held: await store.readHeldShards(fp),
    knowClock: await store.createKnowClockPorts(fp).read(),
    install: await store.getInstall(fp),
  });
}

test('R1 filled by the app, changed, unlocked with the new password: every reader answers as before, and the old password opens nothing', async () => {
  store.setIndexMigrationLocksForTests({ request: async (_name, _options, cb) => cb({}) }); // a browser's lock manager, which this runtime lacks: the one-time index move needs it
  const { fp } = await setup(() => browser.generateIdentity({ name: 'A Phone', email: 'phone@x.test' }, { unlockPassphrase: password, twoHalfKeys: true }));
  await store.initSessionKey(password);
  const [ann, ben] = [await mintFixtureOwner(), await mintFixtureOwner()];
  [ANN, BEN] = [ann.fingerprint, ben.fingerprint];
  for (const [name, k] of [['Ann', ann], ['Ben', ben]] as const) {
    await store.addContact(fp, { fingerprint: k.fingerprint, name, email: `${name}@x.test`, public_key: k.publicKey, pq_kem_public_key: k.identity.post_quantum.kem_public_key, pq_sig_public_key: k.identity.post_quantum.sig_public_key });
  }
  await store.setSuppressionRecord(fp, { global: false, groups: [], persons: [BEN] });
  await store.recordRemovedContact(fp, GONE);
  const stops = store.blockLatchPortsFor(fp);
  for (const p of [BEN, GONE, PAIRED]) await stops.latch.setLatched(await stops.pairIdFor(p), 'local');
  await store.setPairKey(fp, ANN, hex('a'));
  await store.setPairKey(fp, PAIRED, hex('b'));
  await store.issueGatePass(fp, ANN);
  await store.setOutboundGatePass(fp, { peer: ANN, passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: `mbx2_${'ef'.repeat(32)}`, seq: 1 }, async () => false);
  await store.markBeaconPairConfirmed(fp, ANN, 1);
  await store.storeShards(fp, { threshold: 2, total: 3, shards: [] } as never);
  await store.ensureBeaconKeyRecord(fp);
  await store.writeLensGrantBook(fp, '{"v":1}');
  await store.storeHeldShard(fp, { owner_fingerprint: ANN, owner_name: 'Ann', shard: { index: 1 }, threshold: 2, total: 3 } as never);
  const clock = store.createKnowClockPorts(fp);
  assert.equal(await clock.read(), null);
  await clock.write(1_800_000_000_000);

  await store.initSessionKey(password);
  const before = await readAll(fp);
  assert.deepEqual(before.stops.map((s) => s !== null), [false, true, true, true], 'the stops are there before');
  assert.deepEqual(before.people.map((p) => [p.name, p.fingerprint]).sort(), [['Ann', ANN], ['Ben', BEN]]);
  assert.equal(before.held.held.length, 1);
  assert.equal(before.passes.state, 'ok');
  const missing = Object.entries(before).filter(([, v]) => v === null || v === undefined || ['none', 'locked', 'unreadable'].includes((v as { state?: string }).state ?? String(v))).map(([name]) => name);
  assert.deepEqual(missing, [], 'this phone holds one of each');

  store.lockSession();
  const rows = await everyRow();
  const salt = rows.find((r) => r.key === 'key_encryption_salt')!.row.value as string;
  const bytes = Uint8Array.from(atob(salt), (c) => c.charCodeAt(0));
  const plan = await planReseal({
    rows, old: await keysFrom(password, bytes), fresh: await keysFrom(NEW, bytes), salt, now: Date.now(),
    records: [...store.OWNER_SEALED_SETTINGS, ...store.OWNER_SEALED_CACHES], personIds: personIdsOfRow, personOfDocument: () => null, meetAnswerSealedAs: () => null,
  });
  assert.ok(plan.ok, JSON.stringify(plan));
  assert.deepEqual([plan.kept, plan.leftOut, plan.damagedBooks, plan.untouchedOwners], [{}, {}, [], 0]);
  await withDb((d) => new Promise<void>((ok, no) => {
    const tx = d.transaction(Array.from(d.objectStoreNames), 'readwrite');
    for (const x of plan.deletes) tx.objectStore(x.store).delete(x.key);
    for (const w of plan.writes) tx.objectStore(w.store).put(w.row);
    tx.oncomplete = () => ok(); tx.onabort = () => no(tx.error);
  }));

  await store.initSessionKey(NEW);
  assert.equal(store.isOwnerVerifiedBySession(fp), true, 'the unlock takes the new password');
  assert.deepEqual(await readAll(fp), before);

  store.lockSession();
  await store.initSessionKey(password);
  assert.equal(store.isOwnerVerifiedBySession(fp), false, 'the old password opens nothing');
  store.lockSession();
});
