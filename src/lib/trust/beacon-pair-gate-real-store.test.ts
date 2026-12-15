/* eslint-disable @typescript-eslint/no-explicit-any -- rows are plain objects */
// src/lib/trust/beacon-pair-gate-real-store.test.ts: the pair gate's DEFAULT pair-id reader against the REAL client store.
// beacon-pair-gate-real.test.ts injects its own pair-id reader everywhere, so it never touches the default; the store's pair id takes the owner first, and a default that handed it the
// contact alone (or the two the wrong way round, or another owner) went unseen there. Here createRealPairGate(owner) gets ONLY its contact list injected: the pair id comes from the real
// store (fake-indexeddb, a test double) under the owner's own index key.
// Run: npx tsx --test src/lib/trust/beacon-pair-gate-real-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { createRealPairGate } from './beacon-pair-gate-real';
import { loadTrustMirror, clearTrustMirror } from './effective-trust';
import { beaconPairIdFor, initSessionKey, lockSession, migrateIndexKeysForOwner, setIndexMigrationLocksForTests } from '../identity/client-store';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';

const OWNER = 'f'.repeat(64);
const OTHER_OWNER = 'e'.repeat(64);
const PASS = 'pair-gate-real-store-passphrase';
const NOW = '2026-12-12T20:00:00.000Z';
const KEY = 'beacon-public-key-b64';

interface CanonId { fingerprint: string; publicKey: string; kemB64: string; sigB64: string }
async function makeCanonicalId(name: string): Promise<CanonId> {
  const pass = 'pw-' + name;
  const { privateKey: priv, publicKey: pub } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: priv });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, publicKey: pub, kemB64: uint8ToBase64(pq.kem.publicKey), sigB64: uint8ToBase64(pq.signing.publicKey) };
}
let alice: CanonId, bob: CanonId;
before(async () => {
  alice = await makeCanonicalId('alice'); bob = await makeCanonicalId('bob');
  lockSession();
  await initSessionKey(PASS);   // the store's pair id needs an unlocked session
  // Until an owner's one-time index move has run, every owner is blinded under the SHARED index key and two owners get the same pair id: move both owners to their own keys first
  // (the move needs a lock manager; this one grants every request, nothing else runs here).
  setIndexMigrationLocksForTests({ request: async (_name, _options, cb) => cb({}) });
  for (const o of [OWNER, OTHER_OWNER]) assert.equal((await migrateIndexKeysForOwner(o)).outcome, 'migrated', 'the owner\'s index key move ran');
});
after(() => setIndexMigrationLocksForTests(undefined));
afterEach(() => clearTrustMirror());

/** a contact that passes every check of the gate */
const row = (id: CanonId): any => ({
  id: 'c-' + id.fingerprint.slice(0, 6), fingerprint: id.fingerprint, public_key: id.publicKey, pq_kem_public_key: id.kemB64, pq_sig_public_key: id.sigB64,
  trust_level: 'known', beacon_public_key: KEY, beacon_key_generation: 3, beacon_key_signer: id.fingerprint,
  owner_verify: { owner_verified_at: NOW, method: 'in_person', fingerprint: id.fingerprint },
});
const trust = async (ids: string[]) => { clearTrustMirror(); assert.equal(await loadTrustMirror(OWNER, { grants: async () => ids, outbound: async () => ids, issued: async () => ids, latched: async () => [] }), true); };

test('RG15 the gate\'s DEFAULT pair-id reader, over the real store: only the contact list is injected; the owner\'s own pair id for a contact says YES, another owner\'s pair id for the same contact says NO, and so does the bare fingerprint', { timeout: 120_000 }, async () => {
  await trust([alice.fingerprint, bob.fingerprint]);
  const mine = await beaconPairIdFor(OWNER, alice.fingerprint);
  const mineBob = await beaconPairIdFor(OWNER, bob.fingerprint);
  const theirs = await beaconPairIdFor(OTHER_OWNER, alice.fingerprint);
  // the control that makes the rest mean something: the id is blinded (not the fingerprint), differs per contact, and differs per OWNER
  assert.match(mine, /^[0-9a-f]{64}$/);
  assert.notEqual(mine, alice.fingerprint, 'the pair id is blinded, not the fingerprint');
  assert.notEqual(mine, mineBob, 'one id per contact');
  assert.notEqual(mine, theirs, 'one id per owner: another owner\'s key blinds the same contact to another id');
  const gate = createRealPairGate(OWNER, { contacts: async () => [row(alice), row(bob)] });   // NO pairIdOf: the default under test
  assert.equal(await gate(mine), true, 'the owner\'s own pair id for a contact that passes every check');
  assert.equal(await gate(mineBob), true, 'and for the other contact');
  assert.equal(await gate(theirs), false, 'another owner\'s pair id for the same contact');
  assert.equal(await gate(alice.fingerprint), false, 'the bare fingerprint is not a pair id');
  assert.equal(await gate('0'.repeat(64)), false, 'an id that names no contact');
});
