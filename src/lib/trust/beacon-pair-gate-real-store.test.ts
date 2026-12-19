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
import { beaconPairIdFor, indexViewFor, initSessionKey, lockSession, migrateIndexKeysForOwner, setIndexMigrationLocksForTests } from '../identity/client-store';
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

// ── ONE index view per gate check ──────────────────────────────────────────────────────────────────────────────────────────────────────
// Before this change the gate asked the store for each contact's pair id separately, and every ask built its own index view (a settings-row read and a key derivation each). The gate now builds ONE
// view per check (a local of the check, never kept) and takes every contact's pair id from it. The seam `indexView` defaults to the REAL indexViewFor; an injected pairIdOf still wins.
const hex64 = (i: number) => i.toString(16).padStart(64, '0');
const bareRow = (i: number): any => ({ id: 'c-' + i, fingerprint: hex64(i + 1) });   // a contact the gate only has to map to a pair id (it fails the later checks: fine, this counts reads)
const countingView = () => {
  const c = { builds: 0, pairIdCalls: 0 };
  const indexView = (o: string) => { c.builds++; const v = indexViewFor(o); return { pairIdFor: (d: string) => { c.pairIdCalls++; return v.pairIdFor(d); } }; };
  return { c, indexView };
};

for (const n of [1, 50]) {
  test(`GV1 a gate check builds ONE index view and asks it once per contact (${n} contact${n === 1 ? '' : 's'}); a view per contact again would fail this`, async () => {
    const rows = Array.from({ length: n }, (_, i) => bareRow(i));
    const { c, indexView } = countingView();
    const gate = createRealPairGate(OWNER, { contacts: async () => rows, indexView } as any);
    const target = await beaconPairIdFor(OWNER, rows[n - 1].fingerprint);   // a pair id the walk reaches only at the END of the list
    await gate(target);
    assert.equal(c.builds, 1, `one view for the whole check at ${n} contact(s)`);
    assert.equal(c.pairIdCalls, n, 'and every contact\'s pair id came from THAT view (a seam that is built but not asked would pass the line above)');
    await gate(target);
    assert.equal(c.builds, 2, 'a second check builds its own view (one per check, not one ever)');
  });
}

test('GV3 a view never outlives its check: the owner\'s index key moves between two checks of the SAME gate, and the second check follows the new key', async () => {
  const O3 = 'd'.repeat(64);
  const trustO3 = async (ids: string[]) => { clearTrustMirror(); assert.equal(await loadTrustMirror(O3, { grants: async () => ids, outbound: async () => ids, issued: async () => ids, latched: async () => [] }), true); };
  await trustO3([alice.fingerprint]);
  const gate = createRealPairGate(O3, { contacts: async () => [row(alice)] });   // ONE gate for both checks; the real default view
  const before = await beaconPairIdFor(O3, alice.fingerprint);   // blinded under the SHARED key: this owner has not moved yet
  assert.equal(await gate(before), true, 'before the move: the shared-key id names the contact');
  assert.equal((await migrateIndexKeysForOwner(O3)).outcome, 'migrated', 'the owner\'s index key moves (the real migration)');
  const after = await beaconPairIdFor(O3, alice.fingerprint);
  assert.notEqual(after, before, 'CONTROL: the move changed the pair id (else this test proves nothing)');
  assert.equal(await gate(after), true, 'the second check follows the NEW key');
  assert.equal(await gate(before), false, 'and the old id no longer names the contact (a view kept from the first check would still answer on the old key)');
});

test('GV4 an injected pairIdOf still wins: no view is built and the injected reader decides', async () => {
  const { c, indexView } = countingView();
  const seen: string[] = [];
  const gate = createRealPairGate(OWNER, { contacts: async () => [row(alice), row(bob)], pairIdOf: async (fp: string) => { seen.push(fp); return 'inj-' + fp.slice(0, 6); }, indexView } as any);
  await trust([alice.fingerprint, bob.fingerprint]);
  assert.equal(await gate('inj-' + alice.fingerprint.slice(0, 6)), true, 'the injected reader\'s id names Alice');
  assert.deepEqual(seen, [alice.fingerprint, bob.fingerprint], 'the gate walks every contact and asked the injected reader for each');
  assert.equal(c.builds, 0, 'no view was built when a reader is injected');
});

test('GV6 a view that cannot be built is NO, never a throw, and never the old per-contact path', async () => {
  await trust([alice.fingerprint, bob.fingerprint]);
  const mine = await beaconPairIdFor(OWNER, alice.fingerprint);
  const gate = createRealPairGate(OWNER, { contacts: async () => [row(alice), row(bob)], indexView: () => { throw new Error('view refused'); } } as any);
  assert.equal(await gate(mine), false, 'a failing view reads NO even for the pair id the real store would have answered YES to');
});

test('GV7 a session lock in the MIDDLE of a check still answers NO: the view holds the owner\'s key for the whole walk, so the lock hook that clears the trust mirror is what stops the answer', async () => {
  await import('./effective-trust-store');   // registers the lock hook (the hook lists are append-only; this is the only test that needs it)
  await trust([alice.fingerprint, bob.fingerprint]);
  const mine = await beaconPairIdFor(OWNER, alice.fingerprint);
  const contacts = async () => [row(alice), row(bob)];
  // CONTROL: the same gate with no lock answers YES, so the NO below is the lock's doing
  assert.equal(await createRealPairGate(OWNER, { contacts })(mine), true, 'CONTROL: no lock during the check');
  await trust([alice.fingerprint, bob.fingerprint]);   // the control may have been the last reader: load the mirror again
  let asked = 0;
  const lockingView = (o: string) => { const v = indexViewFor(o); return { pairIdFor: async (d: string) => { const id = await v.pairIdFor(d); if (++asked === 1) lockSession(); return id; } }; };
  const answer = await createRealPairGate(OWNER, { contacts, indexView: lockingView } as any)(mine);
  assert.equal(asked, 2, 'the walk carried on to the second contact AFTER the lock: the lock really came in the middle of the check');
  assert.equal(answer, false, 'a lock during the walk answers NO: the lock cleared the trust mirror, and the trust answer is read after the walk');
  await initSessionKey(PASS);   // unlock again for anything after this test
});
