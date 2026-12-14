/* eslint-disable @typescript-eslint/no-explicit-any -- deliberately wrong inputs */
// src/lib/trust/beacon-row-id.test.ts — G2: the full id a contact row's OWN stored keys hash to (never a stored spelling, never a claim).
// Run: npx tsx --test src/lib/trust/beacon-row-id.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { rowDerivedId, rowKeysOf, sameRowKeys } from './beacon-row-id';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';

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
let a: CanonId, b: CanonId;
before(async () => { a = await makeCanonicalId('alice'); b = await makeCanonicalId('bob'); });

test('RI1 the id is the full 64-hex id the row\'s keys hash to, whatever fingerprint string the row stores', async () => {
  const row = { fingerprint: 'whatever-was-stored', public_key: a.publicKey, pq_kem_public_key: a.kemB64, pq_sig_public_key: a.sigB64 };
  assert.equal(await rowDerivedId(row), a.fingerprint);
  assert.match(String(await rowDerivedId(row)), /^[0-9a-f]{64}$/);
  const prefixed = { ...row, fingerprint: a.fingerprint.slice(0, 16) };
  assert.equal(await rowDerivedId(prefixed), a.fingerprint, 'a prefix on the row does not change the answer');
});

test('RI2 a row whose keys are missing, mixed from two people, not a key, or not full length derives to NO id (null), and the function never throws', async () => {
  const good = { public_key: a.publicKey, pq_kem_public_key: a.kemB64, pq_sig_public_key: a.sigB64 };
  const bad: any[] = [
    {}, undefined, null,
    { ...good, pq_kem_public_key: undefined }, { ...good, pq_sig_public_key: undefined }, { ...good, public_key: undefined },
    { ...good, public_key: 'not a key' }, { ...good, pq_kem_public_key: 'AAAA' }, { ...good, pq_sig_public_key: '' },
    { ...good, pq_kem_public_key: 42 }, { ...good, public_key: 42 },
  ];
  for (const r of bad) assert.equal(await rowDerivedId(r), null, JSON.stringify(r)?.slice(0, 60));
  // keys of two different people give the id of THAT mix, which is nobody's stored fingerprint
  const mixed = await rowDerivedId({ ...good, pq_kem_public_key: b.kemB64 });
  assert.notEqual(mixed, a.fingerprint);
  assert.notEqual(mixed, b.fingerprint);
});

test('RI3 it is the one derivation: a row of bob\'s keys derives to bob\'s id, not alice\'s (CONTROL for RI1)', async () => {
  assert.equal(await rowDerivedId({ public_key: b.publicKey, pq_kem_public_key: b.kemB64, pq_sig_public_key: b.sigB64 }), b.fingerprint);
  assert.notEqual(a.fingerprint, b.fingerprint);
});

test('RI4 rowKeysOf takes exactly the three key strings (nothing else, nothing that is not a string); sameRowKeys is strict equality of all three and false when any is missing', () => {
  const r = { fingerprint: 'f', name: 'n', public_key: 'PK', pq_kem_public_key: 'KEM', pq_sig_public_key: 'SIG', beacon_key_signer: 'x' };
  assert.deepEqual(rowKeysOf(r), { public_key: 'PK', pq_kem_public_key: 'KEM', pq_sig_public_key: 'SIG' });
  assert.deepEqual(rowKeysOf({ public_key: 42, pq_kem_public_key: 'KEM' } as any), { public_key: undefined, pq_kem_public_key: 'KEM', pq_sig_public_key: undefined });
  assert.deepEqual(rowKeysOf(undefined), { public_key: undefined, pq_kem_public_key: undefined, pq_sig_public_key: undefined });
  const k = rowKeysOf(r);
  const renamed = { ...r, name: 'other' };
  assert.equal(sameRowKeys(k, rowKeysOf(renamed)), true, 'CONTROL: only the keys count');
  for (const f of ['public_key', 'pq_kem_public_key', 'pq_sig_public_key']) assert.equal(sameRowKeys(k, rowKeysOf({ ...r, [f]: 'changed' })), false, `${f} changed`);
  assert.equal(sameRowKeys(rowKeysOf({}), rowKeysOf({})), false, 'a row with no keys is the same as nothing: never "unchanged"');
  assert.equal(sameRowKeys(k, undefined as any), false);
});
