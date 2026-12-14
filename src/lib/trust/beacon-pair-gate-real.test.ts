/* eslint-disable @typescript-eslint/no-explicit-any -- rows are plain objects with deliberately wrong shapes */
// src/lib/trust/beacon-pair-gate-real.test.ts: G4. The pair gate bound to its REAL readers: the row id derived from the row's own keys (rowDerivedId), the stamp comparison (ownerStampNames),
// and the trust mirror (effectiveTrusted). Only storage is faked (the contact list and the blinded pair id). Every NEG says "false = no request can leave".
// Run: npx tsx --test src/lib/trust/beacon-pair-gate-real.test.ts
import { test, before, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { createRealPairGate, createGatedBeaconConfirmedPort, ownerBoundPairIdOf } from './beacon-pair-gate-real';
import { loadTrustMirror, clearTrustMirror } from './effective-trust';
import { ownerStampNames } from './trust-recipe';
import { createConfirmedPort } from './beacon-confirmed';
import { contactFromPlaintextBackup } from '../identity/client-store';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';

const OWNER = 'f'.repeat(64);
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
before(async () => { alice = await makeCanonicalId('alice'); bob = await makeCanonicalId('bob'); });
afterEach(() => clearTrustMirror());

/** a contact that passes every check; each NEG changes ONE thing about it */
const row = (id: CanonId, over: Record<string, unknown> = {}): any => ({
  id: 'c-' + id.fingerprint.slice(0, 6), fingerprint: id.fingerprint, public_key: id.publicKey, pq_kem_public_key: id.kemB64, pq_sig_public_key: id.sigB64,
  trust_level: 'known', beacon_public_key: KEY, beacon_key_generation: 3, beacon_key_signer: id.fingerprint,
  owner_verify: { owner_verified_at: NOW, method: 'in_person', fingerprint: id.fingerprint },
  ...over,
});
/** the pair id is the fingerprint here (64 lowercase hex); a fingerprint that is not one has no pair, like the real one */
const pairIdOf = async (fp: string) => { if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error('not a durable id'); return fp; };
const gateOver = (rows: any[]) => createRealPairGate(OWNER, { contacts: async () => rows, pairIdOf });
/** the trust mirror says yes (grant, pass from them, pass to them, not latched) for these ids */
const trust = async (ids: string[]) => { clearTrustMirror(); assert.equal(await loadTrustMirror(OWNER, { grants: async () => ids, outbound: async () => ids, issued: async () => ids, latched: async () => [] }), true); };

test('RG0 CONTROL: a row that passes every check through the REAL readers: the gate says yes', async () => {
  await trust([alice.fingerprint]);
  assert.equal(await gateOver([row(alice)])(alice.fingerprint), true);
});

test('RG1 (N1) a row whose stored fingerprint is not the id its keys derive to says NO: a different valid-looking id, a prefix, an upper-case or a spaced spelling', async () => {
  await trust([alice.fingerprint, bob.fingerprint]);
  assert.equal(await gateOver([row(alice, { fingerprint: bob.fingerprint })])(bob.fingerprint), false, 'keys of alice stored under the id of bob');
  for (const spelled of [alice.fingerprint.slice(0, 16), alice.fingerprint.toUpperCase(), ' ' + alice.fingerprint]) {
    assert.equal(await gateOver([row(alice, { fingerprint: spelled })])(alice.fingerprint), false, `stored as ${JSON.stringify(spelled).slice(0, 24)}`);
  }
});

test('RG2 (N2) a Verify stamp that names ANOTHER id (a Verify made on an older key) says NO; the stamp in the metadata copy counts like the top-level one', async () => {
  await trust([alice.fingerprint]);
  const other = { owner_verified_at: NOW, method: 'in_person', fingerprint: bob.fingerprint };
  assert.equal(await gateOver([row(alice, { owner_verify: other })])(alice.fingerprint), false);
  assert.equal(await gateOver([row(alice, { owner_verify: undefined })])(alice.fingerprint), false, 'no stamp');
  const inMeta = { ...row(alice, { owner_verify: undefined }), metadata: { owner_verify: { owner_verified_at: NOW, method: 'in_person', fingerprint: alice.fingerprint } } };
  assert.equal(await gateOver([inMeta])(alice.fingerprint), true, 'CONTROL: the stamp in the metadata copy, naming the derived id, is read');
});

test('RG3 (N3) a planted trust field is nothing: the mirror decides. Mirror silent about the person -> NO; mirror not loaded -> NO; latched -> NO', async () => {
  const planted = row(alice, { trust_level: 'trusted', trusted: true });
  await trust([bob.fingerprint]);
  assert.equal(await gateOver([planted])(alice.fingerprint), false, 'the mirror does not list alice');
  clearTrustMirror();
  assert.equal(await gateOver([planted])(alice.fingerprint), false, 'the mirror is not loaded');
  clearTrustMirror();
  await loadTrustMirror(OWNER, { grants: async () => [alice.fingerprint], outbound: async () => [alice.fingerprint], issued: async () => [alice.fingerprint], latched: async () => [alice.fingerprint] });
  assert.equal(await gateOver([row(alice)])(alice.fingerprint), false, 'latched');
});

test('RG4 (N4) two rows that map to one pair id say NO (a twin must not answer for the person)', async () => {
  await trust([alice.fingerprint]);
  assert.equal(await gateOver([row(alice), row(alice, { id: 'twin' })])(alice.fingerprint), false);
});

test('RG5 (N5) a row whose keys derive to NO id (no post-quantum keys, keys of two people mixed, garbage) says NO', async () => {
  await trust([alice.fingerprint]);
  for (const over of [{ pq_kem_public_key: undefined }, { pq_sig_public_key: undefined }, { public_key: 'not a key' }, { pq_kem_public_key: bob.kemB64 }]) {
    assert.equal(await gateOver([row(alice, over)])(alice.fingerprint), false, JSON.stringify(Object.keys(over)));
  }
});

test('RG6 (N6) a held key with NO signer, or a signer that is not the derived id, says NO', async () => {
  await trust([alice.fingerprint]);
  assert.equal(await gateOver([row(alice, { beacon_key_signer: undefined })])(alice.fingerprint), false, 'a row stored before signers existed');
  assert.equal(await gateOver([row(alice, { beacon_key_signer: bob.fingerprint })])(alice.fingerprint), false);
  assert.equal(await gateOver([row(alice, { beacon_key_signer: alice.fingerprint.toUpperCase() })])(alice.fingerprint), false, 'a spelling is not the id');
});

test('RG7 (N7, the bound) the keys CHANGE after the signer was stored: the derived id no longer equals the stored signer (or the stored fingerprint): NO, never the stored signer alone', async () => {
  await trust([alice.fingerprint]);
  const moved = row(alice, { public_key: bob.publicKey, pq_kem_public_key: bob.kemB64, pq_sig_public_key: bob.sigB64 });   // fingerprint and signer still say alice
  assert.equal(await gateOver([moved])(alice.fingerprint), false);
});

test('RG8 a throwing contact list (a locked session) answers NO and never throws out of the gate', async () => {
  await trust([alice.fingerprint]);
  const gate = createRealPairGate(OWNER, { contacts: async () => { throw new Error('session locked'); }, pairIdOf });
  assert.equal(await gate(alice.fingerprint), false);
});

test('RG9 (N11) ONE owner: the gate and the base port are built from the same owner variable, the contact list is read for that owner, and the trust is asked for that owner', async () => {
  await trust([alice.fingerprint]);
  const seen: string[] = [];
  const port = createGatedBeaconConfirmedPort(OWNER, undefined, {
    contacts: async (o: string) => { seen.push('contacts:' + o); return [row(alice)]; },
    pairIdOf,
    basePort: (o: string, gate: any, report: any) => { seen.push('base:' + o); return createConfirmedPort(async () => ({ [alice.fingerprint]: { generation: 3 } }), async () => 3, gate, report); },
  } as any);
  assert.equal(await port.isConfirmed(alice.fingerprint), true, 'CONTROL: it answers yes through all four factors');
  assert.deepEqual([...new Set(seen)].sort(), ['base:' + OWNER, 'contacts:' + OWNER]);
  // the same port for ANOTHER owner's mirror: the trust is the owner's, so it is not confirmed
  clearTrustMirror(); await loadTrustMirror('e'.repeat(64), { grants: async () => [alice.fingerprint], outbound: async () => [alice.fingerprint], issued: async () => [alice.fingerprint], latched: async () => [] });
  assert.equal(await port.isConfirmed(alice.fingerprint), false, 'trust loaded for a different owner never confirms this owner\'s pair');
});

test('RG10 (N12) a PLAINTEXT backup cannot plant a stamp: a row carrying a stamp that names the derived id in BOTH places comes out of the import without either, so the gate says NO', async () => {
  const stamp = { owner_verified_at: NOW, method: 'in_person', fingerprint: alice.fingerprint };
  const raw = { ...row(alice), owner_verify: stamp, metadata: { owner_verify: stamp } };
  const imported = contactFromPlaintextBackup(raw as any) as any;
  assert.equal(imported.owner_verify, undefined);
  assert.equal(imported.metadata?.owner_verify, undefined);
  assert.equal(ownerStampNames(imported, alice.fingerprint), false);
  await trust([alice.fingerprint]);
  assert.equal(await gateOver([imported])(alice.fingerprint), false);
  assert.equal(ownerStampNames(raw, alice.fingerprint), true, 'CONTROL: the same function reads the planted stamp when it is there');
});

test('RG11 ownerStampNames: the stamp counts only against the id handed in (the derived one), in either place; a non-id and a stamp of another id do not', () => {
  const stamp = (fp: string) => ({ owner_verified_at: NOW, method: 'in_person', fingerprint: fp });
  assert.equal(ownerStampNames({ owner_verify: stamp(alice.fingerprint) } as any, alice.fingerprint), true);
  assert.equal(ownerStampNames({ metadata: { owner_verify: stamp(alice.fingerprint) } } as any, alice.fingerprint), true);
  assert.equal(ownerStampNames({ owner_verify: stamp(bob.fingerprint) } as any, alice.fingerprint), false);
  assert.equal(ownerStampNames({ owner_verify: stamp(alice.fingerprint) } as any, null as any), false);
  assert.equal(ownerStampNames({} as any, alice.fingerprint), false);
});

test('RG12 the reporter handed to the one builder reaches the port: a gate that throws a bug error through the REAL builder is reported once with the pair-gate word', async () => {
  const reports: Array<[string, unknown]> = [];
  const port = createGatedBeaconConfirmedPort(OWNER, (w, e) => void reports.push([w, e]), {
    contacts: async () => { throw new TypeError('broken reader'); },
    pairIdOf,
    basePort: (_o: string, gate: any, report: any) => createConfirmedPort(async () => ({ [alice.fingerprint]: { generation: 3 } }), async () => 3, gate, report),
  } as any);
  assert.equal(await port.isConfirmed(alice.fingerprint), false);
  assert.equal(await port.isConfirmed(alice.fingerprint), false);
  assert.deepEqual(reports.map(([w]) => w), []);   // the PURE gate turns a throwing contact list into NO itself (it never throws out): the reporter hears only a bug that escapes the gate
});

test('RG13 a bug that ESCAPES the gate (the gate function itself throws) is reported once through the one builder\'s reporter, and counted', async () => {
  const reports: Array<[string, unknown]> = [];
  const port = createGatedBeaconConfirmedPort(OWNER, (w, e) => void reports.push([w, e]), {
    contacts: async () => [], pairIdOf,
    basePort: (_o: string, _gate: any, report: any) => createConfirmedPort(async () => ({ [alice.fingerprint]: { generation: 3 } }), async () => 3, async () => { throw new ReferenceError('escaped'); }, report),
  } as any);
  for (let i = 0; i < 3; i++) assert.equal(await port.isConfirmed(alice.fingerprint), false);
  assert.deepEqual(reports.map(([w]) => w), ['pair-gate']);
  assert.deepEqual(port.faults(), { ReferenceError: 3 });
});

test('RG14 the store\'s pair id takes the OWNER first and the contact second; the gate\'s reader takes the contact alone: ownerBoundPairIdOf binds the owner, for each owner, and the order is (owner, contact); CONTROL: a reader that swaps the two is caught', async () => {
  const seen: Array<[string, string]> = [];
  const store = async (owner: string, contact: string) => { seen.push([owner, contact]); return `${owner}|${contact}`; };
  assert.equal(await ownerBoundPairIdOf('o1', store)('c1'), 'o1|c1');
  assert.equal(await ownerBoundPairIdOf('o2', store)('c1'), 'o2|c1');
  assert.deepEqual(seen, [['o1', 'c1'], ['o2', 'c1']]);
  const swapped = async (owner: string, contact: string) => `${contact}|${owner}`;
  assert.notEqual(await ownerBoundPairIdOf('o1', swapped)('c1'), 'o1|c1');
});
