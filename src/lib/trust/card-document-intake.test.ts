// src/lib/trust/card-document-intake.test.ts
// Real signed cards, the real classifier, the real decision; only the row and the reader of the own key are made up here.
// Run: npx tsx --test src/lib/trust/card-document-intake.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { cardDocumentAllowed } from './card-document-intake';
import type { OwnBeacon } from './beacon-contact-key';
import { signIdentityCard } from '../identity/identity-card-sign';
import type { ContactRecord } from '../identity/client-store';
import type { IdentityCard } from '../format/envelope';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';
import { beaconPublicKey } from '../crypto/beacon-key';
import { GENERATION_FLOOR } from '../crypto/beacon-generation';

const G = (n: number) => GENERATION_FLOOR + n;
interface Id { fingerprint: string; publicKey: string; privateKey: string; passphrase: string; kem: string; sig: string }
async function makeId(name: string): Promise<Id> {
  const passphrase = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }], passphrase, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const unlocked = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, publicKey, privateKey, passphrase, kem: uint8ToBase64(pq.kem.publicKey), sig: uint8ToBase64(pq.signing.publicKey) };
}

let ann: Id, bo: Id, KEY_A: string, KEY_B: string;
before(async () => { [ann, bo, KEY_A, KEY_B] = await Promise.all([makeId('ann'), makeId('bo'), beaconPublicKey(BigInt('111111')), beaconPublicKey(BigInt('222222'))]); });
const cardOf = (id: Id, over: Record<string, unknown> = {}) => signIdentityCard({
  version: '1.1', type: 'identity-exchange', created_at: '2026-11-09T00:00:00.000Z',
  identity: { fingerprint: id.fingerprint, display_name: 'Ann', public_key: id.publicKey, email: 'ann@example.test', pq_sig_public_key: id.sig, pq_kem_public_key: id.kem, next_authority_commitment: '', ...over },
} as IdentityCard, id.privateKey, id.passphrase);
const row = (over: Partial<ContactRecord> = {}) => ({ id: 'r', fingerprint: ann.fingerprint, public_key: ann.publicKey, pq_kem_public_key: ann.kem, pq_sig_public_key: ann.sig, ...over }) as ContactRecord;
const own = (o: OwnBeacon = { state: 'readable', publicKey: undefined }) => async () => o;
const ask = (fresh: ContactRecord, card: unknown, pin: string | null = null, reader = own()) => cardDocumentAllowed(fresh, { card, authorityPin: pin }, reader);

test('a card that fits the row lets the document in: no beacon key at all, a first key, the same key again, a newer one', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: ann.fingerprint };
  assert.equal(await ask(row(), await cardOf(ann)), true);
  assert.equal(await ask(row(), await cardOf(ann, { beacon_public_key: KEY_A, beacon_key_generation: G(5) })), true);
  assert.equal(await ask(row(held), await cardOf(ann, { beacon_public_key: KEY_A, beacon_key_generation: G(5) })), true);
  assert.equal(await ask(row(held), await cardOf(ann, { beacon_public_key: KEY_B, beacon_key_generation: G(6) })), true);
});

test('another key at the generation the row holds is loud: no document', async () => {
  const card = await cardOf(ann, { beacon_public_key: KEY_B, beacon_key_generation: G(5) });
  assert.equal(await ask(row({ beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: ann.fingerprint }), card), false);
  assert.equal(await ask(row(), card), true, 'control: the same card, a row that holds no key');
});

test('a card signed by somebody else than the row\'s own keys name is loud: no document', async () => {
  const card = await cardOf(bo, { beacon_public_key: KEY_A, beacon_key_generation: G(5) });
  assert.equal(await ask(row(), card), false);
  assert.equal(await ask(row({ fingerprint: bo.fingerprint, public_key: bo.publicKey, pq_kem_public_key: bo.kem, pq_sig_public_key: bo.sig }), card), true, 'control: the row of the signer');
});

test('the pin on the card and the one on the row, both there and different: no document, and nothing else is asked', async () => {
  const card = await cardOf(ann);
  let asked = 0;
  const reader = async (): Promise<OwnBeacon> => { asked++; return { state: 'readable', publicKey: undefined }; };
  assert.equal(await ask(row({ next_authority_commitment: 'a'.repeat(64) }), card, 'b'.repeat(64), reader), false);
  assert.equal(asked, 0);
  assert.equal(await ask(row({ next_authority_commitment: 'a'.repeat(64) }), card, 'a'.repeat(64), reader), true);
  assert.equal(await ask(row(), card, 'b'.repeat(64), reader), true);
  assert.equal(await ask(row({ next_authority_commitment: 'a'.repeat(64) }), card, null, reader), true);
});

test('a reader that throws is not an answer', async () => {
  await assert.rejects(ask(row(), await cardOf(ann), null, async () => { throw new Error('locked'); }), /locked/);
});
