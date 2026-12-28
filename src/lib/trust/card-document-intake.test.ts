// src/lib/trust/card-document-intake.test.ts
// Real signed cards, the real classifier, the real decision; only the row and the reader of the own key are made up here.
// Run: npx tsx --test src/lib/trust/card-document-intake.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { cardDocumentAllowed } from './card-document-intake';
import type { OwnBeacon } from './beacon-contact-key';
import { signIdentityCard } from '../identity/identity-card-sign';
import { buildInvitePackage, buildMeetBlock, deriveMeetingKeys, newMeetingRoot, type InvitePackage } from '../invite/meeting';
import type { ContactRecord } from '../identity/client-store';
import type { IdentityCard } from '../format/envelope';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';
import { beaconPublicKey } from '../crypto/beacon-key';
import { GENERATION_FLOOR } from '../crypto/beacon-generation';

const G = (n: number) => GENERATION_FLOOR + n;
interface Id { fingerprint: string; publicKey: string; privateKey: string; passphrase: string; kem: string; sig: string; sigSecret: Uint8Array }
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
  return { fingerprint, publicKey, privateKey, passphrase, kem: uint8ToBase64(pq.kem.publicKey), sig: uint8ToBase64(pq.signing.publicKey), sigSecret: pq.signing.secretKey };
}

let ann: Id, bo: Id, KEY_A: string, KEY_B: string;
before(async () => { [ann, bo, KEY_A, KEY_B] = await Promise.all([makeId('ann'), makeId('bo'), beaconPublicKey(BigInt('111111')), beaconPublicKey(BigInt('222222'))]); });
const bareCard = (id: Id, over: Record<string, unknown> = {}) => ({
  version: '1.1', type: 'identity-exchange', created_at: '2026-11-09T00:00:00.000Z',
  identity: { fingerprint: id.fingerprint, display_name: 'Ann', public_key: id.publicKey, email: 'ann@example.test', pq_sig_public_key: id.sig, pq_kem_public_key: id.kem, next_authority_commitment: '', ...over },
} as IdentityCard);
const cardOf = (id: Id, over: Record<string, unknown> = {}) => signIdentityCard(bareCard(id, over), id.privateKey, id.passphrase);
const row = (over: Partial<ContactRecord> = {}) => ({ id: 'r', fingerprint: ann.fingerprint, public_key: ann.publicKey, pq_kem_public_key: ann.kem, pq_sig_public_key: ann.sig, ...over }) as ContactRecord;
const own = (o: OwnBeacon = { state: 'readable', publicKey: undefined }) => async () => o;
const ask = (fresh: ContactRecord, card: unknown, pin: string | null = null, reader = own()) => cardDocumentAllowed(fresh, { card, authorityPin: pin, meet: null }, reader);
/** A real invite: the same card in the detached format, with a signed meeting block. */
async function inviteOf(id: Id, over: Record<string, unknown> = {}): Promise<InvitePackage> {
  const signer = { privateKeyArmored: id.privateKey, passphrase: id.passphrase, pqSigningSecret: id.sigSecret };
  const meet = await buildMeetBlock({ giverFingerprint: id.fingerprint, keys: deriveMeetingKeys(newMeetingRoot()), relayOrigin: 'https://relay.example', expires: 1_900_000_000_000 }, signer);
  return buildInvitePackage(bareCard(id, over), meet, signer);
}
const askMeet = (fresh: ContactRecord, pkg: InvitePackage, pin: string | null = null) => cardDocumentAllowed(fresh, { card: pkg, authorityPin: pin, meet: pkg.meet }, own());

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

test('a card from a meeting is judged by the same rules: one that fits lets the document in, a loud one does not', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: ann.fingerprint };
  const same = await inviteOf(ann, { beacon_public_key: KEY_A, beacon_key_generation: G(5) });
  const newer = await inviteOf(ann, { beacon_public_key: KEY_B, beacon_key_generation: G(6) });
  const other = await inviteOf(ann, { beacon_public_key: KEY_B, beacon_key_generation: G(5) });
  assert.equal(await askMeet(row(), await inviteOf(ann)), true);
  assert.equal(await askMeet(row(held), same), true);
  assert.equal(await askMeet(row(held), newer), true);
  assert.equal(await askMeet(row(held), other), false, 'another key at the generation the row holds');
  assert.equal(await askMeet(row(), other), true, 'control: the same invite, a row that holds no key');
  assert.equal(await askMeet(row(), await inviteOf(bo, { beacon_public_key: KEY_A, beacon_key_generation: G(5) })), false, 'signed by somebody else than the row names');
  assert.equal(await askMeet(row({ next_authority_commitment: 'a'.repeat(64) }), same, 'b'.repeat(64)), false, 'the pins differ');
});

const edited = <C,>(card: C, change: (copy: ReturnType<typeof JSON.parse>) => void): C => { const copy = JSON.parse(JSON.stringify(card)); change(copy); return copy; };
const asked = (fresh: ContactRecord, card: unknown, meet: InvitePackage['meet'] | null) => cardDocumentAllowed(fresh, { card, authorityPin: null, meet }, own());

test('a card whose signature does not hold is a no, in both formats, and breaking the signature of a loud card does not turn its no into a yes', async () => {
  const held = row({ beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: ann.fingerprint });
  const plain = await cardOf(ann), invite = await inviteOf(ann), loud = await inviteOf(ann, { beacon_public_key: KEY_B, beacon_key_generation: G(5) });
  assert.deepEqual([await ask(row(), plain), await askMeet(row(), invite), await askMeet(held, loud)], [true, true, false], 'control: untouched');
  assert.equal(await ask(row(), edited(plain, (c) => { c.identity.display_name = 'Other'; })), false);
  assert.equal(await askMeet(row(), edited(invite, (p) => { p.card.identity.display_name = 'Other'; })), false);
  assert.equal(await askMeet(held, edited(loud, (p) => { p.card.identity.display_name = 'Other'; })), false);
  assert.equal(await ask(row(), bareCard(ann)), false, 'no signature at all');
  for (const none of [{ hello: 1 }, {}, null, 'text', []]) assert.equal(await ask(row(), none), false, JSON.stringify(none));
});

test('a card in another format than it is said to be in is a no', async () => {
  const plain = await cardOf(ann), invite = await inviteOf(ann);
  assert.equal(await asked(row(), invite, null), false, 'an invite read as a plain card');
  assert.equal(await asked(row(), plain, invite.meet), false, 'a plain card read as an invite');
  assert.equal(await asked(row(), edited(invite, (p) => { delete p.meet; }), invite.meet), false, 'an invite without its meeting');
  assert.equal(await asked(row(), null, invite.meet), false);
  assert.equal(await asked(row(), invite, invite.meet), true, 'control');
});

test('a well-signed card of somebody else is a no, also when it carries no beacon key; so is a row whose keys give no id', async () => {
  const boRow = row({ fingerprint: bo.fingerprint, public_key: bo.publicKey, pq_kem_public_key: bo.kem, pq_sig_public_key: bo.sig });
  const plain = await cardOf(bo), invite = await inviteOf(bo);
  assert.deepEqual([await ask(row(), plain), await askMeet(row(), invite)], [false, false]);
  assert.deepEqual([await ask(boRow, plain), await askMeet(boRow, invite)], [true, true], 'control: the row of the signer');
  assert.equal(await ask(row({ pq_kem_public_key: undefined }), await cardOf(ann)), false);
});

test('the pin the card was signed with counts, not only the one handed in', async () => {
  const card = await cardOf(ann, { next_authority_commitment: 'b'.repeat(64) });
  assert.equal(await ask(row({ next_authority_commitment: 'a'.repeat(64) }), card), false);
  assert.equal(await ask(row({ next_authority_commitment: 'b'.repeat(64) }), card), true, 'control: the same pin');
  assert.equal(await ask(row(), card), true, 'control: a row without a pin');
});
