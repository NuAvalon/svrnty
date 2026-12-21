import { beforeAll, test } from 'vitest';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import {
  BLE_CARD_CHUNK_MAGIC,
  MAX_CARD_BYTES,
  buildContactRecordFromVerifiedBleCard,
  buildSignedIdentityCard,
  packSignedCardForBle,
  unpackSignedCardFromBle,
  verifyBleReceivedCard,
} from './ble-signed-card-exchange';
import type { SignedIdentityCard } from '@/lib/identity/identity-card-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { canonicalPubsFromArmoredPublicKey, mintCanonicalFingerprint } from '@/lib/identity/fingerprint';

interface EphemeralCanon {
  fingerprint: string;
  publicKey: string;
  privateKey: string;
  passphrase: string;
  kemB64: string;
  sigB64: string;
}

async function makeCanonicalEphemeral(name: string): Promise<EphemeralCanon> {
  const passphrase = `ble-card-test-${name}`;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: ed25519 is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@ble-card.test` }],
    passphrase,
    format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({
    decryptedIdentityKey: unlocked,
    kemPublicKey: pq.kem.publicKey,
    sigPublicKey: pq.signing.publicKey,
  });
  return {
    fingerprint,
    publicKey,
    privateKey,
    passphrase,
    kemB64: uint8ToBase64(pq.kem.publicKey),
    sigB64: uint8ToBase64(pq.signing.publicKey),
  };
}

async function signCanonCard(id: EphemeralCanon, displayName = 'BLE Alice'): Promise<SignedIdentityCard> {
  return buildSignedIdentityCard({
    identity: {
      fingerprint: id.fingerprint,
      public_key: id.publicKey,
      display_name: displayName,
      email: `${displayName.replace(/\s+/g, '.').toLowerCase()}@example.test`,
    },
    post_quantum: {
      kem_public_key: id.kemB64,
      sig_public_key: id.sigB64,
    },
    next_authority_commitment: '',
  }, id.privateKey, id.passphrase);
}

function header(seq: number, total: number, payloadLen: number): Uint8Array {
  const out = new Uint8Array(8 + payloadLen);
  out.set(BLE_CARD_CHUNK_MAGIC, 0);
  new DataView(out.buffer).setUint16(4, seq, false);
  new DataView(out.buffer).setUint16(6, total, false);
  out.fill(0x41, 8);
  return out;
}

let alice: EphemeralCanon;
let mallory: EphemeralCanon;
let signedCard: SignedIdentityCard;

beforeAll(async () => {
  alice = await makeCanonicalEphemeral('alice');
  mallory = await makeCanonicalEphemeral('mallory');
  signedCard = await signCanonCard(alice);
}, 30_000);

test('SC01 multi-chunk pack + out-of-order unpack preserves the exact signed-card JSON bytes', () => {
  const chunks = packSignedCardForBle(signedCard);
  assert.ok(chunks.length > 1);
  assert.ok(chunks.every((chunk) => chunk.length <= 480));
  const reversed = [...chunks].reverse();
  const unpacked = unpackSignedCardFromBle(reversed);
  assert.equal(JSON.stringify(unpacked), JSON.stringify(signedCard));
  assert.deepEqual(unpacked, signedCard);
});

test('genuine fleet-signed card verifies as branch 4b ML-KEM-1024 and saves only as known', async () => {
  const verified = await verifyBleReceivedCard(signedCard);
  assert.equal(verified.ok, true);
  assert.equal(verified.tamperAlarm, false);
  assert.equal(verified.disposition.branch, '4b');
  assert.equal(verified.disposition.suite, 'ML-KEM-1024');
  assert.match(verified.reason, /verified signed card \(branch 4b · ML-KEM-1024\)/);

  const record = buildContactRecordFromVerifiedBleCard(verified);
  assert.equal(record.trust_level, 'known');
  assert.notEqual(record.trust_level, 'trusted');
  assert.equal(record.fingerprint, alice.fingerprint);
  assert.equal(record.public_key, alice.publicKey);
  assert.equal(record.pq_kem_public_key, alice.kemB64);
  assert.equal(record.pq_sig_public_key, alice.sigB64);
});

test('tampering display_name after signing raises the loud branch-3 tamper alarm', async () => {
  const tampered: SignedIdentityCard = {
    ...signedCard,
    identity: { ...signedCard.identity, display_name: 'Mallory' },
  };
  const verified = await verifyBleReceivedCard(tampered);
  assert.equal(verified.ok, false);
  assert.equal(verified.tamperAlarm, true);
  assert.equal(verified.disposition.branch, 3);
  assert.match(verified.reason, /TAMPER ALARM/);
  assert.throws(() => buildContactRecordFromVerifiedBleCard(verified), /unverified/);
});

test('tampering pq_kem_public_key after signing is rejected by canonical binding; a consistently re-fingerprinted swap reaches branch 3', async () => {
  const kemOnlyTampered: SignedIdentityCard = {
    ...signedCard,
    identity: { ...signedCard.identity, pq_kem_public_key: mallory.kemB64 },
  };
  const kemOnly = await verifyBleReceivedCard(kemOnlyTampered);
  assert.equal(kemOnly.ok, false);
  assert.equal(kemOnly.tamperAlarm, false);
  assert.equal(kemOnly.disposition.branch, 1);

  const replacementPubs = await canonicalPubsFromArmoredPublicKey(alice.publicKey, mallory.kemB64, alice.sigB64);
  const consistentlyTampered: SignedIdentityCard = {
    ...signedCard,
    identity: {
      ...signedCard.identity,
      pq_kem_public_key: mallory.kemB64,
      fingerprint: replacementPubs.fingerprint,
    },
  };
  const verified = await verifyBleReceivedCard(consistentlyTampered);
  assert.equal(verified.ok, false);
  assert.equal(verified.tamperAlarm, true);
  assert.equal(verified.disposition.branch, 3);
});

test('unsigned canonical card is refused as branch 2 on the BLE signed-card exchange', async () => {
  const { signature, pq_signature, ...unsigned } = signedCard;
  void signature;
  void pq_signature;
  const verified = await verifyBleReceivedCard(unsigned as SignedIdentityCard);
  assert.equal(verified.ok, false);
  assert.equal(verified.tamperAlarm, false);
  assert.equal(verified.disposition.branch, 2);
  assert.match(verified.reason, /unsigned card rejected/);
});

test('fingerprint that does not bind to the public key is rejected as branch 1', async () => {
  const mismatch: SignedIdentityCard = {
    ...signedCard,
    identity: { ...signedCard.identity, fingerprint: mallory.fingerprint },
  };
  const verified = await verifyBleReceivedCard(mismatch);
  assert.equal(verified.ok, false);
  assert.equal(verified.tamperAlarm, false);
  assert.equal(verified.disposition.branch, 1);
  assert.match(verified.reason, /fingerprint does not bind/);
});

test('self-card and already-blocked contact are refused before import', async () => {
  const self = await verifyBleReceivedCard(signedCard, { ownFingerprint: alice.fingerprint.toUpperCase() });
  assert.equal(self.ok, false);
  assert.equal(self.reason, 'refused: cannot import own identity card');

  const blocked = await verifyBleReceivedCard(signedCard, { existingBlocked: true });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.reason, 'refused: contact is blocked');
});

test('bad magic, duplicate, missing, inconsistent-total, and corrupt JSON chunks fail closed', () => {
  const chunks = packSignedCardForBle(signedCard);

  assert.throws(() => unpackSignedCardFromBle([]), /no BLE chunks/);

  const badMagic = chunks.map((chunk) => new Uint8Array(chunk));
  badMagic[0][0] = 0x00;
  assert.throws(() => unpackSignedCardFromBle(badMagic), /bad magic/);

  const duplicate = [chunks[0], chunks[0]];
  assert.throws(() => unpackSignedCardFromBle(duplicate), /duplicate sequence|inconsistent total/);

  const missing = chunks.filter((_, index) => index !== 1);
  assert.throws(() => unpackSignedCardFromBle(missing), /missing sequence|sequence count/);

  const inconsistent = chunks.map((chunk) => new Uint8Array(chunk));
  new DataView(inconsistent[0].buffer).setUint16(6, chunks.length + 1, false);
  assert.throws(() => unpackSignedCardFromBle(inconsistent), /inconsistent total|sequence out of range/);

  const corruptJson = chunks.map((chunk) => new Uint8Array(chunk));
  corruptJson[0][8] = 0xff;
  assert.throws(() => unpackSignedCardFromBle(corruptJson), /JSON parse failed|missing identity/);
});

test('oversized cards and wire chunks fail closed', () => {
  const huge = {
    ...signedCard,
    identity: { ...signedCard.identity, email: 'x'.repeat(MAX_CARD_BYTES) },
  };
  assert.throws(() => packSignedCardForBle(huge), new RegExp(`${MAX_CARD_BYTES}`));

  const total = Math.ceil((MAX_CARD_BYTES + 1) / 504);
  const oversized = Array.from({ length: total }, (_, seq) => header(seq, total, 504));
  assert.throws(() => unpackSignedCardFromBle(oversized), new RegExp(`exceeds ${MAX_CARD_BYTES}`));

  assert.throws(() => packSignedCardForBle(signedCard, 31), /between 32 and 512/);
  assert.throws(() => packSignedCardForBle(signedCard, 513), /between 32 and 512/);
  assert.throws(() => unpackSignedCardFromBle([new Uint8Array(513)]), /exceeds 512/);
});
