// Mint-build recipe v2 — next_authority_commitment + rotation verifier.
// Run: npx tsx --test src/lib/identity/next-authority.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { randomBytes, bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { deriveDeviceMailboxKeypair, serializeMailboxKeypair } from '../crypto/mailbox-keys';
import { seedGenesis } from './seed-genesis';
import { seedPhraseToMasterSecret } from '../crypto/recovery';
import {
  DOMAIN_ROTATION,
  DOMAIN_IDENTITY_CARD,
  DOMAIN_CONTACT_UPDATE,
  DOMAIN_KEY_ROTATION,
} from '../format/envelope';
import {
  deriveNextAuthorityCommitment,
  deriveNextAuthorityKeypair,
  encodeAuthorityPubkeys,
  authorityCommitmentFromReveal,
  signRotationAuthority,
  verifyRotationAuthority,
  mintCanonicalFingerprint,
} from './fingerprint';
import { signIdentityCard, verifySignedIdentityCard, buildSignedIdentityCard } from './identity-card-sign';
import type { IdentityCard } from '../format/envelope';
import { rotationSigningInput } from '../format/envelope';
import {
  verifyRotationSuccessor,
  ContactUpdateRejected,
  type KnownContactIdentity,
  type RotationSuccessorInput,
} from '../trust/contact-update';
import { SoverentityIdentity } from './core';

function hex64(n = 0xa): string {
  return n.toString(16).repeat(64).slice(0, 64);
}

async function makeOperational(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }],
    passphrase: pass,
    format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({
    decryptedIdentityKey: unlocked,
    kemPublicKey: pq.kem.publicKey,
    sigPublicKey: pq.signing.publicKey,
  });
  return {
    fingerprint,
    publicKey,
    privateKey,
    passphrase: pass,
    kemB64: uint8ToBase64(pq.kem.publicKey),
    sigB64: uint8ToBase64(pq.signing.publicKey),
  };
}

function canonCard(id: Awaited<ReturnType<typeof makeOperational>>, over: Partial<IdentityCard['identity']> = {}): IdentityCard {
  return {
    version: '1.1',
    type: 'identity-exchange',
    created_at: '2026-09-07T00:00:00.000Z',
    identity: {
      fingerprint: id.fingerprint,
      display_name: id.fingerprint.slice(0, 8),
      public_key: id.publicKey,
      email: 'a@x.test',
      pq_sig_public_key: id.sigB64,
      pq_kem_public_key: id.kemB64,
      next_authority_commitment: '',
      ...over,
    },
  };
}

test('domain tag svrnty:rotation:v1 is dedicated (does not collide with card / contact-update / key-rotation)', () => {
  assert.equal(DOMAIN_ROTATION, 'svrnty:rotation:v1');
  assert.notEqual(DOMAIN_ROTATION, DOMAIN_IDENTITY_CARD);
  assert.notEqual(DOMAIN_ROTATION, DOMAIN_CONTACT_UPDATE);
  assert.notEqual(DOMAIN_ROTATION, DOMAIN_KEY_ROTATION);
});

test('commitment determinism: same masterSecret+epoch re-derives the same 64-hex pin', () => {
  const masterSecret = randomBytes(32);
  const a = deriveNextAuthorityCommitment(masterSecret, 1);
  const b = deriveNextAuthorityCommitment(masterSecret, 1);
  assert.equal(a, b);
  assert.match(a, /^[0-9a-f]{64}$/);
  assert.notEqual(a, deriveNextAuthorityCommitment(masterSecret, 2));
  assert.notEqual(a, deriveNextAuthorityCommitment(randomBytes(32), 1));
});

test('reveal-match encoding parity: decode-then-hash of hex pubs === derive-then-hash', () => {
  const masterSecret = randomBytes(32);
  const commitment = deriveNextAuthorityCommitment(masterSecret, 1);
  const kp = deriveNextAuthorityKeypair(masterSecret, 1);
  assert.equal(kp.edPublic.length, 32);
  assert.equal(kp.dsaPublic.length, 2592);
  const revealed = encodeAuthorityPubkeys(kp.edPublic, kp.dsaPublic);
  assert.equal(authorityCommitmentFromReveal(revealed.sign, revealed.pq_sig), commitment);
});

test('grown-card guard: genesis wrapper identity puts a 64-hex pin on card.identity (version 1.1)', async () => {
  const id = await makeOperational('grown');
  const masterSecret = randomBytes(32);
  const pin = deriveNextAuthorityCommitment(masterSecret, 1);
  const wrapper = {
    identity: { fingerprint: id.fingerprint, public_key: id.publicKey, display_name: 'Grown', email: 'g@x.test' },
    post_quantum: { sig_public_key: id.sigB64, kem_public_key: id.kemB64 },
    next_authority_commitment: pin,
    durable: { fingerprint: id.fingerprint, epoch: 0, next_authority_commitment: pin },
  };
  const signed = await buildSignedIdentityCard(wrapper, id.privateKey, id.passphrase);
  assert.equal(signed.version, '1.1');
  assert.equal(signed.identity.next_authority_commitment, pin);
  assert.match(signed.identity.next_authority_commitment, /^[0-9a-f]{64}$/);
  assert.equal(await verifySignedIdentityCard(signed), true);
});

test('signed-input: tampering next_authority_commitment breaks the card signature', async () => {
  const id = await makeOperational('tamper');
  const pin = hex64(0xb);
  const signed = await signIdentityCard(canonCard(id, { next_authority_commitment: pin }), id.privateKey, id.passphrase);
  assert.equal(await verifySignedIdentityCard(signed), true);
  const tampered = {
    ...signed,
    identity: { ...signed.identity, next_authority_commitment: hex64(0xc) },
  };
  assert.equal(await verifySignedIdentityCard(tampered), false);
});

async function validRotation(opts?: { kind?: string; flipSig?: boolean; wrongAuth?: boolean; attacker?: boolean }) {
  const masterSecret = randomBytes(32);
  const pin = deriveNextAuthorityCommitment(masterSecret, 1);
  const authKp = deriveNextAuthorityKeypair(masterSecret, 1);
  const genesis = await makeOperational('ep0');
  const nextOp = await makeOperational('ep1');
  const nextPin = deriveNextAuthorityCommitment(masterSecret, 2);
  // An attacker has an authority keypair of its OWN: perfectly valid, but not the one the identity pinned.
  const signer = opts?.attacker ? deriveNextAuthorityKeypair(randomBytes(32), 1) : authKp;
  const revealed = opts?.wrongAuth
    ? encodeAuthorityPubkeys(randomBytes(32), randomBytes(2592))
    : encodeAuthorityPubkeys(signer.edPublic, signer.dsaPublic);
  const fields = {
    durable_id: genesis.fingerprint,
    prior_epoch: 0,
    prior_authority_commitment: pin,
    successor_epoch: 1,
    new_fingerprint: nextOp.fingerprint,
    next_authority_commitment: nextPin,
  };
  const canonical = rotationSigningInput(fields);
  let sig = signRotationAuthority(canonical, signer.edSecret, signer.dsaSecret);
  if (opts?.flipSig) sig = (sig.startsWith('ff') ? '00' : 'ff') + sig.slice(2);

  const successor: RotationSuccessorInput = {
    durable_id: genesis.fingerprint,
    prior_epoch: 0,
    successor_epoch: 1,
    new_fingerprint: nextOp.fingerprint,
    new_public_key: nextOp.publicKey,
    new_pq_kem_public_key: nextOp.kemB64,
    new_pq_sig_public_key: nextOp.sigB64,
    next_authority_commitment: nextPin,
    auth: opts?.kind && opts.kind !== 'rotation'
      ? { kind: opts.kind }
      : { kind: 'rotation', auth_pubkeys: revealed, sig_by_authority: sig },
  };
  const known: KnownContactIdentity = {
    fingerprint: genesis.fingerprint,
    epoch: 0,
    version: 0,
    classicalPublicKeyArmored: genesis.publicKey,
    next_authority_commitment: pin,
  };
  return { successor, known, nextOp, nextPin };
}

test('rotation round-trip: mint pin → reveal K_auth → verifier ACCEPTS and advances epoch', async () => {
  const { successor, known, nextOp, nextPin } = await validRotation();
  const adopted = await verifyRotationSuccessor(successor, known);
  assert.equal(adopted.epoch, 1);
  assert.equal(adopted.fingerprint, known.fingerprint, 'the durable id does not change');
  assert.equal(adopted.operational_fingerprint, nextOp.fingerprint);
  assert.equal(adopted.next_authority_commitment, nextPin);
  assert.equal(adopted.classicalPublicKeyArmored, nextOp.publicKey);
});

test('rotation negative: wrong K_auth (H mismatch) → REJECT', async () => {
  const { successor, known } = await validRotation({ wrongAuth: true });
  await assert.rejects(
    () => verifyRotationSuccessor(successor, known),
    (e: unknown) => e instanceof ContactUpdateRejected && e.reason === 'rotation-commitment-mismatch',
  );
});

test('rotation negative: an attacker revealing its OWN valid authority keys and signing with them → REJECT (only the pinned commitment stops it)', async () => {
  const { successor, known } = await validRotation({ attacker: true });
  const auth = successor.auth as { auth_pubkeys: { sign: string; pq_sig: string }; sig_by_authority: string };
  // Control: the signature IS valid under the keys the attacker revealed (same signing input the verifier builds),
  // so the only thing left to reject this successor is the comparison with the pinned commitment.
  const signingInput = rotationSigningInput({
    durable_id: successor.durable_id,
    prior_epoch: successor.prior_epoch,
    prior_authority_commitment: known.next_authority_commitment || '',
    successor_epoch: successor.successor_epoch,
    new_fingerprint: successor.new_fingerprint,
    next_authority_commitment: successor.next_authority_commitment,
  });
  assert.equal(
    verifyRotationAuthority(signingInput, auth.sig_by_authority, auth.auth_pubkeys.sign, auth.auth_pubkeys.pq_sig),
    true,
  );
  await assert.rejects(
    () => verifyRotationSuccessor(successor, known),
    (e: unknown) => e instanceof ContactUpdateRejected && e.reason === 'rotation-commitment-mismatch',
  );
});

test('rotation negative: bad authority sig → REJECT', async () => {
  const { successor, known } = await validRotation({ flipSig: true });
  await assert.rejects(
    () => verifyRotationSuccessor(successor, known),
    (e: unknown) => e instanceof ContactUpdateRejected && e.reason === 'rotation-bad-authority-sig',
  );
});

test('rotation negative: unknown kind FAIL-CLOSES', async () => {
  const { successor, known } = await validRotation({ kind: 'revocation' });
  await assert.rejects(
    () => verifyRotationSuccessor(successor, known),
    (e: unknown) => e instanceof ContactUpdateRejected && e.reason === 'rotation-unknown-kind',
  );
});

type Operational = Awaited<ReturnType<typeof makeOperational>>;

/** One rotation statement, correctly signed over whatever the test puts in it. */
function rotationTo(
  masterSecret: Uint8Array,
  hop: number,
  durableId: string,
  op: Operational,
  over: { prior_epoch?: number; successor_epoch?: number; new_fingerprint?: string; next_authority_commitment?: string } = {},
) {
  const pin = deriveNextAuthorityCommitment(masterSecret, hop);
  const kp = deriveNextAuthorityKeypair(masterSecret, hop);
  const signed = {
    durable_id: durableId,
    prior_epoch: over.prior_epoch ?? hop - 1,
    successor_epoch: over.successor_epoch ?? hop,
    new_fingerprint: over.new_fingerprint ?? op.fingerprint,
    next_authority_commitment: over.next_authority_commitment ?? deriveNextAuthorityCommitment(masterSecret, hop + 1),
  };
  const sig = signRotationAuthority(
    rotationSigningInput({ ...signed, prior_authority_commitment: pin }), kp.edSecret, kp.dsaSecret,
  );
  const successor: RotationSuccessorInput = {
    ...signed,
    new_public_key: op.publicKey,
    new_pq_kem_public_key: op.kemB64,
    new_pq_sig_public_key: op.sigB64,
    auth: { kind: 'rotation', auth_pubkeys: encodeAuthorityPubkeys(kp.edPublic, kp.dsaPublic), sig_by_authority: sig },
  };
  return { successor, pin, sig };
}

const knownAs = (fingerprint: string, epoch: number, publicKey: string, pin?: string): KnownContactIdentity => ({
  fingerprint, epoch, version: 0, classicalPublicKeyArmored: publicKey, next_authority_commitment: pin,
});

const refused = (successor: RotationSuccessorInput, known: KnownContactIdentity, reason: string) =>
  assert.rejects(
    () => verifyRotationSuccessor(successor, known),
    (e: unknown) => {
      assert.ok(e instanceof ContactUpdateRejected);
      assert.equal(e.reason, reason);
      return true;
    },
  );

test('rotation: both halves of the authority signature are needed, neither is enough alone', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b');
  const { successor, pin, sig } = rotationTo(ms, 1, first.fingerprint, next);
  const known = knownAs(first.fingerprint, 0, first.publicKey, pin);
  const raw = hexToBytes(sig);
  const withSig = (s: Uint8Array): RotationSuccessorInput => ({ ...successor, auth: { ...successor.auth, sig_by_authority: bytesToHex(s) } });
  const pqBad = raw.slice(); pqBad[raw.length - 1] ^= 1; // the last byte is inside the ML-DSA half
  const edBad = raw.slice(); edBad[10] ^= 1; // inside the ed25519 half
  await refused(withSig(pqBad), known, 'rotation-bad-authority-sig');
  await refused(withSig(edBad), known, 'rotation-bad-authority-sig');
  await refused(withSig(raw.slice(0, 64)), known, 'rotation-bad-authority-sig');
  await refused(withSig(raw.slice(64)), known, 'rotation-bad-authority-sig');
  assert.equal((await verifyRotationSuccessor(successor, known)).epoch, 1, 'control: untouched, it is accepted');
});

test('rotation: a contact held without a pin accepts none', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b');
  const { successor } = rotationTo(ms, 1, first.fingerprint, next);
  for (const pin of ['', undefined]) {
    await refused(successor, knownAs(first.fingerprint, 0, first.publicKey, pin), 'rotation-commitment-mismatch');
  }
});

test('rotation: only the very next epoch, and only from the epoch we hold', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b');
  const { successor, pin } = rotationTo(ms, 1, first.fingerprint, next);
  const known = knownAs(first.fingerprint, 0, first.publicKey, pin);
  // Each is signed correctly by the pinned authority, so only the epoch comparison can refuse it.
  await refused(rotationTo(ms, 1, first.fingerprint, next, { successor_epoch: 2 }).successor, known, 'rotation-epoch-not-next');
  await refused(rotationTo(ms, 1, first.fingerprint, next, { successor_epoch: 0 }).successor, known, 'rotation-epoch-not-next');
  await refused(rotationTo(ms, 1, first.fingerprint, next, { prior_epoch: 7 }).successor, known, 'rotation-prior-epoch-mismatch');
  assert.equal((await verifyRotationSuccessor(successor, known)).epoch, 1, 'control');
});

test('rotation: a statement for another person is refused, even under the same pin', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b'); const other = await makeOperational('c');
  const { successor, pin } = rotationTo(ms, 1, first.fingerprint, next);
  await refused(successor, knownAs(other.fingerprint, 0, other.publicKey, pin), 'wrong-origin');
});

test('rotation: the new keys must be the ones the signed new fingerprint names', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b'); const other = await makeOperational('c');
  const { successor, pin } = rotationTo(ms, 1, first.fingerprint, next);
  const known = knownAs(first.fingerprint, 0, first.publicKey, pin);
  await refused({ ...successor, new_public_key: other.publicKey }, known, 'rotation-fingerprint-mismatch');
  await refused({ ...successor, new_pq_kem_public_key: other.kemB64 }, known, 'rotation-fingerprint-mismatch');
  await refused({ ...successor, new_pq_sig_public_key: other.sigB64 }, known, 'rotation-fingerprint-mismatch');
});

test('rotation: the signed new fingerprint must be the whole one, exactly as derived', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b');
  const full = next.fingerprint;
  assert.match(full, /^[0-9a-f]{64}$/);
  const upper = full.toUpperCase();
  const spaced = full.slice(0, 32) + ' ' + full.slice(32);
  // Each is signed correctly by the pinned authority over exactly this spelling, and the keys are the right ones.
  for (const [what, short] of [['16 hex', full.slice(0, 16)], ['63 hex', full.slice(0, 63)], ['capitals', upper], ['a space', spaced]] as const) {
    const { successor, pin } = rotationTo(ms, 1, first.fingerprint, next, { new_fingerprint: short });
    await assert.rejects(
      () => verifyRotationSuccessor(successor, knownAs(first.fingerprint, 0, first.publicKey, pin)),
      (e: unknown) => e instanceof ContactUpdateRejected && e.reason === 'rotation-fingerprint-mismatch', what,
    );
  }
  const { successor, pin } = rotationTo(ms, 1, first.fingerprint, next);
  const adopted = await verifyRotationSuccessor(successor, knownAs(first.fingerprint, 0, first.publicKey, pin));
  assert.equal(adopted.operational_fingerprint, full, 'control: the whole one is accepted');
});

test('rotation: a missing or malformed next pin is refused, so the chain never ends unseen', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const next = await makeOperational('b');
  const good = deriveNextAuthorityCommitment(ms, 2);
  for (const bad of ['', good.slice(1), good + '0', 'g'.repeat(64), 'A'.repeat(64)]) {
    const { successor, pin } = rotationTo(ms, 1, first.fingerprint, next, { next_authority_commitment: bad });
    await refused(successor, knownAs(first.fingerprint, 0, first.publicKey, pin), 'rotation-bad-next-pin');
  }
});

test('rotation twice: the durable id stays the first fingerprint, and the second statement names it', async () => {
  const ms = randomBytes(32);
  const first = await makeOperational('a'); const second = await makeOperational('b'); const third = await makeOperational('c');
  const one = rotationTo(ms, 1, first.fingerprint, second);
  const a1 = await verifyRotationSuccessor(one.successor, knownAs(first.fingerprint, 0, first.publicKey, one.pin));
  assert.deepEqual(a1, {
    fingerprint: first.fingerprint,
    operational_fingerprint: second.fingerprint,
    epoch: 1,
    classicalPublicKeyArmored: second.publicKey,
    pq_kem_public_key: second.kemB64,
    pq_sig_public_key: second.sigB64,
    next_authority_commitment: deriveNextAuthorityCommitment(ms, 2),
  });
  // What the first rotation returned is held as it is.
  const known1 = knownAs(a1.fingerprint, a1.epoch, a1.classicalPublicKeyArmored, a1.next_authority_commitment);
  await refused(one.successor, known1, 'rotation-epoch-not-next'); // the first statement again
  await refused(rotationTo(ms, 2, second.fingerprint, third).successor, known1, 'wrong-origin'); // names the keys before, not the person
  const a2 = await verifyRotationSuccessor(rotationTo(ms, 2, first.fingerprint, third).successor, known1);
  assert.equal(a2.fingerprint, first.fingerprint);
  assert.equal(a2.operational_fingerprint, third.fingerprint);
  assert.equal(a2.epoch, 2);
});

test('genesis path (core.ts): pin is minted before fill(0) and re-derives from the recovery code', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'svrnty-mint-'));
  try {
    const id = new SoverentityIdentity({ storageDir: dir });
    const { identity, seedPhrase, shards, vault } = await id.generateIdentity(
      { name: 'Mint', email: 'mint@x.test' },
      { shamirThreshold: 2, shamirShares: 3 },
    );
    assert.deepEqual(shards, []);
    assert.deepEqual(vault.shamir, { threshold: 0, total_shares: 0 });
    const pin = identity.next_authority_commitment;
    assert.ok(pin);
    assert.match(pin, /^[0-9a-f]{64}$/);
    assert.equal(identity.durable?.epoch, 0);
    assert.equal(identity.durable?.next_authority_commitment, pin);
    assert.equal(identity.durable?.fingerprint, identity.identity.fingerprint);
    const masterSecret = seedPhraseToMasterSecret(seedPhrase);
    assert.equal(deriveNextAuthorityCommitment(masterSecret, 1), pin);
    const genesis = await seedGenesis(masterSecret);
    assert.equal(genesis.fingerprint, identity.identity.fingerprint);
    assert.equal(genesis.publicKey, identity.identity.public_key);
    const device = await id.loadDevice(genesis.fingerprint);
    assert.match(device.install.id, /^[0-9a-f]{32}$/);
    assert.deepEqual(device.receive, serializeMailboxKeypair(deriveDeviceMailboxKeypair(masterSecret, 0)));
    assert.ok(!JSON.stringify(await id.exportIdentity(genesis.fingerprint, true)).includes(device.install.id));
    masterSecret.fill(0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
