// the pure binding legs. Each identity here is minted the way genesis mints one (browser-identity.ts generateIdentity).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey, encryptKey, reformatKey, type SecretSubkeyPacket } from 'openpgp'; // static only: a dynamic import() is a second openpgp instance here, and its keys don't mix
import { mintCanonicalFingerprint } from './fingerprint';
import { generatePQKeypairBundle, serializeKeypairBundle } from '../crypto/pq';
import { publicsBindTo, classicalSecretMatches, pqSecretsMatch, pqPublicsOfBundle, ownerIsCanonical } from './key-bind';

export async function mintOwner(name: string) {
  const passphrase = 'pw-' + name + '-' + Math.random().toString(36).slice(2);
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
    curve: 'ed25519', userIDs: [{ name, email: `${name}@x.test` }], passphrase, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const unlocked = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, publicKey, classical: { privateKey, passphrase }, pq: serializeKeypairBundle(pq) };
}

const OK = { binds: true };
const NO = (reason: string) => ({ binds: false, reason });

test('a genuine owner binds on both legs, from either row\'s side, and with the identity row as the other half\'s source', async () => {
  const a = await mintOwner('a');
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.classical.privateKey, pqPublicsOfBundle(a.pq)), OK); // the keys row's view
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.publicKey, pqPublicsOfBundle(a.pq)), OK); // the pq row's view, classical publics from the identity row
  assert.deepEqual(await classicalSecretMatches(a.classical), OK);
  assert.deepEqual(pqSecretsMatch(a.pq), OK);
});

test('the target is the store key: another identity\'s complete material is other-identity', async () => {
  const a = await mintOwner('a'), w = await mintOwner('w');
  assert.deepEqual(await publicsBindTo(a.fingerprint, w.classical.privateKey, pqPublicsOfBundle(w.pq)), NO('other-identity'));
});

test('a foreign row never binds, whichever half is foreign, even when the other half\'s source is the owner\'s own', async () => {
  const a = await mintOwner('a'), w = await mintOwner('w');
  assert.deepEqual(await publicsBindTo(a.fingerprint, w.classical.privateKey, pqPublicsOfBundle(a.pq)), NO('other-identity'));
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.publicKey, pqPublicsOfBundle(w.pq)), NO('other-identity'));
});

test('owner publics + another key\'s PQ secrets: the public leg binds, the secret leg refuses (ML-DSA and ML-KEM each alone)', async () => {
  const a = await mintOwner('a'), w = await mintOwner('w');
  const sigSwap = { signing: { ...a.pq.signing, secretKey: w.pq.signing.secretKey }, kem: a.pq.kem };
  const kemSwap = { signing: a.pq.signing, kem: { ...a.pq.kem, secretKey: w.pq.kem.secretKey } };
  for (const pq of [sigSwap, kemSwap]) {
    assert.deepEqual(await publicsBindTo(a.fingerprint, a.publicKey, pqPublicsOfBundle(pq)), OK);
    assert.deepEqual(pqSecretsMatch(pq), NO('secret-mismatch'));
  }
});

test('a classical key whose stored passphrase does not open it fails the secret leg', async () => {
  const a = await mintOwner('a');
  assert.deepEqual(await classicalSecretMatches({ ...a.classical, passphrase: 'not-it' }), NO('secret-mismatch'));
});

test('shapes svrnty never writes are unreadable, never binds', async () => {
  const a = await mintOwner('a');
  const pubs = pqPublicsOfBundle(a.pq);
  assert.deepEqual(await publicsBindTo(a.fingerprint, 'REAL-private-key', pubs), NO('unreadable'));
  assert.deepEqual(await publicsBindTo(a.fingerprint, 42, pubs), NO('unreadable'));
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.classical.privateKey, null), NO('unreadable'));
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.classical.privateKey, { kem: pubs!.kem, sig: 7 }), NO('unreadable'));
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.classical.privateKey, { kem: '', sig: pubs!.sig }), NO('unreadable'));
  assert.deepEqual(await publicsBindTo('ab'.repeat(20), a.classical.privateKey, pubs), NO('unreadable'));
  assert.deepEqual(await publicsBindTo(a.fingerprint.toUpperCase(), a.classical.privateKey, pubs), OK); // an upper-case store key is still bound (fail closed: it never skips the check)
  assert.equal(pqPublicsOfBundle({ signing: a.pq.signing }), null);
  assert.equal(pqPublicsOfBundle(null), null);
  assert.deepEqual(pqSecretsMatch({ signing: a.pq.signing }), NO('unreadable'));
  assert.deepEqual(await classicalSecretMatches({ privateKey: a.classical.privateKey, passphrase: undefined }), NO('unreadable'));
});

test('ownerIsCanonical: 64 hex in either case yes (fail closed); 40 hex (pre-09-06), other shapes, non-strings no', () => {
  assert.equal(ownerIsCanonical('ab'.repeat(32)), true);
  assert.equal(ownerIsCanonical('AB'.repeat(32)), true);
  assert.equal(ownerIsCanonical('ab'.repeat(20)), false);
  assert.equal(ownerIsCanonical('0x' + 'ab'.repeat(31)), false);
  assert.equal(ownerIsCanonical(null), false);
});

test('the flat pq_* shape (the names the app readers also accept) binds the same way, and a bundle missing a half is unreadable', async () => {
  const a = await mintOwner('a');
  const flat = { pq_signing_public_key: a.pq.signing.publicKey, pq_signing_secret_key: a.pq.signing.secretKey, pq_kem_public_key: a.pq.kem.publicKey, pq_kem_secret_key: a.pq.kem.secretKey };
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.publicKey, pqPublicsOfBundle(flat)), OK);
  assert.deepEqual(pqSecretsMatch(flat), OK);
  assert.deepEqual(pqSecretsMatch({ pq_kem_secret_key: a.pq.kem.secretKey }), NO('unreadable'));
  assert.equal(pqPublicsOfBundle({ pq_kem_secret_key: a.pq.kem.secretKey }), null);
});

test('a SHIFTED split of the PQ publics (kem minus its last byte, that byte in front of sig: the same concatenated bytes) is refused by the public leg alone', async () => {
  const { base64ToUint8, uint8ToBase64 } = await import('../crypto/pq');
  const a = await mintOwner('a');
  const kem = base64ToUint8(a.pq.kem.publicKey), sig = base64ToUint8(a.pq.signing.publicKey);
  const shiftedKem = kem.slice(0, kem.length - 1);
  const shiftedSig = new Uint8Array(sig.length + 1);
  shiftedSig.set(kem.slice(kem.length - 1), 0);
  shiftedSig.set(sig, 1);
  assert.equal(shiftedKem.length + shiftedSig.length, kem.length + sig.length, 'the same total bytes');
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.publicKey, { kem: uint8ToBase64(shiftedKem), sig: uint8ToBase64(shiftedSig) }), NO('unreadable'));
});

// ── the ENCRYPTION subkey's secret is checked too ──
test('the owner\'s publics with ANOTHER key\'s encryption secret are refused by the secret leg, stored locked or unlocked (openpgp validate() passes both)', async () => {
  const a = await mintOwner('a'), w = await mintOwner('w');
  const open = async (k: { privateKey: string; passphrase: string }) => decryptKey({ privateKey: await readPrivateKey({ armoredKey: k.privateKey }), passphrase: k.passphrase });
  const ua = await open(a.classical), uw = await open(w.classical);
  (ua.subkeys[0].keyPacket as SecretSubkeyPacket).privateParams = (uw.subkeys[0].keyPacket as SecretSubkeyPacket).privateParams;
  const unlockedMixed = ua.armor();
  const lockedMixed = (await encryptKey({ privateKey: await readPrivateKey({ armoredKey: unlockedMixed }), passphrase: 'p' })).armor();
  assert.equal((await readPrivateKey({ armoredKey: lockedMixed })).isDecrypted(), false, 'the locked form is locked');
  assert.deepEqual(await publicsBindTo(a.fingerprint, lockedMixed, pqPublicsOfBundle(a.pq)), OK, 'the publics are the owner\'s own');
  assert.deepEqual(await classicalSecretMatches({ privateKey: unlockedMixed, passphrase: 'p' }), NO('secret-mismatch'));
  assert.deepEqual(await classicalSecretMatches({ privateKey: lockedMixed, passphrase: 'p' }), NO('secret-mismatch'));
});

// ── the check runs at the key's own date, never at the device clock ──
test('a GENUINE key made one day ahead of this device\'s clock binds on both legs; a foreign one is still other-identity', async () => {
  const { deriveCanonicalFingerprintHex, signPubFromOpenPgpPublic } = await import('./fingerprint');
  const mintAhead = async () => {
    const date = new Date(Date.now() + 86_400_000);
    const { privateKey } = await generateKey({
      type: 'ecc',
      // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
      curve: 'ed25519', userIDs: [{ name: 'ahead' }], passphrase: 'p', format: 'armored', date,
    });
    const pq = generatePQKeypairBundle();
    const key = await readPrivateKey({ armoredKey: privateKey });
    const enc = (await key.getEncryptionKey(undefined, key.getCreationTime())).keyPacket.publicParams as { Q?: Uint8Array; A?: Uint8Array };
    const raw = (enc.Q ?? enc.A) as Uint8Array;
    const fingerprint = deriveCanonicalFingerprintHex(signPubFromOpenPgpPublic(key as never), raw.length === 33 ? raw.slice(1) : raw, pq.kem.publicKey, pq.signing.publicKey);
    return { fingerprint, privateKey, pq: serializeKeypairBundle(pq) };
  };
  const a = await mintAhead(), w = await mintAhead();
  assert.deepEqual(await publicsBindTo(a.fingerprint, a.privateKey, pqPublicsOfBundle(a.pq)), OK);
  assert.deepEqual(await classicalSecretMatches({ privateKey: a.privateKey, passphrase: 'p' }), OK);
  assert.deepEqual(await publicsBindTo(a.fingerprint, w.privateKey, pqPublicsOfBundle(a.pq)), NO('other-identity'));
});

test('a genuine key RE-CERTIFIED after it was made binds, also when both dates are ahead of the clock; a foreign re-certified key is refused', async () => {
  const { deriveCanonicalFingerprintHex, signPubFromOpenPgpPublic } = await import('./fingerprint');
  const base = Math.floor(Date.now() / 1000) * 1000, DAY = 86_400_000;
  const mint = async (made: number, certified: number) => {
    const g = await generateKey({
      type: 'ecc',
      // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
      curve: 'ed25519', userIDs: [{ name: 're' }], format: 'armored', date: new Date(made),
    });
    const { privateKey } = await reformatKey({ privateKey: await readPrivateKey({ armoredKey: g.privateKey }), userIDs: [{ name: 're' }], passphrase: 'p', format: 'armored', date: new Date(certified) });
    const key = await readPrivateKey({ armoredKey: privateKey as string });
    assert.equal(key.getCreationTime().getTime(), made);
    assert.equal(key.users[0].selfCertifications[0].created!.getTime(), certified, 'the self-signature is newer than the key');
    const pq = generatePQKeypairBundle();
    const enc = (await key.getEncryptionKey(undefined, new Date(certified))).keyPacket.publicParams as { Q?: Uint8Array; A?: Uint8Array };
    const raw = (enc.Q ?? enc.A) as Uint8Array;
    const fingerprint = deriveCanonicalFingerprintHex(signPubFromOpenPgpPublic(key as never), raw.length === 33 ? raw.slice(1) : raw, pq.kem.publicKey, pq.signing.publicKey);
    return { fingerprint, privateKey: privateKey as string, pq: serializeKeypairBundle(pq) };
  };
  for (const [made, certified] of [[base - 300 * DAY, base - 100 * DAY], [base + DAY, base + 2 * DAY]]) {
    const a = await mint(made, certified), w = await mint(made, certified);
    assert.deepEqual(await publicsBindTo(a.fingerprint, a.privateKey, pqPublicsOfBundle(a.pq)), OK);
    assert.deepEqual(await classicalSecretMatches({ privateKey: a.privateKey, passphrase: 'p' }), OK);
    assert.deepEqual(await publicsBindTo(a.fingerprint, w.privateKey, pqPublicsOfBundle(a.pq)), NO('other-identity'));
  }
});

test('a year-2100 signature by ANOTHER key, appended to a genuine key, moves nothing: it binds on both legs, with and without an expiry on the key', async () => {
  const { deriveCanonicalFingerprintHex, signPubFromOpenPgpPublic } = await import('./fingerprint');
  const gen = async (date: Date, keyExpirationTime: number) => (await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
    curve: 'ed25519', userIDs: [{ name: 'x' }], format: 'armored', date, keyExpirationTime,
  })).privateKey;
  for (const expiry of [0, 365 * 86_400]) {
    const genuine = await readPrivateKey({ armoredKey: await gen(new Date(), expiry) });
    const foreign = await readPrivateKey({ armoredKey: await gen(new Date(Date.UTC(2100, 0, 1)), 0) });
    const pq = generatePQKeypairBundle();
    const enc = (await genuine.getEncryptionKey(undefined, genuine.getCreationTime())).keyPacket.publicParams as { Q?: Uint8Array; A?: Uint8Array };
    const raw = (enc.Q ?? enc.A) as Uint8Array;
    const fp = deriveCanonicalFingerprintHex(signPubFromOpenPgpPublic(genuine as never), raw.length === 33 ? raw.slice(1) : raw, pq.kem.publicKey, pq.signing.publicKey);
    genuine.subkeys[0].bindingSignatures.push(foreign.subkeys[0].bindingSignatures[0]);
    genuine.users[0].selfCertifications.push(foreign.users[0].selfCertifications[0]);
    const planted = genuine.armor();
    const back = await readPrivateKey({ armoredKey: planted });
    assert.equal(back.subkeys[0].bindingSignatures.some((s) => s.created!.getUTCFullYear() === 2100), true, 'the plant survives the armor');
    assert.deepEqual(await publicsBindTo(fp, planted, pqPublicsOfBundle(serializeKeypairBundle(pq))), OK, `public leg, expiry ${expiry}`);
    assert.deepEqual(await classicalSecretMatches({ privateKey: planted, passphrase: '' }), OK, `secret leg, expiry ${expiry}`);
  }
});

test('EACH KIND ALONE: only the certification is newer than the key, or only the subkey binding is: both bind (one kind must not hide the other)', async () => {
  const { deriveCanonicalFingerprintHex, signPubFromOpenPgpPublic } = await import('./fingerprint');
  const base = Math.floor(Date.now() / 1000) * 1000, DAY = 86_400_000, certified = new Date(base - 100 * DAY);
  const g = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
    curve: 'ed25519', userIDs: [{ name: 'x' }], format: 'armored', date: new Date(base - 300 * DAY),
  });
  const re = await reformatKey({ privateKey: await readPrivateKey({ armoredKey: g.privateKey }), userIDs: [{ name: 'x' }], format: 'armored', date: certified });
  const pq = generatePQKeypairBundle();
  for (const kind of ['certification', 'binding'] as const) {
    const key = await readPrivateKey({ armoredKey: g.privateKey }), newer = await readPrivateKey({ armoredKey: re.privateKey });
    if (kind === 'certification') key.users[0].selfCertifications = newer.users[0].selfCertifications;
    else key.subkeys[0].bindingSignatures = newer.subkeys[0].bindingSignatures;
    const armored = key.armor(), back = await readPrivateKey({ armoredKey: armored });
    const cert = back.users[0].selfCertifications[0].created!.getTime(), bind = back.subkeys[0].bindingSignatures[0].created!.getTime();
    assert.equal(kind === 'certification' ? cert > bind : bind > cert, true, `${kind}: exactly one is newer`);
    const enc = (await back.getEncryptionKey(undefined, certified)).keyPacket.publicParams as { Q?: Uint8Array; A?: Uint8Array };
    const raw = (enc.Q ?? enc.A) as Uint8Array;
    const fp = deriveCanonicalFingerprintHex(signPubFromOpenPgpPublic(back as never), raw.length === 33 ? raw.slice(1) : raw, pq.kem.publicKey, pq.signing.publicKey);
    assert.deepEqual(await publicsBindTo(fp, armored, pqPublicsOfBundle(serializeKeypairBundle(pq))), OK, `public leg, newer ${kind}`);
    assert.deepEqual(await classicalSecretMatches({ privateKey: armored, passphrase: '' }), OK, `secret leg, newer ${kind}`);
  }
});

test('an APPENDED SUBKEY dated 2100 moves nothing, with a foreign binding, no binding, or the genuine binding copied on: a genuine key binds on both legs, with and without a 1-year expiry', async () => {
  const { deriveCanonicalFingerprintHex, signPubFromOpenPgpPublic } = await import('./fingerprint');
  const gen = async (date: Date, keyExpirationTime: number) => (await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (genesis passes the same).
    curve: 'ed25519', userIDs: [{ name: 'x' }], format: 'armored', date, keyExpirationTime,
  })).privateKey;
  for (const expiry of [0, 365 * 86_400]) for (const plant of ['foreign binding', 'no binding', 'genuine binding copied'] as const) {
    const label = `${plant}, expiry ${expiry}`;
    const genuine = await readPrivateKey({ armoredKey: await gen(new Date(), expiry) });
    const foreign = await readPrivateKey({ armoredKey: await gen(new Date(Date.UTC(2100, 0, 1)), 0) });
    const pq = generatePQKeypairBundle();
    const enc = (await genuine.getEncryptionKey(undefined, genuine.getCreationTime())).keyPacket.publicParams as { Q?: Uint8Array; A?: Uint8Array };
    const raw = (enc.Q ?? enc.A) as Uint8Array;
    const fp = deriveCanonicalFingerprintHex(signPubFromOpenPgpPublic(genuine as never), raw.length === 33 ? raw.slice(1) : raw, pq.kem.publicKey, pq.signing.publicKey);
    const sub = foreign.subkeys[0];
    if (plant === 'no binding') sub.bindingSignatures = [];
    if (plant === 'genuine binding copied') sub.bindingSignatures = [...genuine.subkeys[0].bindingSignatures];
    genuine.subkeys.push(sub);
    const planted = genuine.armor();
    const back = await readPrivateKey({ armoredKey: planted });
    assert.equal(back.subkeys.some((k) => k.getCreationTime().getUTCFullYear() === 2100), true, `the plant survives the armor: ${label}`);
    assert.deepEqual(await publicsBindTo(fp, planted, pqPublicsOfBundle(serializeKeypairBundle(pq))), OK, `public leg: ${label}`);
    assert.deepEqual(await classicalSecretMatches({ privateKey: planted, passphrase: '' }), OK, `secret leg: ${label}`);
  }
});
