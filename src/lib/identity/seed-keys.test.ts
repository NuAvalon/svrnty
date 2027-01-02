import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import * as pgp from 'openpgp';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { signWithEnvelope, verifyWithEnvelope } from '../crypto/sign-envelope';
import { encPubFromArmoredPublicKey, mintCanonicalFingerprint } from './fingerprint';
import { extractRawEnc, extractRawSign } from './raw-sign';
import { deriveIdentityKeyMaterial as derive, deriveKeyPassphrase, openPgpIdentityKeyFromRaw } from './seed-keys';
import acvp from './seed-keys.acvp.json';

// scripts/seed-keys-kat.py supplies the four seeds and classical points for each input.
// PQ hashes and canonical fingerprints pinned separately using Noble and fingerprint.ts.
const vectors = [
  {
    seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
    epoch: 0,
    ed: '288cb795144960c0e55fc156f91ebd09a9bac5874e0dc5bc97e7a8127e5f071e',
    x25519: '97e1b6315d73930a8582d278c6888cf74191e993370a126cbbcec965f1138a0a',
    kem: 'a51b4adbb8b8f4ee53a3070b2cd97a44010427baa1e4de15c8628ef56a6df41eaa7c8425a827bd388ab481d282283f0104099e64271fa2b1d98f09fee3add3e3',
    dsa: '532b40b5c756cdb8e443f9b75564edc282308aab225182b05bb39139ea2824dd',
    edPublic: 'ed6762637df2916fc4c6fb2624f867d74fef1bf71c4c2ee6f2e90c67af116ac6',
    x25519Public: 'ba6833ea48cb49544d52d8d94997c8491f770e1d8f22b64f6ca560d1e9dcd353',
    kemHash: 'dd0e9682cd304c699da64d9b737ba84039a3c375e6fe57941e7c1d48edcd5733',
    dsaHash: 'c1ced35835efaa62086b95652847e80a1f00c6f44ffbe4b0e6c72f17af499a47',
    fingerprint: '18ed41bf6cff19f60d7d98d692cfd0f326ea1b953ac0cd785d82ea177e6d4992',
    armorHash: '556aa7ba767e62cccdf491e3581b6a9e61776bcf6d619c80d5845d6b92049de3',
    pgpFingerprint: '21e65b7596af11226508543422c9a3bb5598f9e9',
    packets: 'c633046955b90016092b06010401da470f01010740ed6762637df2916fc4c6fb2624f867d74fef1bf71c4c2ee6f2e90c67af116ac6ce38046955b900120a2b060104019755010501010740ba6833ea48cb49544d52d8d94997c8491f770e1d8f22b64f6ca560d1e9dcd35303010807'
  },
  {
    seed: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
    epoch: 1,
    ed: '849cb51dccc8ab81291de6b391d1563010a65ed1dc91d023c7bf95bb5f7f7bd5',
    x25519: 'e0b0e0a7fbb376fbf36abba1dfd28782e096503612f90b03030476ab445d153d',
    kem: 'afa16b83bcc1ce9a0aa564845d76498784a5a7c0f96a6f1acad694be3775224ecd60275d9ea4fbca33241a3bd5b3d89b283e6c2745a8d31394b07e91d652dc73',
    dsa: 'd2799dfebed28eaa4ad8afb1575d301c6be3e7cf77b3d853389b2ef4ae450ab9',
    edPublic: '137f15ac8de4b82261d5c930729ff6517327eef3848a4c6b145dc037534dc9b1',
    x25519Public: 'a0ad3a8d7fd2a730bc61f0e59c0ea23891dd56b1dff616112cac4574486ee775',
    kemHash: 'd4b9041319d7b0a71d8a6246fb04fca3590df14a59017694457ef58b65928219',
    dsaHash: 'f397b1941383ca14989de0bbdbef709b228f2435e1295c9ca18f1a18ea757269',
    fingerprint: '38b23ca1b3592d88a741665606073847022bf21c2561cd66ca549ef882a9564f',
    armorHash: 'e5131a2327606d56b69bca3408241b1cf3094e186c552b3eb6fec1a523de2039',
    pgpFingerprint: '9567185208f842bf4ca8ff8acd4163137265e161',
    packets: 'c633046955b90016092b06010401da470f01010740137f15ac8de4b82261d5c930729ff6517327eef3848a4c6b145dc037534dc9b1ce38046955b900120a2b060104019755010501010740a0ad3a8d7fd2a730bc61f0e59c0ea23891dd56b1dff616112cac4574486ee77503010807'
  },
  {
    seed: '000000000000000000000000000000000000000000000000000000000000019c',
    epoch: 0,
    ed: '000e9f233c07ba2d267199436671978787f9f1553514b6c356504ac7f24cd7c2',
    x25519: '669da1ea550b78581700ad9077dfea9cb0ddb7d2091b379520dfa5d53dd0476d',
    kem: 'cc87d5c00ae365b2444a500ce50dcd8e48fcfe72a5562504615d94c848baa376660192a389b36f2e6b41d6e3bc1cead739aee2fcae81b46d96a12b711df91dc5',
    dsa: 'bb8add1dba1d387517daaeae8550582ee452a989092934a71366f4d8d10ff46e',
    edPublic: 'fb64d469b048626218eb8fc08225fae3ecc34bb7e27067bf0e2f7575aa640de1',
    x25519Public: 'fe0638b3e03b0dd2d45b6eecad38d53578b7d255c99dfe62a7eaf1bb07c47c26',
    kemHash: '0fa521bb952a6d48fc035f176a55e56b855122f48be6fbb9b378a68c9113695e',
    dsaHash: '8185df5cf6031907e04f94017dbb2a01d1006ed0281ed1616b47f7bc739261b1',
    fingerprint: '1dba132f4667d694a2d92d29bc10fda66dfc1396d07fd55872272edba3e35309',
    armorHash: 'b0e58fee02df572220eba20de4d3aae19013fbed15e1fdab58f539ee3f0d4845',
    pgpFingerprint: 'dcabcccb2e146ce95f2483520e8a46338eaef374',
    packets: 'c633046955b90016092b06010401da470f01010740fb64d469b048626218eb8fc08225fae3ecc34bb7e27067bf0e2f7575aa640de1ce38046955b900120a2b060104019755010501010740fe0638b3e03b0dd2d45b6eecad38d53578b7d255c99dfe62a7eaf1bb07c47c2603010807'
  },
  // Reversed X25519 starts with 00 before clamping. This tests reverse + clamp
  // only: clamping sets bit 6, so this scalar cannot exercise MPI zero stripping.
  {
    seed: '0000000000000000000000000000000000000000000000000000000000000043',
    epoch: 0,
    ed: '8f12ce34aa671e16696b68fcd23409b97d2f4486c263ca4b3f8ec13ae85ec8d0',
    x25519: 'd45b4e888d12d838a8294f4c9bdfc067648c4f17e559a694b97df56a705df000',
    kem: '34832dc4e41c36227c6e3415264bccd05f4d27d9eb4994b392dbf7ae641d0a19593cb7272df31e619d0305973bb73b37ca640c852a00fa541e4aaa023dbdaa7e',
    dsa: '1067ed15dc9e96019e913df78f36b8fad32a5b9f146b61c5dd5a9e304521ac46',
    edPublic: 'f905bf46160ad671acf5eeaf08c37e6e6c9c729ff6fe7451e4d1340d8769d4a3',
    x25519Public: '995206c097ce5f9c0e3f39a93f49d8d86c0cb89e5b2e2ce31e8a36be348ae72a',
    kemHash: '99113a14416f09031e01ead8b16e85a4a96f867c45d4a24b2612ab3bf8163f88',
    dsaHash: '609cc5afcc80cc9c9ff09531dd379e8e0195a9d452a00b6af7b8324d76039c86',
    fingerprint: '872860abbef9ad97f2735aeba177daf59db4746727081a3fd59794255d7b8a68',
    armorHash: '645cc2cf00e40add6ac54002bb6076deb4a4bb34ae02e073cb51804f073e5e33',
    pgpFingerprint: '8854ba0c71a3a5e59f9138428f2916833288a12c',
    packets: 'c633046955b90016092b06010401da470f01010740f905bf46160ad671acf5eeaf08c37e6e6c9c729ff6fe7451e4d1340d8769d4a3ce38046955b900120a2b060104019755010501010740995206c097ce5f9c0e3f39a93f49d8d86c0cb89e5b2e2ce31e8a36be348ae72a03010807'
  },
  // The Ed25519 seed loses two leading zero octets in its MPI.
  {
    seed: '00000000000000000000000000000000000000000000000000000000000086a7',
    epoch: 0,
    ed: '00002ea83f57162068c27306cb96e19c1cf0fe17566f516812eda7212776ec5b',
    x25519: '9db6f9fddc654e3710c8434485c388a14b92d99edcf3f6a4d1d4f8a197ee1dc2',
    kem: '1b9459b862e9fe63e951ec7de6026a9c120848c97be072dbbb974c12b83735fa68b9d67865a87278b2ff95415d50078bc36151eb40b19b00cc2919371c5302f0',
    dsa: '9c34a59759f8e53dc22898172f98dc465aafd3287a870de9de4a55bc3e8105b7',
    edPublic: 'ba7c6996b6457a2b67126e3ea3d131211f86a12fa979bcf1b78f68c28945d45d',
    x25519Public: 'fe616df45e8b970ead790f2de2333f6458fff2b98d0a142b2260cc04afc75719',
    kemHash: '222ade41fd8f85d1304db1e13d5ec3e73110cda230f84f51653cf93bee7ff1b5',
    dsaHash: 'aa659061f078b4feb97abac89f1a668bf19b87e94a56bde05d59e536b3a0f889',
    fingerprint: '1b89b32bf1a9b021235ec35f6043a904b3ef84229314b2d5d8a43cc0c6d35f9c',
    armorHash: 'ba1c2808fc1a6b056fcd713b3ce5fd31d43c632c68807137ce229ff745594019',
    pgpFingerprint: '86c7d87a489c27cf91683f192f6c2bc00c438595',
    packets: 'c633046955b90016092b06010401da470f01010740ba7c6996b6457a2b67126e3ea3d131211f86a12fa979bcf1b78f68c28945d45dce38046955b900120a2b060104019755010501010740fe616df45e8b970ead790f2de2333f6458fff2b98d0a142b2260cc04afc7571903010807'
  }
];

const passphrase = 'seed keys test';
const hash = (bytes: Uint8Array | string) => createHash('sha256').update(bytes).digest('hex');
const material = (v: typeof vectors[number]) => derive(hexToBytes(v.seed), v.epoch);
const armor = (v: typeof vectors[number]) => openPgpIdentityKeyFromRaw(material(v), { passphrase });

for (const v of acvp.mlkem1024) {
  test(`ACVP ML-KEM-1024 keyGen ${v.tcId}`, () => {
    const pair = ml_kem1024.keygen(hexToBytes(v.d + v.z));
    assert.equal(hash(pair.publicKey), v.ek_sha256);
    assert.equal(hash(pair.secretKey), v.dk_sha256);
  });
}

for (const v of acvp.mldsa87) {
  test(`ACVP ML-DSA-87 keyGen ${v.tcId}`, () => {
    const pair = ml_dsa87.keygen(hexToBytes(v.seed));
    assert.equal(hash(pair.publicKey), v.pk_sha256);
    assert.equal(hash(pair.secretKey), v.sk_sha256);
  });
}

for (const [index, v] of vectors.entries()) {
  test(`known answers ${index} (epoch ${v.epoch})`, () => {
    const m = material(v);
    assert.equal(bytesToHex(m.sign.secret), v.ed);
    assert.equal(bytesToHex(m.enc.secret), v.x25519);
    assert.equal(bytesToHex(m.sign.public), v.edPublic);
    assert.equal(bytesToHex(m.enc.public), v.x25519Public);
    // Compare full pairs so the fallback secret z in d||z is covered too.
    assert.equal(hash(m.kem.secretKey), hash(ml_kem1024.keygen(hexToBytes(v.kem)).secretKey));
    assert.equal(hash(m.sig.secretKey), hash(ml_dsa87.keygen(hexToBytes(v.dsa)).secretKey));
    assert.equal(hash(m.kem.publicKey), v.kemHash);
    assert.equal(hash(m.sig.publicKey), v.dsaHash);
    assert.equal(m.fingerprint, v.fingerprint);
  });

  test(`OpenPGP readers and packet metadata ${index}`, async () => {
    const { privateKeyArmored, publicKeyArmored } = await armor(v);
    const key = await pgp.readKey({ armoredKey: publicKeyArmored });
    assert.equal(hash(publicKeyArmored), v.armorHash);
    assert.equal(key.getFingerprint(), v.pgpFingerprint);
    const packets = key.toPacketList().filterByTag(pgp.enums.packet.publicKey, pgp.enums.packet.publicSubkey);
    assert.equal(bytesToHex(packets.write()), v.packets);
    assert.deepEqual(key.getUserIDs(), ['svrnty']);
    const sub = key.subkeys[0];
    assert.equal(key.keyPacket.algorithm, 22);
    assert.equal(sub.keyPacket.algorithm, 18);
    assert.equal(bytesToHex(sub.keyPacket.write().slice(-4)), '03010807');
    for (const packet of [key.keyPacket, sub.keyPacket, key.users[0].selfCertifications[0], sub.bindingSignatures[0]]) {
      assert.equal(packet.created?.toISOString(), '2026-01-01T00:00:00.000Z');
    }
    const privateKey = await pgp.readPrivateKey({ armoredKey: privateKeyArmored });
    assert.equal(privateKey.isDecrypted(), false);
    const decryptedIdentityKey = await pgp.decryptKey({ privateKey, passphrase });
    const { seed, signPub } = extractRawSign(decryptedIdentityKey);
    assert.equal(bytesToHex(seed), v.ed);
    assert.equal(bytesToHex(signPub), v.edPublic);
    // This exported wrapper calls the private encPubFromOpenPgpKey reader.
    assert.equal(bytesToHex(await encPubFromArmoredPublicKey(publicKeyArmored)), v.x25519Public);
    const { encSec } = await extractRawEnc(decryptedIdentityKey);
    const clamped = hexToBytes(v.x25519);
    clamped[0] &= 248;
    clamped[31] = (clamped[31] & 127) | 64;
    assert.deepEqual(encSec, clamped);
    const m = material(v);
    const minted = await mintCanonicalFingerprint({
      decryptedIdentityKey, kemPublicKey: m.kem.publicKey, sigPublicKey: m.sig.publicKey,
    });
    assert.equal(minted.fingerprint, m.fingerprint);
  });
}

test('no alias to caller memory or shared outputs across calls', () => {
  const seed = hexToBytes(vectors[0].seed);
  const m = derive(seed, 0);
  assert.equal(bytesToHex(seed), vectors[0].seed);
  seed.fill(0);
  const fresh = material(vectors[0]);
  assert.deepEqual(m, fresh);
  const snapshot = structuredClone(fresh);
  for (const bytes of [m.sign.secret, m.enc.secret, m.kem.secretKey, m.sig.secretKey]) bytes.fill(0);
  assert.deepEqual(fresh, snapshot);
  assert.notEqual(derive(seed, 0).fingerprint, fresh.fingerprint);
});

test('public armor, packets and fingerprint depend only on seed and epoch', async () => {
  async function packets(v: typeof vectors[number]) {
    const { publicKeyArmored } = await armor(v);
    const key = await pgp.readKey({ armoredKey: publicKeyArmored });
    return [publicKeyArmored, key.getFingerprint(), key.keyPacket.write(), key.subkeys[0].keyPacket.write()];
  }
  const first = await packets(vectors[0]);
  assert.deepEqual(await packets(vectors[0]), first);
  for (const v of vectors.slice(1, 3)) {
    const other = await packets(v);
    first.forEach((value, i) => assert.notDeepEqual(other[i], value));
  }
});

test('envelope signature and OpenPGP encryption round trips', async () => {
  const { privateKeyArmored, publicKeyArmored } = await armor(vectors[0]);
  const text = 'identity test';
  const signature = await signWithEnvelope('test', text, privateKeyArmored, passphrase);
  assert.ok(await verifyWithEnvelope('test', text, signature, publicKeyArmored));
  const encrypted = await pgp.encrypt({
    message: await pgp.createMessage({ text }),
    encryptionKeys: await pgp.readKey({ armoredKey: publicKeyArmored }),
  });
  const privateKey = await pgp.readPrivateKey({ armoredKey: privateKeyArmored });
  const result = await pgp.decrypt({
    message: await pgp.readMessage({ armoredMessage: encrypted }),
    decryptionKeys: await pgp.decryptKey({ privateKey, passphrase }),
  });
  assert.equal(result.data, text);
});

test('the passphrase made from the words and the vault secret: fixed values from a second program (Python, RFC 5869)', () => {
  const master = Uint8Array.from({ length: 32 }, (_, i) => i);
  const secret = new Uint8Array(32).fill(7);
  assert.equal(deriveKeyPassphrase(master, 0, secret), 'ge0eeJTgzWmzAck1b/cKzSi/KUFTbhghYI62MzZbdWo=');
  assert.equal(deriveKeyPassphrase(master, 1, secret), 'IObkTRsAV6++xomK5qtzaKi7J3Fl78ravEUbg2hwJ84=');
  assert.notEqual(deriveKeyPassphrase(master, 0, new Uint8Array(32).fill(8)), deriveKeyPassphrase(master, 0, secret));
  // Never from the words alone, and never from a secret that protects nothing.
  for (const bad of [undefined, null, new Uint8Array(32), new Uint8Array(31).fill(7)]) assert.throws(() => deriveKeyPassphrase(master, 0, bad as Uint8Array), TypeError);
  assert.throws(() => deriveKeyPassphrase(new Uint8Array(31), 0, secret), TypeError);
  for (const epoch of [-1, 0.5, 2 ** 32, NaN]) assert.throws(() => deriveKeyPassphrase(master, epoch, secret), RangeError);
});

test('reject invalid inputs and non-string or empty passphrases', async () => {
  for (const size of [31, 33]) assert.throws(() => derive(new Uint8Array(size), 0), TypeError);
  for (const epoch of [-1, 0.5, 2 ** 32, NaN, Infinity]) {
    assert.throws(() => derive(new Uint8Array(32), epoch), RangeError);
  }
  const m = derive(new Uint8Array(32), 0xffffffff);
  for (const invalid of ['', 42, new Uint8Array([1])]) {
    await assert.rejects(openPgpIdentityKeyFromRaw(m, { passphrase: invalid as string }), /passphrase/);
  }
});

test('reject inconsistent key pairs before packing', async () => {
  const m = material(vectors[0]);
  m.sign.secret.fill(0);
  await assert.rejects(openPgpIdentityKeyFromRaw(m, { passphrase }), /Ed25519 key mismatch/);
  const other = material(vectors[0]);
  other.enc.public[0] ^= 1;
  await assert.rejects(openPgpIdentityKeyFromRaw(other, { passphrase }), /X25519 key mismatch/);
});
