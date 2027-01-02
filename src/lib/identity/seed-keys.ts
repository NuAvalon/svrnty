import { encodeFirst, readFirst, readFirstKeys } from './identity-chain';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { equalBytes } from '@noble/curves/utils.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { enums, type PrivateKey, readPrivateKey, reformatKey } from 'openpgp';
import { RELAY_NEUTRAL_USER_ID } from '../relay/relay-public-key';
import { saltFromVaultSecret } from '../crypto/vault-secret';
import { deriveCanonicalFingerprintHex } from './fingerprint';

// The caller owns the master secret, the vault secret and all returned private material.
// With a vault secret the words alone don't make these keys. Without one: the bytes of every identity made so far.
export function deriveIdentityKeyMaterial(masterSecret: Uint8Array, epoch: number, vaultSecret?: Uint8Array) {
  if (!(masterSecret instanceof Uint8Array) || masterSecret.length !== 32) {
    throw new TypeError('Expected a 32-byte master secret');
  }
  if (!Number.isInteger(epoch) || epoch < 0 || epoch >= 2 ** 32) {
    throw new RangeError('Expected a uint32 epoch');
  }
  const salt = saltFromVaultSecret(vaultSecret);
  const version = salt ? 'v2' : 'v1';

  const prk = extract(sha256, masterSecret, salt);
  const seeds: Uint8Array[] = [];
  function derive(label: string, length = 32) {
    const info = utf8ToBytes(`svrnty:identity-key:${version}:epoch-${epoch}:${label}`);
    const seed = expand(sha256, prk, info, length);
    seeds.push(seed);
    return seed;
  }

  let kem: ReturnType<typeof ml_kem1024.keygen> | undefined;
  let sig: ReturnType<typeof ml_dsa87.keygen> | undefined;
  try {
    const ed = derive('ed');
    const x = derive('x25519');
    kem = ml_kem1024.keygen(derive('kem', 64));
    sig = ml_dsa87.keygen(derive('dsa'));
    const signPub = ed25519.getPublicKey(ed);
    const encPub = x25519.getPublicKey(x);
    const fingerprint = deriveCanonicalFingerprintHex(signPub, encPub, kem.publicKey, sig.publicKey);
    return {
      sign: { secret: ed.slice(), public: signPub },
      enc: { secret: x.slice(), public: encPub },
      kem, sig, fingerprint,
    };
  } catch (error) {
    kem?.secretKey.fill(0);
    sig?.secretKey.fill(0);
    throw error;
  } finally {
    prk.fill(0);
    for (const seed of seeds) seed.fill(0);
  }
}

/**
 * The passphrase inside the key record of an identity with a vault secret. The chats on a phone are sealed under it (messaging/store.ts), so keys made again
 * from the words and the same vault secret have to come with the same one; drawn anew it would leave every chat there closed for good.
 * Whoever can make it can make the key it wraps. Only with a vault secret: an identity from the words alone has a drawn one, carried in its envelope.
 * Another vault secret or another epoch gives another passphrase, so a change of keys has to take the old one along or seal the chats again.
 */
export function deriveKeyPassphrase(masterSecret: Uint8Array, epoch: number, vaultSecret: Uint8Array): string {
  if (!(masterSecret instanceof Uint8Array) || masterSecret.length !== 32) throw new TypeError('Expected a 32-byte master secret');
  if (!Number.isInteger(epoch) || epoch < 0 || epoch >= 2 ** 32) throw new RangeError('Expected a uint32 epoch');
  const salt = saltFromVaultSecret(vaultSecret);
  if (!salt) throw new TypeError('Expected a vault secret');
  const prk = extract(sha256, masterSecret, salt);
  const seed = expand(sha256, prk, utf8ToBytes(`svrnty:identity-key:v2:epoch-${epoch}:classical-passphrase`), 32);
  try { return btoa(String.fromCharCode(...seed)); } finally { prk.fill(0); seed.fill(0); }
}

const created = Date.parse('2026-01-01T00:00:00Z');

// RFC 4880 MPI bit length excludes leading zero bits, including whole zero octets.
function mpi(value: Uint8Array) {
  const start = value.findIndex(byte => byte !== 0);
  if (start < 0) return new Uint8Array(2);
  const bits = (value.length - start) * 8 - (Math.clz32(value[start]) - 24);
  return concatBytes(Uint8Array.of(bits >>> 8, bits), value.subarray(start));
}

function secretPacket(tag: 5 | 7, point: Uint8Array, secret: Uint8Array) {
  const primary = tag === 5;
  const oid = hexToBytes(primary ? '2b06010401da470f01' : '2b060104019755010501');
  const header = new Uint8Array(6);
  header[0] = 4;
  new DataView(header.buffer).setUint32(1, created / 1000);
  header[5] = primary ? 22 : 18;
  const fields = concatBytes(
    header, Uint8Array.of(oid.length), oid,
    mpi(concatBytes(Uint8Array.of(0x40), point)),
    primary ? new Uint8Array() : Uint8Array.of(3, 1, 8, 7), // ECDH reserved, SHA256, AES128
    Uint8Array.of(0), // unprotected until reformatKey
  );
  const scalar = mpi(secret);
  try {
    const checksum = scalar.reduce((sum, byte) => sum + byte, 0);
    const length = fields.length + scalar.length + 2;
    if (length >= 192) throw new RangeError('Expected a one-octet packet length');
    return concatBytes(Uint8Array.of(0xc0 | tag, length), fields, scalar,
      Uint8Array.of(checksum >>> 8, checksum));
  } finally {
    scalar.fill(0);
  }
}

export async function openPgpIdentityKeyFromRaw(
  m: ReturnType<typeof deriveIdentityKeyMaterial>,
  { passphrase }: { passphrase: string },
) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new TypeError('A non-empty string passphrase is required');
  }
  if (!equalBytes(ed25519.getPublicKey(m.sign.secret), m.sign.public)) {
    throw new Error('Ed25519 key mismatch');
  }
  if (!equalBytes(x25519.getPublicKey(m.enc.secret), m.enc.public)) {
    throw new Error('X25519 key mismatch');
  }

  // m.enc.secret stays raw (unclamped) HKDF output. Both forms give the same public key.
  // Match OpenPGP.js curve25519Legacy: big-endian and already clamped.
  const d = Uint8Array.from(m.enc.secret).reverse();
  d[0] = (d[0] & 127) | 64;
  d[31] &= 248;
  // 6.1.1 omits this method from its declarations. It visits the primary and
  // every subkey, skipping packets already cleared by reformatKey.
  type ParsedKey = PrivateKey & { clearPrivateParams(): void };
  let privateKey: ParsedKey | undefined;
  const buffers: Uint8Array[] = [d];
  try {
    const primary = secretPacket(5, m.sign.public, m.sign.secret);
    buffers.push(primary);
    const subkey = secretPacket(7, m.enc.public, d);
    buffers.push(subkey);
    const binaryKey = concatBytes(primary, subkey);
    buffers.push(binaryKey);
    privateKey = await readPrivateKey({ binaryKey }) as ParsedKey;
    // Pin the 6.1.1 v4 preferences per call. aeadProtect=false selects only
    // modification detection in features and omits the AEAD cipher suites.
    // 6.1.1 supports the notation switch at runtime but omits it from Config.
    const config = {
      nonDeterministicSignaturesViaNotation: false,
      preferredSymmetricAlgorithm: enums.symmetric.aes256,
      preferredHashAlgorithm: enums.hash.sha512,
      preferredCompressionAlgorithm: enums.compression.uncompressed,
      aeadProtect: false,
      preferredAEADAlgorithm: enums.aead.gcm,
      showVersion: false,
      showComment: false,
    };
    const pair = await reformatKey({
      privateKey, passphrase, userIDs: [RELAY_NEUTRAL_USER_ID], date: new Date(created), config,
    });
    return { privateKeyArmored: pair.privateKey, publicKeyArmored: pair.publicKey };
  } finally {
    for (const buffer of buffers) buffer.fill(0);
    privateKey?.clearPrivateParams();
  }
}

// These signing keys commit to the lifelong authority, never to a card epoch.
function deriveAuthorityPubs(prk: Uint8Array) {
  const seeds: Uint8Array[] = [];
  function seed(leg: 'ed' | 'dsa') {
    const bytes = expand(sha256, prk, utf8ToBytes(`svrnty:identity-authority-key:v1:${leg}`), 32);
    seeds.push(bytes);
    return bytes;
  }
  let dsa: ReturnType<typeof ml_dsa87.keygen> | undefined;
  try {
    const ed = ed25519.getPublicKey(seed('ed'));
    dsa = ml_dsa87.keygen(seed('dsa'));
    return concatBytes(ed, dsa.publicKey);
  } finally {
    dsa?.secretKey.fill(0);
    for (const bytes of seeds) bytes.fill(0);
  }
}

// Derive the root only inside the operation that consumes it.
export function encodeSeedDocument(masterSecret: Uint8Array, everyday: ReturnType<typeof deriveIdentityKeyMaterial>) {
  if (!(masterSecret instanceof Uint8Array) || masterSecret.length !== 32) throw new TypeError('Expected a 32-byte master secret');
  const prk = extract(sha256, masterSecret);
  const seeds: Uint8Array[] = [];
  function seed(leg: 'ed' | 'x25519' | 'kem' | 'dsa') {
    const bytes = expand(sha256, prk, utf8ToBytes(`svrnty:identity-root:v1:${leg}`), leg === 'kem' ? 64 : 32);
    seeds.push(bytes);
    return bytes;
  }
  let kem: ReturnType<typeof ml_kem1024.keygen> | undefined;
  let dsa: ReturnType<typeof ml_dsa87.keygen> | undefined;
  try {
    const sign = seed('ed');
    const enc = x25519.getPublicKey(seed('x25519'));
    kem = ml_kem1024.keygen(seed('kem'));
    dsa = ml_dsa87.keygen(seed('dsa'));
    const encoded = encodeFirst({
      rootKeys: concatBytes(ed25519.getPublicKey(sign), enc, kem.publicKey, dsa.publicKey),
      rootSecret: { sign, sig: dsa.secretKey },
      authorityPubs: deriveAuthorityPubs(prk),
      everydayKeys: concatBytes(everyday.sign.public, everyday.enc.public, everyday.kem.publicKey, everyday.sig.publicKey),
      everydaySecret: { sign: everyday.sign.secret, sig: everyday.sig.secretKey },
    });
    if (!encoded.ok) throw new Error('First identity document refused');
    const { first, firstKeys } = encoded.value;
    const parsed = readFirst(first);
    if (!parsed.ok || !readFirstKeys(firstKeys, parsed.value).ok) throw new Error('First identity document did not verify');
    return { first, firstKeys };
  } finally {
    prk.fill(0);
    kem?.secretKey.fill(0);
    dsa?.secretKey.fill(0);
    for (const bytes of seeds) bytes.fill(0);
  }
}
