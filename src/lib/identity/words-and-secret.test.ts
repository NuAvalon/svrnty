// src/lib/identity/words-and-secret.test.ts
// An identity's keys from the recovery words alone (as every identity so far), and from the words and a second secret S.
// The fixed values were made by another program (Python: HKDF by hmac, Ed25519 and X25519 by OpenSSL, ML-KEM and ML-DSA by liboqs), not by this code.
// Run: npx tsx --test src/lib/identity/words-and-secret.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { deriveIdentityKeyMaterial, encodeSeedDocument } from './seed-keys';
import { readFirst } from './identity-chain';
import { mailboxRootFromMasterSecret } from '../crypto/mailbox-auth-seed';
import { deriveDeviceMailboxKeypair } from '../crypto/mailbox-keys';
import { deriveNextAuthorityCommitment } from './fingerprint';

const MASTER = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const S = Uint8Array.from({ length: 32 }, (_, i) => i + 200);
const WANT = {
  words: {
    edPub: '60dbff33e151c7865a167bcca2172f3bb2bad3a87a01889ee26557738e8f3674',
    xPub: 'efabe95b3a33372f11743c9d1908e210d47cf497623512d12bde030bcc74042e',
    kemPubHash: '378422ec3a32869924bc37d761a277b6758ee539ae99855b7c8eca7cff17a9c0',
    dsaPubHash: 'ec99000682902185ba9db2e6a9ad944bf37ce595d90351f5620842c76e5b0021',
    root0: '4c968f7b96087fa495b03c0c6987da91defa9ec6093b4563716f9eea31a70f85',
    root1: 'c8777a1fc61b3fb648ff8bd219f1f207364433829d81cde0ff52ffc12ce597ff',
    boxXPub: '3c5c2c3a0199b57160b499106ab2567ecfef66fe49a31a67a7ba08e0e3896468',
    boxKemPubHash: '9931d09fd3e7634fd825d28233dfc17f430d0c524eee9875499b7afcd805eee9',
  },
  wordsAndSecret: {
    edPub: '85956977e5b582687ea6350fc4d6da5b6b875ed0fa41ed0b8d23c3388594a78b',
    xPub: '429704845cde7838ac69b5c8676e6d22c404c6f202602953b53b193f988e170c',
    kemPubHash: '38f049a1bbf3b8d3f1248a831ef9a07f0b1aef394be6ff7036ea245c11e53620',
    dsaPubHash: '4e84f49d3dc73483f7763f249fde56ea4baca627b6ae61ed5a986db4791c1e76',
    root0: '728154183d770f7cdba12927d850917ef4db444116502b28b8640e4c6966319e',
    root1: 'f1d509f87ec1427986664781dc39503525ccd213c7ce446f7fbe9a6c3e6c7d7b',
    boxXPub: 'd7b2d1f00d414bcaf0a129081c1dc4e02e67530841145c5d580f9b51ea7b6736',
    boxKemPubHash: 'b69d67a69869325176b22c1130e64a58628e5d310961d8f33919ca59a326c2e3',
  },
};
const hash = (b: Uint8Array) => bytesToHex(sha256(b));
function all(s?: Uint8Array): typeof WANT.words {
  const id = s === undefined ? deriveIdentityKeyMaterial(MASTER, 0) : deriveIdentityKeyMaterial(MASTER, 0, s);
  const box = s === undefined ? deriveDeviceMailboxKeypair(MASTER, 0) : deriveDeviceMailboxKeypair(MASTER, 0, s);
  const root = (g: number) => bytesToHex(s === undefined ? mailboxRootFromMasterSecret(MASTER, g) : mailboxRootFromMasterSecret(MASTER, g, s));
  return {
    edPub: bytesToHex(id.sign.public), xPub: bytesToHex(id.enc.public), kemPubHash: hash(id.kem.publicKey), dsaPubHash: hash(id.sig.publicKey),
    root0: root(0), root1: root(1), boxXPub: bytesToHex(box.x25519Pub), boxKemPubHash: hash(box.mlkem1024Pub),
  };
}

test('T1 without S: the keys, the mailbox root and the mailbox of every identity made so far', () => {
  assert.deepEqual(all(), WANT.words);
});

test('T2, T3, T20 with S: the fixed values, and every one differs from the words alone, also between two generations of the root', () => {
  const got = all(S);
  assert.deepEqual(got, WANT.wordsAndSecret);
  for (const k of Object.keys(got) as (keyof typeof got)[]) assert.notEqual(got[k], WANT.words[k], k);
  assert.notEqual(got.root0, got.root1);
});

test('T3 another S makes other keys everywhere, one changed bit is enough', () => {
  const other = S.slice();
  other[31] ^= 1;
  const a = all(S);
  const b = all(other);
  for (const k of Object.keys(a) as (keyof typeof a)[]) assert.notEqual(a[k], b[k], k);
});

test('T4 a broken S is an error in all three, never "no S"', () => {
  const bad: Record<string, unknown> = {
    'no bytes': new Uint8Array(0), '31 bytes': S.slice(1), '33 bytes': new Uint8Array(33).fill(7), 'all zero': new Uint8Array(32), 'a string': 'x'.repeat(32), null: null, 'a plain list': [...S],
  };
  for (const [what, s] of Object.entries(bad)) {
    assert.throws(() => deriveIdentityKeyMaterial(MASTER, 0, s as never), TypeError, `identity keys: ${what}`);
    assert.throws(() => mailboxRootFromMasterSecret(MASTER, 0, s as never), TypeError, `mailbox root: ${what}`);
    assert.throws(() => deriveDeviceMailboxKeypair(MASTER, 0, s as never), TypeError, `mailbox: ${what}`);
  }
});

test('S and the master secret are left as they were', () => {
  const m = MASTER.slice();
  const s = S.slice();
  deriveIdentityKeyMaterial(m, 0, s);
  mailboxRootFromMasterSecret(m, 0, s);
  deriveDeviceMailboxKeypair(m, 0, s);
  assert.deepEqual([m, s], [MASTER, S]);
});

test('T12 what stays when the keys change comes from the words alone: the identity document\'s root and the lifelong authority', () => {
  const other = S.map((b) => b ^ 0xff);
  const read = (s: Uint8Array) => {
    const first = readFirst(encodeSeedDocument(MASTER, deriveIdentityKeyMaterial(MASTER, 0, s)).first);
    assert.ok(first.ok);
    return first.value;
  };
  const a = read(S);
  const b = read(other);
  assert.notDeepEqual(a.fingerprint, b.fingerprint, 'control: the everyday keys it names differ');
  assert.deepEqual(a.did, b.did, 'one ID');
  assert.deepEqual(a.authorityHash, b.authorityHash, 'one lifelong authority');
  assert.deepEqual(a.rootKeys, b.rootKeys);
  assert.equal(deriveNextAuthorityCommitment.length, 2, 'the authority takes no S');
});
