import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { generateKey } from 'openpgp';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { signWithEnvelope } from '@/lib/crypto/sign-envelope';
import { DOMAIN_IDENTITY_CARD } from '@/lib/format/envelope';
import { isMailboxIdV2 } from '@/lib/relay/mailbox-auth-v2';
import {
  buildMeetBlock, deriveMeetingKeys, meetSigningInput, newMeetingRoot, parseInvitePackage, relayOriginOf, signBothHalves, verifyMeetBlock, wipeMeetingKeys,
  type BothHalvesSigner, type MeetBlock,
} from './meeting';

const ROOT = Uint8Array.from({ length: 32 }, (_, i) => i);
// Computed with Python's hmac and cryptography, not with this code.
const X_SECRET = 'd1d96b23538796f02325192198286db4b315c21195ed2eee4386245a12d0d348';
const X_PUBLIC = '684fe0bed39732053aa9077ec94b1d183220eb5cf75df44d435cf93f5bf03b0f';
const KEM_SEED = '975a0d88484ab6e4c99578c4fedfb614c6b7dafcde2ff0032dbf56511a04611d9311970037adbffd1c531bf8a66405ea6596ad1dec6754104639abe5f3abc69d';
const REVOKE = '35a7bc2d29255a799cc7779f016e7a55df20a6b5e98b0892b442f4986943eb86';

const GIVER = 'a1'.repeat(32);
const ORIGIN = 'https://relay.example';
const NOW = 1_800_000_000_000;
const PASS = 'test passphrase';
const dsa = ml_dsa87.keygen(), otherDsa = ml_dsa87.keygen();
let pub: string, otherPub: string, signer: BothHalvesSigner, otherSigner: BothHalvesSigner, meet: MeetBlock;

before(async () => {
  const mint = () => generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name: 'svrnty' }], passphrase: PASS, format: 'armored' });
  const [a, b] = [await mint(), await mint()];
  [pub, otherPub] = [a.publicKey, b.publicKey];
  signer = { privateKeyArmored: a.privateKey, passphrase: PASS, pqSigningSecret: dsa.secretKey };
  otherSigner = { privateKeyArmored: b.privateKey, passphrase: PASS, pqSigningSecret: otherDsa.secretKey };
  meet = await buildMeetBlock({ giverFingerprint: GIVER, keys: deriveMeetingKeys(ROOT), relayOrigin: ORIGIN, expires: NOW + 1000 }, signer);
});

const verdict = (m: MeetBlock, over: Partial<{ fp: string; key: string; pq: Uint8Array; origin: string; now: number }> = {}) =>
  verifyMeetBlock(m, { fingerprint: over.fp ?? GIVER, publicKeyArmored: over.key ?? pub, pqSigningPublicKey: over.pq ?? dsa.publicKey }, { relayOrigin: over.origin ?? ORIGIN, now: over.now ?? NOW });
const pack = (m: unknown, card: unknown = { identity: {} }) => JSON.stringify({ type: 'svrnty-invite-v1', card, meet: m });

test('known answers: every key of an invite comes from its root, under its own label', () => {
  const k = deriveMeetingKeys(ROOT);
  assert.equal(bytesToHex(k.sealX25519.secretKey), X_SECRET);
  assert.equal(bytesToHex(k.sealX25519.publicKey), X_PUBLIC);
  assert.deepEqual(k.sealMlkem, ml_kem1024.keygen(hexToBytes(KEM_SEED)));
  assert.equal(bytesToHex(k.revokeToken), REVOKE);
  assert.ok(isMailboxIdV2(k.box));
  assert.deepEqual(deriveMeetingKeys(ROOT), k);
});

test('two invites share nothing, and the seal keys open what was sealed to them', () => {
  const a = deriveMeetingKeys(newMeetingRoot()), b = deriveMeetingKeys(newMeetingRoot());
  assert.notEqual(a.box, b.box);
  for (const f of [(k: typeof a) => k.sealX25519.publicKey, (k: typeof a) => k.sealMlkem.publicKey, (k: typeof a) => k.revokeToken]) assert.notDeepEqual(f(a), f(b));
  const { cipherText, sharedSecret } = ml_kem1024.encapsulate(a.sealMlkem.publicKey);
  assert.deepEqual(ml_kem1024.decapsulate(cipherText, a.sealMlkem.secretKey), sharedSecret);
  assert.notDeepEqual(ml_kem1024.decapsulate(cipherText, b.sealMlkem.secretKey), sharedSecret);
  const peer = x25519.utils.randomSecretKey();
  assert.deepEqual(x25519.getSharedSecret(a.sealX25519.secretKey, x25519.getPublicKey(peer)), x25519.getSharedSecret(peer, a.sealX25519.publicKey));
});

test('wipe leaves no secret, and a root of another size is refused', () => {
  const k = deriveMeetingKeys(ROOT);
  wipeMeetingKeys(k);
  for (const s of [k.auth.edSecretKey, k.auth.dsaSecretKey, k.sealX25519.secretKey, k.sealMlkem.secretKey, k.revokeToken]) assert.ok(s.every((x) => x === 0));
  assert.equal(bytesToHex(ROOT.slice(0, 4)), '00010203'); // the caller's root is the caller's to wipe
  for (const n of [0, 31, 33]) assert.throws(() => deriveMeetingKeys(new Uint8Array(n)));
});

test('one spelling of a relay origin', () => {
  assert.equal(relayOriginOf('HTTPS://Relay.Example:443/some/path?x=1'), 'https://relay.example');
  assert.equal(relayOriginOf('http://localhost:3000'), 'http://localhost:3000');
  assert.equal(relayOriginOf('http://127.0.0.1:3000/x'), 'http://127.0.0.1:3000');
  assert.equal(relayOriginOf('http://[::1]:3000'), 'http://[::1]:3000');
  for (const bad of ['', 'relay.example', 'ftp://relay.example', 'http://relay.example', 'http://localhost.relay.example', 'http://10.0.0.2:3000', 'https://user:pw@relay.example', `https://${'a'.repeat(130)}.example`]) assert.equal(relayOriginOf(bad), null, bad);
});

test('the giver\'s block passes; the bytes signed are pinned', async () => {
  assert.equal(await verdict(meet), 'ok');
  assert.deepEqual(parseInvitePackage(pack(meet))?.meet, meet);
  assert.equal(meetSigningInput({ giver_fingerprint: 'f', box: 'b', seal_x25519: 'x', seal_mlkem1024: 'k', relay_origin: 'o', expires: 7 }),
    '{"box":"b","expires":7,"giver_fingerprint":"f","relay_origin":"o","seal_mlkem1024":"k","seal_x25519":"x"}');
});

test('every field is under the signature', async () => {
  const other = deriveMeetingKeys(newMeetingRoot());
  const swaps: Partial<MeetBlock>[] = [
    { box: other.box }, { seal_x25519: bytesToHex(other.sealX25519.publicKey) }, { seal_mlkem1024: Buffer.from(other.sealMlkem.publicKey).toString('base64') },
    { relay_origin: 'https://evil.example' }, { expires: meet.expires + 1 },
  ];
  for (const s of swaps) {
    const m = { ...meet, ...s };
    assert.ok(parseInvitePackage(pack(m)), `${Object.keys(s)} is still well formed`);
    assert.equal(await verdict(m, { origin: m.relay_origin }), 'bad-signature', String(Object.keys(s)));
  }
  assert.equal(await verdict({ ...meet, giver_fingerprint: 'b2'.repeat(32) }, { fp: 'b2'.repeat(32) }), 'bad-signature');
});

test('another person, another key, another purpose: refused', async () => {
  assert.equal(await verdict(meet, { fp: 'b2'.repeat(32) }), 'not-the-giver');
  assert.equal(await verdict(meet, { key: otherPub }), 'bad-signature');
  assert.equal(await verdict(meet, { pq: otherDsa.publicKey }), 'bad-signature');
  const forged = await buildMeetBlock({ giverFingerprint: GIVER, keys: deriveMeetingKeys(ROOT), relayOrigin: ORIGIN, expires: NOW + 1000 }, otherSigner);
  assert.equal(await verdict(forged), 'bad-signature');
  // One true half beside a stranger's: whoever breaks only one of the two gets nothing.
  assert.equal(await verdict({ ...meet, sig: forged.sig }), 'bad-signature');
  assert.equal(await verdict({ ...meet, pq_sig: forged.pq_sig }), 'bad-signature');
  const asCard = await signBothHalves(DOMAIN_IDENTITY_CARD, meetSigningInput(meet), signer);
  assert.equal(await verdict({ ...meet, sig: asCard.classical, pq_sig: asCard.pq_signature }), 'bad-signature');
  assert.equal(await verdict({ ...meet, sig: 'nonsense' }), 'bad-signature');
});

test('a classical-only block is never made and never passes, even with a true classical signature over the same bytes', async () => {
  const args = { giverFingerprint: GIVER, keys: deriveMeetingKeys(ROOT), relayOrigin: ORIGIN, expires: NOW + 1000 };
  await assert.rejects(buildMeetBlock(args, { ...signer, pqSigningSecret: undefined as unknown as Uint8Array }), /nothing was signed/);
  const { classical } = await signWithEnvelope('svrnty:invite-meet:v1', meetSigningInput(meet), signer.privateKeyArmored, PASS);
  for (const pq_sig of [undefined, '']) {
    const m = { ...meet, sig: classical, pq_sig } as unknown as MeetBlock;
    assert.equal(await verdict(m), 'bad-signature');
    assert.equal(parseInvitePackage(pack(m)), null);
  }
});

test('another server and a closed invite are said only for a block the giver signed', async () => {
  assert.equal(await verdict(meet, { origin: 'https://other.example' }), 'other-server');
  assert.equal(await verdict(meet, { now: meet.expires - 1 }), 'ok');
  assert.equal(await verdict(meet, { now: meet.expires }), 'expired');
  assert.equal(await verdict({ ...meet, expires: 5 }), 'bad-signature');
});

test('the parser takes the exact package and nothing else', () => {
  const without = (k: keyof MeetBlock) => { const m: Partial<MeetBlock> = { ...meet }; delete m[k]; return m; };
  const bad: [string, string][] = [
    ['not JSON', '{'], ['a bare card', JSON.stringify({ identity: {} })], ['null', 'null'],
    ['another type', JSON.stringify({ type: 'svrnty-invite-v2', card: {}, meet })],
    ['an extra field', JSON.stringify({ type: 'svrnty-invite-v1', card: {}, meet, x: 1 })],
    ['an extra meet field', pack({ ...meet, x: 1 })], ['a card that is a list', pack(meet, [])],
    ...(Object.keys(meet) as (keyof MeetBlock)[]).map((k): [string, string] => [`no ${k}`, pack(without(k))]),
    ['capital hex', pack({ ...meet, giver_fingerprint: GIVER.toUpperCase() })], ['an old mailbox id', pack({ ...meet, box: 'mbx_' + 'a'.repeat(64) })],
    ['a short x25519 key', pack({ ...meet, seal_x25519: 'ab' })], ['a short ML-KEM key', pack({ ...meet, seal_mlkem1024: 'AAAA' })],
    ['an origin with a path', pack({ ...meet, relay_origin: ORIGIN + '/x' })], ['an origin in capitals', pack({ ...meet, relay_origin: 'https://RELAY.example' })], ['a plain http relay', pack({ ...meet, relay_origin: 'http://relay.example' })],
    ['a time as text', pack({ ...meet, expires: String(meet.expires) })], ['half a millisecond', pack({ ...meet, expires: 1.5 })], ['time zero', pack({ ...meet, expires: 0 })],
    ['an empty signature', pack({ ...meet, sig: '' })], ['an empty second half', pack({ ...meet, pq_sig: '' })],
  ];
  for (const [what, text] of bad) assert.equal(parseInvitePackage(text), null, what);
});

test('a block with a bad field is never signed', async () => {
  const keys = deriveMeetingKeys(ROOT);
  const ok = { giverFingerprint: GIVER, keys, relayOrigin: ORIGIN, expires: NOW };
  for (const over of [{ giverFingerprint: 'x' }, { relayOrigin: ORIGIN + '/' }, { expires: NaN }]) await assert.rejects(buildMeetBlock({ ...ok, ...over }, signer), /nothing was signed/);
});
