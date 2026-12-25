// src/lib/relay/relay-public-key.test.ts
// The owner-auth header of a poll, an ack and a beta claim carries the owner's identity key under a neutral
// user id, never the name and email typed at sign-up, and the real relay check (verifyOwner) still accepts it.
// Uses REAL openpgp + PQ identities, made the way browser-identity.ts makes them.
//
// Run: npx tsx --test src/lib/relay/relay-public-key.test.ts

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readKey, readPrivateKey, decryptKey } from 'openpgp';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import {
  deriveMailboxId,
  signMailboxPollRequest,
  signMailboxAckRequest,
  signMailboxClaimRequest,
  verifyMailboxPollAuth,
  verifyMailboxAckAuth,
  verifyMailboxClaimAuth,
  OWNER_AUTH_HEADER,
} from './mailbox-auth';
import { relayPublicKeyFor, RELAY_NEUTRAL_USER_ID, _clearRelayPublicKeyCache } from './relay-public-key';

const NAME = 'Morgana Pendragon';
const EMAIL = 'morgana.private@example.test';

interface Owner {
  fingerprint: string;
  publicKey: string;
  privateKey: string;
  passphrase: string;
  kem: string;
  sig: string;
}

async function makeOwner(name = NAME, email = EMAIL, date?: Date): Promise<Owner> {
  const passphrase = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as browser-identity.ts).
    curve: 'ed25519',
    userIDs: [{ name, email }],
    passphrase,
    format: 'armored',
    ...(date ? { date } : {}),
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({
    decryptedIdentityKey: unlocked,
    kemPublicKey: pq.kem.publicKey,
    sigPublicKey: pq.signing.publicKey,
  });
  return { fingerprint, publicKey, privateKey, passphrase, kem: uint8ToBase64(pq.kem.publicKey), sig: uint8ToBase64(pq.signing.publicKey) };
}

function decodeBundle(headers: Record<string, string>): Record<string, unknown> {
  const v = headers[OWNER_AUTH_HEADER];
  return JSON.parse(atob(v.replace(/-/g, '+').replace(/_/g, '/')));
}

function req(headers: Record<string, string>): Request {
  return new Request('http://relay.test/api/relay/queue', { headers });
}

// Everything the relay operator can read: the header text, the bundle, the key's user ids and the key's raw packets.
async function assertNoNameOrEmail(headers: Record<string, string>): Promise<void> {
  const raw = headers[OWNER_AUTH_HEADER];
  const bundleText = atob(raw.replace(/-/g, '+').replace(/_/g, '/'));
  const key = await readKey({ armoredKey: String(decodeBundle(headers).public_key) });
  const packets = new TextDecoder('latin1').decode(key.write());
  for (const s of [NAME, EMAIL, 'Morgana', 'morgana', 'example.test']) {
    assert.ok(!bundleText.includes(s), `bundle text carries ${s}`);
    assert.ok(!packets.includes(s), `key packets carry ${s}`);
  }
  assert.deepEqual(key.getUserIDs(), ['svrnty']);
}

const now = () => Date.now();

beforeEach(() => _clearRelayPublicKeyCache());

test('the stored key DOES carry the name and email (control: the probe below can see them)', async () => {
  const o = await makeOwner();
  const key = await readKey({ armoredKey: o.publicKey });
  const packets = new TextDecoder('latin1').decode(key.write());
  assert.ok(packets.includes(NAME) && packets.includes(EMAIL));
});

test('poll: the header names no one, and the real relay check accepts it', async () => {
  const o = await makeOwner();
  const mid = deriveMailboxId(o.fingerprint);
  const t = now();
  const h = await signMailboxPollRequest({ mailboxId: mid, fingerprint: o.fingerprint, publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: o.passphrase, now: t, kemPublicKey: o.kem, sigPublicKey: o.sig });
  await assertNoNameOrEmail(h);
  assert.equal(await verifyMailboxPollAuth(req(h), mid, t), true);
});

test('ack: the header names no one, and the real relay check accepts it', async () => {
  const o = await makeOwner();
  const mid = deriveMailboxId(o.fingerprint);
  const ids = ['env-1', 'env-2'];
  const t = now();
  const h = await signMailboxAckRequest({ mailboxId: mid, envelopeIds: ids, fingerprint: o.fingerprint, publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: o.passphrase, now: t, kemPublicKey: o.kem, sigPublicKey: o.sig });
  await assertNoNameOrEmail(h);
  assert.equal(await verifyMailboxAckAuth(req(h), mid, ids, t), true);
});

test('beta claim: the header names no one, and the real relay check accepts it', async () => {
  const o = await makeOwner();
  const mid = deriveMailboxId(o.fingerprint);
  const t = now();
  const h = await signMailboxClaimRequest({ mailboxId: mid, fingerprint: o.fingerprint, publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: o.passphrase, now: t, kemPublicKey: o.kem, sigPublicKey: o.sig });
  await assertNoNameOrEmail(h);
  assert.equal(await verifyMailboxClaimAuth(req(h), mid, t), true);
});

test('same key: fingerprint, primary key and subkey are unchanged; only the user id differs', async () => {
  const o = await makeOwner();
  const relay = await readKey({ armoredKey: await relayPublicKeyFor({ publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: o.passphrase }) });
  const stored = await readKey({ armoredKey: o.publicKey });
  assert.equal(relay.getFingerprint(), stored.getFingerprint());
  assert.deepEqual(relay.getSubkeys().map((k) => k.getFingerprint()), stored.getSubkeys().map((k) => k.getFingerprint()));
  assert.deepEqual(relay.getUserIDs(), [RELAY_NEUTRAL_USER_ID.name]);
  assert.equal(relay.getCreationTime().getTime(), stored.getCreationTime().getTime());
});

test('an OLD identity (made two years ago) still picks up mail', async () => {
  const o = await makeOwner(NAME, EMAIL, new Date(Date.now() - 2 * 365 * 24 * 3600 * 1000));
  const mid = deriveMailboxId(o.fingerprint);
  const t = now();
  const h = await signMailboxPollRequest({ mailboxId: mid, fingerprint: o.fingerprint, publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: o.passphrase, now: t, kemPublicKey: o.kem, sigPublicKey: o.sig });
  await assertNoNameOrEmail(h);
  assert.equal(await verifyMailboxPollAuth(req(h), mid, t), true);
});

test('a RESTORED identity (its stored key read back and re-armored, as a backup round trip does) still picks up mail', async () => {
  const o = await makeOwner();
  const reArmored = (await readKey({ armoredKey: o.publicKey })).armor();
  const reLocked = (await readPrivateKey({ armoredKey: o.privateKey })).armor();
  const mid = deriveMailboxId(o.fingerprint);
  const t = now();
  const h = await signMailboxPollRequest({ mailboxId: mid, fingerprint: o.fingerprint, publicKeyArmored: reArmored, privateKeyArmored: reLocked, passphrase: o.passphrase, now: t, kemPublicKey: o.kem, sigPublicKey: o.sig });
  await assertNoNameOrEmail(h);
  assert.equal(await verifyMailboxPollAuth(req(h), mid, t), true);
});

test('fails closed: a private key that is not behind the public key gives no header at all', async () => {
  const o = await makeOwner();
  const other = await makeOwner('Someone Else', 'else@example.test');
  const mid = deriveMailboxId(o.fingerprint);
  await assert.rejects(
    signMailboxPollRequest({ mailboxId: mid, fingerprint: o.fingerprint, publicKeyArmored: o.publicKey, privateKeyArmored: other.privateKey, passphrase: other.passphrase, now: now(), kemPublicKey: o.kem, sigPublicKey: o.sig }),
  );
});

test('a wrong passphrase is not cached: the next call with the right one succeeds', async () => {
  const o = await makeOwner();
  await assert.rejects(relayPublicKeyFor({ publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: 'wrong' }));
  const k = await relayPublicKeyFor({ publicKeyArmored: o.publicKey, privateKeyArmored: o.privateKey, passphrase: o.passphrase });
  assert.deepEqual((await readKey({ armoredKey: k })).getUserIDs(), ['svrnty']);
});

test('two owners get the same neutral user id: the relay copy tells them apart only by key', async () => {
  const a = await makeOwner('Alice Liddell', 'alice@example.test');
  const b = await makeOwner('Bob Builder', 'bob@example.test');
  const ka = await readKey({ armoredKey: await relayPublicKeyFor({ publicKeyArmored: a.publicKey, privateKeyArmored: a.privateKey, passphrase: a.passphrase }) });
  const kb = await readKey({ armoredKey: await relayPublicKeyFor({ publicKeyArmored: b.publicKey, privateKeyArmored: b.privateKey, passphrase: b.passphrase }) });
  assert.deepEqual(ka.getUserIDs(), kb.getUserIDs());
  assert.notEqual(ka.getFingerprint(), kb.getFingerprint());
});
