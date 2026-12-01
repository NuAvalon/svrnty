// Unit tests for the joiner's return-channel deposit (send-joiner-response.ts). Uses REAL openpgp keys
// (mirrors joiner-response.e2e.test.ts) so the round-trip is genuine: buildJoinerResponseDeposit →
// blob → verifyJoinerResponse recovers the KNOWN joiner. Plus the fail-closed + POST accounting paths.
// Run: npx tsx --test src/lib/sync/send-joiner-response.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { buildJoinerResponseDeposit, sendJoinerResponse } from './send-joiner-response';
import { verifyJoinerResponse, isPendingJoiner } from '../trust/joiner-response';
import { deriveMailboxId } from '../relay/mailbox-auth';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';
import { deriveOwnerHybridSecrets } from '../crypto/living-book-receive';
import type { LivingBookHybridSecrets } from '../crypto/living-book-sleeve';

const pass = 'test-passphrase-sjr';
const CODE = 'GROW42';

let alicePriv: string, alicePub: string, aliceFp: string; // GIVER (mailbox owner / recipient)
let aliceKemPub: string; // the giver's verified ML-KEM-1024 pubkey: S14 seals the response PQ-hybrid to it
let aliceHybrid: LivingBookHybridSecrets; // the giver's open-material (S14 verify opens hybrid first)
let bob: Awaited<ReturnType<typeof makeCanonicalSender>>;  // JOINER (sender)

// Both parties are §5 CANONICAL identities (64-hex fp). Post-res1 the giver's fingerprintMatchesKey is
// canonical-only, so a classical 40-hex joiner can no longer verify (pinned in joiner-response.test.ts).
before(async () => {
  const alice = await makeCanonicalSender('Alice', pass);
  ({ privateKeyArmored: alicePriv, publicKeyArmored: alicePub, fingerprint: aliceFp } = alice);
  aliceKemPub = alice.kemPublicKeyB64;
  aliceHybrid = (await deriveOwnerHybridSecrets(alicePriv, pass, alice.kemPublicKeyB64, alice.kemSecretKeyB64))!;
  bob = await makeCanonicalSender('Bob', pass);
});

function bobSender() {
  return bob;
}
function aliceTarget(overrides: Partial<{ fingerprint: string; publicKeyArmored: string; giverPqKemPublicKey: string; inviteNonce: string }> = {}) {
  return { fingerprint: aliceFp, publicKeyArmored: alicePub, giverPqKemPublicKey: aliceKemPub, inviteNonce: CODE, ...overrides };
}

// A §5 CANONICAL identity shaped as a joiner sender: openpgp (sign+enc) + ML-KEM/ML-DSA → a 64-hex
// SHA256(sign‖enc‖kem‖sig) fingerprint, plus the base64 PQ pubkeys the send-side threads so the giver
// recomputes that canonical id. Also used for the giver (Alice) and the wrong-recipient (Eve).
async function makeCanonicalSender(name: string, passphrase = 'pw-' + name) {
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same as src/lib/identity/core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }],
    passphrase,
    format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({
    decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey,
  });
  return {
    fingerprint, epoch: 0, publicKeyArmored: publicKey, displayName: name,
    privateKeyArmored: privateKey, passphrase,
    kemPublicKeyB64: uint8ToBase64(pq.kem.publicKey),
    kemSecretKeyB64: uint8ToBase64(pq.kem.secretKey),
    sigPublicKeyB64: uint8ToBase64(pq.signing.publicKey),
  };
}

// ── The deposit is addressed + encrypted so the giver's verifyJoinerResponse recovers the joiner ──
test('buildJoinerResponseDeposit: addresses the giver mailbox and round-trips through verifyJoinerResponse', async () => {
  const deposit = await buildJoinerResponseDeposit(bobSender(), aliceTarget());
  assert.ok(deposit, 'a valid sender+target must produce a deposit');
  assert.equal(deposit!.mailbox_id, deriveMailboxId(aliceFp), 'addressed to the giver’s derived mailbox id');

  // The blob decrypts to Alice and verifies to Bob-as-KNOWN (the code is a solicited nonce Alice issued).
  const joiner = await verifyJoinerResponse(
    deposit!.blob,
    { fingerprint: aliceFp, privateKeyArmored: alicePriv, passphrase: pass, hybrid: aliceHybrid },
    (n) => n === CODE,
  );
  assert.ok(isPendingJoiner(joiner), 'the deposited blob must verify to a PendingJoiner at the giver');
  assert.equal(joiner!.fingerprint, bob.fingerprint);
  assert.equal(joiner!.epoch, 0, 'epoch 0 — the giver’s future contact.update replay floor');
  assert.equal(joiner!.inviteNonce, CODE);
  assert.equal(joiner!.displayName, 'Bob');
});

// ── The response is bound to THIS giver — a different giver’s verify rejects it (no cross-giver replay) ──
test('buildJoinerResponseDeposit: the blob is giver-bound (a wrong-fp verify rejects it)', async () => {
  const deposit = await buildJoinerResponseDeposit(bobSender(), aliceTarget());
  // Positive control: the SAME blob verifies for its real giver. Without it this test is vacuous — if the
  // joiner were refused earlier (fingerprint binding, decrypt) Eve's null would pass for the wrong reason.
  const forAlice = await verifyJoinerResponse(
    deposit!.blob,
    { fingerprint: aliceFp, privateKeyArmored: alicePriv, passphrase: pass, hybrid: aliceHybrid },
    () => true,
  );
  assert.ok(forAlice, 'control: the blob verifies for its real giver, so a null for Eve is attributable to giver-binding');
  // A different owner (fresh key) polling with the SAME code oracle must NOT accept Alice’s response —
  // it can’t even decrypt it (encrypted to Alice), and giver_fingerprint is signed to Alice.
  const eve = await makeCanonicalSender('Eve', pass);
  const { privateKeyArmored: evePriv, fingerprint: eveFp } = eve;
  const eveHybrid = (await deriveOwnerHybridSecrets(evePriv, pass, eve.kemPublicKeyB64, eve.kemSecretKeyB64))!;
  const notForEve = await verifyJoinerResponse(
    deposit!.blob,
    { fingerprint: eveFp, privateKeyArmored: evePriv, passphrase: pass, hybrid: eveHybrid },
    () => true,
  );
  assert.equal(notForEve, null, 'a joiner-response encrypted+bound to Alice must not verify for Eve');
});

// ── Fail-closed: no usable target key / missing binding fields → null (never a downgraded send) ──
test('buildJoinerResponseDeposit: returns null on a target with no key / no fingerprint / no nonce', async () => {
  assert.equal(await buildJoinerResponseDeposit(bobSender(), aliceTarget({ publicKeyArmored: '' })), null, 'no giver key → null');
  assert.equal(await buildJoinerResponseDeposit(bobSender(), aliceTarget({ fingerprint: '' })), null, 'no giver fp → null');
  assert.equal(await buildJoinerResponseDeposit(bobSender(), aliceTarget({ inviteNonce: '' })), null, 'no invite nonce → null');
  // A garbage recipient key must be caught (encrypt throws internally) → null, not a throw.
  assert.equal(await buildJoinerResponseDeposit(bobSender(), aliceTarget({ publicKeyArmored: 'not-a-key' })), null, 'bad giver key → null (no throw)');
});

// ── S14 (HNDL): fail-closed without the giver's pq_kem; the deposit is hybrid on the wire ──
test('buildJoinerResponseDeposit (S14): a giver with NO pq_kem gets no deposit (null) — never a classical downgrade', async () => {
  assert.equal(await buildJoinerResponseDeposit(bobSender(), aliceTarget({ giverPqKemPublicKey: '' })), null);
  const noKem = aliceTarget();
  delete (noKem as { giverPqKemPublicKey?: string }).giverPqKemPublicKey;
  assert.equal(await buildJoinerResponseDeposit(bobSender(), noKem), null);
});

test('buildJoinerResponseDeposit (S14): the blob is a hybrid MailboxEnvelopePackage, not armored OpenPGP', async () => {
  const deposit = await buildJoinerResponseDeposit(bobSender(), aliceTarget());
  assert.ok(!deposit!.blob.includes('BEGIN PGP MESSAGE'));
  assert.equal(JSON.parse(deposit!.blob).v, 1);
});

// ── sendJoinerResponse: honest POST accounting, fail-soft on relay/network errors ──
test('sendJoinerResponse: POSTs {mailbox_id, blob} to /api/relay/envelope and reports ok', async () => {
  let seen: { url: string; body: any } | null = null;
  const okFetch = (async (url: string, init: any) => { seen = { url, body: JSON.parse(init.body) }; return { ok: true, status: 200 }; }) as unknown as typeof fetch;
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl: okFetch, isBlocked: () => false });
  assert.equal(res.ok, true);
  assert.ok(seen, 'fetch was called');
  assert.match((seen as any).url, /\/api\/relay\/envelope$/);
  assert.equal((seen as any).body.mailbox_id, deriveMailboxId(aliceFp));
  assert.ok(typeof (seen as any).body.blob === 'string' && (seen as any).body.blob.length > 0, 'carries the opaque blob');
});

test('sendJoinerResponse: a relay non-2xx is reported (not thrown), status carried', async () => {
  const failFetch = (async () => ({ ok: false, status: 503 })) as unknown as typeof fetch;
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl: failFetch, isBlocked: () => false });
  assert.deepEqual(res, { ok: false, status: 503 });
});

test('sendJoinerResponse: a network error is caught and reported (fail-soft)', async () => {
  const throwFetch = (async () => { throw new Error('offline'); }) as unknown as typeof fetch;
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl: throwFetch, isBlocked: () => false });
  assert.deepEqual(res, { ok: false, status: 'network-error' });
});

test('sendJoinerResponse: an unbuildable deposit never POSTs (encrypt-failed)', async () => {
  let called = false;
  const spyFetch = (async () => { called = true; return { ok: true, status: 200 }; }) as unknown as typeof fetch;
  const res = await sendJoinerResponse(bobSender(), aliceTarget({ publicKeyArmored: '' }), { fetchImpl: spyFetch, isBlocked: () => false });
  assert.deepEqual(res, { ok: false, status: 'encrypt-failed' });
  assert.equal(called, false, 'no POST when there is no deposit to send');
});

// ── §5: the send-side threads the joiner's PQ pubkeys so a 64-hex CANONICAL joiner verifies at the giver ──

test('buildJoinerResponseDeposit: a CANONICAL sender threads its PQ pubkeys → the giver recovers the 64-hex canonical joiner', async () => {
  const canon = await makeCanonicalSender('canon-joiner');
  assert.match(canon.fingerprint, /^[0-9a-f]{64}$/); // 64-hex canonical, NOT a 40-hex OpenPGP fp
  const deposit = await buildJoinerResponseDeposit(canon, aliceTarget());
  assert.ok(deposit, 'a valid canonical sender+target must produce a deposit');
  const joiner = await verifyJoinerResponse(
    deposit!.blob,
    { fingerprint: aliceFp, privateKeyArmored: alicePriv, passphrase: pass, hybrid: aliceHybrid },
    (n) => n === CODE,
  );
  assert.ok(isPendingJoiner(joiner), 'the giver must recover the canonical joiner (proves the send-side threaded kem+sig)');
  assert.equal(joiner!.fingerprint, canon.fingerprint);
});

test('buildJoinerResponseDeposit: a CANONICAL sender WITHOUT its PQ pubkeys → the giver fails-closed (send-side threading is load-bearing)', async () => {
  const canon = await makeCanonicalSender('canon-joiner-2');
  // Strip the PQ pubkeys the send-side would thread → the deposit carries a 64-hex fp but no kem/sig, so
  // the giver can't recompute the canonical id → fingerprintMatchesKey (canonical-only) refuses (→ null).
  const deposit = await buildJoinerResponseDeposit(
    { ...canon, kemPublicKeyB64: undefined, sigPublicKeyB64: undefined },
    aliceTarget(),
  );
  assert.ok(deposit, 'the deposit still builds (classical-only send) — the giver is what refuses it');
  const joiner = await verifyJoinerResponse(
    deposit!.blob,
    { fingerprint: aliceFp, privateKeyArmored: alicePriv, passphrase: pass, hybrid: aliceHybrid },
    (n) => n === CODE,
  );
  assert.equal(isPendingJoiner(joiner), false, 'a canonical joiner deposited without threaded PQ pubkeys must not verify');
  assert.deepEqual(joiner, { replay: 'failed-check', inviteNonce: CODE }, 'it is refused at the fingerprint check AFTER the solicited gate, so it is the classed failure naming only the code');
});

function countingFetch() {
  const seen = { posts: 0 };
  const fetchImpl = (async () => { seen.posts++; return new Response('{}', { status: 200 }); }) as unknown as typeof fetch;
  return { seen, fetchImpl };
}

test('a giver you have blocked gets no joiner response: nothing is sealed or posted', async () => {
  const { seen, fetchImpl } = countingFetch();
  const asked: string[] = [];
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl, isBlocked: (fp) => { asked.push(fp); return true; } });
  assert.deepEqual(res, { ok: false, status: 'blocked' });
  assert.equal(seen.posts, 0);
  assert.deepEqual(asked, [aliceFp], 'the check is asked about the fingerprint whose mailbox would receive it');
});

test('a giver you have never met is not refused: that is the normal case for an invite', async () => {
  const { seen, fetchImpl } = countingFetch();
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl, isBlocked: () => false });
  assert.equal(res.ok, true);
  assert.equal(seen.posts, 1);
});

test('a caller with no check deposits nothing, and does not throw into the ceremony', async () => {
  const { seen, fetchImpl } = countingFetch();
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl } as never);
  assert.deepEqual(res, { ok: false, status: 'blocked-check-failed' });
  assert.equal(seen.posts, 0);
});

test('a check that throws deposits nothing, and does not throw into the ceremony', async () => {
  const { seen, fetchImpl } = countingFetch();
  const res = await sendJoinerResponse(bobSender(), aliceTarget(), { fetchImpl, isBlocked: () => { throw new Error('book unreadable'); } });
  assert.deepEqual(res, { ok: false, status: 'blocked-check-failed' });
  assert.equal(seen.posts, 0);
});

// ── The joiner's own authority pin: the sender's value reaches the giver's verified PendingJoiner ──
test('buildJoinerResponseDeposit: a sender nextAuthorityCommitment arrives as PendingJoiner.authorityPin; none given, none arrives', async () => {
  const PIN = 'c3'.repeat(32);
  const giver = { fingerprint: aliceFp, privateKeyArmored: alicePriv, passphrase: pass, hybrid: aliceHybrid };
  const withPin = await buildJoinerResponseDeposit({ ...bobSender(), nextAuthorityCommitment: PIN }, aliceTarget());
  assert.ok(withPin);
  const a = await verifyJoinerResponse(withPin!.blob, giver, (n) => n === CODE);
  assert.ok(a, 'control: a response carrying the pin verifies');
  assert.equal((a as any).authorityPin, PIN);
  const without = await buildJoinerResponseDeposit(bobSender(), aliceTarget());
  const b = await verifyJoinerResponse(without!.blob, giver, (n) => n === CODE);
  assert.ok(b);
  assert.equal('authorityPin' in (b as object), false);
});
