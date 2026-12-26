// src/lib/trust/joiner-redelivery.test.ts
// A REDELIVERED joiner reply that was already accepted must be recognised as what it is, without ever trusting an unauthenticated claim.
//
// What verifyJoinerResponse knew on a redelivery (measured 2026-12-01): the solicited-gate oracle (step 4: outstanding AND under cap AND not already accepted) said no BEFORE the fingerprint-to-key check
// (step 5) and the signature (step 6), so a genuine redelivery, a spent or expired code and a forged claim all came back as the same null, then fell to the contact-update decryptor as 'decrypt-failed'
// (a dead-letter row and a "couldn't be opened" notice). Counting a duplicate from that null would let anyone who can encrypt to us (the key is public) claim a known (nonce, joiner) pair.
//
// The oracle is now THREE-way (true | 'already-accepted' | false). On 'already-accepted' the verify CONTINUES through steps 5 and 6 and only an AUTHENTICATED reply is a duplicate; a reply that fails them is
// a different, counted class. Anything the oracle refuses outright (a code that was never issued) is null, as before. A spent or expired code is the 'spent' class, and only for a reply that passes steps 5 and 6 (R7).
// Run: npx tsx --test src/lib/trust/joiner-redelivery.test.ts

import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { buildJoinerResponse, verifyJoinerResponse, isPendingJoiner, JoinerOracleUnavailableError, type PendingJoiner } from './joiner-response';
import { encryptJoinerResponseClassicalFixture } from '../messaging/seal-classical-fixture';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';

const pass = 'test-passphrase-joiner';
const CODE = 'A7K9QX';

interface CanonicalIdentity {
  fingerprint: string;
  publicKey: string;
  privateKey: string;
  kemPublicKeyB64: string;
  sigPublicKeyB64: string;
}
async function makeCanonicalIdentity(name: string, email: string): Promise<CanonicalIdentity> {
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same as src/lib/identity/core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email }],
    passphrase: pass,
    format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, publicKey, privateKey, kemPublicKeyB64: uint8ToBase64(pq.kem.publicKey), sigPublicKeyB64: uint8ToBase64(pq.signing.publicKey) };
}

let alice: CanonicalIdentity; // the giver (mailbox owner)
let bob: CanonicalIdentity; // the joiner
let carol: CanonicalIdentity; // a stranger who holds our PUBLIC key and a link

before(async () => {
  alice = await makeCanonicalIdentity('Alice', 'alice@example.test');
  bob = await makeCanonicalIdentity('Bob', 'bob@example.test');
  carol = await makeCanonicalIdentity('Carol', 'carol@example.test');
});

const giver = () => ({ fingerprint: alice.fingerprint, privateKeyArmored: alice.privateKey, passphrase: pass });
const ts = '2026-12-01T00:00:00Z';

/** A joiner reply CLAIMING bob (his fingerprint, his keys), signed by `signer` (bob = genuine; anyone else = a forgery that fails the signature). */
async function replyClaimingBob(signer: CanonicalIdentity = bob): Promise<string> {
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 1, joinerPubKeyArmored: bob.publicKey, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: CODE, ts, joinerPqKemPublicKey: bob.kemPublicKeyB64, joinerPqSigPublicKey: bob.sigPublicKeyB64 },
    signer.privateKey,
    pass,
  );
  return encryptJoinerResponseClassicalFixture(signed, alice.publicKey);
}
/** A reply claiming bob's fingerprint with CAROL's public key: step 5 (the fingerprint must hash to the presented key) fails. */
async function replyWithWrongKey(): Promise<string> {
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 1, joinerPubKeyArmored: carol.publicKey, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: CODE, ts, joinerPqKemPublicKey: carol.kemPublicKeyB64, joinerPqSigPublicKey: carol.sigPublicKeyB64 },
    carol.privateKey,
    pass,
  );
  return encryptJoinerResponseClassicalFixture(signed, alice.publicKey);
}

type Oracle = (nonce: string, joinerFp: string) => boolean | 'already-accepted';
const verify = (blob: string, oracle: Oracle) => verifyJoinerResponse(blob, giver(), oracle as never, { requirePq: false }) as Promise<unknown>;

test('R1 (a) an ALREADY-ACCEPTED claim that passes the fingerprint check and the signature is an AUTHENTICATED duplicate, naming the joiner and the code, and is not a PendingJoiner (nothing to accept again)', async () => {
  const r = (await verify(await replyClaimingBob(), () => 'already-accepted')) as { replay?: string; fingerprint?: string; inviteNonce?: string; publicKeyArmored?: string } | null;
  assert.ok(r, 'a redelivery of a genuine reply is not null');
  assert.deepEqual([r!.replay, r!.fingerprint, r!.inviteNonce], ['duplicate', bob.fingerprint, CODE]);
  assert.equal('publicKeyArmored' in r!, false, 'and it carries no PendingJoiner fields: there is nothing for accept to add');
});

test('R2 (d) a FORGED claim on an already-accepted pair is NEVER a duplicate: a wrong key (step 5) and a bad signature (step 6) each give the forged class, naming only the code', async () => {
  for (const [why, blob] of [['a key that does not hash to the claimed fingerprint', await replyWithWrongKey()], ['a signature by someone else', await replyClaimingBob(carol)]] as const) {
    const r = (await verify(blob, () => 'already-accepted')) as { replay?: string; fingerprint?: string; inviteNonce?: string } | null;
    assert.ok(r, `${why}: it opened and was joiner-shaped, so it is classed, not silently null`);
    assert.equal(r!.replay, 'forged', why);
    assert.equal(r!.inviteNonce, CODE, why);
    assert.equal('fingerprint' in r!, false, `${why}: an unauthenticated claim names no person`);
  }
});

test('R3 (b) a reply that passes the solicited gate (the code is outstanding) but FAILS step 5 or 6 is the failed-check class, naming only the code', async () => {
  for (const [why, blob] of [['a wrong key', await replyWithWrongKey()], ['a bad signature', await replyClaimingBob(carol)]] as const) {
    const r = (await verify(blob, () => true)) as { replay?: string; inviteNonce?: string; fingerprint?: string } | null;
    assert.ok(r, why);
    assert.equal(r!.replay, 'failed-check', why);
    assert.equal(r!.inviteNonce, CODE, why);
    assert.equal('fingerprint' in r!, false, why);
  }
});

test('R4 an oracle that refuses outright (a never-issued code) is still null: nothing about it is classed, so it keeps the generic path', async () => {
  assert.equal(await verify(await replyClaimingBob(), () => false), null, 'a genuine reply to a code the oracle refuses');
  assert.equal(await verify(await replyWithWrongKey(), () => false), null, 'and a forged one');
});

test('R5 the plain case is untouched: an outstanding code and a genuine reply is still a PendingJoiner, for a boolean oracle as every existing caller passes', async () => {
  const r = (await verify(await replyClaimingBob(), () => true)) as PendingJoiner | null;
  assert.ok(r);
  assert.equal(r!.fingerprint, bob.fingerprint);
  assert.equal(r!.inviteNonce, CODE);
});

test('R6 an oracle that THROWS is still a reject (fail closed), and a reply addressed to someone else is null whatever the oracle says', async () => {
  assert.equal(await verify(await replyClaimingBob(), () => { throw new Error('oracle down'); }), null);
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 1, joinerPubKeyArmored: bob.publicKey, joinerName: 'Bob', giverFp: carol.fingerprint, inviteNonce: CODE, ts, joinerPqKemPublicKey: bob.kemPublicKeyB64, joinerPqSigPublicKey: bob.sigPublicKeyB64 },
    bob.privateKey,
    pass,
  );
  const toSomeoneElse = await encryptJoinerResponseClassicalFixture(signed, alice.publicKey);
  assert.equal(await verify(toSomeoneElse, () => 'already-accepted'), null, 'the giver-binding (step 3) is checked first and is not classed');
});

// ---- the SHIPPED oracle (buildJoinerSeam over a real in-memory codes map): the order of its questions is the design ----
// the reviewer's trap: the oracle used to ask outstanding AND under-cap BEFORE already-accepted. After the real joiner is accepted the code is AT its cap (default 1) and may have expired, so a genuine
// redelivery never reached "already accepted". It is asked FIRST now, independent of expiry and cap.
import { buildJoinerSeam } from '../sync/live-book-poll';
import type { IssuedCodeMap } from '../identity/client-store';

const owner = () => ({ fingerprint: alice.fingerprint, publicKeyArmored: alice.publicKey, privateKeyArmored: alice.privateKey, passphrase: pass });
const codesWith = (e: { acceptUntil: number; accepted: string[]; cap: number }): IssuedCodeMap => ({ [alice.fingerprint]: { [CODE]: { ...e, channel: 'remote' as const } } });
const seamFor = (codes: IssuedCodeMap) => buildJoinerSeam(owner() as never, codes);
const future = () => Date.now() + 3_600_000;
const past = () => Date.now() - 3_600_000;

test('S1 (a) at the DEFAULT CAP 1, with the code SPENT by this very joiner, a redelivery of his genuine reply is an authenticated duplicate (the old order sent it to null)', async () => {
  const r = await seamFor(codesWith({ acceptUntil: future(), accepted: [bob.fingerprint], cap: 1 })).verify(await replyClaimingBob());
  assert.deepEqual(r, { replay: 'duplicate', fingerprint: bob.fingerprint, inviteNonce: CODE });
});

// ORACLE-LEVEL ONLY: this hands the oracle a hand-made map that still holds the expired row. With the real loader the row was pruned; the end-to-end proof after the window is K1 in issued-code-retention.test.ts, on the real loader.
test('S2 (a\') ORACLE LEVEL: with the expired row still in the map the oracle answers already-accepted and the verify makes the duplicate verdict (the real loader keeping that row is K1)', async () => {
  const r = await seamFor(codesWith({ acceptUntil: past(), accepted: [bob.fingerprint], cap: 1 })).verify(await replyClaimingBob());
  assert.deepEqual(r, { replay: 'duplicate', fingerprint: bob.fingerprint, inviteNonce: CODE });
});

test('S3 (d) a FORGED claim on that accepted pair (a wrong key, then a bad signature) is NEVER a duplicate: the forged class, naming only the code', async () => {
  for (const [why, blob] of [['a wrong key', await replyWithWrongKey()], ['a bad signature', await replyClaimingBob(carol)]] as const) {
    const r = await seamFor(codesWith({ acceptUntil: future(), accepted: [bob.fingerprint], cap: 1 })).verify(blob);
    assert.deepEqual(r, { replay: 'forged', inviteNonce: CODE }, why);
  }
});

test('S4 the paths that must NOT change: a NEW joiner on an outstanding code is a PendingJoiner, and a code this owner never issued (no row at all) is still null: the generic path', async () => {
  const fresh = await seamFor(codesWith({ acceptUntil: future(), accepted: [], cap: 1 })).verify(await replyClaimingBob());
  assert.equal(isPendingJoiner(fresh), true, 'a new joiner on an outstanding code with room');
  assert.equal(await seamFor({}).verify(await replyClaimingBob()), null, 'a code this owner never issued: UNKNOWN, the generic path, unchanged');
});

test('S5 the shipped oracle reads, never writes: after every case above the codes map is byte-unchanged', async () => {
  const codes = codesWith({ acceptUntil: future(), accepted: [bob.fingerprint], cap: 1 });
  const before = JSON.stringify(codes);
  const seam = seamFor(codes);
  await seam.verify(await replyClaimingBob());
  await seam.verify(await replyWithWrongKey());
  await seam.verify(await replyClaimingBob(carol));
  assert.equal(JSON.stringify(codes), before, 'a duplicate, a forgery and a failed check write nothing to the issued codes');
});


test('R8 a row-local oracle outage is retryable ONLY after authenticity: a genuine reply rethrows the typed outage; a wrong key or bad signature is still dropped', async () => {
  const outage = () => { throw new JoinerOracleUnavailableError(); };
  await assert.rejects(
    verify(await replyClaimingBob(), outage),
    (err: unknown) => err instanceof JoinerOracleUnavailableError,
    'the genuine signed reply is held for retry when the code row cannot be read',
  );
  assert.equal(await verify(await replyWithWrongKey(), outage), null, 'a wrong key is not held on the outage');
  assert.equal(await verify(await replyClaimingBob(carol), outage), null, 'a bad signature is not held on the outage');
});

test('R7 an oracle that says SPENT (the code exists but is used up or past its window) classes a GENUINE reply as spent, naming the code and its proven sender; a forged one (wrong key) and a bad signature are null: only a signed reply raises the count on a link', async () => {
  assert.deepEqual(await verify(await replyClaimingBob(), () => 'spent' as never), { replay: 'spent', inviteNonce: CODE, fingerprint: bob.fingerprint }, 'a genuine reply');
  for (const [why, blob] of [['a forged one (wrong key)', await replyWithWrongKey()], ['a bad signature', await replyClaimingBob(carol)]] as const) {
    assert.equal(await verify(blob, () => 'spent' as never), null, why);
  }
  assert.equal(await verify(await replyClaimingBob(), () => false), null, 'control: an oracle that says UNKNOWN (false) is still null');
});

test('S6 the SHIPPED oracle has FOUR answers over a real codes map: already-accepted | ok | spent | unknown. Spent = the row exists but is at its cap (accepted + consumed) or past its window, and this claimed joiner is not on it', async () => {
  const bobSpentByCarol = await seamFor(codesWith({ acceptUntil: future(), accepted: [carol.fingerprint], cap: 1 })).verify(await replyClaimingBob());
  assert.deepEqual(bobSpentByCarol, { replay: 'spent', inviteNonce: CODE, fingerprint: bob.fingerprint }, 'a link carol used up: bob\'s reply is SPENT, not null');
  const expired = await seamFor(codesWith({ acceptUntil: past(), accepted: [], cap: 1 })).verify(await replyClaimingBob());
  assert.deepEqual(expired, { replay: 'spent', inviteNonce: CODE, fingerprint: bob.fingerprint }, 'a row past its window (still on the device) is SPENT');
  const released = await seamFor(codesWith({ acceptUntil: future(), accepted: [], cap: 1, consumed: 1 } as never)).verify(await replyClaimingBob());
  assert.deepEqual(released, { replay: 'spent', inviteNonce: CODE, fingerprint: bob.fingerprint }, 'a place released when the user removed someone counts: the cap-1 link is SPENT');
  assert.equal(isPendingJoiner(await seamFor(codesWith({ acceptUntil: future(), accepted: [], cap: 2, consumed: 1 } as never)).verify(await replyClaimingBob())), true, 'control: one place left (cap 2, one released) is still OK');
  assert.equal(await seamFor({}).verify(await replyClaimingBob()), null, 'no row at all is UNKNOWN: null, the generic path');
  assert.equal(await seamFor(codesWith({ acceptUntil: future(), accepted: [carol.fingerprint], cap: 1 })).verify(await replyWithWrongKey()), null, 'a forged reply to a used-up link is NOT counted: null');
  assert.equal(await seamFor(codesWith({ acceptUntil: past(), accepted: [], cap: 1 })).verify(await replyClaimingBob(carol)), null, 'a bad signature to an expired link is NOT counted: null');
});

test('S7 somebody turned away on this link has a counted place already: the link being full does not stop them, only its time does; a reply of theirs that fails a check is nothing, never a notice', async () => {
  const counted = (over: object = {}) => codesWith({ acceptUntil: future(), accepted: [], cap: 1, consumed: 1, turnedAway: [bob.fingerprint], ...over } as never);
  assert.equal(isPendingJoiner(await seamFor(counted()).verify(await replyClaimingBob())), true, 'full, but his own place: on to the Gate');
  assert.deepEqual(await seamFor(counted({ acceptUntil: past() })).verify(await replyClaimingBob()), { replay: 'spent', inviteNonce: CODE, fingerprint: bob.fingerprint }, 'past its window: over for him too');
  assert.deepEqual(await seamFor(counted({ turnedAway: [carol.fingerprint] })).verify(await replyClaimingBob()), { replay: 'spent', inviteNonce: CODE, fingerprint: bob.fingerprint }, 'somebody ELSE turned away gives him no place');
  assert.equal(await seamFor(counted()).verify(await replyWithWrongKey()), null, 'wrong key');
  assert.equal(await seamFor(counted()).verify(await replyClaimingBob(carol)), null, 'bad signature');
});

// M2, the used-answer refusal: on a RESTORED device the Gate's intake is the layer that stops an old answer from reaching the giver's Admit (road d needs a held
// arrival). Both intake outcomes, named: no issued code on this device (a restore carries none: consumed-answers-export.test.ts) -> null, nothing held; the code still
// held with this joiner accepted -> an authenticated duplicate, never a PendingJoiner. Neither becomes a GateArrival.
test('S-RESTORE an old answer on a restored device never becomes an arrival: absent code -> null; accepted code -> duplicate', async () => {
  const blob = await replyClaimingBob();
  assert.equal(await seamFor({}).verify(blob), null, 'fresh store (no issued codes): dropped');
  const r = await seamFor(codesWith({ acceptUntil: future(), accepted: [bob.fingerprint], cap: 1 })).verify(blob);
  assert.equal(isPendingJoiner(r as never), false, 'accepted code: not an arrival');
  assert.deepEqual(r, { replay: 'duplicate', fingerprint: bob.fingerprint, inviteNonce: CODE });
});
