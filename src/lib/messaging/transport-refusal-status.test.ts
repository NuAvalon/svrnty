// Run: npx tsx --test src/lib/messaging/transport-refusal-status.test.ts
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { mintHeadlessAgent } from '../identity/headless-mint';
import { memIO } from './ratchet-test-io';
import { NoteSendError, sendNoteToPeer } from './transport';
import { noteBodyCap } from './note-size';
import type { NoteRecord } from './types';

type Minted = Awaited<ReturnType<typeof mintHeadlessAgent>>;
type IdentityCard = {
  fingerprint: string;
  public_key: string;
  pq_kem_public_key: string;
  pq_sig_public_key: string;
};

let sender: Minted;
let peer: Minted;
let senderIdentity: IdentityCard;
let peerIdentity: IdentityCard;

before(async () => {
  [sender, peer] = await Promise.all([
    mintHeadlessAgent({ throwaway: true }),
    mintHeadlessAgent({ throwaway: true }),
  ]);
  senderIdentity = sender.introduction.card.identity as unknown as IdentityCard;
  peerIdentity = peer.introduction.card.identity as unknown as IdentityCard;
});

async function sendWithRelayStatus(status: number) {
  const stored: NoteRecord[] = [];
  const result = sendNoteToPeer({
    admit: () => true,
    sender: { fingerprint: senderIdentity.fingerprint, participant_kind: 'human' },
    senderPublicKeyArmored: senderIdentity.public_key,
    senderPrivateKeyArmored: sender.secret_material.classicalPrivateKey,
    passphrase: sender.secret_material.classicalKpass,
    senderPqKemPublicKey: senderIdentity.pq_kem_public_key,
    senderPqSigPublicKey: senderIdentity.pq_sig_public_key,
    peerFingerprint: peerIdentity.fingerprint,
    peerPublicKeyArmored: peerIdentity.public_key,
    peerPqKemPublicKey: peerIdentity.pq_kem_public_key,
    body: 'refusal status probe',
    fetchImpl: (async () => new Response('x', { status })) as typeof fetch,
    io: {
      ratchet: memIO().io,
      putNote: async (note: NoteRecord) => { stored.push(note); },
      listThreads: async () => [],
      putThread: async () => {},
      listNotes: async () => [],
    },
  });
  return { result, stored };
}

test('T3 definite relay answers carry their HTTP status on the deposited:false result', async () => {
  for (const status of [400, 403, 404, 413, 429]) {
    const { result, stored } = await sendWithRelayStatus(status);
    const resolved = await result;
    assert.equal(resolved.deposited, false);
    assert.equal(resolved.refusedStatus, status);
    assert.equal(stored.length, 1, 'the local not-sent copy is still kept');
  }
});

test('R7 first-send retryable refusals: 403 and 404 start waiting with a scheduled next try; 400/413 still end as Not sent', async () => {
  for (const status of [403, 404]) {
    const { result, stored } = await sendWithRelayStatus(status);
    const resolved = await result;
    assert.equal(resolved.deposited, false);
    assert.equal(resolved.waiting, true, `${status} starts the waiting queue like 429`);
    assert.equal(resolved.refusedStatus, status);
    assert.equal(stored[0]?.relay, 'waiting');
    assert.match(stored[0]?.retry?.next_try_at ?? '', /^\d{4}-\d{2}-\d{2}T/, `${status} schedules the next try`);
  }
  for (const status of [400, 413]) {
    const { result, stored } = await sendWithRelayStatus(status);
    const resolved = await result;
    assert.equal(resolved.waiting, undefined, `${status} does not wait`);
    assert.equal(stored[0]?.relay, 'not-sent');
    assert.equal(stored[0]?.retry, undefined);
  }
});

test('T3 a 2xx deposit carries no refusal status', async () => {
  const { result } = await sendWithRelayStatus(200);
  const resolved = await result;
  assert.equal(resolved.deposited, true);
  assert.equal(resolved.refusedStatus, undefined);
});

test('T3 a 5xx response still throws as unconfirmed', async () => {
  const { result, stored } = await sendWithRelayStatus(502);
  await assert.rejects(result, (error) => {
    assert.ok(error instanceof NoteSendError);
    assert.equal(error.kind, 'unconfirmed');
    return true;
  });
  assert.equal(stored.length, 0);
});

test('T3 an over-cap body is refused before any relay fetch', async () => {
  let fetchCalls = 0;
  const stored: NoteRecord[] = [];
  const result = sendNoteToPeer({
    admit: () => true,
    sender: { fingerprint: senderIdentity.fingerprint, participant_kind: 'human' },
    senderPublicKeyArmored: senderIdentity.public_key,
    senderPrivateKeyArmored: sender.secret_material.classicalPrivateKey,
    passphrase: sender.secret_material.classicalKpass,
    senderPqKemPublicKey: senderIdentity.pq_kem_public_key,
    senderPqSigPublicKey: senderIdentity.pq_sig_public_key,
    peerFingerprint: peerIdentity.fingerprint,
    peerPublicKeyArmored: peerIdentity.public_key,
    peerPqKemPublicKey: peerIdentity.pq_kem_public_key,
    body: 'a'.repeat(noteBodyCap() + 1),
    fetchImpl: (async () => {
      fetchCalls += 1;
      return new Response('{}', { status: 200 });
    }) as typeof fetch,
    io: {
      ratchet: memIO().io,
      putNote: async (note: NoteRecord) => { stored.push(note); },
      listThreads: async () => [],
      putThread: async () => {},
      listNotes: async () => [],
    },
  });
  await assert.rejects(result, (error) => {
    assert.ok(error instanceof NoteSendError);
    assert.equal(error.kind, 'not-sent');
    return true;
  });
  assert.equal(fetchCalls, 0);
  assert.equal(stored.length, 0);
});
