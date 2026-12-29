// Run: npx tsx --test src/lib/messaging/note-size.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mintHeadlessAgent } from '../identity/headless-mint';
import { memIO } from './ratchet-test-io';
import { sendNoteToPeer } from './transport';
import { NOTE_BODY_MAX_BYTES, noteBodyCap, noteBodyBytes, noteDepositEstimate, noteFits } from './note-size';

function utf8BodyOfBytes(byteLength: number): string {
  let out = '';
  let left = byteLength;
  while (left >= 3) {
    out += '€';
    left -= 3;
  }
  if (left === 2) out += 'é';
  else if (left === 1) out += 'a';
  return out;
}

test('T1 noteBodyCap exposes the exported byte cap', () => {
  assert.equal(noteBodyCap(), NOTE_BODY_MAX_BYTES);
  assert.ok(Number.isSafeInteger(noteBodyCap()));
  assert.ok(noteBodyCap() > 0);
});

test('T1 noteBodyBytes counts UTF-8 bytes and noteFits uses the byte cap exactly', () => {
  const cap = noteBodyCap();
  assert.equal(noteBodyBytes(''), 0);
  assert.equal(noteBodyBytes('ascii'), 5);
  assert.equal(noteBodyBytes('é'), 2);
  assert.equal(noteBodyBytes('€'), 3);
  assert.equal(noteBodyBytes('😀'), 4);
  assert.equal(noteBodyBytes('a€😀'), 8);

  assert.equal(noteFits('a'.repeat(cap - 1)), true);
  assert.equal(noteFits('a'.repeat(cap)), true);
  assert.equal(noteFits('a'.repeat(cap + 1)), false);

  assert.equal(noteFits('a'.repeat(cap - 3) + '€'), true, 'a multi-byte character ending exactly at the cap fits');
  assert.equal(noteFits('a'.repeat(cap - 2) + '€'), false, 'a multi-byte character straddling the cap does not fit');
});

test('T2 noteDepositEstimate covers real deposit bodies and stays inside the relay cap', async () => {
  const cap = noteBodyCap();
  const [sender, peer] = await Promise.all([
    mintHeadlessAgent({ throwaway: true }),
    mintHeadlessAgent({ throwaway: true }),
  ]);
  const senderIdentity = sender.introduction.card.identity as unknown as {
    fingerprint: string;
    public_key: string;
    pq_kem_public_key: string;
    pq_sig_public_key: string;
  };
  const peerIdentity = peer.introduction.card.identity as unknown as {
    fingerprint: string;
    public_key: string;
    pq_kem_public_key: string;
  };
  const encoder = new TextEncoder();

  for (const byteLength of [0, 1024, 4096, cap]) {
    for (const kind of ['ascii', 'utf8'] as const) {
      const body = kind === 'ascii' ? 'a'.repeat(byteLength) : utf8BodyOfBytes(byteLength);
      assert.equal(noteBodyBytes(body), byteLength);
      let capturedRelayBodyBytes = -1;
      const fetchImpl = (async (_url: string, init: RequestInit) => {
        capturedRelayBodyBytes = encoder.encode(String(init.body)).length;
        return new Response('{"ok":true}', { status: 200 });
      }) as typeof fetch;

      const result = await sendNoteToPeer({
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
        body,
        fetchImpl,
        io: {
          ratchet: memIO().io,
          putNote: async () => {},
          listThreads: async () => [],
          listNotes: async () => [],
          putThread: async () => {},
        },
      });
      assert.equal(result.deposited, true);
      assert.ok(capturedRelayBodyBytes > 0, 'the fake relay captured the POST body');
      console.log(`NOTE_SIZE_MEASURE kind=${kind} bodyBytes=${byteLength} capturedRelayBodyBytes=${capturedRelayBodyBytes}`);
      assert.ok(
        noteDepositEstimate(byteLength) >= capturedRelayBodyBytes,
        `estimate ${noteDepositEstimate(byteLength)} must cover captured ${capturedRelayBodyBytes} for ${kind} ${byteLength}`,
      );
    }
  }

  assert.ok(noteDepositEstimate(cap) <= 65_536);
});
