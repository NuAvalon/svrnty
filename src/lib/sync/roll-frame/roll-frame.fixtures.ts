// src/lib/sync/roll-frame/roll-frame.fixtures.ts
// TEST-ONLY fixtures (not imported by app code) for the roll frame, shared by the frame, the PSI section and the
// trust-table section tests: real identities with classical + ML-DSA-87 signing keys and ML-KEM-1024 mailbox
// secrets, and the small adapters from one identity to each roll-frame argument.
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { base64ToUint8 } from '@/lib/crypto/pq';
import { normalizeFingerprintHex } from '@/lib/identity/fingerprint';
import { mintHybridRecipient, type HybridRecipient } from '../hybrid-test-fixture';
import type { RollFrameHeader, RollFrameSigner, RollFrameRecipient, RollFrameOpener, RollFrameSenderKeys } from './roll-frame';

export type FrameParty = HybridRecipient;

export const mintFrameParty = (): Promise<FrameParty> => mintHybridRecipient();

const fpOf = (p: FrameParty): string => normalizeFingerprintHex(p.fingerprint);

/** A deterministic header from `from` to `to` (the pass is a stand-in: the gate pass exchange is not part of the codec). */
export function headerFor(from: FrameParty, to: FrameParty, roll: number, passSeq = 1, rollSeq = 0): RollFrameHeader {
  return {
    version: 1,
    roll,
    rollSeq,
    senderFp: fpOf(from),
    recipientFp: fpOf(to),
    pass: sha256(utf8ToBytes(`test-pass:${fpOf(from)}:${fpOf(to)}`)),
    passSeq,
    mailboxId: from.hybrid.myFp,
  };
}

export const signerOf = (p: FrameParty): RollFrameSigner => ({
  classicalPrivateKeyArmored: p.privateKeyArmored,
  passphrase: p.passphrase,
  pqSigningSecretKey: p.pqSigSecretKey,
});

export const recipientOf = (p: FrameParty): RollFrameRecipient => ({
  armoredPublicKey: p.publicKeyArmored,
  pqKemPublicKeyB64: p.pqKemPublicKey,
});

export const openerOf = (p: FrameParty): RollFrameOpener => ({
  secrets: p.hybrid.secrets,
  mailboxFp: p.hybrid.myFp,
  myFp: fpOf(p),
});

export const senderKeysOf = (p: FrameParty): RollFrameSenderKeys => ({
  classicalArmoredPub: p.publicKeyArmored,
  dsaPublic: base64ToUint8(p.pqSigPublicKey),
});
