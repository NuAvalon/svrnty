// src/lib/sync/roll-frame/roll-frame.fixtures.ts
// TEST-ONLY fixtures (not imported by app code) for the roll frame, shared by the frame, the PSI section and the
// trust-table section tests: real identities with classical + ML-DSA-87 signing keys and ML-KEM-1024 mailbox
// secrets, and the small adapters from one identity to each roll-frame argument.
// The GATE is the real one on both sides: the send planner puts the gate part in front, a gate session opens.
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { base64ToUint8 } from '@/lib/crypto/pq';
import { openMailboxEnvelope } from '@/lib/crypto/mailbox-envelope';
import { normalizeFingerprintHex } from '@/lib/identity/fingerprint';
import type { OutboundGatePass } from '@/lib/identity/client-store';
import { deriveMailboxIdV2, generateMailboxAuthKeypair } from '@/lib/relay/mailbox-auth-v2';
import { mintHybridRecipient, type HybridRecipient } from '../hybrid-test-fixture';
import { createGateReplayStore, createGateSession, type V2GateConfig } from '../mailbox-v2-transport';
import { planV2Send } from '../v2-send-plan';
import type { RollFrameHeader, RollFrameSigner, RollFrameRecipient, RollFrameOpener, RollFrameSenderKeys } from './roll-frame';

/** A party with a v2 mailbox of its own (its auth keys are random, so its id has nothing to do with the sealing key). */
export type FrameParty = HybridRecipient & { mailboxIdV2: string };

const minted: FrameParty[] = [];
export async function mintFrameParty(): Promise<FrameParty> {
  const p = { ...(await mintHybridRecipient()), mailboxIdV2: deriveMailboxIdV2(generateMailboxAuthKeypair()) };
  minted.push(p);
  return p;
}

export const fpOf = (p: FrameParty): string => normalizeFingerprintHex(p.fingerprint);

/** The pass `issuer` gave to `holder`, and its id: deterministic (how a pass gets there is not part of the codec). */
export const passOf = (issuer: FrameParty, holder: FrameParty): Uint8Array => sha256(utf8ToBytes(`test-pass:${fpOf(issuer)}:${fpOf(holder)}`));
export const passIdOf = (issuer: FrameParty, holder: FrameParty): string => bytesToHex(sha256(utf8ToBytes(`test-pass-id:${fpOf(issuer)}:${fpOf(holder)}`))).slice(0, 32);

export const GATE_CONFIG: V2GateConfig = { epochMs: 3_600_000, envelopeTtlMs: 7 * 24 * 3_600_000 };

/** The row `from` holds for `to`: what `to` gave them. */
export const outboundRow = (from: FrameParty, to: FrameParty): OutboundGatePass => ({
  peer: fpOf(to), passId: passIdOf(to, from), pass: bytesToHex(passOf(to, from)), peerMailboxId: to.mailboxIdV2, seq: 1,
});

/** The real send planner, for a body from `from` to `to`, with the row they hold (or the given rows). */
export const planFor = (body: Uint8Array, from: FrameParty, to: FrameParty, rows: readonly OutboundGatePass[] = [outboundRow(from, to)]) =>
  planV2Send({
    owner: fpOf(from), peer: fpOf(to), body, now: Date.now(), config: GATE_CONFIG,
    deps: { readOutbound: async () => ({ state: 'ok', value: rows }), isLatched: async () => false },
  });

/** The plaintext the planner hands to the seal: the gate part, then the body. */
export async function gated(body: Uint8Array, from: FrameParty, to: FrameParty): Promise<Uint8Array> {
  const r = await planFor(body, from, to);
  if (r.route !== 'v2') throw new Error(`fixture: route ${r.route}`);
  return r.plaintext;
}

/** The seal alone, WITHOUT the gate: what a receiver must never use for a frame. */
export const ungatedOpen = (p: FrameParty): RollFrameOpener['open'] => (pkg) => openMailboxEnvelope(pkg, p.hybrid.secrets, p.hybrid.myFp);

/** A deterministic header from `from` to `to`: the pass, its id and the mailbox are what `from` gives `to` to answer with. */
export function headerFor(from: FrameParty, to: FrameParty, roll: number, passSeq = 1, rollSeq = 0): RollFrameHeader {
  return {
    version: 1,
    roll,
    rollSeq,
    senderFp: fpOf(from),
    recipientFp: fpOf(to),
    pass: passOf(from, to),
    passId: passIdOf(from, to),
    passSeq,
    mailboxId: from.mailboxIdV2,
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

/** A fresh real gate session for `p`, whose book holds the pass `p` issued to everybody else (nothing seen yet). */
export const openerOf = (p: FrameParty): RollFrameOpener => ({
  open: createGateSession({
    mailboxId: p.mailboxIdV2, config: GATE_CONFIG, dedupe: createGateReplayStore(),
    book: async () => minted.filter((q) => q !== p).map((q) => ({ passId: passIdOf(p, q), pass: passOf(p, q) })),
  }).wrap(ungatedOpen(p)),
  myFp: fpOf(p),
});

export const senderKeysOf = (p: FrameParty): RollFrameSenderKeys => ({
  classicalArmoredPub: p.publicKeyArmored,
  dsaPublic: base64ToUint8(p.pqSigPublicKey),
  pqKemPublicKeyB64: p.pqKemPublicKey,
});
