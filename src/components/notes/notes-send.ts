// Thin call to fleet sendNoteToPeer. Never reimplements seal / sign / deposit.

import { noteWithReceiptMaterial, sendNoteToPeer, NoteSendError, type NoteSendFailureKind } from '@/lib/messaging/transport';
import { loadOwnerRatchetIdentity, peerRatchetFromCard } from '@/lib/messaging/ratchet-keys';
import { keyRefusalLine } from '@/lib/identity/key-epoch-copy';
import { NOTES_COPY } from './notes-copy';
import type { RecipientGate } from '@/lib/sync/contact-update-gate';
import { sendGate, type GateSource } from '@/lib/sync/live-gate';
import type { NoteRecord } from '@/lib/messaging/types';
import type { OwnerNoteSender } from './notes-keys';

export type SendNoteResult =
  | { ok: true; note_id: string; thread_id: string; deposited: boolean; refusedStatus?: number; waiting?: boolean; sendAgainSealed?: NoteRecord['send_again_sealed'] }
  // `kind` says WHERE it failed: 'not-sent' (nothing left this device, keep the draft), 'refused' (the relay turned it down, keep the draft), 'unconfirmed' (the relay MAY have it), or
  // 'sent-not-saved' (the relay has it, this device has no copy: the text must stay visible, and must not be sent again).
  | { ok: false; kind: NoteSendFailureKind; error: string };

const FAILURE_COPY: Record<NoteSendFailureKind, string> = {
  'not-sent': NOTES_COPY.sendFailed,
  refused: NOTES_COPY.sendRefused,
  unconfirmed: NOTES_COPY.sendUnconfirmed,
  'sent-not-saved': NOTES_COPY.sentNotSaved,
  blocked: NOTES_COPY.sendBlocked,
};

export { noteWithReceiptMaterial };

/** How the one user-consumed fresh try ended. A definite no did not arrive; an unclear end may have. */
export function sendAgainOutcome(result: SendNoteResult): 'taken' | 'definite-no' | 'unclear' {
  if (!result.ok) {
    if (result.kind === 'unconfirmed') return 'unclear';
    if (result.kind === 'sent-not-saved') return 'taken';
    return 'definite-no';
  }
  return result.deposited ? 'taken' : 'definite-no';
}

export async function sendNoteFromInbox(args: {
  sender: OwnerNoteSender;
  ownerIdentity?: unknown;
  peerFingerprint: string;
  peerPublicKeyArmored: string;
  /** Recipient's ML-KEM-1024 pubkey (base64). Present ⇒ PQ-hybrid seal (HNDL); absent ⇒ fail-closed skip. */
  peerPqKemPublicKey?: string;
  /** Recipient's ML-DSA-87 pubkey (base64): with the KEM key it binds the canonical fingerprint (isCanonicalNoteSender). */
  peerPqSigPublicKey?: string;
  /** Required: reads the address book when Send runs. Inside this function's try, so a failed read is shown as not sent. */
  loadRecipientGate: () => Promise<RecipientGate>;
  body: string;
  threadId?: string;
  /** Send this existing note once more, byte-identical in id/time/thread/text; used by the one user-consumed fresh try. */
  again?: NoteRecord;
  /** Test seam. */
  send?: typeof sendNoteToPeer;
  /** Test seam. */
  gate?: GateSource;
}): Promise<SendNoteResult> {
  try {
    const admit = await args.loadRecipientGate();
    const [ownerRatchet, peerRatchet] = await Promise.all([
      args.ownerIdentity
        ? loadOwnerRatchetIdentity(args.sender.fingerprint, args.ownerIdentity)
        : Promise.resolve(null),
      peerRatchetFromCard({
        publicKeyArmored: args.peerPublicKeyArmored,
        pqKemPublicKey: args.peerPqKemPublicKey,
        pqSigPublicKey: args.peerPqSigPublicKey,
      }),
    ]);
    const result = await (args.send ?? sendNoteToPeer)({
      sender: { fingerprint: args.sender.fingerprint, participant_kind: 'human' },
      senderPublicKeyArmored: args.sender.publicKeyArmored,
      senderPrivateKeyArmored: args.sender.privateKeyArmored,
      passphrase: args.sender.passphrase,
      senderPqKemPublicKey: args.sender.pqKemPublicKey,
      senderPqSigPublicKey: args.sender.pqSigPublicKey,
      peerFingerprint: args.peerFingerprint,
      peerPublicKeyArmored: args.peerPublicKeyArmored,
      peerPqKemPublicKey: args.peerPqKemPublicKey,
      peerPqSigPublicKey: args.peerPqSigPublicKey,
      admit,
      body: args.body,
      threadId: args.threadId,
      again: args.again,
      ownerRatchet: ownerRatchet ?? undefined,
      peerRatchet: peerRatchet ?? undefined,
      ...sendGate(args.gate),
    });
    return {
      ok: true,
      note_id: result.note_id,
      thread_id: result.thread_id,
      deposited: result.deposited,
      refusedStatus: result.refusedStatus,
      waiting: result.waiting,
      sendAgainSealed: result.sendAgainSealed,
    };
  } catch (e) {
    // a key row that does not belong to this identity, or can't be checked, was refused at its first use, before anything was signed, sealed or posted.
    const refused = keyRefusalLine(e, 'send');
    if (refused !== null) return { ok: false, kind: 'not-sent', error: refused };
    // sendNoteToPeer names the stage it failed at. Anything else was thrown BEFORE it could post (key loading), so nothing left this device.
    const kind: NoteSendFailureKind = e instanceof NoteSendError ? e.kind : 'not-sent';
    return { ok: false, kind, error: FAILURE_COPY[kind] };
  }
}
