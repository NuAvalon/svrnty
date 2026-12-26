// src/lib/sync/send-again-live.ts
// The app's side of send-again.ts: a restored phone's request was accepted by the poll, and its letters go once more, one at a time, off the poll's path.
// EVERY letter asks again: is this owner's store still open and the session unlocked, is the person in the book and not blocked, are their keys still theirs.
import { getAllContacts, getContactByFingerprint, loadKey } from '@/lib/identity/client-store';
import { derivedIdIfKeyMatches } from '@/lib/identity/fingerprint';
import { loadOwnerRatchetIdentity, peerRatchetFromCard } from '@/lib/messaging/ratchet-keys';
import { emptySendAgainRow, markTold, parseSendAgainRow, runSendAgain, sendAgainKey, type SendAgainPorts, type SendAgainRow } from '@/lib/messaging/send-again';
import { getEncryptedSetting, getNote, notesStoreOwner, updateEncryptedSetting } from '@/lib/messaging/store';
import { NoteSendError, sendNoteToPeer } from '@/lib/messaging/transport';
import type { NoteRecord } from '@/lib/messaging/types';
import { recipientGateFromBook } from './contact-update-gate';

export interface SendAgainOwner {
  fingerprint: string;
  publicKeyArmored: string;
  kemPublicKey?: string;
  sigPublicKey?: string;
}

/** Test seam: what one letter reads and calls. Production leaves it unset. */
export interface SendOneReads {
  book: (owner: string) => Promise<unknown[]>;
  contact: (owner: string, peer: string) => Promise<unknown>;
  key: typeof loadKey;
  ownRatchet: typeof loadOwnerRatchetIdentity;
  send: typeof sendNoteToPeer;
}
const REAL: SendOneReads = { book: (o) => getAllContacts(o), contact: getContactByFingerprint, key: loadKey, ownRatchet: loadOwnerRatchetIdentity, send: sendNoteToPeer };

type Outcome = Awaited<ReturnType<SendAgainPorts['send']>>;

export async function sendOneAgain(owner: SendAgainOwner, note: NoteRecord, peerFp: string, fetchImpl?: typeof fetch, io: SendOneReads = REAL): Promise<Outcome> {
  const admit = recipientGateFromBook(await io.book(owner.fingerprint));
  if (!admit(peerFp)) return 'stop';
  const row = (await io.contact(owner.fingerprint, peerFp)) as Record<string, string | undefined> | null;
  const publicKeyArmored = row?.public_key || row?.peer_public_key || '';
  const kem = row?.pq_kem_public_key || row?.peer_pq_kem_public_key;
  const sig = row?.pq_sig_public_key || row?.peer_pq_sig_public_key;
  if ((await derivedIdIfKeyMatches(peerFp, publicKeyArmored, { kem_public_key: kem, sig_public_key: sig })) !== peerFp) return 'stop';
  const [key, ownerRatchet, peerRatchet] = await Promise.all([
    io.key(owner.fingerprint),
    io.ownRatchet(owner.fingerprint, {
      identity: { fingerprint: owner.fingerprint, public_key: owner.publicKeyArmored },
      post_quantum: { kem_public_key: owner.kemPublicKey, sig_public_key: owner.sigPublicKey },
    }),
    peerRatchetFromCard({ publicKeyArmored, pqKemPublicKey: kem, pqSigPublicKey: sig }),
  ]);
  if (!key?.privateKey || !ownerRatchet || !peerRatchet) return 'stop'; // locked, or no keys for the new chat
  try {
    // No `v2` route here: whoever switches the new mailboxes on for ordinary notes has to add it to this call too.
    const r = await io.send({
      sender: { fingerprint: owner.fingerprint, participant_kind: note.participant_kind },
      senderPublicKeyArmored: owner.publicKeyArmored,
      senderPrivateKeyArmored: key.privateKey,
      passphrase: key.passphrase,
      senderPqKemPublicKey: owner.kemPublicKey,
      senderPqSigPublicKey: owner.sigPublicKey,
      peerFingerprint: peerFp,
      peerPublicKeyArmored: publicKeyArmored,
      peerPqKemPublicKey: kem,
      admit,
      body: note.body,
      again: note,
      ownerRatchet,
      peerRatchet,
      fetchImpl,
    });
    return r.deposited ? 'taken' : 'refused';
  } catch (e) {
    return e instanceof NoteSendError && e.kind === 'unconfirmed' ? 'unclear' : 'stop'; // before the POST: the next letter would fail the same way
  }
}

/** The ports over the real stores. Each one refuses (throws) unless the notes store is open for THIS owner. */
export function liveSendAgainPorts(owner: SendAgainOwner, fetchImpl?: typeof fetch, over: Partial<SendAgainPorts> = {}): SendAgainPorts {
  const mine = () => {
    if (notesStoreOwner() !== owner.fingerprint) throw new Error('the notes store is not open for this owner');
  };
  return {
    now: Date.now,
    pause: (ms) => new Promise((r) => setTimeout(r, ms)),
    getNote: async (id) => { mine(); return getNote(id); },
    update: async (peerFp, decide) => {
      mine();
      const key = sendAgainKey(peerFp);
      if (!key) throw new Error('not a fingerprint');
      return updateEncryptedSetting<SendAgainRow>(key, (cur, unreadable) => {
        const row = cur === null && !unreadable ? emptySendAgainRow(peerFp) : parseSendAgainRow(cur, peerFp);
        if (!row) throw new Error('the send-again row cannot be read'); // the counts are unknown, so nothing is sent
        return decide(row);
      });
    },
    send: async (note, peerFp) => { mine(); return sendOneAgain(owner, note, peerFp, fetchImpl); },
    ...over,
  };
}

/** What the line in this person's chat says: how many letters went again and are not told yet. 0 = no line: none, a round is still running in this tab, or the row can't be read. */
export async function sentAgainUntold(ownerFingerprint: string, peerFp: string): Promise<number> {
  const key = sendAgainKey(peerFp);
  if (!key || notesStoreOwner() !== ownerFingerprint || waiting.has(`${ownerFingerprint}|${peerFp}`)) return 0;
  const row = parseSendAgainRow(await getEncryptedSetting(key), peerFp);
  return row && notesStoreOwner() === ownerFingerprint ? row.untold : 0;
}

/** The owner dismissed the line that said `shown`. Throws when it could not be saved; the line then comes back. */
export async function dismissSentAgain(owner: SendAgainOwner['fingerprint'], peerFp: string, shown: number): Promise<void> {
  await liveSendAgainPorts({ fingerprint: owner, publicKeyArmored: '' }).update(peerFp, (row) => markTold(row, shown));
}

const waiting = new Set<string>();
let chain: Promise<unknown> = Promise.resolve();

/** Start (or queue) a round for this person. Returns at once: the poll never waits for it. One round at a time in this tab, so two people's letters share the pace. */
export function queueSendAgain(owner: SendAgainOwner, peerFp: string, missing: unknown, ports: SendAgainPorts): Promise<number> {
  const k = `${owner.fingerprint}|${peerFp}`;
  if (waiting.has(k)) return Promise.resolve(0);
  waiting.add(k);
  const run = chain.then(() => runSendAgain(peerFp, missing, ports)).finally(() => waiting.delete(k));
  chain = run;
  return run;
}
