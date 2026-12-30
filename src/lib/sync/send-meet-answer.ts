// src/lib/sync/send-meet-answer.ts
// The JOINER's answer through the invite's own one-time meeting mailbox. Beside send-joiner-response.ts,
// but different in kind: the answer goes to the mailbox signed into the invite, never to one derived from the giver.
//
// The deposit is the v2 mailbox package: sealToMailbox to the invite's two one-time keys, then drop mailbox_fp and label
// it v:2, exactly the two steps the card-key v2 helper performs for a shape that does not fit here. The same sealed
// bytes are POSTed again after a failure: before the first POST they are written into ONE owner-sealed, device-only
// waiting record; a later unlock/app-open/foreground event reads that record and posts those bytes, never a reseal.
// Before every send the book is read again. A giver now blocked or removed deletes the record and nothing leaves; a 2xx
// or expiry deletes it too. The relay learns a mailbox id and ciphertext, never the giver↔joiner pairing this file knows.
//
// SIGNING TRAP HONOURED: this file never calls the ordinary send-signing secret helper. The meeting signer requires the real nested
// signing.secretKey from loadPQKeys (base64 in the browser vault), and buildMeetAnswer/signBothHalves throws without it.

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { sealToMailbox, type MailboxEnvelopePackage } from '@/lib/crypto/mailbox-envelope';
import { base64ToUint8 } from '@/lib/crypto/pq';
import { isMeetingInviteLive } from '@/lib/claim-gates';
import { buildMeetAnswer, sealMeetAnswer, type MeetAnswer } from '@/lib/invite/meeting-answer';
import { relayOriginOf, type MeetBlock } from '@/lib/invite/meeting';
import { asV2EnvelopePackage } from '@/lib/sync/hybrid-dual-read';
import {
  deleteMeetAnswerWaiting,
  getContactByFingerprint,
  isPeerLatched,
  listMeetAnswerWaiting,
  onSessionUnlock,
  putMeetAnswerWaitingIfAbsent,
  readMeetAnswerWaiting,
  type MeetAnswerWaitingRecord,
} from '@/lib/identity/client-store';
import { admitContact } from '@/lib/trust/admit-contact';
import type { JoinerCarriedPass } from '@/lib/trust/joiner-response';

/** The joiner signing identity and self-asserted claim. `pqSigningSecret` is the REAL ML-DSA-87 secret, never the ordinary send-path substitute. */
export interface MeetAnswerSender {
  fingerprint: string;
  epoch: number;
  publicKeyArmored: string;
  displayName: string;
  privateKeyArmored: string;
  passphrase: string;
  pqKemPublicKey: string;
  pqSigPublicKey: string;
  pqSigningSecret: Uint8Array;
  nextAuthorityCommitment?: string;
  carriedPass?: JoinerCarriedPass;
}

export interface MeetAnswerTarget {
  meet: MeetBlock;
  /** The relay shortcode the joiner opened; signed as invite_nonce. */
  code: string;
  /** This build's own relay origin, in the one spelling relayOriginOf accepts. */
  relayOrigin: string;
  /** ISO time; injected by tests, ordinary callers omit it. */
  ts?: string;
}

/** The waiting-record port. The real one is client-store's owner-sealed settings record; tests use memory. */
export interface MeetAnswerWaitingStore {
  putIfAbsent(owner: string, rec: MeetAnswerWaitingRecord): Promise<MeetAnswerWaitingRecord>;
  read(owner: string, box: string): Promise<MeetAnswerWaitingRecord | null>;
  remove(owner: string, box: string): Promise<void>;
  list(owner: string): Promise<MeetAnswerWaitingRecord[]>;
}

/** 'unknown' means the book could not decide: nothing is sent, but the record stays for the next event. */
export type MeetAnswerGiverState = 'sendable' | 'blocked-or-removed' | 'unknown';

export interface MeetAnswerDeps {
  store: MeetAnswerWaitingStore;
  giverState(owner: string, giver: string): Promise<MeetAnswerGiverState>;
  fetchImpl?: typeof fetch;
  relayBase?: string;
  now?: () => number;
  /** Called after the waiting record exists and before the first POST begins. */
  afterRecord?: (record: MeetAnswerWaitingRecord) => void;
}

export type MeetAnswerSendState = 'sent' | 'waiting' | 'expired' | 'withheld' | 'failed';
export interface MeetAnswerSendResult {
  state: MeetAnswerSendState;
  /** 2xx status, an HTTP failure status, or a fixed local reason. */
  status?: number | string;
  /** The waiting record exists after the attempt. The done screen's waiting sentence is tied to this bit. 'unknown' means the readback itself faulted: the app cannot tell whether the record is there. */
  recordKept: boolean | 'unknown';
}

const failed = (status: string): MeetAnswerSendResult => ({ state: 'failed', status, recordKept: false });

/** The binding that makes a mailbox-held answer belong to ONE invite: both one-time sealing public keys, not the mailbox id alone. */
export function meetAnswerKeyDigest(meet: MeetBlock): string {
  return bytesToHex(sha256(utf8ToBytes(`svrnty:meet-answer-keys:v1\n${meet.seal_x25519}\n${meet.seal_mlkem1024}`)));
}

/** The nested browser-vault ML-DSA secret, decoded when it is the serialized bundle's base64. Throws when absent. */
export function pqSigningSecretForMeetAnswer(stored: unknown): Uint8Array {
  const secret = (stored as { signing?: { secretKey?: unknown } } | null | undefined)?.signing?.secretKey;
  if (secret instanceof Uint8Array) return secret;
  if (typeof secret === 'string' && secret.length > 0) return base64ToUint8(secret);
  throw new Error('the ML-DSA-87 signing secret is missing; nothing was signed');
}

/** Seal an answer to the invite's one-time keys and return the exact v2 wire JSON (no mailbox_fp). */
export async function sealMeetAnswerV2(answer: MeetAnswer, meet: MeetBlock): Promise<string> {
  const pkg = await sealMeetAnswer(answer, meet, sealToMailbox) as MailboxEnvelopePackage;
  const { mailbox_fp, v, ...rest } = pkg;
  void mailbox_fp; // deliberately absent on the v2 wire: it would link every letter to this mailbox
  void v;
  const text = JSON.stringify({ v: 2, ...rest });
  if (!asV2EnvelopePackage(text)) throw new Error('the meeting answer did not make an exact v2 envelope; nothing was sent');
  return text;
}

async function postExact(record: MeetAnswerWaitingRecord, deps: MeetAnswerDeps): Promise<Response> {
  const doFetch = deps.fetchImpl ?? fetch;
  const relayBase = deps.relayBase ?? '/api/relay';
  return doFetch(`${relayBase}/envelope`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mailbox_id: record.box, blob: record.sealed }),
  });
}

async function kept(owner: string, box: string, store: MeetAnswerWaitingStore): Promise<boolean | 'unknown'> {
  try {
    return (await store.read(owner, box)) !== null;
  } catch {
    return 'unknown'; // a read fault is not a fact about the record: it may still be there and go at the next unlock
  }
}

/**
 * POST the exact bytes of one waiting record, after the fresh expiry and book reads. Never reseals. The record is deleted
 * only for a final fact: relay 2xx, invite expired, or the giver is now blocked/removed. A read fault is not such a fact.
 */
export async function attemptMeetAnswer(owner: string, record: MeetAnswerWaitingRecord, deps: MeetAnswerDeps): Promise<MeetAnswerSendResult> {
  const now = (deps.now ?? Date.now)();
  if (record.expires <= now) {
    try {
      await deps.store.remove(owner, record.box);
      return { state: 'expired', recordKept: false };
    } catch {
      return { state: 'expired', recordKept: true };
    }
  }

  let state: MeetAnswerGiverState;
  try {
    state = await deps.giverState(owner, record.giver);
  } catch {
    state = 'unknown';
  }
  if (state === 'blocked-or-removed') {
    try {
      await deps.store.remove(owner, record.box);
      return { state: 'withheld', recordKept: false };
    } catch {
      return { state: 'withheld', recordKept: true };
    }
  }
  if (state === 'unknown') {
    return { state: 'waiting', status: 'book-unreadable', recordKept: await kept(owner, record.box, deps.store) };
  }

  try {
    const res = await postExact(record, deps);
    if (res.ok) {
      try {
        await deps.store.remove(owner, record.box);
        return { state: 'sent', status: res.status, recordKept: false };
      } catch {
        return { state: 'sent', status: res.status, recordKept: true };
      }
    }
    return { state: 'waiting', status: res.status, recordKept: await kept(owner, record.box, deps.store) };
  } catch {
    return { state: 'waiting', status: 'network-error', recordKept: await kept(owner, record.box, deps.store) };
  }
}

/**
 * Build and sign the answer, seal it as v2, write the waiting record BEFORE the first POST, then make that first POST.
 * If this invite already has a waiting record, the stored bytes are reused byte-for-byte: opening the link again after a
 * crash does not make a second waiting answer.
 */
export async function sendMeetAnswer(
  sender: MeetAnswerSender,
  target: MeetAnswerTarget,
  deps: MeetAnswerDeps,
): Promise<MeetAnswerSendResult> {
  const owner = sender.fingerprint;
  if (relayOriginOf(target.relayOrigin) !== target.relayOrigin) return failed('bad-origin');
  if (target.meet.relay_origin !== target.relayOrigin) return failed('other-server');
  let sealed: string;
  try {
    const answer = await buildMeetAnswer({
      joinerFp: sender.fingerprint,
      joinerEpoch: sender.epoch,
      joinerPubKeyArmored: sender.publicKeyArmored,
      joinerName: sender.displayName,
      inviteNonce: target.code,
      ...(target.ts ? { ts: target.ts } : {}),
      joinerPqKemPublicKey: sender.pqKemPublicKey,
      joinerPqSigPublicKey: sender.pqSigPublicKey,
      ...(sender.nextAuthorityCommitment ? { joinerNextAuthorityCommitment: sender.nextAuthorityCommitment } : {}),
      ...(sender.carriedPass ? { carriedPass: sender.carriedPass } : {}),
      meet: target.meet,
      relayOrigin: target.relayOrigin,
    }, {
      privateKeyArmored: sender.privateKeyArmored,
      passphrase: sender.passphrase,
      pqSigningSecret: sender.pqSigningSecret,
    });
    sealed = await sealMeetAnswerV2(answer, target.meet);
  } catch {
    return failed('encrypt-failed');
  }

  const keyDigest = meetAnswerKeyDigest(target.meet);
  let record: MeetAnswerWaitingRecord;
  try {
    record = await deps.store.putIfAbsent(owner, {
      v: 1,
      giver: target.meet.giver_fingerprint,
      box: target.meet.box,
      key_digest: keyDigest,
      sealed,
      expires: target.meet.expires,
    });
  } catch {
    return failed('write-failed');
  }
  if (record.giver !== target.meet.giver_fingerprint || record.key_digest !== keyDigest) {
    return { state: 'failed', status: 'mailbox-invite-mismatch', recordKept: true };
  }
  deps.afterRecord?.(record);
  return attemptMeetAnswer(owner, record, deps);
}

const eventRuns = new Set<string>();

/** Unlock/app-open/foreground/online event: retry each waiting answer once with its stored bytes. Never throws. */
export async function sendWaitingMeetAnswers(owner: string, deps: MeetAnswerDeps): Promise<{ sent: number; waiting: number; expired: number; withheld: number }> {
  const counts = { sent: 0, waiting: 0, expired: 0, withheld: 0 };
  if (eventRuns.has(owner)) return counts;
  eventRuns.add(owner);
  try {
    for (const listed of await deps.store.list(owner)) {
      const fresh = await deps.store.read(owner, listed.box);
      if (!fresh) continue;
      const r = await attemptMeetAnswer(owner, fresh, deps);
      if (r.state === 'sent') counts.sent += 1;
      else if (r.state === 'expired') counts.expired += 1;
      else if (r.state === 'withheld') counts.withheld += 1;
      else counts.waiting += 1;
      if (r.status === 'network-error' || r.status === 429 || r.status === 503) break;
    }
  } catch {
    // Locked or unreadable local state: the next event tries again.
  } finally {
    eventRuns.delete(owner);
  }
  return counts;
}

const realStore: MeetAnswerWaitingStore = {
  putIfAbsent: putMeetAnswerWaitingIfAbsent,
  read: readMeetAnswerWaiting,
  remove: deleteMeetAnswerWaiting,
  // The client-store list sets a damaged row aside and reports it rather than throwing, so one unreadable row no longer
  // stops the others; the retry port needs only the rows that can be read, and a damaged row is never sent on a guess.
  list: async (owner) => (await listMeetAnswerWaiting(owner)).rows,
};

/** The real store read: the giver must still be in the book, admitted, and not latched. Any doubt is unknown, never a send. */
export async function meetAnswerGiverState(owner: string, giver: string): Promise<MeetAnswerGiverState> {
  try {
    const contact = await getContactByFingerprint(owner, giver);
    if (!contact) return 'blocked-or-removed';
    if (!admitContact(contact)) return 'blocked-or-removed';
    try {
      if (await isPeerLatched(owner, giver)) return 'blocked-or-removed';
    } catch {
      return 'unknown';
    }
    return 'sendable';
  } catch {
    return 'unknown';
  }
}

export const realMeetAnswerDeps: MeetAnswerDeps = {
  store: realStore,
  giverState: meetAnswerGiverState,
};

/** The app opened, came back to the front, or the network returned. Dark while isMeetingInviteLive is false. */
export async function sendMeetAnswersOnEvent(owner: string, deps: MeetAnswerDeps = realMeetAnswerDeps): Promise<number> {
  if (!isMeetingInviteLive()) return 0;
  return (await sendWaitingMeetAnswers(owner, deps)).sent;
}

if (isMeetingInviteLive()) onSessionUnlock((owner) => (owner ? sendMeetAnswersOnEvent(owner) : undefined));
