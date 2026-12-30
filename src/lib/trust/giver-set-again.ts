// src/lib/trust/giver-set-again.ts
// WHEN the giver's set is sent: after the Admit's commit (with its own short wait), and again on app events (unlock, app open, back in front, network back) until it is answered.
// What is sent, and how often, is decided by sendUnansweredSets over the sealed marks; this file only knows the events and the real ports. No timer repeats anything.
//
// DARK: isPassExchangeLive() is false in every shipped app, and then nothing here reads the store or the network.
import { isPassExchangeLive } from '@/lib/claim-gates';
import { ownBuildOrigin } from '@/lib/config/domain';
import { getContactByFingerprint, giverSetToSend, isPeerLatched, markSetDelivered, onSessionUnlock, readUnansweredSets, type GiverSetDecision } from '@/lib/identity/client-store';
import { admitContact } from './admit-contact';
import { liveGate } from '@/lib/sync/live-gate';
import { deriveOwnMailboxV2 } from '@/lib/sync/mailbox-v2-transport';
import { sendUnansweredSets, type SendUnansweredDeps } from '@/lib/sync/send-giver-set';

/** After an Admit the set waits this long, drawn per Admit: right after the poll that brought the answer, the relay could tie the two requests together. */
export const ADMIT_WAIT_MIN_MS = 2_000;
export const ADMIT_WAIT_MAX_MS = 8_000;

export interface SetEventDeps {
  live: () => boolean;
  send: SendUnansweredDeps;
  sleep: (ms: number) => Promise<void>;
  random: () => number;
}

const realSend: SendUnansweredDeps = {
  recipient: async (owner, peer) => {
    const c = await getContactByFingerprint(owner, peer);
    return c ? { publicKeyArmored: c.public_key, pqKemPublicKey: c.pq_kem_public_key, admitted: admitContact(c) } : null;
  },
  isLatched: isPeerLatched,
  readSet: giverSetToSend,
  mailboxId: async (owner) => {
    const own = await deriveOwnMailboxV2(owner);
    const id = own?.mailboxId ?? null;
    own?.drop();
    return id;
  },
  relayOrigin: () => ownBuildOrigin(),
  get gate() { return liveGate(); }, // the same source as the poll's. None while dark, and then nothing leaves ('no-v2-road').
  unanswered: async (owner) => {
    const r = await readUnansweredSets(owner);
    if (r.state === 'unreadable') throw new Error('the unanswered sets are unreadable');
    return r.state === 'ok' ? r.value : [];
  },
  delivered: markSetDelivered,
};
const realDeps: SetEventDeps = {
  live: isPassExchangeLive,
  send: realSend,
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  random: Math.random,
};

/** The app opened, came back to the front, or the network returned. Never throws; how many copies the relay accepted. */
export async function sendSetsOnEvent(owner: string, deps: SetEventDeps = realDeps): Promise<number> {
  if (!deps.live()) return 0;
  return sendUnansweredSets(owner, deps.send);
}

/** The Admit committed on this road. Only a road that made a set sends one. */
export async function sendSetAfterAdmit(owner: string, road: GiverSetDecision | null, deps: SetEventDeps = realDeps): Promise<number> {
  if (!deps.live() || (road !== 'new' && road !== 'new-leaving')) return 0;
  await deps.sleep(ADMIT_WAIT_MIN_MS + Math.floor(deps.random() * (ADMIT_WAIT_MAX_MS - ADMIT_WAIT_MIN_MS + 1)));
  return sendSetsOnEvent(owner, deps);
}

/** Has this person not answered my side of the link yet? False while dark, and when it cannot be read (nothing is claimed then). */
export async function linkIsUnfinished(owner: string, peer: string, deps: SetEventDeps = realDeps): Promise<boolean> {
  if (!deps.live()) return false;
  try {
    return (await deps.send.unanswered(owner)).some((m) => m.peer === peer);
  } catch {
    return false;
  }
}

/** The owner tapped "Send again": this person's set, now. 'failed' = the network or the relay did not take it; 'not-now' = this device had nothing it could send (no claim about the network). */
export async function sendSetAgain(owner: string, peer: string, deps: SetEventDeps = realDeps): Promise<'sent' | 'failed' | 'not-now'> {
  if (!deps.live()) return 'not-now';
  let why: number | string | undefined;
  const sent = await sendUnansweredSets(owner, {
    ...deps.send,
    tapped: peer,
    unanswered: async (o) => (await deps.send.unanswered(o)).filter((m) => m.peer === peer),
    failed: (_p, status) => { why = status; },
  });
  if (sent > 0) return 'sent';
  return typeof why === 'number' || why === 'network-error' ? 'failed' : 'not-now';
}

if (isPassExchangeLive()) onSessionUnlock((owner) => (owner ? sendSetsOnEvent(owner) : undefined));
