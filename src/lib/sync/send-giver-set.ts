// src/lib/sync/send-giver-set.ts
// The GIVER's deposit of its set into the JOINER's mailbox: the sender counterpart of giver-set-accept.ts, and the mirror of send-joiner-response.ts.
//
//  • ONLY AFTER THE GIVER'S COMMIT. The body is read from the sealed lists at the moment of sending (the store's giverSetToSend), never from memory: when the
//    three lists do not all name the person, no set was committed and nothing leaves.
//  • SEND AGAIN reads the lists again and seals afresh (a new ephemeral key and nonce), so the relay cannot match two copies of one message.
//  • REFUSED for a person who is no longer a contact, is blocked, or is latched (removed or frozen) at the moment of sending. Asked before anything is read or sealed.
//  • ONLY THE v2 ROAD: the route helper (v2-send-route.ts) gives the address, which is the mailbox id the joiner's answer carried, and the frame gated by the pass
//    the joiner issued. The old address can be computed by anyone who has the joiner's card, so a route that isn't v2 sends NOTHING: there is no fallback.
//  • THE BODY AND THE FRAME NAME ONE SET. They come from two reads of the lists; when a new set landed in between, nothing leaves and the next send is whole.
//  • Sealed in the hybrid mailbox envelope, one fixed body size inside the seal. HYBRID ONLY: a joiner with no usable ML-KEM key gets no deposit, never a downgraded one.
//  • THE GIVER'S RELAY ORIGIN rides inside the sealed body, read at every send from a function the caller passes (nothing here knows where the app is served
//    from). No origin, or one that is not in the body's one spelling: nothing is read, sealed or posted.
//  • FAIL-SOFT: every failure is a reported status, never a throw, and no status carries a pass or a key.
//
// NOT WIRED: no screen and no shipped path calls this. A build that does not know the body's type treats it as a quiet non-message.

import { bytesToHex } from '@noble/hashes/utils.js';
import { parseGateFrame } from '../crypto/gate-frame';
import { sealLivingBookHybrid } from '../crypto/living-book-sleeve';
import { encodeGiverSet, ownRelayOrigin } from '../trust/giver-set-wire';
import type { GiverSetToSend } from '../identity/client-store';
import { routeV2Send, frameFromPlan, type RouteGate, type RoutePorts } from './v2-send-route';

/** The joiner as the giver's book holds them now. `admitted` is false for a blocked contact. */
export interface GiverSetRecipient {
  publicKeyArmored: string;
  /** The joiner's ML-KEM-1024 public key (base64). Absent = no deposit. */
  pqKemPublicKey?: string;
  admitted: boolean;
}

export interface GiverSetSendDeps {
  /** The person's contact, read now, or null when they are not in the book (removed, or never added). */
  recipient: (owner: string, peer: string) => Promise<GiverSetRecipient | null>;
  /** Is the person latched (blocked or removed) right now? A throw is treated as "cannot know" and refuses. */
  isLatched: (owner: string, peer: string) => Promise<boolean>;
  /** The committed set for this person, read from the sealed lists now; null when none is committed. */
  readSet: (owner: string, peer: string) => Promise<GiverSetToSend | null>;
  /** The giver's own v2 mailbox id ('mbx2_' + 64 hex), or null when no mailbox root is stored. */
  mailboxId: (owner: string) => Promise<string | null>;
  /** The relay origin the giver's app is on (scheme, host, port; no path), or null when it is not known. Asked at every send. */
  relayOrigin: () => string | null;
  /** The gate config of the v2 road. Undefined = the road is dark, and then nothing is sent. There is no default. */
  gate: RouteGate | undefined;
  ports?: RoutePorts;
  /** Test seam: the route helper. */
  route?: typeof routeV2Send;
  fetchImpl?: typeof fetch;
  relayBase?: string;
}

/**
 * Why nothing was built. 'no-v2-road' = the road is dark or the joiner's row is gone; 'hold' = this device could not decide the road (a local fault); 'set-changed' = another set
 * was admitted between the two reads. The next send decides all of them again.
 */
export type GiverSetSendRefusal = 'not-a-contact' | 'blocked' | 'latch-check-failed' | 'no-set' | 'no-mailbox' | 'no-origin' | 'no-pq-key' | 'read-failed' | 'no-v2-road' | 'hold' | 'set-changed' | 'encrypt-failed';

export interface GiverSetSendResult {
  ok: boolean;
  /** The relay status on success, or why nothing was delivered (a refusal, 'network-error', or the HTTP status). */
  status?: number | string;
}

/**
 * Build one ready-to-POST deposit {mailbox_id, blob} for this person, or say why not. fetch-free; every call reads the lists again and seals afresh.
 */
export async function buildGiverSetDeposit(owner: string, peer: string, deps: GiverSetSendDeps): Promise<{ mailbox_id: string; blob: string } | { refused: GiverSetSendRefusal }> {
  // Before anything is read or sealed: the person must still be an admitted contact, and not latched.
  let to: GiverSetRecipient | null;
  try {
    to = await deps.recipient(owner, peer);
  } catch {
    return { refused: 'read-failed' };
  }
  if (!to) return { refused: 'not-a-contact' };
  if (to.admitted !== true) return { refused: 'blocked' };
  let latched: boolean;
  try {
    latched = (await deps.isLatched(owner, peer)) !== false;
  } catch {
    return { refused: 'latch-check-failed' };
  }
  if (latched) return { refused: 'blocked' };
  // fail-closed: no ML-KEM key, no deposit (never a classical send).
  if (typeof to.pqKemPublicKey !== 'string' || to.pqKemPublicKey.length === 0) return { refused: 'no-pq-key' };
  // The giver's own relay origin, asked now. Not known: no body can say where the giver is, so none is built.
  const origin = ownRelayOrigin(deps.relayOrigin);
  if (origin === null) return { refused: 'no-origin' };
  let set: GiverSetToSend | null;
  let mailboxId: string | null;
  try {
    set = await deps.readSet(owner, peer);
    mailboxId = set ? await deps.mailboxId(owner) : null;
  } catch {
    return { refused: 'read-failed' };
  }
  if (!set) return { refused: 'no-set' };
  if (mailboxId === null) return { refused: 'no-mailbox' };
  try {
    const body = encodeGiverSet(
      { setPassId: set.setPassId, giverPassId: set.passId, giverPass: set.pass, giverPassSeq: set.seq, giverMailboxId: mailboxId, relayOrigin: origin, giverFingerprint: owner, joinerFingerprint: peer },
      set.pairKey,
    );
    const bytes = new TextEncoder().encode(body);
    const route = await (deps.route ?? routeV2Send)({ owner, peer, body: bytes, now: Date.now(), gate: deps.gate, ports: deps.ports });
    if (route.kind === 'blocked') return { refused: 'blocked' };
    if (route.kind === 'hold') return { refused: 'hold' };
    if (route.kind !== 'v2') return { refused: 'no-v2-road' };
    const plaintext = frameFromPlan(route, bytes)(bytes);
    const frame = parseGateFrame(plaintext);
    if (!frame.ok || bytesToHex(frame.passId) !== set.setPassId) return { refused: 'set-changed' };
    return { mailbox_id: route.mailboxId, blob: await sealLivingBookHybrid(plaintext, to.publicKeyArmored, to.pqKemPublicKey) };
  } catch {
    // A malformed field or an unreadable recipient key: reported as no deposit. The error is dropped here, so nothing of the body can leak through it.
    return { refused: 'encrypt-failed' };
  }
}

/**
 * Build and POST the giver's set to the joiner's mailbox. Best-effort: a refusal or a POST failure is reported (the same call again is "send again"), never thrown.
 * A redelivered or repeated message changes nothing at the joiner: the same sequence on the same set is a duplicate there.
 */
export async function sendGiverSet(owner: string, peer: string, deps: GiverSetSendDeps): Promise<GiverSetSendResult> {
  const deposit = await buildGiverSetDeposit(owner, peer, deps);
  if ('refused' in deposit) return { ok: false, status: deposit.refused };
  const doFetch = deps.fetchImpl ?? fetch;
  const relayBase = deps.relayBase ?? '/api/relay';
  try {
    const res = await doFetch(`${relayBase}/envelope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mailbox_id: deposit.mailbox_id, blob: deposit.blob }),
    });
    return res.ok ? { ok: true, status: res.status } : { ok: false, status: res.status };
  } catch {
    return { ok: false, status: 'network-error' };
  }
}

/**
 * A copy the relay accepted is not sent again before this much time: the relay keeps it for days, and a person who is away must not find one copy for every time my app was opened.
 * It is compared at an event; no timer waits for it. After the first few copies the gap is a day: somebody who is away for a month finds about thirty.
 */
export const GIVER_SET_RESEND_GAP_MS = 6 * 3_600_000;
export const GIVER_SET_LATE_GAP_MS = 24 * 3_600_000;
export const GIVER_SET_EARLY_COPIES = 4;

export interface SendUnansweredDeps extends GiverSetSendDeps {
  /** The marks of the sets not answered yet (the store's readUnansweredSets). */
  unanswered: (owner: string) => Promise<ReadonlyArray<{ peer: string; passId: string; sentAt: number | null; copies: number }>>;
  /** The relay accepted a copy (the store's markSetDelivered). */
  delivered: (owner: string, peer: string, passId: string, at: number) => Promise<void>;
  now?: () => number;
  /** The owner tapped "send again" for this person: their set goes now, whatever the mark says. Nobody else's gap changes. */
  tapped?: string;
  /** Why a copy did not go: a refusal, 'network-error' or the relay's status. */
  failed?: (peer: string, status: number | string | undefined) => void;
}

const sending = new Set<string>();
/**
 * Send every set that is not answered yet, one after the other: called on app events (after the Admit, at unlock, when the app comes back). One run per owner at a time.
 * A mark whose set is no longer the current one sends nothing. The relay being out of reach or busy ends the run: the next event tries again. Never throws; returns how many were accepted.
 */
export async function sendUnansweredSets(owner: string, deps: SendUnansweredDeps): Promise<number> {
  if (sending.has(owner)) return 0;
  sending.add(owner);
  let accepted = 0;
  try {
    for (const mark of await deps.unanswered(owner)) {
      const now = (deps.now ?? Date.now)();
      const gap = mark.copies < GIVER_SET_EARLY_COPIES ? GIVER_SET_RESEND_GAP_MS : GIVER_SET_LATE_GAP_MS;
      if (mark.peer !== deps.tapped && mark.sentAt !== null && now >= mark.sentAt && now - mark.sentAt < gap) continue; // a clock that went back sends
      const readSet: GiverSetSendDeps['readSet'] = async (o, p) => {
        const set = await deps.readSet(o, p);
        return set && set.passId === mark.passId ? set : null;
      };
      const r = await sendGiverSet(owner, mark.peer, { ...deps, readSet });
      if (r.ok) {
        accepted += 1;
        await deps.delivered(owner, mark.peer, mark.passId, now);
      } else {
        deps.failed?.(mark.peer, r.status);
        if (r.status === 'network-error' || r.status === 429 || r.status === 503) break;
      }
    }
  } catch {
    // locked, or a record that cannot be read or written: the next event tries again
  } finally {
    sending.delete(owner);
  }
  return accepted;
}
