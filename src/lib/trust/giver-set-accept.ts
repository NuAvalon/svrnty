// src/lib/trust/giver-set-accept.ts
// The JOINER takes the giver's set: ONE function, one commit. The giver's message (giver-set-wire.ts) is opened, checked and stored here and nowhere else
// (acceptGiverSet from a mailbox blob; acceptGiverSetWire is its second half, for a caller that has already opened the body: the same checks, the same commit).
// In this order, and any failure writes nothing:
//   1. Open the mailbox envelope (a blob over the size cap is refused before it is parsed) and read the fixed-size body. It must be addressed to this owner.
//   2. The sender must be a contact who is neither blocked nor removed, judged at this receive.
//   3. The set the message names must be one this owner holds for the sender, waiting or current, and the tag must verify under THAT set's pair key.
//      A set whose tag verifies but whose sender is on ANOTHER RELAY than this device is not taken: refused with its own reason ('other-relay'). That reason is
//      given only after the tag verified, so a body nobody authenticated can never produce it. This device's own origin comes from a function the caller passes
//      (nothing here knows where the app is served from); when it gives none, nothing is decided at all ('own-origin-unknown') and the store is not asked.
//      Of a refused set from another relay one word is kept, on the set that waits: the contact's page says why the link isn't finished.
//   4. One commit, with the active identity compared inside it: their pass becomes the outbound pass; a waiting set becomes the current one and the old one goes;
//      on the current set an older or equal sequence changes nothing; a message on the old set leaves a waiting set waiting. When the sheet had said, before the Accept,
//      that the link is made anew, the same commit takes off the Verify stamp and the Trust grant.
// Steps 2 to 4 are the store's giverSetAcceptRows, committed by compare-and-swap: a Block or an identity switch that lands in between makes the commit decide again.
// After a waiting set is completed the pair reads mutual (pass-exchange-state.ts reads the same lists); nothing else here or elsewhere clears that state.
//
// The result says what happened, for the caller and for tests. It is NEVER sent to anyone: a refused message is consumed and dropped, not answered.
// The pass and the pair key appear in no log, no error and no result: the key goes from the sealed record into the tag check and nowhere else.
//
// WIRED ONLY into the v2 mailbox cycle (sync/live-book-poll.ts buildGiverSetSeam), which is dark. On the v1 mailbox a body of this type is a quiet non-message.
import { asMailboxEnvelopePackage, type EnvelopeOpener } from '@/lib/sync/hybrid-dual-read';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { casRetry } from '@/lib/identity/contact-cas';
import { commitExtra, endVerifyAndTrustWithin, fireTrustEvidenceChange, giverSetAcceptRows, GiverSetOtherRoad, GiverSetRefused, markWaitingSetElsewhere, type ContactWriteExtra, type GiverSetMessage, type GiverSetTaken } from '@/lib/identity/client-store';
import { giverSetMacOk, ownRelayOrigin, parseGiverSetBytes, type GiverSetWire } from './giver-set-wire';

/** No sealed giver's set is longer than this (measured: 13,274 characters). A longer blob is refused before it is parsed. */
export const GIVER_SET_BLOB_MAX = 16_384;

export interface GiverSetAcceptDeps {
  rows: (owner: string, m: GiverSetMessage, macOk: (setKey: string) => boolean, decided: (d: GiverSetTaken) => void, ending?: boolean) => Promise<ContactWriteExtra>;
  /** The one commit for a waiting set whose sheet said the link is made anew: the same rows, and the Verify stamp and the Trust grant go with them. */
  commitEnding: (owner: string, peer: string, build: () => Promise<ContactWriteExtra>) => Promise<string>;
  /** The one commit (the store's commitExtra). False = a pinned row changed meanwhile and nothing was written; the attempt runs again. */
  commit: (build: () => Promise<ContactWriteExtra>) => Promise<boolean>;
  /** Tells the trust mirror the pass lists changed. */
  evidenceChanged: (owner: string) => void;
  /** Tells the screens that this contact's row changed. */
  contactChanged: (id: string) => void;
  /** Keeps "their answer came from another server" on the waiting set. Called only after the tag verified; writes nothing for a set that isn't waiting. */
  elsewhere: (owner: string, peer: string, setPassId: string) => Promise<void>;
}

const realDeps: GiverSetAcceptDeps = { rows: giverSetAcceptRows, commit: commitExtra, commitEnding: endVerifyAndTrustWithin, evidenceChanged: fireTrustEvidenceChange, contactChanged: (id) => emitContactChange({ ids: [id], reason: 'ui-edit' }), elsewhere: markWaitingSetElsewhere };

/**
 * What the accept left. `taken` is the store's decision. Otherwise nothing was written and `why` says why: 'not-this-type' (not a giver's set at all: another
 * deposit, or a blob this owner cannot open), a refusal of the message (addressed to someone else, a sender who is not an admitted contact, a set this owner does
 * not hold, a tag that does not verify, a verified set from another relay), or this device could not decide: 'own-origin-unknown' (its own relay origin is not
 * known) and 'store-fault' (locked, an unreadable record, a commit that kept losing).
 */
export type GiverSetAcceptResult =
  | { taken: GiverSetTaken }
  | { taken: null; why: 'not-this-type' | 'not-for-me' | 'own-origin-unknown' | 'other-relay' | GiverSetRefused['why'] | 'store-fault' };

/**
 * Take the giver's set from one mailbox blob. `open` is the owner's hybrid envelope opener for this poll; `ownOrigin` gives the relay origin THIS device is on
 * (or null when it does not know). Never throws.
 */
export async function acceptGiverSet(owner: string, blob: string, open: EnvelopeOpener, ownOrigin: () => string | null, deps: GiverSetAcceptDeps = realDeps): Promise<GiverSetAcceptResult> {
  if (typeof blob !== 'string' || blob.length > GIVER_SET_BLOB_MAX) return { taken: null, why: 'not-this-type' };
  const pkg = asMailboxEnvelopePackage(blob);
  if (!pkg) return { taken: null, why: 'not-this-type' };
  let inner: Uint8Array | null;
  try {
    inner = await open(pkg);
  } catch {
    inner = null;
  }
  const wire = inner ? parseGiverSetBytes(inner) : null;
  if (!wire) return { taken: null, why: 'not-this-type' };
  return acceptGiverSetWire(owner, wire, ownOrigin, deps);
}

/**
 * The same accept from a body that is already opened and parsed (parseGiverSetBytes / parseGiverSetWire over what the owner's own opener returned): for a receive
 * path that opens each deposit once and asks every type's parser. Steps 2 to 4 above, and the address check. Never throws.
 */
export async function acceptGiverSetWire(owner: string, wire: GiverSetWire, ownOrigin: () => string | null, deps: GiverSetAcceptDeps = realDeps): Promise<GiverSetAcceptResult> {
  if (wire.joinerFingerprint !== owner) return { taken: null, why: 'not-for-me' };
  const own = ownRelayOrigin(ownOrigin);
  if (own === null) return { taken: null, why: 'own-origin-unknown' };
  const message: GiverSetMessage = { peer: wire.giverFingerprint, setPassId: wire.setPassId, passId: wire.giverPassId, pass: wire.giverPass, seq: wire.giverPassSeq, mailboxId: wire.giverMailboxId };
  let last: GiverSetTaken | null = null;
  // The tag first, under the named set's key: only a body whose tag verified says which relay its sender is on. A verified set from another relay is answered
  // "no" to the store, which then writes nothing, and the reason reported is the relay, not the tag.
  let otherRelay = false;
  const tagThenOrigin = (setKey: string): boolean => {
    if (!giverSetMacOk(wire, setKey)) return false;
    otherRelay = wire.relayOrigin !== own;
    return !otherRelay;
  };
  try {
    // The rows say which commit this set needs. The answer can change between two attempts (another tab accepted again), so it is asked again, a few times at most.
    let ending = false;
    for (let turn = 1; ; turn += 1) {
      const build = () => deps.rows(owner, message, tagThenOrigin, (d) => { last = d; }, ending);
      try {
        if (ending) deps.contactChanged(await deps.commitEnding(owner, message.peer, build));
        else await casRetry('giver-set', () => deps.commit(build));
        break;
      } catch (err) {
        if (!(err instanceof GiverSetOtherRoad) || turn >= 4) throw err;
        ending = err.anew;
      }
    }
  } catch (err) {
    if (otherRelay) {
      // The set is not taken. Only the one word for the owner is kept, and failing to keep it changes nothing else.
      try { await deps.elsewhere(owner, message.peer, message.setPassId); } catch { /* the page then says nothing about it */ }
      return { taken: null, why: 'other-relay' };
    }
    return { taken: null, why: err instanceof GiverSetRefused ? err.why : 'store-fault' };
  }
  const taken = last as GiverSetTaken | null;
  if (taken === null) return { taken: null, why: 'store-fault' };
  if (taken !== 'unchanged') deps.evidenceChanged(owner); // the outbound list or the pass book changed (a set that lost can push the oldest one out, with its pass)
  return { taken };
}
