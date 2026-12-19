// src/lib/trust/apply-trust-transition.ts
// THE single trust-transition chokepoint (§1 I-F SYMMETRY PRECEDES VISIBILITY).
//
// WHY THIS EXISTS. Trust could be granted from more than one surface (the contact LIST toggle in
// ContactManagement, the trust-MAP toggle in app/page.tsx, and future ones). Each fork independently
// drifted — the map path forgot the satellite commit AND the emit; the list path forgot trust_history
// (Flint floor-verify #173014). That fork IS the bug class, so every trust/break transition routes HERE.
//
// Order: (0) the owner's own sealed GRANT (refused unless the contact is mutual; an untrust takes it away first), (1) local trust write (+ trust_history, and the
// open-visibility clear on untrust), (2) PSI reveal-set reconcile. This function makes no request of its own; the reconcile below updates the satellite's allowed-senders
// list on dev builds.
//
// NO MUTUAL IS ASSERTED HERE. The device-held affirm-wire (deposit→consume→reciprocal flip) was REMOVED
// (#593, Peter do-no-harm ruling): a device-held `they_trust_me` bit is false security (defeated by
// inspection). Mutual is now DISCOVERED via the blind PSI intersection (#588) — never a stored bit from a
// received affirmation. This chokepoint records only the OWNER's own sovereign trust (their book);
// it writes NOTHING to reciprocal / they_trust_me, and it makes no request of its own.

import { reconcileAllowedOnConsentChange } from '@/lib/sync/reconcile-allowed-hook';
import { updateContact as realUpdateContact, getContact as realGetContact, getAllContacts as realGetAllContacts, grantTrust as realGrantTrust, revokeTrust as realRevokeTrust } from '@/lib/identity/client-store';
import { withSafetyWrite } from '@/lib/contacts/safety-write';
import { consentFromRecord, NO_CONSENT } from '@/lib/contacts/share-settings-patch';
import type { TrustEvent } from '@/lib/trust/types';
import { admitContact } from './admit-contact';
import { isFrozenPerson } from './admit-person';
import { canonicalPersonId } from './person-id';

/**
 * Thrown when a trust GRANT is refused, before anything is written, committed or reconciled. Two reasons:
 *  - 'blocked': the stored record says the contact is blocked. Blocking means "I do not want this person reaching me"; trusting someone you are hiding from is
 *    contradictory, and the way back is Unblock first.
 *  - 'not-mutual': the owner's own grant is only made for a contact who has added the owner back (both passes held). Nobody else can be trusted.
 * Retracting trust (nextTrusted === false) is never refused. The sentence shown for each reason is the copy owner's (contact-refusal.ts), matched by code and reason.
 */
export class TrustRefusedError extends Error {
  readonly code = 'trust-refused' as const;
  readonly reason: 'blocked' | 'not-mutual';
  constructor(reason: 'blocked' | 'not-mutual' = 'blocked') {
    super(reason === 'blocked' ? 'This contact is blocked. Unblock them before trusting them.' : "Trust opens once you've both added each other.");
    this.name = 'TrustRefusedError';
    this.reason = reason;
  }
}

export interface TrustTransitionOwner {
  fingerprint: string;
  /** own armored classical pub (identity.identity.public_key) — signs the affirmation. */
  publicKeyArmored?: string;
  /** §5 canonical-fp binding: own PQ pubkeys (base64), from identity.post_quantum.* (store shape —
   *  NOT identity.identity.pq_*, the card shape). Omitting them drops a canonical sender to classical. */
  pqKemPublicKey?: string;
  pqSigPublicKey?: string;
}

export interface TrustTransitionPeer {
  /** contact record id for the local updateContact patch. */
  contactId: string;
  fingerprint?: string;
  /** peer's armored pub (contact.public_key / edge.peer_public_key) — the seal target. */
  publicKeyArmored?: string;
}

export interface TrustTransitionDeps {
  /** injectable for tests; defaults to the real client-store ops. */
  /** A patch, or a SYNCHRONOUS function from the record held when the write runs to a patch (see client-store ContactUpdate). */
  updateContact?: (id: string, patch: Record<string, unknown> | ((existing: Record<string, unknown>) => Record<string, unknown>)) => Promise<unknown>;
  /** injectable for tests; defaults to the real store read. The satellite consent is built from the record read back with this AFTER the write. */
  getContact?: (id: string, ownerFingerprint: string) => Promise<Parameters<typeof consentFromRecord>[0] | null>;
  /** injectable for tests; defaults to reconcileAllowedOnConsentChange. Fire-and-forget (return
   *  ignored) — the arg shape is pinned to the real hook, the result is not. */
  reconcile?: (args: Parameters<typeof reconcileAllowedOnConsentChange>[0]) => unknown;
  /** timestamp source (default new Date().toISOString()); injectable for deterministic tests. */
  now?: () => string;
  /** The owner's own sealed GRANT of trust (default: client-store grantTrust). It answers `not-mutual` unless both passes are held, and rejects when the book is locked. */
  grantTrust?: (ownerFingerprint: string, peerFingerprint: string) => Promise<{ ok: true; changed: boolean } | { ok: false; reason: string }>;
  /** Takes the grant away (default: client-store revokeTrust). */
  revokeTrust?: (ownerFingerprint: string, peerFingerprint: string) => Promise<'revoked' | 'absent'>;
  /**
   * the owner's whole book, so a GRANT is refused when ANY row of the person is blocked (a twin row's Block counts). Default: client-store
   * getAllContacts, except when a test injects getContact without it (a fake world with no book), where only the row is judged, as before.
   */
  getBook?: (ownerFingerprint: string) => Promise<unknown[]>;
}

/** True when the stored record names the person `peerFp` (already a canonical id): its stored fingerprint, cleaned by the one rule, is that id. No stored fingerprint, or one that is not a person id, names nobody. */
function recordNames(record: unknown, peerFp: string): boolean {
  const stored = canonicalPersonId((record as { fingerprint?: unknown } | null)?.fingerprint);
  return stored !== null && stored === peerFp;
}

export async function applyTrustTransition(
  owner: TrustTransitionOwner,
  peer: TrustTransitionPeer,
  nextTrusted: boolean,
  deps: TrustTransitionDeps = {},
): Promise<void> {
  const updateContact = deps.updateContact ?? realUpdateContact;
  const reconcile = deps.reconcile ?? reconcileAllowedOnConsentChange;
  const getContact = deps.getContact ?? realGetContact;
  const grantTrust = deps.grantTrust ?? realGrantTrust;
  const revokeTrust = deps.revokeTrust ?? realRevokeTrust;
  const now = deps.now ? deps.now() : new Date().toISOString();

  // (0) THE DECISION: the owner's own sealed grant. A grant is made only for a contact who has added the owner back (both passes held); anyone else is refused HERE, before
  // anything is written, so a one-sided contact can never be marked trusted by any surface that routes through this chokepoint. A contact with no fingerprint (a phone-book
  // row) cannot be mutual. An untrust takes the grant away FIRST: if that fails the error surfaces and the record is not touched, so no person reads trusted behind a record that
  // says not. Both reject when the book is locked or its sealed record will not open: nothing is written then either.
  // WHO A PERSON IS: the store keys every pass and grant by the canonical id (64 lower-case hex). The tap, Block, Remove, the latch set and the sweeps all read a person id by the ONE rule in
  // person-id.ts (separators and case removed, then exactly 64 hex), so a stored form the tap accepts is a form Block recognises, and a blocked person never keeps a grant. A value that is not
  // a person id by that rule cannot be mutual and is refused as such.
  const peerFp = canonicalPersonId(peer.fingerprint) ?? '';
  let grantedHere = false;
  if (nextTrusted) {
    if (!peerFp) throw new TrustRefusedError('not-mutual');
    // A BLOCKED contact is refused before a grant is made, so nothing has to be taken back. This read is only a first look: if it cannot be had, the check inside the write below still
    // decides (and a grant made here is then taken back), so it never stops a tap by itself.
    let heldNow: unknown;
    try { heldNow = await getContact(peer.contactId, owner.fingerprint); } catch { heldNow = undefined; }
    if (heldNow && !admitContact(heldNow)) throw new TrustRefusedError();
    // the PERSON, not the row: a Block on any row of theirs (a colon-form or prefix twin) refuses the grant. A book that cannot be read refuses it too.
    const getBook = deps.getBook ?? (deps.getContact ? undefined : realGetAllContacts);
    if (getBook) {
      let rows: unknown[];
      try { rows = await getBook(owner.fingerprint); } catch { throw new TrustRefusedError(); }
      if (isFrozenPerson(rows, peerFp)) throw new TrustRefusedError(); // has a row of theirs, and one of them is blocked
    }
    // THE RECORD MUST NAME THIS PERSON. The grant is keyed by the person id but the write goes to the record `contactId` names; a record that stores no fingerprint, or another
    // person's, is not the person being trusted, so it is refused as not mutual before any grant is asked for. Both sides are cleaned by the one rule; a stored value that is not a person id names nobody.
    if (heldNow && !recordNames(heldNow, peerFp)) throw new TrustRefusedError('not-mutual');
    const granted = await grantTrust(owner.fingerprint, peerFp);
    if (!granted.ok) throw new TrustRefusedError('not-mutual');
    grantedHere = granted.changed;
  } else if (peerFp) {
    await revokeTrust(owner.fingerprint, peerFp);
  }

  // (1) LOCAL trust write. trust_history append + #111 survivor-safety: untrust clears open_visibility
  // (the reveal set is open_vis ∩ !blocked ∩ !per_contact_private: trust is not a term of it, so an untrust clears open_visibility itself).
  const historyEvent: TrustEvent = {
    timestamp: now,
    action: nextTrusted ? 'trust' : 'break',
    reason: nextTrusted ? 'owner trusted' : 'owner broke trust',
    initiated_by: 'self',
  };
  // The history append and the open_visibility clear are built from the record held when the write runs, not from the copy `peer` was read from.
  // A trust change is a write that protects the owner: it takes the book lock (shared) and the contact's lock so a poll-driven write cannot make it lose its comparison.
  try {
    await withSafetyWrite(peer.contactId, () => updateContact(peer.contactId, (existing: Record<string, unknown>) => {
      // No record held as the write runs (the row was removed after the first look): a GRANT is refused, said out loud. The real store refuses an update of a missing record before this runs
      // (so the grant made here is taken back by the catch below); this line is for any store that calls the updater with nothing, so the take-back never depends on a later line failing by accident.
      if (nextTrusted && !existing) throw new TrustRefusedError('not-mutual');
      // A GRANT is refused for a contact the record held WHEN THE WRITE RUNS calls blocked (never the caller's copy), so no entry point,
      // button or future shortcut can add trust to someone the owner blocked. Throwing here writes nothing, and step (2) never runs.
      if (nextTrusted && existing && !admitContact(existing)) throw new TrustRefusedError();
      // The same question for the record held as the write runs: the first look is only a look (it can fail, or the row can be replaced after it). Throwing here takes back a grant made by this call.
      if (nextTrusted && existing && !recordNames(existing, peerFp)) throw new TrustRefusedError('not-mutual');
      const md = (existing.metadata ?? {}) as Record<string, unknown>;
      return {
        trust_level: nextTrusted ? 'trusted' : 'unverified',
        trusted: nextTrusted,
        trusted_since: nextTrusted ? now : null,
        ...(nextTrusted ? { verified_at: now } : {}),
        trust_history: [...(((existing.trust_history as TrustEvent[] | undefined) ?? [])), historyEvent],
        ...(!nextTrusted && {
          metadata: {
            ...md,
            share_settings: {
              ...((md.share_settings as Record<string, unknown>) ?? {}),
              open_visibility: false,
            },
          },
        }),
      };
    }));
  } catch (err) {
    // The record write refused (the contact is blocked as the write runs): a grant THIS call just made is taken back, so nothing reads trusted for a person the record refused.
    // A grant that was already there is not this call's to undo. The original refusal is the one reported.
    if (grantedHere && peerFp) {
      try { await revokeTrust(owner.fingerprint, peerFp); } catch { /* the original error is the one reported */ }
    }
    throw err;
  }

  // (2) PSI reveal-set reconcile — fire-and-forget, fail-soft (gated dark pre-flip).
  // The consent is read back from the STORED record after the write, not taken from fields the caller carried (a screen or snapshot copy): a
  // contact blocked since the caller's copy was taken reconciles as blocked, and an untrust reconciles from the cleared open_visibility. If the
  // contact is gone, or the read fails, the consent is none (the row is removed): the privacy-safe direction, never an add.
  let consent = NO_CONSENT;
  try {
    const stored = await getContact(peer.contactId, owner.fingerprint);
    if (stored) consent = consentFromRecord(stored);
  } catch {
    consent = NO_CONSENT;
  }
  void reconcile({
    ownerFp: owner.fingerprint,
    senderFp: peer.fingerprint,
    consent,
  });

  // (3) [REMOVED] The EMIT-ONLY affirm deposit (sendTrustAffirmToPeer) is gone — mutual is no longer
  // asserted from a device-held received bit; it is discovered via the blind PSI intersection.
}
