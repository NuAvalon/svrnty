// src/lib/contacts/set-contact-visibility.ts
// Change MY switch for one contact, with everything that has to follow. A bare setVisible is not enough: somebody who was on the server's allowed list
// would stay on it after the owner went private.
//   1. the write, under the same locks as every other write that protects the owner
//   2. read the record back: the answer is what is STORED, never what was asked for
//   3. bring the server's allowed list in line with the stored record (best effort: a failed call is paid by the next tick)
import { getContactByFingerprint, isLinked } from '../identity/client-store';
import { reconcileAllowedOnConsentChange } from '../sync/reconcile-allowed-hook';
import { awaitsKnowAnswer, readKnowOrigin, readVisibility, type Visibility } from './contact-visibility';
import { contactVisibilityFor } from './contact-visibility-bound';
import { withSafetyWrite } from './safety-write';
import { consentFromRecord, NO_CONSENT } from './share-settings-patch';

type Consent = ReturnType<typeof consentFromRecord>;
// The whole stored record, handed on as it is: consentFromRecord decides from it, and nothing here picks fields, so a block can't be left out on the way.
type StoredContact = Parameters<typeof consentFromRecord>[0] & { id: string };

export interface SetContactVisibilityDeps {
  /** The contact in this owner's book, or null. A LOCKED book also answers null, so null never proves that somebody isn't a contact. */
  read(ownerFp: string, contactFp: string): Promise<StoredContact | null>;
  setVisible(ownerFp: string, contactFp: string, visible: boolean): Promise<void>;
  lock(contactId: string, run: () => Promise<void>): Promise<void>;
  reconcile(args: { ownerFp: string; senderFp: string; consent: Consent }): unknown;
}

/** The real ones. Exported for the one caller that has more to write in the same transaction (pending-visibility.ts): it replaces `setVisible` and keeps the rest. */
export const realDeps: SetContactVisibilityDeps = {
  read: getContactByFingerprint,
  setVisible: (ownerFp, contactFp, visible) => contactVisibilityFor(ownerFp).setVisible(contactFp, visible),
  lock: (contactId, run) => withSafetyWrite(contactId, run),
  reconcile: reconcileAllowedOnConsentChange,
};

/**
 * What is stored, with "can't be read" kept apart from "hidden". getVisible answers false for both, which is right for a gate and wrong for a screen: the
 * screen would state "Private" about a contact it couldn't read. Never rejects.
 */
export async function storedContactVisibility(
  ownerFp: string,
  contactFp: string,
  deps: Pick<SetContactVisibilityDeps, 'read'> = realDeps,
): Promise<Visibility> {
  try {
    const row = await deps.read(ownerFp, contactFp);
    return row === null ? 'unreadable' : readVisibility(row.metadata);
  } catch {
    return 'unreadable';
  }
}

/** Whether the owner hasn't answered for this person yet, for the card's sentence. A row that can't be read answers false: the screen's unreadable state covers it. Never rejects. */
export async function storedUnanswered(ownerFp: string, contactFp: string, deps: Pick<SetContactVisibilityDeps, 'read'> = realDeps): Promise<boolean> {
  try {
    const row = await deps.read(ownerFp, contactFp);
    return row !== null && awaitsKnowAnswer((row as { metadata?: unknown }).metadata);
  } catch {
    return false;
  }
}

/**
 * Whether the switch is held shut for a person added straight to the book (by hand or from a card) who is not shown and whose phone isn't linked to this one:
 * 'locked'. The store refuses that change anyway; this only lets the screen say why before a tap. A row that can't be read is 'unknown' (the screen's own
 * unreadable state covers it). Never rejects; a failed link read is 'locked', the cautious side.
 */
export async function storedHandLock(
  ownerFp: string,
  contactFp: string,
  deps: Pick<SetContactVisibilityDeps, 'read'> & { linked(ownerFp: string, contactFp: string): Promise<boolean> } = { read: realDeps.read, linked: isLinked },
): Promise<'locked' | 'open' | 'unknown'> {
  let row: StoredContact | null;
  try {
    row = await deps.read(ownerFp, contactFp);
  } catch {
    return 'unknown';
  }
  if (row === null) return 'unknown';
  const md = (row as { metadata?: unknown }).metadata;
  if (readKnowOrigin(md) !== 'hand' || readVisibility(md) === 'visible') return 'open';
  try {
    return (await deps.linked(ownerFp, contactFp)) ? 'open' : 'locked';
  } catch {
    return 'locked';
  }
}

/**
 * Rejects ONLY when the choice was not saved. Once it is saved it resolves with what is stored, or with 'unreadable' when that can't be read back: the
 * caller may then say neither "couldn't save" nor what the setting is.
 */
export async function setContactVisibility(
  ownerFp: string,
  contactFp: string,
  visible: boolean,
  deps: SetContactVisibilityDeps = realDeps,
): Promise<Visibility> {
  // Never awaited: the owner's own choice is saved, and the screen doesn't wait for a server.
  const mirror = (consent: Consent): void => {
    void (async () => { await deps.reconcile({ ownerFp, senderFp: contactFp, consent }); })().catch(() => undefined);
  };

  const before = await deps.read(ownerFp, contactFp);
  if (before === null) throw new Error('set-contact-visibility: no such contact');
  await deps.lock(before.id, () => deps.setVisible(ownerFp, contactFp, visible));

  let after: StoredContact | null;
  try {
    after = await deps.read(ownerFp, contactFp);
  } catch {
    // Private allows no row on the server whatever else the record says, so that half doesn't wait for a good read. "Show" opens nothing here.
    if (!visible) mirror(NO_CONSENT);
    return 'unreadable';
  }
  const stored = after === null ? 'unreadable' : readVisibility(after.metadata);
  // A contact that is gone, or whose setting can't be read, has nothing open.
  mirror(after === null || stored === 'unreadable' ? NO_CONSENT : consentFromRecord(after));
  return stored;
}
