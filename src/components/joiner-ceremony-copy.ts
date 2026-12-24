// src/components/joiner-ceremony-copy.ts
// What the link-landing screen says when opening a shared link, drawing or accepting the joiner's sheet, or keeping a recovery piece fails (copy ledger row 231c). The rule is the
// code-only rule: a screen sentence is chosen by the SITE, and an error's own text is never shown. Each catch used to put the error's text first and its fixed sentence only
// as a fallback; now it is always the fixed sentence. An unknown error is logged by its class name and code only (contact-io-errors' errorTag), never its message.
//   - openLink is byte-identical to the fallback this screen already carried (and to the relay's own not-found sentence).
//   - accept: drawing the joiner's sheet or its Accept. The checks on a contact already in the book (back-fills) may have run before the throw, so it says "check" before "try again". This is the one site that reaches the contact store,
//     which refuses on purpose (a fingerprint that does not match its key, a trust without a verification): a refusal means nothing was written, so it shows the refusal's
//     own sentence (chosen by its code and reason, from the same leaf the contact book uses) and never "didn't finish, try again". The giver's card arrives like a pasted or scanned card, so a card whose
//     fingerprint does not match its key shows the card sentence (with its warning that it may have been changed after they signed it), not the sentence for editing a stored contact.
//   - keepPiece: storing the piece is one write and the piece stays in the page until it succeeds, so a retry is real.
// Run: npx tsx --test src/components/joiner-ceremony-copy.test.ts
import { errorTag } from '@/lib/error-tag';
import { contactRefusalMessage } from '@/lib/contacts/contact-refusal';
import { dbUpgradeBlockedMessage } from '@/lib/db-upgrade-blocked';

export const JOINER_FAILURE_MESSAGES = Object.freeze({
  openLink: "This link isn't available. It may have expired, been copied incompletely, or no longer be held by the relay. Ask the person who shared it for a new one.",
  // Not yet read for copy: the joiner's sheet replaced the Gate tap, so the old row's "Check your Gate" is no longer true.
  accept: "Accepting didn't finish. Check your contacts before you try again.",
  keepPiece: "The piece couldn't be saved. Try again.",
});

export type JoinerFailureSite = keyof typeof JOINER_FAILURE_MESSAGES;

// Keeping someone's recovery piece needs the open identity's passphrase: the piece is sealed at rest under the session key, and a locked device never keeps one unsealed.
// Copy ledger row 375. None of them names a person, shows a fingerprint, or says the piece is safe.
//   - prompt (375a): shown before keeping it when the device is locked.
//   - notKeptYet (375b): shown UNDER the prompt while it is open and no unlock has succeeded (nothing is kept until a store succeeds; the piece is lost if the page closes).
//   - otherIdentity (375c v2): the typed passphrase opens a different identity than the one that's open; refused, nothing written.
//   - cannotCheck (row 391): the device holds nothing of the owner's that a passphrase could be checked against, so no passphrase can work: it says only that, for any passphrase, and it
//     replaces BOTH the wrong-passphrase line and 375b (there is no retry to promise). ASCII apostrophes, as in every frozen row.
export const SHARD_KEEP_COPY = Object.freeze({
  prompt: 'Enter your passphrase to keep this piece on this device.',
  notKeptYet: "This piece isn't kept yet. Unlock to keep it. If you close this page first, it isn't kept.",
  otherIdentity: "That passphrase is for a different identity than the one that's open, so this piece wasn't kept. Enter the open identity's passphrase to keep it.",
  cannotCheck: "svrnty can't check your passphrase on this device, so this piece isn't kept.",
});

/** A contact refusal's own sentence (Accept only), else the site's fixed sentence; the real error is logged by tag only. */
export function joinerFailureMessage(err: unknown, site: JoinerFailureSite): string {
  const refusal = site === 'accept' ? contactRefusalMessage(err, 'import') : null;   // only this site reaches the contact store; the giver's card arrives like a pasted or scanned card, so a card that fails its check says so
  if (refusal) return refusal;
  const blocked = dbUpgradeBlockedMessage(err);   // every site can touch the store, so every site maps it; an expected stop, so not logged
  if (blocked !== null) return blocked;
  console.error(`Joiner ${site} failed:`, errorTag(err));
  return JOINER_FAILURE_MESSAGES[site];
}
