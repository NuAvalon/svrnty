// src/components/soverentity-frontend-copy.ts
// What the main screen says when creating an identity or sending a contact-method update fails (copy ledger row 229). The rule is the code-only rule: a screen sentence is
// chosen by the SITE, and an error's own text is never shown. An unknown error is logged by its class name and code only (contact-io-errors' errorTag), never its message.
//   - createIdentity: keys may already be stored before the throw, so the sentence says to reload.
//   - sendUpdate: several recipients are deposited to, so a throw can come after some deposits; a resend is harmless (the update carries a higher version and an absolute value,
//     and a receiver drops only versions at or below the last applied one).
// Run: npx tsx --test src/components/soverentity-frontend-copy.test.ts
import type { PendingIdentity } from '@/lib/identity/browser-identity';
import { errorTag } from '@/lib/contacts/contact-io-errors';
import { dbUpgradeBlockedMessage } from '@/lib/db-upgrade-blocked';
import { isKeyEpochUnreadable, KEY_EPOCH_UNREADABLE_CREATE_COPY } from '@/lib/identity/key-epoch-copy';

export const FRONTEND_FAILURE_MESSAGES = Object.freeze({
  createIdentity: "Creating your identity didn't finish. Reload the page before you try again.",
  sendUpdate: "Sending your update didn't finish. Some contacts may already have it. You can send it again.",
});

export type FrontendFailureSite = keyof typeof FRONTEND_FAILURE_MESSAGES;

/** The site's fixed sentence; the real error is logged by tag only. */
export function frontendFailureMessage(err: unknown, site: FrontendFailureSite): string {
  return failureMessage(err, site, FRONTEND_FAILURE_MESSAGES[site]);
}

function failureMessage(err: unknown, site: FrontendFailureSite, fallback: string): string {
  const blocked = dbUpgradeBlockedMessage(err);   // another tab holds the database: an expected stop, not an unknown failure, so not logged
  if (blocked !== null) return blocked;
  // The device's key_epoch row cannot be used, so creating an identity was refused in its first step, before anything was written: reloading cannot help, so the
  // create sentence does not say so. Only this site, only this typed refusal; an expected stop, so it is not logged here (the store already logged it once).
  if (site === 'createIdentity' && isKeyEpochUnreadable(err)) return KEY_EPOCH_UNREADABLE_CREATE_COPY;
  console.error(`${site} failed:`, errorTag(err));
  return fallback;
}

export const SIGNUP_CHANGED = 'Another identity was created in another tab. Reload this page before you try again.';

const COMMIT_FAILURE_MESSAGES = {
  no: "Creating your identity didn't finish, so the words you wrote down don't open anything. Reload the page to start again. You'll get new words.",
  maybe: "Creating your identity didn't finish, but it may have been saved. Keep the words you wrote down. Reload the page before you try again.",
  open: "Your identity was saved. Keep the words you wrote down. Reload the page to open it.",
};

export function commitFailureMessage(err: unknown, saved: PendingIdentity['saved']): string {
  return failureMessage(err, 'createIdentity', COMMIT_FAILURE_MESSAGES[saved]);
}
