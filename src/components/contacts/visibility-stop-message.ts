// What the joiner's screen and the Gate's Admit sheet say when the tap that saves the visibility choice stops. Exactly one sentence is shown:
//   - the stop has a sentence of its own (a contact refusal, a blocked database upgrade): that one. "Try again" beside it would be false: trying again can't help.
//   - anything else: null, and the screen shows its "Couldn't save. Try again." Always true, because the write lands whole or not at all.
// Told apart by code and reason, never by the error's text, which is never shown. An error without a sentence is logged by its class name and code only.
// A card refusal is worded as one (context 'import'): both screens hold a card the person received, so a mismatch can mean it was changed after it was signed.
import { errorTag } from '@/lib/error-tag';
import { contactRefusalMessage } from '@/lib/contacts/contact-refusal';
import { dbUpgradeBlockedMessage } from '@/lib/db-upgrade-blocked';

export function visibilityStopMessage(err: unknown): string | null {
  const own = contactRefusalMessage(err, 'import') ?? dbUpgradeBlockedMessage(err);
  if (own === null) console.error('Visibility choice not saved:', errorTag(err));
  return own;
}
