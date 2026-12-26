// src/components/grow-gate-copy.ts
// What the Gate panel says when dismissing somebody does not finish (copy ledger row 232b). The rule is the code-only rule: a screen sentence is chosen by the SITE, and an error's
// own text is never shown. An unknown error is logged by its class name and code only (error-tag), never its message. Dismissing writes no contact, so it never maps a refusal. Blocking at the Gate
// writes one, so a card whose id doesn't match its keys says the Admit road's card-refusal sentence (contactRefusalMessage 'import'), nothing written. A Block that didn't finish has taken the person off the Gate
// already, so it doesn't send the owner back there: the unlock repair finishes it.
// Letting somebody in has no sentence here: that write lands whole or not at all, so it says either what refused it or "couldn't save" (contacts/visibility-stop-message.ts).
// Run: npx tsx --test src/components/grow-gate-copy.test.ts
import { errorTag } from '@/lib/error-tag';
import { dbUpgradeBlockedMessage } from '@/lib/db-upgrade-blocked';
import { contactRefusalMessage } from '@/lib/contacts/contact-refusal';

export const GROW_GATE_FAILURE_MESSAGES = Object.freeze({
  dismiss: "Dismissing didn't finish. Check your Gate before you try again.",
  block: "Blocking didn't finish. Check your Gate before you try again.",
  blockUnfinished: "The Block didn't finish. The app tries again the next time you unlock it.",
});

export type GrowGateFailureSite = 'dismiss' | 'block';

/** The site's fixed sentence, or the blocked upgrade's own; any other error is logged by tag only. */
export function growGateFailureMessage(err: unknown, site: GrowGateFailureSite): string {
  const blocked = dbUpgradeBlockedMessage(err);   // an expected stop, so not logged
  if (blocked !== null) return blocked;
  if (site === 'block') {
    const refused = contactRefusalMessage(err, 'import'); // an expected stop with its own sentence, so not logged
    if (refused !== null) return refused;
    if ((err as { code?: unknown } | null)?.code === 'block-unfinished') return GROW_GATE_FAILURE_MESSAGES.blockUnfinished; // expected too
  }
  console.error(`Grow gate ${site} failed:`, errorTag(err));
  return GROW_GATE_FAILURE_MESSAGES[site];
}
