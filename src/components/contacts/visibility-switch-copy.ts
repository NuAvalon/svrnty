// The words of the per-contact visibility switch: the one source file its tests pin byte for byte. {name} is the contact's display name as shown elsewhere
// on that screen. It is never a fingerprint, an id or an email.
import { frameSafeName, isBlankName } from '@/lib/identity/frame-safe-name';
import { cardOffersVisibilitySwitch } from '@/lib/contacts/is-svrn-contact';

export const VISIBILITY_SWITCH_COPY = Object.freeze({
  SWITCH_LABEL: 'Show {name} as someone I know',
  SWITCH_HELP:
    'People you both know can see that you know each other, and {name} can introduce you. ' +
    'Only if {name} allows it too. You still choose who to accept.',
  OFF_STATE: "Private: {name} can't show or introduce you.",
  GATE_LINE: 'Before you connect: you can keep {name} private.',
  SAVE_ERROR: "Couldn't save. Try again.",
  /** Under the switch on the joiner's screen and the Admit sheet, when this person already is a contact and private: the switch can't be moved there. It can on their card. */
  PRIVATE_CONTACT: 'This person is already in your contacts, kept private. To change that, open them in Contacts.',
  /** The same, for a contact whose card has no switch: no sentence sends the owner to a control that isn't there. */
  PRIVATE_CONTACT_SHORT: 'This person is already in your contacts, kept private.',
  /** Same place, for somebody already in the contacts whom the owner never answered for (no answer, or pending): "kept" would say somebody chose. */
  NO_CHOICE_CONTACT: "This person is already in your contacts. You haven't chosen yet, so they're private for now. To choose, open them in Contacts.",
  /** The same, for a contact whose card has no switch. */
  NO_CHOICE_CONTACT_SHORT: "Already in your contacts, private for now: you haven't chosen yet.",
  /** Same place, when the saved choices won't open: the switch starts at private, and can be moved. */
  CHOICES_UNREADABLE: "Choices saved on this device for people not yet in your contacts can't be read, so the switch above starts at private. Check it before you go on.",
  /** Under the switch on the Gate's Admit sheet, while it waits for the tap after a read (the decision's UNLOCKED_CHECK), and when "private" was stored elsewhere meanwhile (CHOICE_CHANGED). The joiner's own lines are gone: its sheet says joiner-sheet.ts sheetChanged. */
  ADMIT_CHECK: "This person hasn't been admitted yet. Check the switch above, then tap Admit as Known.",
  CHOICE_CHANGED_ADMIT: 'Meanwhile, a different choice for this person was saved. Check the switch above, then tap Admit as Known.',
  /** Same place, when the screen was about somebody who already was a contact and they are gone by the tap. Nothing was saved, so never the line about a saved choice. It names no one who removed them. */
  CONTACT_REMOVED_ADMIT: 'Meanwhile, this person was removed from your contacts. Check the switch above, then tap Admit as Known.',
  /** In place of OFF_STATE (the Gate's Admit sheet) when the person would start pending: the owner has no default saved, or it can't be read, and has not tapped. Never "Private:". */
  PENDING_START: "You haven't chosen yet, so {name} can't show or introduce you until you do.",
  /** PENDING_START while Know's lines are drawn: who doesn't show doesn't look, so it names both ways. */
  PENDING_START_BOTH: "You haven't chosen yet, so {name} can't show or introduce you, and you don't see {name}'s lines, until you do.",
  /** After OFF_STATE on the card, while Know's lines are drawn and the owner chose private. */
  OFF_LINES: "You keep your lines private from {name}, so you don't see {name}'s lines either.",
  /** In the hand-add dialog, which has no switch: a person added by hand starts private and unanswered, whatever the default. Never "visible" on add, and nothing points to a control that could show them before they're connected. */
  HAND_ADD_STARTS_PRIVATE: "{name} starts private: not shown to anyone, and not introduced through you.",
  /** In the hand-add dialog, when the person is already a contact: nothing was added and nothing about them changed; the add never reaches their row. "This person", never
   *  the typed name (the match is by keys, so their saved name may differ). Shown only when the row found has a card with the switch (cardOffersVisibilitySwitch), so the pointer is true. */
  HAND_ADD_ALREADY: "This person is already in your contacts, so nothing was added or changed. To change whether they're shown as someone you know, open them in Contacts.",
  /** The same, when the row found has a card WITHOUT the switch: no pointer to a control that isn't there. */
  HAND_ADD_ALREADY_SHORT: 'This person is already in your contacts, so nothing was added or changed.',
  /** In place of OFF_STATE on the card of a person added by hand or from a card whose phone isn't linked yet: the switch is held shut, and this says why. */
  HAND_LOCKED: '{name} stays private until your phones are linked. After that, you choose who sees them.',
});

/** On the trust map, while Know's lines are drawn and somebody on it is without an answer. No {name}: it is about everybody still open. */
export const MAP_LINES_WAIT = "Choose who may see your lines. Until you do, you don't see your contacts' lines either.";

/** Stands in for a name that would show nothing. A subject in most of the sentences above, so not "them". Never in quotes: it is our word, not theirs. */
export const SWITCH_NAME_FALLBACK = 'this person';

/**
 * Fill {name}. The name can come from somebody's card, so it is untrusted text: cleaned, and put in quotes, because a name can itself be a sentence and the
 * quotes show where it ends. The replacement is a FUNCTION: a replacement string would read $' and $` inside a name as instructions.
 */
export function visibilitySwitchFill(template: string, name: unknown): string {
  const shown = isBlankName(name) ? SWITCH_NAME_FALLBACK : `"${frameSafeName(name)}"`;
  return template.replace(/\{name\}/g, () => shown);
}

/** The hand-add dialog's line when the person is already a contact: it points to their card only when that card shows the switch (the row FOUND decides, not what was typed). */
export function handAddAlreadyLine(existing: { fingerprint?: string | null; public_key?: string | null }): string {
  return cardOffersVisibilitySwitch(existing) ? VISIBILITY_SWITCH_COPY.HAND_ADD_ALREADY : VISIBILITY_SWITCH_COPY.HAND_ADD_ALREADY_SHORT;
}
