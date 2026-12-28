import { contactLabel, UNNAMED } from './contact-label';

/** The join screen's collision words: exactly the card import's identity-collision lines. */
export const joinerHeldIdentityLine = (name: string) => contactLabel(name) === UNNAMED
  ? `This card wasn't added, and nobody in your contacts was changed. Its identity belongs to a contact listed as "${UNNAMED}". Ask them in person before you do anything else.`
  : `This card wasn't added, and nobody in your contacts was changed. Ask ${contactLabel(name)} in person before you do anything else.`;

export const joinerExistingIdentityLine = (name: string) => contactLabel(name) === UNNAMED
  ? `svrnty didn't take this card's identity for the contact listed as "${UNNAMED}". Ask them in person before you do anything else.`
  : `svrnty didn't take this card's identity for ${contactLabel(name)}. Ask ${contactLabel(name)} in person before you do anything else.`;

export const joinerOwnIdentityLine = "This card carries your own identity with other keys, so it wasn't added. Nobody in your contacts was changed.";

/** The Gate's collision words: nothing there is called a card, and the name is the one in the owner's book. */
export const gateHeldIdentityLine = (name: string) => contactLabel(name) === UNNAMED
  ? `This person wasn't let in, and nobody in your contacts was changed. Its identity belongs to a contact listed as "${UNNAMED}". Ask them in person before you do anything else.`
  : `This person wasn't let in, and nobody in your contacts was changed. Ask ${contactLabel(name)} in person before you do anything else.`;

export const gateOwnIdentityLine = "This answer carries your own identity with other keys, so the person wasn't let in. Nobody in your contacts was changed.";

export const gateExistingIdentityLine = (name: string) => contactLabel(name) === UNNAMED
  ? `svrnty didn't take the identity in the answer of the contact listed as "${UNNAMED}". Ask them in person before you do anything else.`
  : `svrnty didn't take the identity in ${contactLabel(name)}'s answer. Ask ${contactLabel(name)} in person before you do anything else.`;
