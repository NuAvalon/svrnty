// src/lib/trust/card-document-intake.ts
//
// May the identity document that came with a signed card be recorded for somebody who is ALREADY in the book? Asked on the row as it is right before the write, not as it was when the sheet opened:
// a card that has become loud against that row brings no document in under cover of the Accept. It only answers: it writes nothing and takes no key from the card.
import { classifyImportedCard } from '../identity/identity-card-sign';
import { decideBeaconIntake, knownBeaconOf, type OwnBeacon } from './beacon-contact-key';
import { rowDerivedId } from './beacon-row-id';
import type { ContactRecord } from '../identity/client-store';

export async function cardDocumentAllowed(fresh: ContactRecord, from: { card: unknown; authorityPin: string | null }, readOwnBeacon: () => Promise<OwnBeacon>): Promise<boolean> {
  if (from.authorityPin && fresh.next_authority_commitment && fresh.next_authority_commitment !== from.authorityPin) return false;
  const ownBeacon = await readOwnBeacon();
  const beaconDisposition = await classifyImportedCard(from.card, {
    ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
    knownBeacon: knownBeaconOf(fresh),
  });
  const intake = decideBeaconIntake(fresh, beaconDisposition, ownBeacon, await rowDerivedId(fresh));
  return intake.verdict !== 'loud';
}
