// src/lib/trust/card-document-intake.ts
//
// May the identity document that came with a signed card be recorded for somebody who is ALREADY in the book? Asked on the row as it is right before the write, not as it was when the sheet opened:
// a card that has become loud against that row brings no document in under cover of the Accept. It only answers: it writes nothing and takes no key from the card.
// With a meeting (`meet`) the card is the whole invite package and is signed in the detached format, so it has to be read in that one.
// A yes needs its own proof, all of it from THIS reading: the card is in the format it is said to be in, its signature holds, the keys it carries are the row's own, the pins agree, and
// it is not loud. Whatever can't be read or doesn't verify is a no: "not loud" alone would let a card in by breaking its signature.
import { cardIdentity, classifyDetachedCard, classifyImportedCard } from '../identity/identity-card-sign';
import type { InvitePackage, MeetBlock } from '../invite/meeting';
import { decideBeaconIntake, knownBeaconOf, type OwnBeacon } from './beacon-contact-key';
import { rowDerivedId } from './beacon-row-id';
import type { ContactRecord } from '../identity/client-store';

export async function cardDocumentAllowed(fresh: ContactRecord, from: { card: unknown; authorityPin: string | null; meet: MeetBlock | null }, readOwnBeacon: () => Promise<OwnBeacon>): Promise<boolean> {
  if (from.authorityPin && fresh.next_authority_commitment && fresh.next_authority_commitment !== from.authorityPin) return false;
  if ('meet' in Object(from.card) !== Boolean(from.meet)) return false;
  const ownBeacon = await readOwnBeacon();
  const beaconDisposition = from.meet
    ? await classifyDetachedCard((from.card as InvitePackage).card, from.card as InvitePackage, {
      ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
      knownBeacon: knownBeaconOf(fresh),
    })
    : await classifyImportedCard(from.card, {
      ownBeaconPublicKey: ownBeacon.state === 'readable' ? ownBeacon.publicKey : undefined,
      knownBeacon: knownBeaconOf(fresh),
    });
  if (beaconDisposition.branch !== '4b') return false; // a valid signature over a card that carries all its keys: the only branch whose keys give a full id
  const rowId = await rowDerivedId(fresh);
  const signer = await rowDerivedId(from.meet ? (from.card as InvitePackage).card.identity : cardIdentity(from.card));
  if (rowId === null || signer !== rowId) return false;
  const signedPin = beaconDisposition.authorityPin;
  if (signedPin && fresh.next_authority_commitment && fresh.next_authority_commitment !== signedPin) return false;
  const intake = decideBeaconIntake(fresh, beaconDisposition, ownBeacon, rowId);
  return intake.verdict !== 'loud';
}
