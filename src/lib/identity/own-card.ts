// src/lib/identity/own-card.ts
// THE way a screen makes the owner's own signed card. Every screen that shares a card calls buildOwnCard and nothing else, so no screen hands the
// signer a mailbox block of its own (own-card.test.ts, B8, fails if one calls the signer directly).
//
// WHY. The device_mailbox row is sealed under the passphrase and holds the real key pair, so the block on the card is computed from THERE. The public
// half kept beside the identity is only a copy. It proves nothing, and nothing signs it.
//
// A row that is missing, locked or unreadable gives a card WITHOUT a block. The card is still made: sharing a card matters more than the block, and a
// receiver without a block simply has nothing to seal to.
// NOT COVERED: somebody who knows the passphrase, or code running in the page. A sealed row moved here from ANOTHER identity of the same owner opens too
// (one passphrase seals both): the block is then still the owner's own, but the wrong one of theirs.
import { getMyDeviceMailbox, loadKey } from './client-store';
import { mailboxPublicOf, type DeviceMailboxPublic } from './device-mailbox';
import { buildSignedIdentityCard, type SignedIdentityCard } from './identity-card-sign';

/** The two shapes the app holds an identity in: the stored wrapper, or the flat record. */
type OwnIdentity = { fingerprint?: string; identity?: { fingerprint?: string } };

export interface OwnCardPorts {
  loadKey: typeof loadKey;
  getMyDeviceMailbox: typeof getMyDeviceMailbox;
}

/** The public half of the mailbox pair in the sealed row, or null. Never throws: every way of not getting it means "no block". */
async function sealedMailboxPublic(ports: OwnCardPorts, fingerprint: string): Promise<DeviceMailboxPublic | null> {
  try {
    const own = await ports.getMyDeviceMailbox(fingerprint);
    return own ? mailboxPublicOf(own.publicKeys) : null;
  } catch {
    return null;
  }
}

/**
 * The signed card of one of MY identities. Null when there is no private key to sign with (locked, or not on this device): each screen has its own words
 * for that. Any other failure throws, as the signer does.
 */
export async function buildOwnCard(
  identity: OwnIdentity,
  ports: OwnCardPorts = { loadKey, getMyDeviceMailbox },
): Promise<SignedIdentityCard | null> {
  const fingerprint = identity?.identity?.fingerprint ?? identity?.fingerprint;
  if (typeof fingerprint !== 'string' || fingerprint === '') throw new Error('cannot make a card: the identity has no fingerprint');
  const key = await ports.loadKey(fingerprint);
  if (!key) return null;
  const sealedMailbox = await sealedMailboxPublic(ports, fingerprint);
  return buildSignedIdentityCard(identity, key.privateKey, key.passphrase, { sealedMailbox });
}
