// Fixed copy for the Chat surface (over-wire SEND / INBOX).
// The Chat tab is the window — no essay masthead. Status ladder is
// Sending… → "Sent to the relay" (deposit 2xx) → "Delivered" (verified receipt only).
// Never Delivered / Read / Expired except that verified-receipt Delivered.
// Essay claims ("encrypted messages…", "How notes travel") stay off this glass.
// "Delivered" renders ONLY on a cryptographically VERIFIED delivery receipt (the S62 MAC receipt, live-book-poll.buildReceiptSeam).
// 5xx / timeout / throw keep sendUnconfirmed (compose error) — that mapping is pinned by
// src/lib/messaging/send-outcomes.test.ts (CODEOWNERS; not retouched here).

import { isKeyRecordNotYetCheckable, keyRefusalLine } from '@/lib/identity/key-epoch-copy';
import { RETRY_DROP, RETRY_KEEP, RETRY_REMIND, RETRY_STILL_PENDING_LINE } from '@/lib/messaging/retry-policy';

export const NOTES_COPY = {
  tabLabel: 'Chat',
  heading: 'Chat',
  // 2xx deposit floor (Hypatia message-status v1). The old "Sent · unconfirmed." string covered
  // this case too, which was wrong: a 2xx means the relay accepted it.
  sentToRelay: 'Sent to the relay',
  notSent: 'Not sent. Saved on this device.',
  // The relay took it, the relay's hold is over, and no receipt came. Says what is known: it may have arrived with its receipt lost, and a letter sent again
  // after a friend's restore can lie at the relay for longer than this row's date says. The number is RELAY_ENVELOPE_HOLD_MS (pinned by a test).
  noConfirmation: 'No confirmation after 30 days. The relay keeps a message for 30 days, so this one may never have arrived.',
  // A row saved before rows carried what the relay answered: nothing in it says whether the relay took it.
  savedOnly: 'Saved on this device.',
  waiting: 'Waiting. Your phone tries again while the app is open.',
  notDelivered: 'Not delivered.',
  notDeliveredSentAgain: 'Not delivered. Sent again.',
  sendAgainUnclear: "Sent again. Your phone couldn't tell if the relay took it.",
  triedUnclear: "Your phone tried to send this and couldn't tell if the relay took it.",
  sendAgainWriteFailed: "Not delivered. Send again didn't go through, and the app couldn't offer it again for this message.",
  sendAgain: 'Send again',
  stillPending: RETRY_STILL_PENDING_LINE,
  retryKeep: RETRY_KEEP,
  retryRemind: RETRY_REMIND,
  retryDrop: RETRY_DROP,
  waitingInfo: "Messages that can't get through right away wait on this phone and are tried again while the app is open. While it's closed, they wait too.",
  notSentTooLong: "Not sent: too long for the relay. It's still in the box: shorten it, then send.",
  sizeLeft,
  sizeOver,
  // Rendered ONLY for a verified-receipt 'delivered' status (recipient DEVICE received+decrypted the
  // note — not relay-only, not "Read"). Plain "Delivered" per Hypatia #172212 (honest-by-construction
  // via statusIsHonest; no qualifier).
  delivered: 'Delivered',
  // Light secondary line under "Sent to the relay" (NOT bare) — reads as in-progress, not failed.
  // Shown ONLY when this contact has already sent a verified receipt (agents/old apps stay on the
  // bare "Sent to the relay" floor — true; it never upgrades). Hypatia #172212 / #745.
  awaitingDelivery: 'Awaiting delivery confirmation',
  sendAction: 'Send',
  sendingAction: 'Sending…',
  composeLabel: 'Message',
  composePlaceholder: 'Write a message…',
  pickerLabel: 'To',
  pickerPlaceholder: 'Choose a contact',
  inboxLabel: 'Inbox',
  threadEmpty: 'No messages yet.',
  inboxEmpty: 'No conversations yet. Pick a contact to write one.',
  noSendableContacts:
    'No contacts to write to. Import a signed svrnty card first. Keyless contacts cannot receive a sealed message.',
  noContactSelected: 'Pick a contact first.',
  emptyBody: 'Write a message first.',
  identityLocked: 'Unlock your identity first.',
  identityKeysMissing: 'This identity is missing the keys a message needs.',
  needCanonical:
    'Chat over the wire needs a current svrnty identity. This book cannot send yet.',
  // Send outcomes (Hypatia #837, Flint #823 T1), keyed by WHERE the send failed. None may say delivered/received. There is deliberately NO
  // "Retrying won't send a second copy" line and NO Retry button: the relay ignores a client envelope id today (route.ts), so a resend CAN duplicate.
  sendFailed: 'Not sent. Nothing left this device. Your message is still in the box.',
  sendRefused: 'Not sent. The relay turned it down. Your message is still in the box.',
  sendBlocked: 'Not sent. This contact is blocked or removed. Your message is still in the box.',
  sentNotSaved: "Sent to the relay, but this device couldn't save a copy. Don't send it again. Your text is below so you can copy it.",
  sendUnconfirmed: "Couldn't confirm it was sent. The relay may already have it.",
  sendFailedBelow: 'Not sent. Nothing left this device. Your message is below, so you can copy it.',
  sendRefusedBelow: 'Not sent. The relay turned it down. Your message is below, so you can copy it.',
  sendBlockedBelow: 'Not sent. This contact is blocked or removed. Your message is below, so you can copy it.',
  sendUnconfirmedBelow: "Couldn't confirm it was sent. The relay may already have it, so sending it again could deliver it twice. Your message is below.",
  keptOnRow: 'A message here needs a look',
  unsavedTextLabel: 'Your message',
  dismiss: 'Dismiss',
  // A contact's phone asked for letters it could not open, and this app sent them once more (send-again.ts). {n} = letters the relay took, never tries.
  sentAgain: 'Your app sent {n} of your messages to {name} again, because their phone asked for them.',
  dismissSentAgain: 'Dismiss this line about messages sent again',
  // The accessible name of the Dismiss on the failed-check notice about the owner's links: the cant-open block has its own Dismiss, and two buttons must not sound the same.
  dismissJoinerNotice: 'Dismiss this notice about your links',
  // #731: opens the contact's conversation from a 'couldn't be opened' line (shown only when this device can message them). Copy of record 70c7888d (Hypatia).
  cantOpenAsk: 'Open conversation',
  // S14: the recipient has no verified PQ KEM key; sends are skipped, never downgraded. Claim-safe wording (no 'quantum-safe').
  notSentNeedsUpgrade:
    'Not sent. Saved on this device. {name} needs to share an updated contact card (security upgrade). Ask them to re-share, then re-add.',
  contactNotSendable: 'This contact cannot receive a sealed message.',
  // D2 (Hypatia #776, KB#93726). Shown ONLY for a sendable contact with ratchet keys whose session has NOT received a frame from them (see
  // showRatchetOffLine). It never says the ratchet is on / enabled / forward secrecy: after commit 4a nothing in this app STARTS a ratchet.
  ratchetOff: "Triple ratchet is off for {name}: this app doesn't start one yet. Messages are still end-to-end encrypted.",
  fieldPeople: 'Conversations',
  fieldBack: 'Chats',
  fieldPick: 'Pick someone to open a conversation.',
  fieldPreviewEmpty: 'No messages yet',
  composeHint: 'Enter to send · Shift+Enter for a new line',
  searchLabel: 'Search',
  searchPlaceholder: 'Search conversations…',
  searchEmpty: 'No conversations match.',
} as const;

export function sizeLeft(remainingBytes: number): string {
  if (remainingBytes >= 1_000) return 'Getting close to the limit.';
  return remainingBytes >= 200
    ? 'Almost at the limit — about a paragraph left.'
    : 'Almost at the limit — a line or two left.';
}

export function sizeOver(overBytes: number): string {
  return overBytes >= 2_000
    ? 'Too long to send: shorten it by at least a few paragraphs.'
    : 'Too long to send: shorten it.';
}

/** The status line for a note that was NOT deposited: a recipient with no verified PQ KEM key was skipped (S14), which is
 *  not a network failure and must not read like one. */
export function notSentMessage(contact: { name: string; pqKemPublicKey?: string }): string {
  return contact.pqKemPublicKey
    ? NOTES_COPY.notSent
    : NOTES_COPY.notSentNeedsUpgrade.replace('{name}', contact.name);
}

/**
 * why the sender's keys didn't load: `send` for a Send, `notice` for the line above the inbox, or null when no cause is known (the inbox then keeps its own line). A refused key says so; a session that is locked
 * (a key that can't be checked yet, or a lock under the open tab) says to unlock first. `unlocked` is read when the load failed.
 */
export function senderLoadProblem(e: unknown, unlocked: boolean): { send: string; notice: string } | null {
  const send = keyRefusalLine(e, 'send'), notice = keyRefusalLine(e, 'inbox');
  if (send !== null && notice !== null) return { send, notice };
  return isKeyRecordNotYetCheckable(e) || !unlocked ? { send: NOTES_COPY.identityLocked, notice: NOTES_COPY.identityLocked } : null;
}

export function ratchetOffMessage(name: string): string {
  return NOTES_COPY.ratchetOff.replace('{name}', name);
}

export const NOTES_BOUNDS = {
  name: 80,
  body: 32_000,
  fingerprintDisplay: 64,
} as const;

/** One form for every number ("sent 1 of your messages" reads fine). The name goes in last and as it is, so nothing inside a name is ever filled in. */
export function sentAgainLine(n: number, name: string): string {
  return NOTES_COPY.sentAgain.replace('{n}', String(n)).replace('{name}', () => name);
}
