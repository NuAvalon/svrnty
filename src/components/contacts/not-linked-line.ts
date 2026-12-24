// src/components/contacts/not-linked-line.ts
// The one line the open contact card shows for someone I admitted through the Gate whose pass exchange hasn't finished on this device ("linked" = the pass
// exchange is done, the pass-exchange display reading's 'mutual'). Words: the copy owner's final strings. Shown only when the answer is KNOWN: an unloaded trust mirror reads
// "not offered" for everyone, so it shows nothing rather than a false "not linked".
// DARK: nothing imports this file until the pass exchange goes live (not-linked-line.test.ts pins it). The state type is spelled here, not imported, so the dark pins
// on the pass-exchange reading (m1j-dark-pins DK1, pass-exchange-state P7) stay as they are.
export type PassExchangeState = 'mutual' | 'waiting-for-their-pass' | 'none';

export const NOT_LINKED_COPY = {
  line: (name: string) => `${name} isn't linked yet. You'll be linked once you've both exchanged passes.`,
  repair: (name: string) => `Send ${name} a new invite.`,
} as const;

/** Did this contact come in through my Gate? Derived from the record the Admit wrote (buildAdmitRecord's invite nonce; a file import strips it). */
export function cameThroughGate(contact: { metadata?: Record<string, unknown> | null } | null | undefined): boolean {
  const n = contact?.metadata?.grow_invite_nonce;
  return typeof n === 'string' && n.length > 0;
}

/**
 * null = show nothing. Otherwise the line, and the repair hint only for 'none' (the exchange didn't finish on this device, so a new invite is the repair;
 * 'waiting-for-their-pass' is already on its way).
 */
export function notLinkedLine(
  name: string,
  a: { gateAdmitted: boolean; mirrorLoaded: boolean; state: PassExchangeState | null },
): { line: string; repair: string | null } | null {
  if (!a.gateAdmitted || !a.mirrorLoaded || a.state === null || a.state === 'mutual') return null;
  return { line: NOT_LINKED_COPY.line(name), repair: a.state === 'none' ? NOT_LINKED_COPY.repair(name) : null };
}
