// src/components/joiner-done-copy.ts
import type { GiverBlockedState } from './joiner-known-giver';

// What the invite's last screen says when the giver is already in your book. For someone you blocked, "already connected" is false, and nothing was sent back. When the book could not be read, the screen does not know which of the two is true.
// The line states what happened and stops: it must not suggest undoing the block, because a blocked person may be the one who got you to open this link.

export function alreadyKnownCopy(name: string | null | undefined, state: GiverBlockedState): { heading: string; sub: string } {
  if (state === 'blocked') return { heading: 'You’ve blocked this person', sub: 'Nothing was sent to them.' };
  if (state === 'not-blocked') return { heading: 'You’re already connected', sub: `${name || 'They'} are already in your network.` };
  // The blocked read failed (or the state is anything else): the person is in the book either way, so say that and nothing more. "Nothing was sent to them" is true because an unknown state never deposits.
  return {
    heading: name ? `${name} is already in your contacts` : 'They’re already in your contacts',
    sub: 'svrnty couldn’t check whether you’ve blocked them, so nothing was sent to them.',
  };
}
