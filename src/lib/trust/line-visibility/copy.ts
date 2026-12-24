/** Principle invariant: absence stays ambiguous. Not shared, unqualified, hidden, removed, blocked, and never-shared
 *  render as the same neutral fact; the screen never explains which cause applies. */
export const NEUTRAL_UNSHARED_COPY = 'Not shared with you';
export const KNOW_HIDE_EFFECT_COPY = 'Takes effect the next time your phones compare.';

export function excludeToggleNotice(name: string): string {
  return `${name} won't see the contacts you share, and you won't see theirs.`;
}

export function formatLastSeen(date: Date): string {
  return `last seen ${date.toISOString().slice(0, 10)}`;
}

export function viewerLineScreen(
  reason: 'know-off' | 'excluded' | 'hidden' | 'unqualified' | 'removed' | 'blocked' | 'never-shared',
): { text: string } {
  void reason;
  return { text: NEUTRAL_UNSHARED_COPY };
}

export const KEY_ONLY_STATUS_COPY = 'Can message';

export function notLinkedNotice(name: string): string {
  return `${name} isn't linked yet. You'll be linked once you've both exchanged passes.`;
}

export function linkStatusCopy(state: 'linked' | 'key-only'): string {
  return state === 'linked' ? 'linked' : KEY_ONLY_STATUS_COPY;
}

export const DELETE_GROUP_NOTICE_COPY = 'The people in this group will still not see what you hid from it.';
