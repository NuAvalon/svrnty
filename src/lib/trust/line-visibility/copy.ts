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
