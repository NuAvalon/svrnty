import { NOT_LINKED_COPY } from '../../../components/contacts/not-linked-line';
import type { KnowRunState } from './types';

/** Principle invariant: absence stays ambiguous. Not shared, unqualified, hidden, removed, blocked, and never-shared
 *  render as the same neutral fact; the screen never explains which cause applies. */
export const NEUTRAL_UNSHARED_COPY = 'Not shared with you';
export const KNOW_HIDE_EFFECT_COPY = 'Takes effect the next time your phones compare.';

export function excludeToggleNotice(name: string): string {
  return `${name} won't see the contacts you share, and you won't see theirs.`;
}

/** The phone's LOCAL date, never UTC: "last seen" is the receiver's own day, not the sender's. */
export function formatLastSeen(date: Date): string {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `last seen ${y}-${m}-${d}`;
}

export function viewerLineScreen(
  reason: 'know-off' | 'excluded' | 'hidden' | 'unqualified' | 'removed' | 'blocked' | 'never-shared',
): { text: string } {
  void reason;
  return { text: NEUTRAL_UNSHARED_COPY };
}

export const KEY_ONLY_STATUS_COPY = 'Can message';

export const notLinkedNotice = (name: string): string => NOT_LINKED_COPY.line(name);

export function linkStatusCopy(state: 'linked' | 'key-only'): string {
  return state === 'linked' ? 'Linked' : KEY_ONLY_STATUS_COPY;
}

export const DELETE_GROUP_NOTICE_COPY = 'The people in this group will still not see what you hid from it.';

export const KNOW_COMPARING_COPY = 'Comparing contacts\u2026';

export function knowRunStateCopy(state: KnowRunState): string | null {
  return state === 'running' ? KNOW_COMPARING_COPY : null;
}
