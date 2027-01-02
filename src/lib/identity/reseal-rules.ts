// src/lib/identity/reseal-rules.ts
// What a change of the unlock password does with a row that the OLD password doesn't open. One answer for every sealed entry of the table (sealed-stores.ts).
// Data only. Nothing calls it yet.
//
// The table says what a LOSS means to the readers of a row. This list says whether the change may go on without the row, and that is a question of its own: the person knows the old password
// here, so a row that should open and doesn't is a fault that somebody may still repair. Going on would make it unreadable for good.
//
//   'refuse'   nothing is changed at all
//   'keep'     the sealed bytes stay as they are, and the row is counted. Its readers already live with a row they can't open. Nothing beside them may be left that is made from the old
//              password: a row whose NAME is made from it is never kept (nobody finds it by that name again), and a contact's index is made new
//   'leave-out' the row is not carried over, and is counted. Its readers start empty
//   'full'     written new in its tightest state: no reset is left
//   'owed'     written new in its tightest state: everybody is owed a run
//   'due-now'  written new: every row it should name is looked at again at once
//
// A row sealed in a NEWER form than this code reads is no damage: a newer app may still open it with the old password. So it refuses, whatever the answer here is, except for a cache.

import type { MadeAgainName, SealedName } from './sealed-stores';

export type WhenShut = 'refuse' | 'keep' | 'leave-out' | 'full' | 'owed' | 'due-now';
export interface ResealRule {
  readonly shut: WhenShut;
  /** Its content can be had again from somewhere else, so a newer form doesn't refuse either. */
  readonly cache?: true;
}

const REFUSE: ResealRule = { shut: 'refuse' };
const KEEP: ResealRule = { shut: 'keep' };
const CACHE: ResealRule = { shut: 'leave-out', cache: true };

/** The contact book's check value isn't here: it is judged over the whole book, not opened. */
export const RESEAL_RULES: Readonly<Record<SealedName | Exclude<MadeAgainName, 'contact-manifest'>, ResealRule>> = {
  // ── keys ──
  keys: REFUSE,
  pq_keys: REFUSE,
  vaults: REFUSE,
  device_mailbox: REFUSE,
  mailbox_auth: REFUSE,
  'beacon-key': REFUSE,
  'file-key': REFUSE,
  // ── recovery pieces: readers say "can't be opened"; other people can give new ones ──
  shards: KEEP,
  held_shards: KEEP,

  // ── the owner's decisions ──
  suppression: REFUSE,
  'suppression-pending': REFUSE,
  'removed-contacts': REFUSE,
  'beacon-latch-rows': REFUSE,
  'beacon-pair-rows': REFUSE,
  'beacon-seeds': REFUSE,
  'pair-keys': REFUSE,
  'trust-grants': REFUSE,
  'restore-mark': REFUSE,
  'gate-passes': REFUSE,
  'pending-visibility': REFUSE,
  'visibility-default': REFUSE,
  'delivery-default': REFUSE,
  'lens-book': REFUSE,
  'consumed-answers': REFUSE,
  'atrest-codes': REFUSE,
  'proven-identities': REFUSE,
  'identity-hold-index': REFUSE,
  'identity-hold-rows': REFUSE,
  'own-document': REFUSE,

  // ── the owner's data: one damaged card must not keep somebody on a password that leaked ──
  contacts: KEEP,
  install: KEEP,
  'held-affirms': KEEP,
  'beacon-confirmed': KEEP,
  'restored-from-old-backup': KEEP,
  'gate-outbound-passes': KEEP,
  'second-sets': KEEP,
  'unanswered-sets': KEEP,
  'ended-invites': KEEP,
  'held-answers': KEEP,
  'open-invites': KEEP,
  'meet-answer-rows': KEEP,
  'method-history': KEEP,
  'owner-card': KEEP,
  'local-methods': KEEP,
  'atrest-gate': KEEP,
  'gate-document-rows': { shut: 'leave-out' }, // its name is made from the old password: kept, nobody would find it, and its name would let guesses of that password be tested
  'owed-updates': KEEP,

  // ── letters fetched and not yet taken in ──
  'inbox-queue-state': REFUSE,
  'inbox-queue-pages': KEEP,

  // ── protection against letters that come twice: an empty one would take an old letter again ──
  'gate-claim-rows': REFUSE,
  'gate-claim-salt': REFUSE,

  // ── caches ──
  'trust-line-tables': CACHE,
  'know-session': CACHE,
  'know-run': CACHE,
  'know-table': CACHE,
  'know-held': CACHE,
  'know-viewer': CACHE,
  'know-viewer-count': CACHE, // left ABSENT, never written new: a fresh 0 would forget who was removed
  'know-token': CACHE,
  'know-clock': CACHE,
  'know-lap': CACHE,
  'know-owed': { shut: 'owed' },

  // ── the update carrier ──
  'carrier-row': REFUSE,
  'carrier-relink': REFUSE,
  'carrier-count': REFUSE,
  'carrier-restored': REFUSE,
  'carrier-era': REFUSE,
  'carrier-resets': { shut: 'full' },
  'carrier-parting': { shut: 'leave-out' }, // no cache: last letters are lost with it, and the person is told
  'carrier-owner': CACHE,
  'carrier-sent': CACHE,
  'carrier-canary': REFUSE, // a new one over a key in doubt would allow resets that are forbidden today
  'carrier-due': { shut: 'due-now' }, // left out it would read as "nothing is due", and a stop that is owed would never be sent
};

/** What became of a row that was read: does it open, is it damaged, or is it in a form newer than this code reads? */
export type Opened = 'opens' | 'shut' | 'newer';

/** The one decision for a row of this entry. 'carry' = sealed again under the new password. */
export function resealAnswer(name: keyof typeof RESEAL_RULES, opened: Opened): 'carry' | WhenShut {
  if (opened === 'opens') return 'carry';
  const rule = RESEAL_RULES[name];
  if (opened === 'newer' && rule.cache !== true) return 'refuse';
  return rule.shut;
}
