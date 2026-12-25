// src/lib/lenses/lens-grant-rows.ts
// One recipient's CONFIRMED lens change as rows for a commit that writes other rows too (the joiner's Accept: contact + set + lens in ONE
// transaction, plan v9 M1j-b). The stored book is pinned as read (a lens write in between = the commit retries), the plan is made
// again against it (a different widening set than the one confirmed = LensConfirmStale, nothing written), an unreadable book is never written over (R2a).
// On the "Apply defaults" road the owner card is pinned too and its default lens must still be the one shown: changed, absent
// from an unreadable card, or a card that won't open = DefaultLensChanged, nothing written, the screen asks again.
// Records only: nothing here sends (the lens sender has no shipped caller; m1j-dark-pins DK5 pins that).
import { lensBookRows, pinOwnerDataRow, type ContactWriteExtra, type SessionSnapshot } from '../identity/client-store';
import { lensBookAfterConfirm, type LensReassignPlan } from './lens-plan';
import { emptyOwnerCard, parseOwnerCard, type OwnerCardBag } from '../../components/identity/owner-card';

/** The default lens the owner was shown is not the stored default any more (or the card won't open). Nothing was written; the screen reads and asks again. */
export class DefaultLensChanged extends Error {
  readonly code = 'default-lens-changed' as const;
  constructor() { super('the default lens shown is not the stored default any more; nothing was written'); this.name = 'DefaultLensChanged'; }
}

export function lensGrantMoreRows(ownerFingerprint: string, bag: OwnerCardBag, confirmed: LensReassignPlan, defaultShown?: string): (snap?: SessionSnapshot) => Promise<ContactWriteExtra> {
  return async (snap) => {
    const card = defaultShown === undefined ? null : await pinOwnerDataRow(ownerFingerprint, 'owner-card', parseOwnerCard, (read) => {
      const stored = read.state === 'ok' ? read.value.defaultLensId : read.state === 'absent' ? emptyOwnerCard().defaultLensId : undefined;
      if (stored === undefined || stored !== defaultShown || confirmed.toLensId !== defaultShown) throw new DefaultLensChanged();
    });
    const book = await lensBookRows(ownerFingerprint, (raw) => lensBookAfterConfirm(raw, bag, confirmed), snap);
    return card ? { expects: [...card.expects, ...book.expects], ops: [...card.ops, ...book.ops] } : book;
  };
}
