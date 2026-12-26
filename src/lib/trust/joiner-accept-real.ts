// src/lib/trust/joiner-accept-real.ts
// The real outside calls behind acceptJoinerSheet (joiner-accept.ts holds the rules and imports none of these). The set is made only while
// isPassExchangeLive() is true, and that is a constant false until M5 (claim-gates.ts): until then this file reaches the pass book's writer never.
import { isPassExchangeLive } from '@/lib/claim-gates';
import { withOwnMailboxV2 } from '@/lib/sync/mailbox-v2-transport';
import { fireTrustEvidenceChange, joinerSetIsStored, joinerSetRows, makeFreshJoinerSet } from '@/lib/identity/client-store';
import type { JoinerAcceptDeps } from './joiner-accept';

/** The real dependencies, with the screen's ONE commit (admitWithVisibility bound to the sheet's arguments) passed in. `saidAnew`: the sheet said that the link is made anew (joiner-sheet anewLine). `invite`: the invite this Accept answers; the same one accepted again carries the same set. */
export function realJoinerAcceptDeps(admit: JoinerAcceptDeps['admit'], saidAnew: boolean, invite: string): JoinerAcceptDeps {
  return {
    live: isPassExchangeLive,
    // The mailbox's secret keys are zeroed in withOwnMailboxV2's finally; only the id leaves. Null when no root is stored.
    mailboxId: (owner) => withOwnMailboxV2(owner, async (own) => own.mailboxId),
    fresh: makeFreshJoinerSet,
    setRows: (owner, peer, fresh, decided, snap) => joinerSetRows(owner, peer, fresh, decided, undefined, snap, saidAnew, invite),
    admit,
    stored: (owner, peer, d) => joinerSetIsStored(owner, peer, d),
    evidenceChanged: fireTrustEvidenceChange,
  };
}
