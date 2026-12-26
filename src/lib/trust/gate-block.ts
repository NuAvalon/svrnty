// src/lib/trust/gate-block.ts: Block at the Gate, for somebody who keeps coming to it. It writes the same Block as every other road, by reusing the own-file road (blockedPortsFor). No new store, no new kind of block.
//
// 1. The card is checked against its keys. An arrival only claims its id, and a Block by a claimed id would land on whoever really holds it: a stranger wearing a friend's id would get the FRIEND blocked.
// 2. The add: a pending, blocked entry with the name they gave at the Gate. Somebody already in the book keeps their entry as it is, the owner is refused, and the switch saved for them goes in the same commit.
// 3. The Block itself: latch, flag, block list. The commit that writes the flag takes the person off the Gate, with a link they sent.
//
// It lives beside grow-gate.ts and not in it because pending-visibility.ts (verifiedFingerprintOf) imports grow-gate.ts: importing it back would be a cycle.
import { ContactRefused, type GateArrival } from '@/lib/identity/client-store';
import { emitContactChange } from '@/lib/contacts/contact-events';
import { verifiedFingerprintOf } from '@/lib/contacts/pending-visibility';
import { blockedPortsFor } from '@/lib/contacts/own-file-blocks-wiring';
import { buildAdmitRecord } from './grow-gate';

/** The person is blocked and off the Gate, but the Block's last steps didn't finish: the unlock repair does them, from the flag. Its own class with the SAME code as block-latch's BlockUnfinishedError, so a
 *  screen can treat both alike without this file joining block-latch-wiring's importer allow-list (block-latch-wiring.test.ts S2). */
export class GateBlockUnfinished extends Error {
  readonly code = 'block-unfinished' as const;
  constructor() { super('gate-block: the block did not finish; the unlock repair finishes it'); this.name = 'GateBlockUnfinished'; }
}

/** `finishBlock` is a test seam for a planted failure of step 3. The screens pass nothing. */
export async function blockGateArrival(ownerFp: string, arrival: GateArrival, finishBlock?: (row: { id: string }, fingerprint: string) => Promise<boolean>): Promise<void> {
  const fp = await verifiedFingerprintOf(arrival);
  if (!fp) throw new ContactRefused('binding', "gate-block: the card's id does not match its keys; nothing was written"); // the store's own refusal: the screen says the Admit road's sentence
  const ports = blockedPortsFor(ownerFp);
  const row = await ports.addBlocked(buildAdmitRecord(arrival, {}) as never);
  try {
    if (!(await (finishBlock ?? ports.finishBlock)(row, fp))) throw new GateBlockUnfinished();
  } finally {
    emitContactChange({ ids: [row.id], reason: 'ui-edit' }); // also after a failure: the entry is in the book by now
  }
}
