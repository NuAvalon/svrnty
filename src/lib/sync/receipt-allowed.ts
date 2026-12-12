// src/lib/sync/receipt-allowed.ts
//
// The decision a queued delivery receipt asks AT THE MOMENT IT WOULD LEAVE (task #714 R2a, spec G2 + G3): is the sender still admitted (in the
// book, not blocked), and does the Delivery setting allow it now. The contact row and the global default are both read here, every time:
// nothing is carried over from the accept, so a block or an Off that lands in between stops the receipt. A reader that throws means NO.
import { admitContact, isFrozenContact } from '@/lib/trust/admit-contact';
import { admitPerson, isFrozenPerson, personRows } from '@/lib/trust/admit-person';
import { mayEmitReceipt, type DeliveryDefaultRead } from '@/lib/trust/delivery-receipt-setting';

export interface ReceiptAllowedIo {
  getContact: (ownerFingerprint: string, senderFingerprint: string) => Promise<{ delivery_receipts?: unknown } | null | undefined>;
  readGlobal: (ownerFingerprint: string) => Promise<DeliveryDefaultRead>;
  /**
   * #1177: the whole book. When present (production), the sender is judged as a PERSON: `senderFingerprint` is then their DERIVED 64-hex id, admitted
   * only if no row of theirs is blocked, and their Delivery choice is the tightest over all their rows (any row off = off, else any on = on).
   */
  getBook?: (ownerFingerprint: string) => Promise<unknown[]>;
}

/** Production readers: the encrypted book and the sealed per-owner record (an absent record is migrated to 'on' once, see client-store.ts). */
async function realIo(): Promise<ReceiptAllowedIo> {
  const { getContactByFingerprint, readDeliveryDefaultMigrating } = await import('@/lib/identity/client-store');
  const { getAllContacts } = await import('@/lib/identity/client-store');
  return { getContact: (o, f) => getContactByFingerprint(o, f) as never, readGlobal: readDeliveryDefaultMigrating, getBook: (o) => getAllContacts(o) as never };
}

/**
 * `frozenStaged: true` means: this sender is FROZEN (in the book and blocked) AND their note was durably staged as a HELD note, so they may be answered like an
 * admitted contact, under the same Delivery setting rules. It is passed by the held path's own enqueue and by nothing else (a test pins that), as a literal
 * true after the durable stage, never computed from contact state. A stranger, a removed contact and a frozen contact WITHOUT it get nothing, as before.
 */
export interface ReceiptAllowedOpts { frozenStaged?: true }

export async function receiptAllowedNow(ownerFingerprint: string, senderFingerprint: string, io?: ReceiptAllowedIo, opts?: ReceiptAllowedOpts): Promise<boolean> {
  try {
    const r = io ?? (await realIo());
    if (r.getBook) {
      const rows = await r.getBook(ownerFingerprint);
      const mine = personRows(rows, senderFingerprint) as Array<{ fingerprint?: string; delivery_receipts?: unknown }>;
      // The person's Delivery choice over all their rows, tightening first: any row 'off' = off; else any 'on' = on; else follow the global default.
      const choices = mine.map((c) => c.delivery_receipts);
      const perContact = choices.includes('off') ? 'off' : choices.includes('on') ? 'on' : undefined;
      const global = await r.readGlobal(ownerFingerprint);
      const admitted = admitPerson(rows, senderFingerprint) || (opts?.frozenStaged === true && isFrozenPerson(rows, senderFingerprint));
      return mayEmitReceipt({ admitted, perContact, global });
    }
    const contact = await r.getContact(ownerFingerprint, senderFingerprint);
    const global = await r.readGlobal(ownerFingerprint);
    return mayEmitReceipt({ admitted: admitContact(contact) || (opts?.frozenStaged === true && isFrozenContact(contact)), perContact: contact?.delivery_receipts, global });
  } catch {
    return false; // can't tell => don't send
  }
}
