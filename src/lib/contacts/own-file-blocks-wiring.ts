// src/lib/contacts/own-file-blocks-wiring.ts
// Binds own-file-blocks.ts to the real store and to the ONE Block the screens use (block-latch-wiring.ts), so a Block that comes out of a file is the same Block as a tap.
import { addContactFromFile, getAllContacts, getContactByFingerprint } from '@/lib/identity/client-store';
import { personRows } from '@/lib/trust/admit-person';
import { blockContactWithSets, setContactBlocked } from '@/lib/trust/block-latch-wiring';
import { withSafetyWrite } from './safety-write';
import { blockPatch } from './metadata-patches';
import { importBlocked, type BlockedImport, type BlockedPorts } from './own-file-blocks';

export function blockedPortsFor(ownerFingerprint: string): BlockedPorts {
  return {
    book: () => getAllContacts(ownerFingerprint),
    find: (fingerprint) => getContactByFingerprint(ownerFingerprint, fingerprint),
    addBlocked: async (contact) => {
      if (personRows([{ fingerprint: ownerFingerprint }], contact.fingerprint).length > 0) throw new Error('a file cannot block the owner of this book');
      const fresh = contact as unknown as Parameters<typeof blockPatch>[0];
      // the FILE road: a file never gives the owner's answer, so the person starts pending (hidden), blocked, and Unblock does not surface them as shown
      return addContactFromFile(ownerFingerprint, { ...fresh, ...blockPatch(fresh, true) });
    },
    finishBlock: async (row, fingerprint) =>
      (await setContactBlocked(ownerFingerprint, fingerprint, true, () => withSafetyWrite(row.id, () => blockContactWithSets(ownerFingerprint, row.id, fingerprint)))).finished,
  };
}

export const importBlockedInto = (ownerFingerprint: string, entries: unknown[], total: number): Promise<BlockedImport> => importBlocked(entries, total, blockedPortsFor(ownerFingerprint));
