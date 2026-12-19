// src/lib/contacts/own-file-blocks-wiring.ts
// Binds own-file-blocks.ts to the real store and to the ONE Block the screens use (block-latch-wiring.ts), so a Block that comes out of a file is the same Block as a tap.
import { addContact, getAllContacts, getContactByFingerprint, updateContact } from '@/lib/identity/client-store';
import { personRows } from '@/lib/trust/admit-person';
import { setContactBlocked } from '@/lib/trust/block-latch-wiring';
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
      return addContact(ownerFingerprint, { ...fresh, ...blockPatch(fresh, true) });
    },
    finishBlock: async (row, fingerprint) =>
      (await setContactBlocked(ownerFingerprint, fingerprint, true, () => withSafetyWrite(row.id, () => updateContact(row.id, (held) => blockPatch(held, true))))).finished,
  };
}

export const importBlockedInto = (ownerFingerprint: string, entries: unknown[], total: number): Promise<BlockedImport> => importBlocked(entries, total, blockedPortsFor(ownerFingerprint));
