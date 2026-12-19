// src/lib/contacts/own-file-export.ts
// The content of the password-protected contact file: the owner's OWN copy of their book, made to be read back by the import.
//
//   - EVERYBODY goes in, also a contact the owner does not show to others: that choice is about what others see, and this file is for the owner. (The exports in exportable.ts ask that
//     question; this one does not.)
//   - a BLOCKED contact goes in MARKED as blocked (the same isContactBlocked the rest of the app asks: the flag at the top level or in metadata), so the import can bring them back blocked
//     (own-file-blocks.ts). Without the mark an import would bring them back as an ordinary contact. The mark is for the person, as on the screen: an old book can hold somebody in two
//     rows with the Block on only one, and then both carry it;
//   - an entry that is not a record, or whose flag cannot be read, is left out and counted, never thrown on: it is not written as if it were open;
//   - each contact is written field by field, from the list below and nothing else. Nothing about how far the owner relies on somebody is in it, under any name: the import ignores such a
//     label, so it would only tell whoever holds the file and its password.
//
// The caller gets the text to seal and three numbers, never a name.
// Run: npx tsx --test src/lib/contacts/own-file-export.test.ts

import { isContactBlocked } from '@/components/trust-actions/trust-actions';
import { blockedPersonIndex } from '@/lib/trust/admit-person';
import { exportCountLine } from './exportable';

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);
const text = (x: unknown): string | undefined => (typeof x === 'string' ? x : undefined);
const key = (x: unknown): string | undefined => text(x) || undefined;

/** How this entry goes into the owner's own file, or 'out' when it is not a record or its flag cannot be read. Never throws. */
export function standingInOwnFile(entry: unknown): 'open' | 'blocked' | 'out' {
  if (!isObject(entry)) return 'out';
  try {
    return isContactBlocked(entry) ? 'blocked' : 'open';
  } catch {
    return 'out';
  }
}

/** One contact as it stands in the file. An undefined field is not written at all. */
function ownFileContact(c: Record<string, unknown>, blocked: boolean, includePublicKeys: boolean) {
  const publicKey = includePublicKeys ? key(c.public_key) : undefined;
  return {
    id: text(c.id),
    fingerprint: text(c.fingerprint),
    name: text(c.name),
    email: text(c.email),
    added_at: text(c.added_at),
    blocked: blocked || undefined,
    public_key: publicKey,
    // A contact's fingerprint is bound to ALL its public keys, so a file without the post-quantum keys cannot be imported back (the store refuses every key-bound contact).
    pq_kem_public_key: publicKey ? key(c.pq_kem_public_key) : undefined,
    pq_sig_public_key: publicKey ? key(c.pq_sig_public_key) : undefined,
  };
}

export interface OwnFileOptions {
  /** The identity the book belongs to. The import only uses it for a fixed notice. */
  owner: string;
  /** ISO time, handed in so the text is the same for the same input. */
  exportedAt: string;
  includePublicKeys: boolean;
}

export interface OwnFileCounts {
  /** Contacts in the file. */
  total: number;
  /** Of those, the blocked ones. */
  blocked: number;
  /** Entries left out: not a record, or a flag that cannot be read. */
  leftOut: number;
}

/** The text to seal, and what the screen says about it. */
export function ownFileBook(entries: readonly unknown[], { owner, exportedAt, includePublicKeys }: OwnFileOptions): { json: string; counts: OwnFileCounts } {
  const counts: OwnFileCounts = { total: 0, blocked: 0, leftOut: 0 };
  const contacts: Array<ReturnType<typeof ownFileContact>> = [];
  const ofBlockedPerson = blockedPersonIndex(entries.filter((e) => standingInOwnFile(e) !== 'out'));
  for (const entry of entries) {
    const standing = standingInOwnFile(entry);
    if (standing === 'out') {
      counts.leftOut += 1;
      continue;
    }
    counts.total += 1;
    const blocked = standing === 'blocked' || ofBlockedPerson(entry);
    if (blocked) counts.blocked += 1;
    contacts.push(ownFileContact(entry as Record<string, unknown>, blocked, includePublicKeys));
  }
  return { json: JSON.stringify({ version: '1.0', exported_at: exportedAt, owner_fingerprint: owner, contacts }, null, 2), counts };
}

/** What the dialog says under the finished file: numbers only. It does not promise that a Block comes back: without the public keys no contact can be imported at all. */
export function ownFileNote({ total, blocked, leftOut }: OwnFileCounts): string {
  const holds = `This file holds ${total === 1 ? '1 contact' : `${total} contacts`}${blocked === 0 ? '' : `, ${blocked} of them blocked`}.`;
  const sees = `Anyone who opens it with its password can see every card in it${blocked === 0 ? '' : ', blocked ones too'}.`;
  return [holds, total === 0 ? null : sees, exportCountLine(leftOut)].filter((l) => l !== null).join(' ');
}
