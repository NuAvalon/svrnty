// src/lib/contacts/restore-report.ts
// What a vault restore tells the owner about their contacts.
//
// A vault is authenticated by the passphrase that opened it, so each contact in it goes to the store as the vault carried it (epoch, version and the
// post-quantum keys included): unlike a plain contacts file, nothing is projected away here. The store still refuses a contact whose fingerprint does
// not match its keys; that contact is skipped, counted and named here, in the same words as the contacts-file import (book-import.ts).
// Nobody is skipped because of their verify mark. Somebody the backup calls trusted, without a mark for the key it holds, comes back as known: they count as
// restored, and a second sentence names them and says what to do.
// Run: npx tsx --test src/lib/contacts/restore-report.test.ts

import { MAX_NAMED, safeContactLabel, storeRefusalReason, type ImportFailure } from './book-import';
import { contactsReportLines } from '../identity/restore-errors';

export interface VaultContactsReport {
  provenIdentities?: { restored: number; held: number; leftOut: number; refused: number; missing: number };
  total: number;
  restored: number;
  skipped: ImportFailure[];
  /** Names of the people this restore brought back as known although the backup called them trusted. They are part of `restored`. */
  backAsKnown: string[];
  /** How many entries that were here and open are blocked now, because the backup says so. They are part of `restored`. */
  blockTightened: number;
}

/** Many entries at once: `add` answers per entry, in order; null = not taken, nothing was written about them. It never throws. */
export interface GroupAdd {
  size: number;
  add: (group: readonly unknown[]) => Promise<ReadonlyArray<{ backAsKnown: boolean } | null>>;
}

/**
 * Persist each vault contact exactly as given. One that the store refuses is counted and named; the rest still restore. With `group`, the entries go in groups first, and whoever a group did not take goes
 * through `add` before the next group starts. The report is in the order of the backup either way.
 */
export async function restoreVaultContacts(contacts: unknown, add: (contact: never, backAsKnown: () => void, blockTightened: () => void) => Promise<unknown>, group?: GroupAdd): Promise<VaultContactsReport> {
  const list = Array.isArray(contacts) ? contacts : [];
  const report: VaultContactsReport = { total: list.length, restored: 0, skipped: [], backAsKnown: [], blockTightened: 0 };
  let taken: ReadonlyArray<{ backAsKnown: boolean } | null> = [];
  for (const [i, contact] of list.entries()) {
    if (group && i % group.size === 0) taken = await group.add(list.slice(i, i + group.size));
    const c = (contact ?? {}) as { name?: unknown; display_name?: unknown };
    try {
      const inGroup = group ? taken[i % group.size] : null;
      let known = inGroup?.backAsKnown === true;
      let tightened = false;
      if (!inGroup) await add(contact as never, () => { known = true; }, () => { tightened = true; });
      report.restored++;
      if (tightened) report.blockTightened++;
      if (known) report.backAsKnown.push(safeContactLabel(c.name ?? c.display_name));
    } catch (e) {
      console.warn('[restore] skipped a contact that failed to persist:', (e as Error)?.message);
      report.skipped.push({ label: safeContactLabel(c.name ?? c.display_name), reason: storeRefusalReason(e) });
    }
  }
  return report;
}

const capped = (items: string[]): string => items.slice(0, MAX_NAMED).join('; ') + (items.length > MAX_NAMED ? `; and ${items.length - MAX_NAMED} more` : '');

function notRestoredLine(r: VaultContactsReport): string | null {
  if (r.skipped.length === 0) return null;
  return `${r.restored} of ${r.total} contacts from the backup are on this device. Not restored: ${capped(r.skipped.map((f) => `${f.label} (${f.reason})`))}.`;
}

/** True for both ways somebody gets here: the backup has no verify mark for them, or it has one for another key. */
function backAsKnownLine(r: VaultContactsReport): string | null {
  if (r.backAsKnown.length === 0) return null;
  const one = r.backAsKnown.length === 1;
  return `Back as known, not trusted: ${capped(r.backAsKnown)}. Your backup doesn't show that you verified the ${one ? 'key' : 'keys'} you have for them. `
    + `To trust them again, tap Verify on ${one ? 'their' : 'each'} card, check the code with them, then Trust.`;
}

/** The backup says there were links, but they were left out of it or could not be used. */
export const LINKS_NOT_BACK_LINE = "This backup's links weren't saved or can't be read, so none came back. Anyone you were linked with will need to link with you again.";

/** This phone uses another mailbox than the backup's, and it is in use: no link of the backup went in. */
const OTHER_MAILBOX_LINE = 'This phone already uses a different mailbox for you, so it kept its own. Anyone who linked with you on the phone this backup came from will need to link with you again.';

/** The people waiting at the Gate, or the invites, are not back: the file could not carry them, or they could not be used here. */
export const GATE_NOT_BACK_LINE = "The people waiting at your Gate and your open invites couldn't be brought back from this backup. You'll need to invite those people again.";

/** Who is blocked cannot be told, so nobody who waited was brought back. The invites are. */
function waitingLeftOutLine(n: number): string | null {
  if (n === 0) return null;
  return n === 1 ? "This restore couldn't tell who you've blocked, so 1 person who was waiting at your Gate wasn't brought back. If you know who it was, send them a new invite."
    : `This restore couldn't tell who you've blocked, so ${n} people who were waiting at your Gate weren't brought back. If you know who they were, send them a new invite.`;
}

/** The mailbox of the backup is not back, and answers to the links made with it go there. */
function linksUnansweredLine(n: number): string | null {
  if (n === 0) return null;
  return n === 1 ? "An invite link from before this restore can't be answered any more. Make a new one." : `${n} invite links from before this restore can't be answered any more. Make new ones.`;
}

/** People linked here under another key than the backup's. Which of the two links they use now, this phone cannot know. */
function linkedHereLine(n: number): string | null {
  if (n === 0) return null;
  if (n === 1) return "1 person was already linked on this phone, so that link was kept and the backup's wasn't used. If messages from them stop, link with them again.";
  return `${n} people were already linked on this phone, so those links were kept and the backup's weren't used. If messages from any of them stop, link with them again.`;
}

/** After a restore from a v5 file: whoever ever held the key of its lock could have made it, with Verified marks of their choice. So the owner is told how many came from the file. */
export const verifiedByFileLine = (n: number): string | null => (n > 0 ? `${n} of these contacts came back marked Verified by the file.` : null);

/** What the owner reads after a restore, or null when everybody came back as they were. `linksInFile` = what the backup said about links, `links` = what became of them (client-store.ts).
 *  `gate` = the people who waited and the open invites; `mailboxGone` = answers go to the v2 mailbox, and the backup's is not here. */
export function formatVaultRestoreReport(r: VaultContactsReport, linksInFile?: 'restored' | 'missing' | 'old-file' | 'words-only', links?: { state: string; conflicts: number },
  gate?: { state: string; cannotTell: number; openLinks: number }, mailboxGone = false): string | null {
  const lines = [notRestoredLine(r), backAsKnownLine(r), linksInFile === 'missing' ? LINKS_NOT_BACK_LINE : null, links?.state === 'other-mailbox' ? OTHER_MAILBOX_LINE : null,
    linkedHereLine(links?.conflicts ?? 0), gate?.state === 'left-out' || gate?.state === 'refused' ? GATE_NOT_BACK_LINE : null, waitingLeftOutLine(gate?.cannotTell ?? 0),
    mailboxGone ? linksUnansweredLine(gate?.openLinks ?? 0) : null, ...contactsReportLines({ blockTightened: r.blockTightened })].filter((l): l is string => l !== null);
  return lines.length > 0 ? lines.join(' ') : null;
}
