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
  total: number;
  restored: number;
  skipped: ImportFailure[];
  /** Names of the people this restore brought back as known although the backup called them trusted. They are part of `restored`. */
  backAsKnown: string[];
  /** How many entries that were here and open are blocked now, because the backup says so. They are part of `restored`. */
  blockTightened: number;
}

/** Persist each vault contact through `add` exactly as given. One that the store refuses is counted and named; the rest still restore. */
export async function restoreVaultContacts(contacts: unknown, add: (contact: never, backAsKnown: () => void, blockTightened: () => void) => Promise<unknown>): Promise<VaultContactsReport> {
  const list = Array.isArray(contacts) ? contacts : [];
  const report: VaultContactsReport = { total: list.length, restored: 0, skipped: [], backAsKnown: [], blockTightened: 0 };
  for (const contact of list) {
    const c = (contact ?? {}) as { name?: unknown; display_name?: unknown };
    try {
      let known = false;
      let tightened = false;
      await add(contact as never, () => { known = true; }, () => { tightened = true; });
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

/** What the owner reads after a restore, or null when everybody came back as they were. */
export function formatVaultRestoreReport(r: VaultContactsReport): string | null {
  const lines = [notRestoredLine(r), backAsKnownLine(r), ...contactsReportLines({ blockTightened: r.blockTightened })].filter((l): l is string => l !== null);
  return lines.length > 0 ? lines.join(' ') : null;
}
