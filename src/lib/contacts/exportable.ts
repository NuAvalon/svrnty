// src/lib/contacts/exportable.ts
// Who may leave the device in a contact-book export. The ONE function both export formats (.json and .vcf) call, so a screen cannot skip it.
//
//   - a BLOCKED contact is left out (the flag at the top level or in metadata: the same isContactBlocked the rest of the app asks);
//   - a contact whose "show as someone I know" switch is OFF is left out (the same readVisibility the visibility module uses);
//   - a contact whose switch CANNOT be read is left out (fail closed: a doubt never opens a door);
//   - an entry that is not a record at all is left out and counted, never thrown on;
//   - the owner's private NOTES never leave (device-local): they are removed from every record this returns, at the top level and in metadata, and so is the record of who added them (know_origin);
//   - the .vcf is written from vcfEdge(), a field-by-field projection (nothing spread from the edge): name, emails, phones, urls, org, title, nickname, birthday and address, and nothing else.
//     In particular no X- line: the card's custom fields (extras) and its handles stay out of the phone-book file at launch (a reviewed change to this list, with its pin, would be needed to add them).
// A removed contact needs no rule here: Remove deletes the stored row, so it is not in the list the export reads.
//
// The caller gets the kept records and ONE number: how many were left out, all reasons together. Never a name, never a reason.
// It works on the records it is handed, so the answer is decided on the record the export is about to write, with no second read.

import type { ContactRecord } from '../identity/client-store';
import type { TrustEdge } from '@/lib/trust/types';
import { isContactBlocked } from '@/components/trust-actions/trust-actions';
import { KNOW_ORIGIN_KEY, readKnowChoice, readsLegacyPrivate, readVisibility } from './contact-visibility';

const isObject = (x: unknown): x is Record<string, unknown> => typeof x === 'object' && x !== null && !Array.isArray(x);

/**
 * May this entry leave? Blocked, switched off, unreadable switch, or not a record: no. Never throws. It reads the entry only (no fingerprint, no second read), so a row with no svrnty
 * fingerprint (a phone-book contact) is judged on its flags like any other. Anything that sends or reveals a contact to someone else asks THIS first and may add its own conditions on top.
 */
export function mayLeave(entry: unknown): boolean {
  if (!isObject(entry)) return false;
  try {
    if (isContactBlocked(entry as { blocked?: boolean; metadata?: { blocked?: boolean } })) return false;
    return readVisibility(entry.metadata) === 'visible';
  } catch {
    return false;
  }
}

/**
 * The .json BOOK file's check: the BASE meaning, one named exception to "pending reads private". Blocked, the old private mark, an explicit 'private' answer and anything
 * unreadable stay home; a person nobody has asked yet ('unasked', or 'pending') stays in, as at base, so the owner's own book file does not lose them. Its ONE caller is exportable(..., 'book') below
 * (pinned); the .vcf, send and introduce all use the strict mayLeave. Never throws.
 */
export function mayLeaveBook(entry: unknown): boolean {
  if (!isObject(entry)) return false;
  try {
    if (isContactBlocked(entry as { blocked?: boolean; metadata?: { blocked?: boolean } })) return false;
    const v = readVisibility(entry.metadata);
    if (v === 'visible') return true;
    if (v === 'unreadable' || readsLegacyPrivate(entry.metadata)) return false;
    const answer = readKnowChoice(entry.metadata);
    return answer === 'unasked' || answer === 'pending';
  } catch {
    return false;
  }
}

/** A copy without the owner's private notes (top level and metadata). The input is not touched. */
function withoutNotes<T>(record: T): T {
  const out: Record<string, unknown> = { ...(record as Record<string, unknown>) };
  delete out.notes;
  if (isObject(out.metadata)) {
    const metadata: Record<string, unknown> = { ...out.metadata };
    delete metadata.notes;
    // Who added them is a record of this device's road, not something to hand on.
    if (isObject(metadata.share_settings)) {
      const settings: Record<string, unknown> = { ...metadata.share_settings };
      delete settings[KNOW_ORIGIN_KEY];
      metadata.share_settings = settings;
    }
    out.metadata = metadata;
  }
  return out as T;
}

export interface Exportable<T> {
  /** The records that may leave, in order, without notes. */
  records: T[];
  /** How many entries were left out, for every reason together. */
  leftOut: number;
}

/** `kind` is required, so no caller gets a filter by default: 'vcf' = the strict mayLeave, 'book' = mayLeaveBook (the .json file). */
export function exportable<T = ContactRecord>(entries: readonly unknown[], kind: 'book' | 'vcf'): Exportable<T> {
  const may = kind === 'book' ? mayLeaveBook : mayLeave;
  const records: T[] = [];
  let leftOut = 0;
  for (const entry of entries) {
    if (may(entry)) records.push(withoutNotes(entry as T));
    else leftOut += 1;
  }
  return { records, leftOut };
}

/** The one line the owner sees when something was left out: the number only, nothing else. Nothing at all when nothing was. */
export function exportCountLine(leftOut: number): string | null {
  if (!Number.isInteger(leftOut) || leftOut <= 0) return null;
  return leftOut === 1 ? "1 contact wasn't included." : `${leftOut} contacts weren't included.`;
}

const strings = (x: unknown): string[] => (Array.isArray(x) ? x.filter((v): v is string => typeof v === 'string') : []);
const text = (x: unknown): string | undefined => (typeof x === 'string' && x !== '' ? x : undefined);

/**
 * The edge the .vcf is written from: built field by field, nothing spread, so a field added to the record or the edge cannot ride along. It carries the name, the emails, phones and
 * urls, org, title, nickname, birthday and address. It carries NO notes, NO tags, NO handles and NO custom fields, so the file has no X- line (and nothing is said about trust).
 */
export function vcfEdge(edge: TrustEdge): TrustEdge {
  const ci = (isObject(edge?.contact_info) ? edge.contact_info : {}) as Record<string, unknown>;
  return {
    peer_name: typeof edge?.peer_name === 'string' ? edge.peer_name : '',
    peer_email: typeof edge?.peer_email === 'string' ? edge.peer_email : '',
    contact_info: {
      emails: strings(ci.emails),
      phones: strings(ci.phones),
      urls: strings(ci.urls),
      org: text(ci.org),
      title: text(ci.title),
      nickname: text(ci.nickname),
      bday: text(ci.bday),
      adr: text(ci.adr),
    },
  } as unknown as TrustEdge;
}
