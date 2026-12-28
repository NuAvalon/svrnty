// src/lib/contacts/method-send-delta.ts
// Method-grow — the SEND-side delta builder: map ONE revised contact method (kind, value)
// onto the contact.update `delta` the owner signs + sends (sendContactUpdate). Lives here (not
// in the crypto) because it is UI-shaped: the dialog revises one method and we translate that edit into
// the wire delta. buildDelta stays in the dialog — it needs the card.
//
// TWO delta shapes, matching the apply-side (apply-contact-update.ts FIELD_MAP):
//   • MERGE fields — the messaging-app handles map. A revise carries ONLY the changed sub-key so apply
//     merges it in without wiping the others (data-loss guard). Clearing a handle sends
//     the EMPTY STRING '' as the delete sentinel — NOT null (canonicalize forbids null in the signed
//     form, so a null could never be signed).
//   • REPLACE fields — email / phone / website(url) are flat lists the send-UI always sends whole.
//
// The curated handle-key set is the SHARED CONTACT_HANDLE_KEYS (single source with verify + apply —
// no drift): a kind IN that set routes to `handles`, everything else to its list field.

import { CONTACT_HANDLE_KEYS, contactValueLimit, contactValueProblem, normalizeOutgoingValue, type ContactValueKind } from '../trust/contact-update';

/** The receiver's value kind for a method kind, or null for a kind contact.update does not carry. */
function methodValueKind(kind: string): ContactValueKind | null {
  if (CONTACT_HANDLE_KEYS.has(kind)) return 'handle';
  if (kind === 'email') return 'email';
  if (kind === 'phone') return 'phone';
  if (kind === 'site' || kind === 'website') return 'url';
  return null;
}

/** A revised value that can't be sent as it stands, even after cleanup (the receiver would refuse it). */
export class MethodValueRejected extends Error {
  constructor(readonly problem: 'not-a-string' | 'too-long' | 'forbidden-char') {
    super(`method value rejected: ${problem}`);
    this.name = 'MethodValueRejected';
  }
}

/** The value as it is saved AND sent: cleaned of what a paste brings along, then trimmed (only trimmed for a kind the wire doesn't carry). */
export function cleanMethodValue(kind: string, value: string): string {
  const k = methodValueKind(kind);
  return k ? normalizeOutgoingValue(k, value) : value.trim();
}

/** null if the CLEANED value can be sent; else why not. Same rule as verify 5b, so an empty value (a clear) always passes. */
export function methodValueProblem(kind: string, cleaned: string): MethodValueRejected['problem'] | null {
  const k = methodValueKind(kind);
  return k ? contactValueProblem(k, cleaned) : null;
}

/** The value bound for a method kind, taken from the same check that refuses an over-long value. */
export function methodValueLimit(kind: string): { limit: number; unit: 'characters' } | null {
  const k = methodValueKind(kind);
  return k ? contactValueLimit(k) : null;
}

/** Empty, or whitespace only: every character is whitespace other than BOM (U+FEFF), LINE SEPARATOR (U+2028) and PARAGRAPH SEPARATOR (U+2029). */
const BLANK = /^[^\S\u2028\u2029\ufeff]*$/;

/** The delta a single method revise produces — one allowlisted field, shaped for apply's FIELD_MAP. */
export type MethodDelta = Record<string, unknown>;

/**
 * Build the contact.update delta for revising one method to `value`.
 *
 * @param kind  a MethodKind — a handle-key (signal/whatsapp/telegram/discord/matrix/instagram/facebook)
 *              routes to the `handles` MERGE map; email/phone/site route to their REPLACE list.
 * @param value the new value; an EMPTY string clears the method — for a handle that is the '' delete
 *              sentinel (apply deletes the key); for a list field it is an empty list.
 * @throws on an unknown kind (fail loud — never silently produce an empty/mis-shaped delta), and MethodValueRejected
 *         when the cleaned value is one every recipient's verify would refuse, or when non-blank input cleans to nothing
 *         (marks only: 'forbidden-char', never a clear).
 */
export function buildMethodDelta(kind: string, value: string): MethodDelta {
  const v = cleanMethodValue(kind, value);
  const problem = methodValueProblem(kind, v);
  if (problem) throw new MethodValueRejected(problem); // never sign what every recipient would refuse
  // A value made only of invisible marks cleans to '' and would go out as a CLEAR of this method for every recipient: refuse it. Only truly
  // empty or whitespace-only input is a clear. "Whitespace" leaves out BOM, LINE and PARAGRAPH SEPARATOR, which trim() strips but which are marks.
  if (v === '' && methodValueKind(kind) !== null && !BLANK.test(value)) throw new MethodValueRejected('forbidden-char');

  // Handle-kinds MERGE into `handles` — carry ONLY the changed sub-key. Empty ⇒ '' delete sentinel.
  if (CONTACT_HANDLE_KEYS.has(kind)) {
    return { handles: { [kind]: v } };
  }

  // List fields REPLACE — a bounded flat list, sent whole. Empty value ⇒ empty list (clears the field).
  switch (kind) {
    case 'email':
      return { emails: v ? [v] : [] };
    case 'phone':
      return { phones: v ? [v] : [] };
    case 'site': // 'site' is the existing MethodKind name for the website URL
    case 'website':
      return { urls: v ? [v] : [] };
    default:
      throw new Error(`buildMethodDelta: unknown method kind '${kind}'`);
  }
}
