// src/lib/identity/reseal-book.ts
// ONE owner's contact book under a new unlock password: its rows, the blinded index that stands outside each seal, and the check value over the whole book.
// Pure: rows in, writes or a refusal out. It touches no store, and nothing calls it yet.
//
// The book is JUDGED under the old key before anything is written:
//   sound     a new check value over the same rows
//   damaged   the check value doesn't fit, or is missing beside sealed rows, or a row doesn't open. The change goes on, or a damaged book would keep somebody on a password that leaked. The
//             book is marked, the person is told, and random bytes take the place of the check value. A NEW one over what is left would say "sound" about a book that lost people, and the
//             OLD one lets whoever holds a copy of the storage test guesses of the old password.
// A row that was never sealed is left as it is and counted, never sealed here: beside a sealed book it may be a planted one, and a seal would make it look like the owner's own.

import { blindFingerprint, computeManifestMAC, CONTACT_ENC_VERSION, decryptContactRecord, encryptContactRecord, verifyManifestMAC, type ManifestEntry } from './contact-crypto';
import { resealAnswer } from './reseal-rules';

type Row = Record<string, unknown>;
export interface BookKeys { readonly session: CryptoKey; /** The OWNER's own index key. */ readonly index: CryptoKey; readonly manifest: CryptoKey }
export interface BookReseal {
  readonly ok: true;
  /** Whole contact rows. Their ids stay. */
  readonly rows: readonly Row[];
  /** What takes the check value's place. null: there was none and there is none. */
  readonly check: string | null;
  readonly book: 'sound' | 'damaged' | 'none';
  /** Left byte for byte: rows that don't open, and rows that were never sealed. */
  readonly kept: number;
  readonly neverSealed: number;
  /** What the rows that open hold: whoever makes the list of people asks them. */
  readonly opened: readonly Row[];
}

const isShut = (e: unknown) => (e as { name?: unknown } | null)?.name === 'OperationError' || e instanceof SyntaxError;

export async function resealBook(owner: string, contacts: readonly Row[], check: unknown, old: BookKeys, fresh: BookKeys): Promise<BookReseal | { ok: false; refusedBy: 'contacts' }> {
  const rows: Row[] = [];
  const opened: Row[] = [];
  const entries: ManifestEntry[] = [];
  let kept = 0, neverSealed = 0;
  for (const raw of contacts) {
    const version = raw.enc_version;
    if (version === undefined && raw.ciphertext === undefined) { neverSealed++; continue; }
    if (typeof version === 'number' && version > CONTACT_ENC_VERSION) {
      if (resealAnswer('contacts', 'newer') === 'refuse') return { ok: false, refusedBy: 'contacts' };
    }
    const id = raw.id;
    let value: Row | null = null;
    if (typeof id === 'string' && version === CONTACT_ENC_VERSION && typeof raw.iv === 'string' && typeof raw.ciphertext === 'string') {
      try { value = await decryptContactRecord<Row>(old.session, id, owner, { enc_version: version, iv: raw.iv, ciphertext: raw.ciphertext }); }
      catch (e) { if (!isShut(e) && (e as { name?: unknown } | null)?.name !== 'InvalidCharacterError') throw e; } // anything else says nothing about the row
    }
    if (value === null || typeof value !== 'object') { kept++; continue; }
    opened.push(value);
    entries.push({ id: id as string, version: typeof value.version === 'number' ? value.version : 0 });
    const index = raw.fingerprint === undefined ? {} : { fingerprint: await blindFingerprint(fresh.index, String(value.fingerprint ?? '').trim()) };
    rows.push({ ...raw, ...(await encryptContactRecord(fresh.session, id as string, owner, value)), ...index });
  }

  const sealed = rows.length + kept;
  const counts = { kept, neverSealed, opened, rows };
  if (sealed === 0 && check === undefined) return { ok: true, ...counts, check: null, book: 'none' };
  let fits = false;
  if (kept === 0 && typeof check === 'string') {
    try { fits = await verifyManifestMAC(old.manifest, entries, entries.length, check); } catch { fits = false; } // not even base64: it fits nothing
  }
  if (fits) return { ok: true, ...counts, check: await computeManifestMAC(fresh.manifest, entries, entries.length), book: 'sound' };
  return { ok: true, ...counts, check: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))), book: 'damaged' };
}
