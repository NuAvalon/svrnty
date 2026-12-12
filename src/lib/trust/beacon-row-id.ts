// src/lib/trust/beacon-row-id.ts: the full id a contact row's OWN stored keys hash to.
//
// A row stores a fingerprint string, which may be a spelling (upper case, a prefix) of the person's id, and the keys themselves. The id that means anything is the one the KEYS hash
// to: SHA256 over the four public keys, 64 lowercase hex. This is the one place that derives it for a stored row, so the intake of a beacon key (which stores the signer of the key
// with it) and the pair gate (which compares the stored signer to this) cannot disagree about what "the row's id" is. It takes no claim: it never reads the stored fingerprint.
//
// null = the keys bind to no id (a key missing, mixed from two people, unreadable, or not full length). It never throws.
import { canonicalPubsFromArmoredPublicKey } from '../identity/fingerprint';

export interface RowKeys { public_key?: unknown; pq_kem_public_key?: unknown; pq_sig_public_key?: unknown }

const DURABLE_ID = /^[0-9a-f]{64}$/;

export async function rowDerivedId(row: RowKeys | null | undefined): Promise<string | null> {
  try {
    if (!row || typeof row.public_key !== 'string' || typeof row.pq_kem_public_key !== 'string' || typeof row.pq_sig_public_key !== 'string') return null;
    const id = (await canonicalPubsFromArmoredPublicKey(row.public_key, row.pq_kem_public_key, row.pq_sig_public_key)).fingerprint;
    return typeof id === 'string' && DURABLE_ID.test(id) ? id : null;
  } catch {
    return null;
  }
}

/** The three key strings a row's id is derived from. Taken once, from the SAME object the id was derived from, and compared again on the fresh row at the write. */
export function rowKeysOf(row: RowKeys | null | undefined): { public_key?: string; pq_kem_public_key?: string; pq_sig_public_key?: string } {
  const str = (x: unknown) => (typeof x === 'string' ? x : undefined);
  return { public_key: str(row?.public_key), pq_kem_public_key: str(row?.pq_kem_public_key), pq_sig_public_key: str(row?.pq_sig_public_key) };
}

/** True iff `fresh` holds exactly the three keys in `bound` (all three present strings, byte-equal). The id derived from `bound` is then the id of `fresh`: this stands in for a
 *  second derivation inside the write's retry (the compare-and-set's decision is synchronous), and a row whose keys changed between the read and the write is refused. */
export function sameRowKeys(fresh: RowKeys | null | undefined, bound: RowKeys | null | undefined): boolean {
  const a = rowKeysOf(fresh), b = rowKeysOf(bound);
  return a.public_key !== undefined && a.pq_kem_public_key !== undefined && a.pq_sig_public_key !== undefined
    && a.public_key === b.public_key && a.pq_kem_public_key === b.pq_kem_public_key && a.pq_sig_public_key === b.pq_sig_public_key;
}
