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
