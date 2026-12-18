// src/lib/identity/restore-domain.ts
// On main: only the check the unlock guard needs, taken verbatim from a78a0d5d. The restore rules of that commit are not here.

/**
 * Does this AES key decrypt this stored key record? Fail-closed: a missing, legacy-unencrypted or malformed record is false, and so is
 * any decrypt failure (a GCM tag failure is what "the wrong key" looks like). Reads only.
 */
export async function keyRecordOpens(record: unknown, key: CryptoKey, encVersion: number): Promise<boolean> {
  const r = record as { enc_version?: unknown; iv?: unknown; ciphertext?: unknown } | null | undefined;
  if (!r || r.enc_version !== encVersion || typeof r.iv !== 'string' || typeof r.ciphertext !== 'string') return false;
  try {
    const bytes = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(r.iv) }, key, bytes(r.ciphertext));
    return true;
  } catch {
    return false;
  }
}
