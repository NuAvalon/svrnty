// src/lib/identity/atrest-test-fixture.ts
// Test-only helpers for opening the contacts-at-rest rows the contract deliberately stores as ciphertext.
// Kept out of client-store so no production reader treats presence/decryption as a plaintext API.

import { decryptContactRecord } from './contact-crypto';

async function openSvrntyDb(): Promise<IDBDatabase> {
  const dbs = await (indexedDB as unknown as { databases(): Promise<Array<{ name?: string }>> }).databases();
  const name = dbs.map((d) => d.name).find((n) => n === 'svrnty');
  if (!name) throw new Error('the client database does not exist');
  return await new Promise((res, rej) => {
    const r = indexedDB.open(name);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}

export async function rawSettingRow(key: string): Promise<{ value?: unknown } | null> {
  const db = await openSvrntyDb();
  try {
    return await new Promise((res, rej) => {
      const r = db.transaction('settings', 'readonly').objectStore('settings').get(key);
      r.onsuccess = () => res((r.result ?? null) as { value?: unknown } | null);
      r.onerror = () => rej(r.error);
    });
  } finally {
    db.close();
  }
}

const keyCache = new Map<string, Promise<CryptoKey>>();
async function passKey(passphrase: string): Promise<CryptoKey> {
  const saltRow = await rawSettingRow('key_encryption_salt');
  if (typeof saltRow?.value !== 'string') throw new Error('no key salt row');
  const cacheKey = passphrase + ':' + saltRow.value;
  let cached = keyCache.get(cacheKey);
  if (!cached) {
    const salt = Uint8Array.from(atob(saltRow.value), (c) => c.charCodeAt(0));
    cached = (async () => {
      const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: 600_000, hash: 'SHA-256' },
        km,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    })();
    keyCache.set(cacheKey, cached);
  }
  return cached;
}

/** The decrypted payload of one sealed at-rest row, or null when the row is genuinely absent. Throws when present but unopenable. */
export async function openAtRestRow(passphrase: string, recordId: string, ownerFp: string): Promise<unknown | null> {
  const row = await rawSettingRow(`${recordId}:${ownerFp}`);
  if (!row) return null;
  return decryptContactRecord(await passKey(passphrase), recordId, ownerFp, row.value as { iv: string; ciphertext: string; enc_version?: number });
}

/** The decrypted payload as JSON text, for assertions that no spelling of a removed person remains anywhere in the stored bag. */
export async function atRestPayloadText(passphrase: string, recordId: string, ownerFp: string): Promise<string> {
  const opened = await openAtRestRow(passphrase, recordId, ownerFp);
  return opened === null ? '' : JSON.stringify(opened);
}

export const atrestRowKey = (recordId: string, ownerFp: string): string => `${recordId}:${ownerFp}`;
