// Browser harnesses name a contact by its id alone. The store's look-up also wants the owner, so this reads the owner from the stored row first.
import { getContact } from '@/lib/identity/client-store';

export async function heldContact(id: string): ReturnType<typeof getContact> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    const row = await new Promise<{ owner_fingerprint?: string } | undefined>((res, rej) => { const q = db.transaction('contacts', 'readonly').objectStore('contacts').get(id); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    return row ? await getContact(id, String(row.owner_fingerprint)) : null;
  } finally { db.close(); }
}
