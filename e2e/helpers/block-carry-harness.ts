// e2e/helpers/block-carry-harness.ts
// Bundled by esbuild and injected into the page by e2e/block-colon-form-carry.spec.ts: the contact + Block harness and the suppression harness in ONE bundle, so both share one copy of the real
// store (one unlocked session), plus a read of the beacon latch. Nothing here stands in for the thing under test.
import './block-latch-harness';
import './suppression-restore-harness';
import { addContact, getContact, isPeerLatched } from '@/lib/identity/client-store';
import { admitContact } from '@/lib/trust/admit-contact';

declare global {
  interface Window {
    __lat: { latched(owner: string, id: string): Promise<boolean> };
    __ck: {
      addKeyed(owner: string, signedCardJson: string, fingerprintAsGiven: string): Promise<string>;
      /**
       * A keyed contact row written STRAIGHT into the store as a plaintext-shape row whose fingerprint is exactly as given (what an older build or an import left at rest), bypassing the add, which now
       * stores the canonical id. It waits there until the next unlock heals it (seals it) and sweeps it. `name` overrides the card's name, so two rows of one person can be told apart on screen. Returns the row id.
       */
      putPlainKeyed(owner: string, signedCardJson: string, fingerprintAsGiven: string, name?: string): Promise<string>;
      /** Damage the stored removed-people list (one flipped character of its ciphertext: the row exists, its tag no longer matches) so it reads as unreadable. */
      corruptRemoved(owner: string): Promise<void>;
      /** What the inbound gate decides for this stored row (admit-contact.ts, the one predicate every inbound site uses): false = refused. */
      admits(id: string): Promise<boolean>;
    };
  }
}
window.__lat = { latched: (owner, id) => isPeerLatched(owner, id) };
// A KEYED contact whose row carries the fingerprint exactly as given (addContact accepts any spelling the key binding normalises, and stores the string it was handed). The keys come from a real signed card.
window.__ck = {
  addKeyed: async (owner, signedCardJson, fingerprintAsGiven) => {
    const id = (JSON.parse(signedCardJson) as { identity: { display_name: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string } }).identity;
    return (await addContact(owner, { name: id.display_name, email: '', public_key: id.public_key, fingerprint: fingerprintAsGiven, pq_kem_public_key: id.pq_kem_public_key, pq_sig_public_key: id.pq_sig_public_key, trust_level: 'unverified' } as never)).id;
  },
  putPlainKeyed: (owner, signedCardJson, fingerprintAsGiven, name) => new Promise<string>((resolve, reject) => {
    const id = (JSON.parse(signedCardJson) as { identity: { display_name: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string } }).identity;
    const rowId = crypto.randomUUID();
    const open = indexedDB.open('svrnty');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction('contacts', 'readwrite');
      tx.objectStore('contacts').put({
        id: rowId, owner_fingerprint: owner, added_at: new Date().toISOString(), version: 0, name: name ?? id.display_name, email: '', fingerprint: fingerprintAsGiven,
        public_key: id.public_key, pq_kem_public_key: id.pq_kem_public_key, pq_sig_public_key: id.pq_sig_public_key, trust_level: 'unverified', metadata: { connection_method: 'manual' },
      });
      tx.oncomplete = () => { db.close(); resolve(rowId); };
      tx.onerror = () => reject(tx.error);
    };
  }),
  admits: async (id) => admitContact(await getContact(id)),
  corruptRemoved: (owner) => new Promise<void>((resolve, reject) => {
    const open = indexedDB.open('svrnty');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction('settings', 'readwrite');
      const store = tx.objectStore('settings');
      const get = store.get(`removed_contacts:${owner}`);
      get.onsuccess = () => {
        const row = get.result as { key: string; value?: { ciphertext: string } } | undefined;
        if (!row?.value) { reject(new Error('no removed-list row to corrupt')); return; }
        const c = row.value.ciphertext;
        row.value.ciphertext = (c[0] === 'A' ? 'B' : 'A') + c.slice(1);
        store.put(row);
      };
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => reject(tx.error);
    };
  }),
};
