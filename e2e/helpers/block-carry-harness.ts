// e2e/helpers/block-carry-harness.ts
// Bundled by esbuild and injected into the page by e2e/block-colon-form-carry.spec.ts: the contact + Block harness and the suppression harness in ONE bundle, so both share one copy of the real
// store (one unlocked session), plus a read of the beacon latch. Nothing here stands in for the thing under test.
import './block-latch-harness';
import './suppression-restore-harness';
import { addContactFromProvenRestore, isPeerLatched } from '@/lib/identity/client-store';
import { heldContact } from './held-contact';
import { admitContact } from '@/lib/trust/admit-contact';

declare global {
  interface Window {
    __lat: { latched(owner: string, id: string): Promise<boolean> };
    __ck: {
      addKeyed(owner: string, signedCardJson: string, fingerprintAsGiven: string): Promise<string>;
      /** Damage the stored removed-people list (one flipped character of its ciphertext: the row exists, its tag no longer matches) so it reads as unreadable. */
      corruptRemoved(owner: string): Promise<void>;
      /** What the inbound gate decides for this stored row (admit-contact.ts, the one predicate every inbound site uses): false = refused. */
      admits(id: string): Promise<boolean>;
    };
  }
}
window.__lat = { latched: (owner, id) => isPeerLatched(owner, id) };
// A KEYED contact whose row carries the fingerprint exactly as given: an older row. An add of today files a person under the full id, so the row comes in by the owner's own restore, which puts it back as it was. The keys come from a real signed card.
window.__ck = {
  addKeyed: async (owner, signedCardJson, fingerprintAsGiven) => {
    const id = (JSON.parse(signedCardJson) as { identity: { display_name: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string } }).identity;
    return (await addContactFromProvenRestore(owner, { name: id.display_name, email: '', public_key: id.public_key, fingerprint: fingerprintAsGiven, pq_kem_public_key: id.pq_kem_public_key, pq_sig_public_key: id.pq_sig_public_key, trust_level: 'unverified' } as never)).id;
  },
  admits: async (id) => admitContact(await heldContact(id)),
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
