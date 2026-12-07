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
  admits: async (id) => admitContact(await getContact(id)),
};
