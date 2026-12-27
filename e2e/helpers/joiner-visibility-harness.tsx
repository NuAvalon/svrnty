// Browser-side harness for e2e/joiner-visibility.spec.ts: the real JoinerCeremony, and the real Gate panel, over the real store (this page's IndexedDB). The spec bundles it with esbuild,
// injects it into an empty page and answers every request itself. Two pages of one browser context share the store, so a second page is a real second tab.
import { flushSync } from 'react-dom';
import { createRoot, type Root } from 'react-dom/client';
import { GrowGatePanel } from '@/components/GrowGatePanel';
import { JoinerCeremony } from '@/components/JoinerCeremony';
import * as store from '@/lib/identity/client-store';
import { pendingVisibilityFor, recordPendingVisibility } from '@/lib/contacts/pending-visibility';
import { setContactVisibility, storedContactVisibility } from '@/lib/contacts/set-contact-visibility';
import { atrestRowKey } from '@/lib/identity/atrest-test-fixture';
import { isContactBlocked } from '@/components/trust-actions/trust-actions';

export interface OwnerKeys {
  fingerprint: string;
  name: string;
  privateKey: string;
  publicKey: string;
  keyPass: string;
  pq: { kemPublic: string; kemSecret: string; sigPublic: string; sigSecret: string };
}

const bytes = (b64: string): Uint8Array => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

/**
 * Stores one identity under its own passphrase and leaves the session locked. Like a new identity made on this device, it gets the default "on"
 * (browser-identity's mint writes it); `noDefault` leaves it out, as for an identity brought in from elsewhere, which never gets one written.
 */
async function addOwner(o: OwnerKeys, passphrase: string, noDefault = false): Promise<void> {
  await store.initSessionKey(passphrase);
  await store.storeIdentity(o.fingerprint, {
    identity: { fingerprint: o.fingerprint, display_name: o.name, public_key: o.publicKey },
    post_quantum: { kem_public_key: o.pq.kemPublic, sig_public_key: o.pq.sigPublic },
  });
  await store.storePQKeys(o.fingerprint, {
    kem: { publicKey: bytes(o.pq.kemPublic), secretKey: bytes(o.pq.kemSecret) },
    signing: { publicKey: bytes(o.pq.sigPublic), secretKey: bytes(o.pq.sigSecret) },
  });
  await store.storeKey(o.fingerprint, o.privateKey, o.keyPass);
  if (!noDefault) await store.writeVisibilityDefaultIfAbsent(o.fingerprint, { v: 1, value: 'on' });
  store.lockSession();
}

/**
 * Puts a verified friend in the open book, with "Open visibility" on: then the switch alone decides whether the server's list may hold them. Verified through the
 * store's own Verify step, because every unlock clears "Open visibility" for anybody who isn't.
 */
async function addContact(ownerFp: string, p: OwnerKeys, visible: boolean): Promise<void> {
  const { id } = await store.addContact(ownerFp, {
    fingerprint: p.fingerprint, name: p.name, email: `${p.name.toLowerCase()}@e2e.test`, public_key: p.publicKey, trust_level: 'unknown',
    pq_kem_public_key: p.pq.kemPublic, pq_sig_public_key: p.pq.sigPublic,
    metadata: { share_settings: { per_contact_private: !visible } },
  });
  await store.ownerVerifyContact(id, 'in_person', p.fingerprint);
  const done = await store.updateContactIf(id, (held) => ({
    trusted: true, trust_level: 'trusted',
    metadata: { ...held.metadata, share_settings: { ...held.metadata?.share_settings, open_visibility: true, per_contact_private: !visible } },
  }));
  if (!done.applied) throw new Error('harness: the friend was not stored');
}

let root: Root | null = null;
function theRoot(): Root {
  if (!root) {
    const host = document.createElement('div');
    document.body.append(host);
    root = createRoot(host);
  }
  return root;
}

/** Everybody the Gate panel reported as admitted, in order. */
const admitted: string[] = [];
const openGate = (ownerFp: string): void => theRoot().render(<GrowGatePanel ownerFp={ownerFp} onAdmitted={(fp) => admitted.push(fp)} />);
const arrive = (ownerFp: string, p: OwnerKeys): Promise<void> => store.enqueueGateArrival(ownerFp, {
  fingerprint: p.fingerprint, displayName: p.name, publicKeyArmored: p.publicKey, pqKemPublicKey: p.pq.kemPublic, pqSigPublicKey: p.pq.sigPublic,
  epoch: 0, inviteNonce: `nonce-${p.name}`, mintChannel: 'remote', arrivedAt: '2026-11-09T00:00:00.000Z', direction: 'inbound_joiner',
});
/** Clicks the button whose text begins with `text`, and lets the screen finish before returning. */
function clickNow(text: string): void {
  const button = [...document.querySelectorAll('button')].find((b) => b.textContent?.trim().startsWith(text));
  if (!button || button.disabled) throw new Error(`harness: no live button "${text}"`);
  flushSync(() => button.click());
}

/** Opens a link. Called again with another one it changes the link IN PLACE. */
function openLink(code: string, keyFragment: string): void {
  theRoot().render(<JoinerCeremony code={code} keyFragment={keyFragment} />);
}

// ---- the store's rows as they lie on the device: readable while the book is locked ----
async function raw<T>(mode: IDBTransactionMode, use: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  try {
    const tx = db.transaction('settings', mode);
    const done = new Promise<void>((ok, no) => { tx.oncomplete = () => ok(); tx.onabort = () => no(tx.error); });
    const answer = use(tx.objectStore('settings'));
    await done;
    return answer.result;
  } finally {
    db.close();
  }
}
type Row = { key: string; value: unknown };
const rawGet = (key: string) => raw<Row | undefined>('readonly', (s) => s.get(key) as IDBRequest<Row | undefined>);
const rawPut = (row: Row) => raw('readwrite', (s) => s.put(row));
const choicesKey = (ownerFp: string) => store.pendingVisibilitySettingKey(ownerFp);
/** Takes the saved choices off the device and puts them back right after this page has next read them: another tab that saves between this tab's read and its write. */
async function saveRightAfterNextRead(ownerFp: string): Promise<void> {
  const row = await rawGet(choicesKey(ownerFp));
  if (!row) throw new Error('harness: no saved choices to hold back');
  await raw('readwrite', (s) => s.delete(row.key));
  broken.saveAfterNextRead = row;
}
/** Somebody's card in which the keys are another person's: the id no longer matches them. */
async function forgeArrival(ownerFp: string, fingerprint: string, other: OwnerKeys): Promise<void> {
  const arrival = await store.getGateArrival(ownerFp, fingerprint);
  if (!arrival) throw new Error('harness: no such arrival to forge');
  await store.enqueueGateArrival(ownerFp, { ...arrival, publicKeyArmored: other.publicKey });
}
const cardOf = (p: OwnerKeys) => ({ fingerprint: p.fingerprint, publicKey: p.publicKey, pq: { pq_kem_public_key: p.pq.kemPublic, pq_sig_public_key: p.pq.sigPublic } });
/** Saves a choice the way a screen does that has just shown what is stored. */
const save = async (p: OwnerKeys, visible: boolean) => recordPendingVisibility(cardOf(p), visible, await pendingVisibilityFor(cardOf(p)));

/** Reads or writes of contacts fail, or saving the choice fails, or reading the device key epoch fails, until switched off again: a fault that passes. Or the book locks while the next read of contacts, or of the saved choices, is under way. Or buttons are clicked while the next read of contacts is. */
const broken = { contactReads: false, contactWrites: false, saves: false, epochReads: false, lockDuringNextRead: '' as '' | 'contacts' | 'choices', clickDuringNextRead: [] as string[], saveAfterNextRead: null as Row | null };
for (const proto of [IDBObjectStore.prototype, IDBIndex.prototype] as const) {
  for (const name of ['get', 'getAll'] as const) {
    const real = proto[name] as (...a: unknown[]) => IDBRequest;
    (proto as unknown as Record<string, unknown>)[name] = function (this: IDBObjectStore | IDBIndex, ...a: unknown[]) {
      const where = this instanceof IDBIndex ? this.objectStore.name : this.name;
      if (broken.contactReads && where === 'contacts') throw new Error('harness: contacts cannot be read');
      if (broken.epochReads && where === 'settings' && a[0] === 'key_epoch') throw new Error('harness: the key epoch cannot be read');
      const answer = real.apply(this, a);
      const late = broken.saveAfterNextRead;
      if (late && where === 'settings' && a[0] === late.key) {
        broken.saveAfterNextRead = null; // this read has been asked for, so it still answers without the row; the next one finds it
        const at = this instanceof IDBIndex ? this.objectStore : this;
        at.transaction.db.transaction('settings', 'readwrite').objectStore('settings').put(late);
      }
      const what = where === 'contacts' ? 'contacts' : String(a[0]).startsWith('pending_visibility:') ? 'choices' : 'something else';
      if (broken.lockDuringNextRead === what) {
        broken.lockDuringNextRead = '';
        store.lockSession();
      }
      if (broken.clickDuringNextRead.length > 0 && where === 'contacts') {
        const clicks = broken.clickDuringNextRead.splice(0);
        for (const text of clicks) clickNow(text);
      }
      return answer;
    };
  }
}
const realPut = IDBObjectStore.prototype.put;
IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...a: Parameters<typeof realPut>) {
  if (broken.contactWrites && this.name === 'contacts') throw new Error('harness: contacts cannot be written');
  if (broken.saves && this.name === 'settings' && String((a[0] as Row).key).startsWith('pending_visibility:')) throw new Error('harness: the choice cannot be saved');
  return realPut.apply(this, a);
};

const harness = {
  broken,
  addOwner,
  openLink,
  openGate,
  arrive,
  admitted: () => [...admitted],
  openAs: (fingerprint: string) => store.setActiveFingerprint(fingerprint),
  unlock: (passphrase: string) => store.initSessionKey(passphrase),
  lock: () => store.lockSession(),
  isUnlocked: () => store.isSessionUnlocked(),
  atTheGate: async (ownerFp: string, fingerprint: string) => (await store.getGateArrival(ownerFp, fingerprint)) !== null,
  rawGateRow: async (ownerFp: string) => (await rawGet(atrestRowKey('atrest:gate', ownerFp))) ?? null,
  /** Is this person a contact of this owner (the joiner's Accept makes one; nothing waits at the joiner's Gate)? */
  isContact: async (ownerFp: string, fingerprint: string) => (await store.getContactByFingerprint(ownerFp, fingerprint)) !== null,
  saved: (p: OwnerKeys) => pendingVisibilityFor(cardOf(p)),
  save,
  /** The code a save is refused with in this tab, or null when it is stored. */
  saveCode: (p: OwnerKeys, visible: boolean) => save(p, visible).then(() => null, (e: { code?: string }) => e.code ?? 'no code'),
  anythingSaved: async (ownerFp: string) => (await rawGet(choicesKey(ownerFp))) !== undefined,
  saveRightAfterNextRead,
  damageChoices: (ownerFp: string) => rawPut({ key: choicesKey(ownerFp), value: { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' } }),
  moveKeyEpoch: () => rawPut({ key: 'key_epoch', value: 2 }),
  forgeArrival,
  addContact,
  setContact: (ownerFp: string, fingerprint: string, visible: boolean) => setContactVisibility(ownerFp, fingerprint, visible),
  contactIs: (ownerFp: string, fingerprint: string) => storedContactVisibility(ownerFp, fingerprint),
  // null = not in the book
  isBlocked: async (ownerFp: string, fingerprint: string) => { const r = await store.getContactByFingerprint(ownerFp, fingerprint); return r ? isContactBlocked(r) : null; },
};
export type JoinerHarness = typeof harness;
(window as unknown as { __join: JoinerHarness }).__join = harness;
