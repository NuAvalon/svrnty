// e2e/helpers/restore-harness.ts
// Bundled by esbuild and injected into the page by e2e/restore-with-password.spec.ts (page script policy off). It drives the app's own store functions
// against the REAL IndexedDB so the spec can build a backup, seed a device that already holds an owner, and read the state back.
import {
  initSessionKey, lockSession, exportAll, addContact, storeKey, storeVault, verifyPassphrase,
  removeContact, loadIdentity, loadKey, loadPQKeys, loadDeviceMailbox, getAllContacts, storeIdentity, storeDeviceMailbox, writeDeliveryDefault,
  setSuppressionRecord, setHeldAffirmatives, writeLensGrantBook, setBeaconSeedsUnsafeForTest, ensureBeaconKeyRecord, storeShards,
  markBeaconPairConfirmed, createBeaconPorts, getActiveFingerprint,
} from '@/lib/identity/client-store';
import { serializeMailboxKeypair } from '@/lib/crypto/mailbox-keys';
import { emptySuppression } from '@/lib/trust/suppression';

declare global { interface Window { __rh: Record<string, (...a: any[]) => Promise<any>> } }

/** One owner-sealed settings record (by its name in OWNER_SEALED_SETTINGS), written by that record's own writer. Needs an unlocked session. */
async function writeSealed(fp: string, name: string) {
  if (name === 'suppression') await setSuppressionRecord(fp, emptySuppression());
  else if (name === 'held-affirms') await setHeldAffirmatives(fp, {});
  else if (name === 'delivery-default') await writeDeliveryDefault(fp, { v: 1, value: 'unknown' });
  else if (name === 'lens-book') await writeLensGrantBook(fp, '{}');
  else if (name === 'beacon-seeds') await setBeaconSeedsUnsafeForTest(fp, {});
  else if (name === 'beacon-key') await ensureBeaconKeyRecord(fp);
  // The ONLY test caller of the confirm writer: a confirmed row is the record under test here, and no product code path may write one.
  else if (name === 'beacon-confirmed') await markBeaconPairConfirmed(fp, '4c'.repeat(32), 1);
  else throw new Error(`unknown sealed record ${name}`);
}

type TrustRow = { fingerprint?: string; name: string; trust_level: string; trusted?: boolean; owner_verify?: boolean; verification?: boolean; metadata?: { owner_verify?: boolean } };
window.__rh = {
  async all(fp: string, pw: string) { await initSessionKey(pw); return exportAll(fp, true); },
  async addContacts(fp: string, pw: string, rows: any[]) { await initSessionKey(pw); for (const r of rows) await addContact(fp, r); lockSession(); return true; },
  /** A device that holds the owner's key under `pwKeys` and, when given, a vault under `pwVault` (the mixed device). No identity row: the gate shows. */
  async seed(fp: string, keys: { privateKey: string; passphrase: string }, pwKeys: string, pwVault?: string) {
    await initSessionKey(pwKeys); await storeKey(fp, keys.privateKey, keys.passphrase);
    if (pwVault) { await initSessionKey(pwVault); await storeVault(fp, { seeded: true }); }
    lockSession(); return true;
  },
  /** The other mixed device: the owner's key under `pwKeys` and one encrypted contact row under `pwContact` (same device salt, a different passphrase). */
  async seedKeyAndContact(fp: string, keys: { privateKey: string; passphrase: string }, pwKeys: string, pwContact: string, row: any) {
    await initSessionKey(pwKeys); await storeKey(fp, keys.privateKey, keys.passphrase);
    await initSessionKey(pwContact); await addContact(fp, row);
    lockSession(); return true;
  },
  /** A device that holds the owner whole (identity row + key + device mailbox under `pw`, so the unlock step has nothing to heal) but has NO receipts default: a restore rewrites the identity row byte for byte, writes the receipts default, then fails at the key. */
  async seedHeldFull(fp: string, keys: { privateKey: string; passphrase: string }, identity: any, mailbox: any, pw: string) {
    await initSessionKey(pw); await storeIdentity(fp, identity); await storeKey(fp, keys.privateKey, keys.passphrase); await storeDeviceMailbox(fp, mailbox);
    lockSession(); return true;
  },
  /** The key (and a contact, when `row` is given) under `pwA`, the owner's receipts default under `pwB` (same device salt): the receipts record is the one that does not open. */
  async seedKeyContactDelivery(fp: string, keys: { privateKey: string; passphrase: string }, pwA: string, pwB: string, row: any) {
    await initSessionKey(pwA); await storeKey(fp, keys.privateKey, keys.passphrase); if (row) await addContact(fp, row);
    await initSessionKey(pwB); await writeDeliveryDefault(fp, { v: 1, value: 'unknown' });
    lockSession(); return true;
  },
  /** The key under `pwA`, and ONE owner-sealed settings record (by its name in OWNER_SEALED_SETTINGS) under `pwB`, written by that record's own writer. */
  async seedKeyAndSealed(fp: string, keys: { privateKey: string; passphrase: string }, pwA: string, pwB: string, name: string) {
    await initSessionKey(pwA); await storeKey(fp, keys.privateKey, keys.passphrase);
    await initSessionKey(pwB);
    await writeSealed(fp, name);
    lockSession(); return true;
  },
  /** The key under `pwA`, and ONE beacon row (a pair record, or a local / remote latch) written by the app's own ports under `pwB`. pwA === pwB makes it the one-domain control. */
  async seedKeyAndBeaconRow(fp: string, keys: { privateKey: string; passphrase: string }, pwA: string, pwB: string, kind: 'pair' | 'latch-local' | 'latch-remote') {
    await initSessionKey(pwA); await storeKey(fp, keys.privateKey, keys.passphrase);
    await initSessionKey(pwB);
    const ports = createBeaconPorts(fp);
    const pairId = 'a1'.repeat(32);
    if (kind === 'pair') {
      const wrote = await ports.store.cas(pairId, 0, { pairId, observedMatch: false, spentEpochs: [], refusedEpochs: [], rows: [], pendingWithdraws: [], version: 1 });
      if (!wrote) throw new Error('the pair row was not written');
    } else await ports.latch.setLatched(pairId, kind === 'latch-local' ? 'local' : 'remote');
    lockSession(); return true;
  },
  /** The key and a LOCAL latch row under `pwA`, and a second, REMOTE latch row under `pwB`: two rows of ONE collection, the first (in key order) openable under the key's passphrase. */
  async seedKeyAndTwoLatchRows(fp: string, keys: { privateKey: string; passphrase: string }, pwA: string, pwB: string) {
    await initSessionKey(pwA); await storeKey(fp, keys.privateKey, keys.passphrase);
    await createBeaconPorts(fp).latch.setLatched('a1'.repeat(32), 'local');
    await initSessionKey(pwB);
    await createBeaconPorts(fp).latch.setLatched('b2'.repeat(32), 'remote');
    lockSession(); return true;
  },
  /** ONLY one owner-sealed settings record under `pw` (no key, no contact): what a partial wipe can leave. */
  async seedSealedOnly(fp: string, pw: string, name: string) { await initSessionKey(pw); await writeSealed(fp, name); lockSession(); return true; },
  /** ONLY the contact book manifest under `pw`: a contact added and removed again leaves the empty book's manifest (a MAC, not a sealed record), with no key and no contact row. */
  async seedContactManifestOnly(fp: string, pw: string, row: Parameters<typeof addContact>[1]) { await initSessionKey(pw); const c = await addContact(fp, row); await removeContact(c.id); lockSession(); return true; },
  /** The owner's held state for the agreement matrix: any subset of key / contact / sealed / beacon, EVERY kind under ONE passphrase `pw`. */
  async seedState(fp: string, keys: { privateKey: string; passphrase: string }, pw: string, kinds: string[], row: Parameters<typeof addContact>[1]) {
    await initSessionKey(pw);
    if (kinds.includes('key')) await storeKey(fp, keys.privateKey, keys.passphrase);
    if (kinds.includes('contact')) await addContact(fp, row);
    if (kinds.includes('sealed')) await writeSealed(fp, 'suppression');
    if (kinds.includes('beacon')) await createBeaconPorts(fp).latch.setLatched('a1'.repeat(32), 'local');
    lockSession(); return true;
  },
  /** RAW rows straight into the app's own database, for states its writers never produce: the old unencrypted forms and corrupt records. Opens the database first so its stores exist. */
  async seedRaw(fp: string, rows: Array<{ store: string; row: Record<string, unknown> }>) {
    await getAllContacts(fp);
    const db = await new Promise<IDBDatabase>((resolve, reject) => { const o = indexedDB.open('svrnty'); o.onsuccess = () => resolve(o.result); o.onerror = () => reject(o.error); });
    for (const r of rows) {
      await new Promise<void>((resolve, reject) => { const tx = db.transaction(r.store, 'readwrite'); tx.objectStore(r.store).put(r.row); tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error); });
    }
    db.close(); return true;
  },
  /** ONLY a beacon row under `pw` (a local latch, or a pair record): no key, no contact, nothing else: the state left when an identity's keys are cleared but its settings rows are not. */
  async seedBeaconRowOnly(fp: string, pw: string, kind: 'pair' | 'latch-local') {
    await initSessionKey(pw);
    const ports = createBeaconPorts(fp);
    const pairId = 'a1'.repeat(32);
    if (kind === 'pair') {
      const wrote = await ports.store.cas(pairId, 0, { pairId, observedMatch: false, spentEpochs: [], refusedEpochs: [], rows: [], pendingWithdraws: [], version: 1 });
      if (!wrote) throw new Error('the pair row was not written');
    } else await ports.latch.setLatched(pairId, 'local');
    lockSession(); return true;
  },
  /** A device that holds the owner's key and, when given, a recovery-pieces record, both under `pw`. No identity row: the gate shows. */
  async seedKeyAndShards(fp: string, keys: { privateKey: string; passphrase: string }, pw: string, shardsData?: Parameters<typeof storeShards>[1]) {
    await initSessionKey(pw); await storeKey(fp, keys.privateKey, keys.passphrase);
    if (shardsData) await storeShards(fp, shardsData);
    lockSession(); return true;
  },
  async verify(fp: string, pw: string) { return verifyPassphrase(fp, pw); },
  /** Everything the STORE holds that could make a contact count as trusted, per contact, read under `pw` through the store's own read (never through an export file): the level, the trusted flag, and
   *  each verification stamp an import could carry. Keyed by fingerprint, else by name. */
  async contactTrust(pw: string) {
    await initSessionKey(pw);
    const fp = await getActiveFingerprint();
    const out: Record<string, { trust_level: string; trusted: boolean; owner_verify: boolean; verification: boolean; metadata_owner_verify: boolean }> = {};
    for (const c of (await getAllContacts(fp as string)) as unknown as TrustRow[]) {
      out[c.fingerprint || c.name] = { trust_level: c.trust_level, trusted: !!c.trusted, owner_verify: !!c.owner_verify, verification: !!c.verification, metadata_owner_verify: !!c.metadata?.owner_verify };
    }
    lockSession(); return out;
  },
  /** The logical state of the owner after a restore, read under `pw`. Volatile fields (ids, added_at) are left out. */
  async snapshot(fp: string, pw: string) {
    await initSessionKey(pw);
    const mailbox = await loadDeviceMailbox(fp);
    const contacts = (await getAllContacts(fp)).map((c: any) => ({ name: c.name, email: c.email, fingerprint: c.fingerprint ?? null, blocked: !!c.blocked, metaBlocked: !!c.metadata?.blocked, trust: c.trust_level }))
      .sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    const out = { identity: await loadIdentity(fp), key: await loadKey(fp), pq: await loadPQKeys(fp), mailbox: mailbox ? serializeMailboxKeypair(mailbox) : null, contacts };
    lockSession(); return out;
  },
};
