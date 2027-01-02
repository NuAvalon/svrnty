// src/lib/sync/restore-write-order.test.ts
// The three ways back that were here before the file without keys: a vault with its password, the words with a v4 file, the words alone. What each writes, and in which
// order: the block list before anybody comes in, the links before the mailbox root, the active identity last. The lists below were recorded before the steps of the first
// way were moved into bringListsBack.
// Run: npx tsx --test src/lib/sync/restore-write-order.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { emptySuppression, suppressPerson } from '../trust/suppression';
import * as store from '../identity/client-store';
import { BrowserIdentity } from '../identity/browser-identity';
import { createVaultContents, packVault, type VaultContents, type VaultKeys } from './vault';
import { restoreIdentityFromSeed, restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';

const PASS = 'write-order-passphrase';
const wipe = async () => { store.lockSession(); await store.clearAll('I understand this deletes all keys'); };
type Contact = Parameters<typeof store.addContact>[1];

/** Every put, add and delete, as "store" or "settings:kind". The same one several times in a row counts once. */
async function writesOf(run: () => Promise<unknown>): Promise<string[]> {
  const order: string[] = [];
  const P = IDBObjectStore.prototype;
  const real = { put: P.put, add: P.add, delete: P.delete };
  const note = (name: string, key: unknown, sign = '') => { const x = sign + (name === 'settings' ? `settings:${String(key).split(':')[0]}` : name); if (order[order.length - 1] !== x) order.push(x); };
  P.put = function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) { note(this.name, (a[0] as { key?: string }).key); return real.put.apply(this, a); } as typeof P.put;
  P.add = function (this: IDBObjectStore, ...a: [unknown, IDBValidKey?]) { note(this.name, (a[0] as { key?: string }).key); return real.add.apply(this, a); } as typeof P.add;
  P.delete = function (this: IDBObjectStore, k: IDBValidKey) { note(this.name, k, '-'); return real.delete.call(this, k); } as typeof P.delete;
  try { await run(); } finally { Object.assign(P, real); }
  return order;
}

let me: string, words: string, contents: VaultContents, file: ArrayBuffer;
before(async () => {
  const people: Contact[] = [];
  for (const name of ['Bea', 'Cal']) {
    await wipe();
    const { fingerprint } = await new BrowserIdentity().generateIdentity({ name, email: `${name}@example.test` }, { unlockPassphrase: PASS });
    const d = await store.loadIdentity(fingerprint);
    people.push({ fingerprint, name, public_key: d.identity.public_key, pq_kem_public_key: d.post_quantum.kem_public_key, pq_sig_public_key: d.post_quantum.sig_public_key, trust_level: 'unverified' } as unknown as Contact);
  }
  await wipe();
  const made = await new BrowserIdentity().generateIdentity({ name: 'Ada', email: 'ada@example.test' }, { unlockPassphrase: PASS });
  me = made.fingerprint; words = made.seedPhrase;
  for (const p of people) await store.addContact(me, p);
  await store.issueGatePass(me, people[0].fingerprint as string);
  await store.setPairKey(me, people[0].fingerprint as string, 'a1'.repeat(32));
  await store.setOutboundGatePass(me, { peer: people[0].fingerprint as string, passId: '11'.repeat(16), pass: '11'.repeat(32), peerMailboxId: 'mbx2_' + '11'.repeat(32), seq: 5 }, async () => false);
  await store.updateContact((await store.getAllContacts(me)).find((c) => c.name === 'Cal')!.id, { blocked: true } as never);
  await store.setSuppressionRecord(me, suppressPerson(emptySuppression(), people[1].fingerprint as string));
  await store.writeDeliveryDefault(me, { v: 1, value: 'off' });
  const backup = await store.exportAll(me, true, 'defer-book');
  const { contacts, identityMembers } = await store.readVaultBook(me);
  const suppression = await store.exportSuppressionCarry(me);
  const keys = { classical: backup.keys!, pq: await store.loadPQKeys(me), ...await store.readLinksForVault(me), ...identityMembers } as VaultKeys;
  contents = JSON.parse(JSON.stringify(createVaultContents(backup.identity, keys, { contacts, edges: [], delivery_receipts_default: backup.delivery_receipts_default, ...(suppression ? { suppression } : {}) } as never, {}, backup.vault))) as VaultContents;
  file = await packVault(contents, PASS);
});

const roads: Record<string, () => Promise<unknown>> = {
  'a vault with its password': async () => {
    const r = await restoreIdentityFromVaultReport(contents, PASS);
    assert.deepEqual([r.contacts.restored, r.links.state, r.mailboxRoot], [2, 'restored', 'restored'], 'control: everybody is back');
  },
  'the words with a v4 file': () => restoreIdentityFromSeedVault(file, words, PASS, 'lost_locked'),
  'the words alone': () => restoreIdentityFromSeed(words, PASS, 'lost_locked'),
};
const ORDER: Record<string, string[]> = {
  'a vault with its password': [
    'settings:key_encryption_salt', 'identities', 'settings:install', 'settings:delivery_receipts', 'settings:suppression', 'settings:suppression_pending', 'keys',
    'pq_keys', 'vaults', 'contacts', 'settings:contact_manifest', 'settings:gate_passes', 'settings:gate_outbound', 'settings:pair_keys', 'device_mailbox',
    'settings:beacon_latch', 'mailbox_auth', 'settings:restore_mark', 'settings:active_fingerprint',
  ],
  'the words with a v4 file': [
    'settings:key_encryption_salt', 'settings:own_document', 'mailbox_auth', 'settings:restore_mark', 'device_mailbox', 'settings:install', 'pq_keys', 'keys',
    'vaults', 'identities', 'settings:delivery_receipts', 'settings:active_fingerprint',
  ],
  'the words alone': [
    'settings:key_encryption_salt', 'settings:own_document', 'mailbox_auth', 'settings:restore_mark', 'device_mailbox', 'settings:install', 'pq_keys', 'keys',
    'vaults', 'identities', 'settings:delivery_receipts', 'settings:active_fingerprint',
  ],
};

for (const [road, run] of Object.entries(roads)) {
  test(`${road}: the same writes in the same order as before`, async () => {
    await wipe();
    assert.deepEqual(await writesOf(run), ORDER[road]);
  });
}
