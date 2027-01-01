import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { packVault } from '../sync/vault';
import { restoreIdentityFromSeed, restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';
import { createKeyVault, decryptVault, seedPhraseToMasterSecret } from '../crypto/recovery';
import { deriveIdentityKeyMaterial, encodeSeedDocument } from './seed-keys';
import { browser, password, reset, setup } from './own-document-test-kit';

const signup = () => browser.generateIdentity({ name: 'test', email: '' }, { unlockPassphrase: password });

test('words alone restore the original state and replace damage only on explicit recovery', async t => {
  const master = t.mock.method(crypto, 'getRandomValues', (b: Uint8Array) => {
    master.mock.restore();
    return b.fill(0);
  });
  const { fp, words, doc } = await setup(signup);
  assert.equal(words, 'abandon '.repeat(23) + 'art');
  assert.equal(doc.did, '964764805a91835608719728cd1497f8db2c4de1e79bd2f1e323d7cc57cb717d');
  await reset();
  await restoreIdentityFromSeed(words, password, 'lost_locked');
  const restored = await store.ownDocument(fp);
  assert.ok(typeof restored === 'object');
  assert.deepEqual([restored.did, restored.stateHash], [doc.did, doc.stateHash]);
  await store.commitExtra(async () => ({ expects: [], ops: [
    { store: 'settings', value: { key: 'own_document:' + fp, value: 'damaged' } },
  ] }));
  assert.equal(await store.ownDocument(fp), 'unreadable');
  store.lockSession();
  assert.equal(await store.ownDocument(fp), 'locked');
  await store.initSessionKey(password);
  assert.equal(await store.ownDocument(fp), 'unreadable');
  await restoreIdentityFromSeed(words, password, 'lost_locked');
  const repaired = await store.ownDocument(fp);
  assert.ok(typeof repaired === 'object' && repaired.did === doc.did && repaired.stateHash === doc.stateHash);
});

test('a conflicting local root stops recovery before any write', async t => {
  const { fp, words } = await setup(signup);
  const everyday = deriveIdentityKeyMaterial(seedPhraseToMasterSecret(words), 0);
  const other = encodeSeedDocument(new Uint8Array(32), everyday);
  await reset();
  await store.initSessionKey(password);
  await store.setActiveFingerprint(fp);
  await store.storeOwnDocument(fp, other);
  const writes = ['put', 'add', 'delete', 'clear'] as const;
  const calls = writes.map(op => t.mock.method(IDBObjectStore.prototype, op));
  await assert.rejects(restoreIdentityFromSeed(words, password, 'lost_locked'), store.OwnDocumentConflict);
  for (const call of calls) assert.equal(call.mock.callCount(), 0);
});

test('an older backup and a hex recovery phrase keep an identity without a document', async () => {
  const { fp, words, contents, vault } = await setup(signup);
  const bundle = await decryptVault(vault, seedPhraseToMasterSecret(words));
  delete bundle.seed_derived;
  const old = new Uint8Array(32).fill(9);
  contents.recovery = (await createKeyVault(bundle, 2, 3, fp, old)).vault;
  const file = await packVault(contents, password);
  await reset();
  const restored = await restoreIdentityFromSeedVault(file, Buffer.from(old).toString('hex'), password, 'lost_locked');
  assert.equal(restored.fingerprint, fp);
  assert.ok(await store.loadKey(fp));
  assert.equal(await store.ownDocument(fp), 'none');
});
