import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { packVault, unpackVault } from '../sync/vault';
import { restoreIdentityFromVault } from '../../components/recovery/vaultPassphraseRestore';
import { restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';
import { base64, browser, password, reset, setup } from './own-document-test-kit';

const signup = () => browser.generateIdentity({ name: 'test', email: '' }, { unlockPassphrase: password });

test('a file restores the keys alone until the words reproduce the original document', async () => {
  const { fp, words, doc, contents, backup } = await setup(signup);
  assert.ok(!JSON.stringify(backup).includes(base64(doc.first)), 'document in plain backup');
  const file = await packVault(contents, password);
  const opened = (await unpackVault(file, password)).contents;
  for (const data of [opened, backup, await browser.exportIdentity(fp, true)]) {
    const text = JSON.stringify(data);
    assert.doesNotMatch(text, /own_document|ownDocument|firstKeys/);
    for (const bytes of [doc.first, doc.firstKeys]) assert.ok(!text.includes(base64(bytes)));
  }
  await reset();
  assert.equal(await restoreIdentityFromVault(opened, password), fp);
  assert.ok(await store.loadKey(fp));
  assert.equal(await store.ownDocument(fp), 'none');
  await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  const restored = await store.ownDocument(fp);
  assert.ok(typeof restored === 'object');
  assert.deepEqual([restored.did, restored.stateHash], [doc.did, doc.stateHash]);
  await restoreIdentityFromVault(opened, password);
  assert.deepEqual(await store.ownDocument(fp), restored);
});
