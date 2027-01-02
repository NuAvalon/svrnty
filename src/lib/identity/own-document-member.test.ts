import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { packVault, unpackVault } from '../sync/vault';
import { restoreIdentityFromVault } from '../../components/recovery/vaultPassphraseRestore';
import { restoreIdentityFromSeedVault } from '../../components/recovery/seedVaultRestore';
import { seedPhraseToMasterSecret } from '../crypto/recovery';
import { deriveIdentityKeyMaterial, encodeSeedDocument } from './seed-keys';
import { base64, browser, password, reset, setup } from './own-document-test-kit';

const signup = () => browser.generateIdentity({ name: 'test', email: '' }, { unlockPassphrase: password });

const body = (d: store.FirstDocument) => ({ v: 1, first: base64(d.first), firstKeys: base64(d.firstKeys) });

test('an extra sealed member is ignored with or without words', async () => {
  const { fp, words, doc, contents, backup } = await setup(signup);
  const everyday = deriveIdentityKeyMaterial(seedPhraseToMasterSecret(words), 0);
  const other = encodeSeedDocument(new Uint8Array(32), everyday);
  const extra = { ownDocument: body(other) };
  const file = await packVault(Object.assign(contents, extra), password);
  const opened = (await unpackVault(file, password)).contents;
  assert.deepEqual(Reflect.get(opened, 'ownDocument'), extra.ownDocument);
  const exported = await browser.exportIdentity(fp, true);
  await reset();
  await store.initSessionKey(password);
  await browser.importIdentity({ ...exported, ...extra });
  assert.equal(await store.ownDocument(fp), 'none');
  await reset();
  await store.initSessionKey(password);
  await store.importAll({ ...backup, ...extra });
  assert.equal(await store.ownDocument(fp), 'none');
  await reset();
  await restoreIdentityFromVault(opened, password);
  assert.equal(await store.ownDocument(fp), 'none');
  await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  const fromWords = await store.ownDocument(fp);
  assert.ok(typeof fromWords === 'object' && fromWords.did === doc.did);
  await restoreIdentityFromSeedVault(file, words, password, 'lost_locked');
  assert.deepEqual(await store.ownDocument(fp), fromWords);
});
