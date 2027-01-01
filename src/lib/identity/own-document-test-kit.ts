import assert from 'node:assert/strict';
import { BrowserIdentity } from './browser-identity';
import * as store from './client-store';
import { createVaultContents } from '../sync/vault';

export const password = 'synthetic device passphrase';
export const browser = new BrowserIdentity();
export const reset = async () => {
  store.lockSession();
  await store.clearAll('I understand this deletes all keys');
};
export const base64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
type Made = Awaited<ReturnType<BrowserIdentity['generateIdentity']>>;
/** The identity is made by the test file itself: this helper is no *.test.* file, so it may neither make one in one step nor load the fake store. */
export async function setup(signup: () => Promise<Made>) {
  await reset();
  const { fingerprint: fp, seedPhrase: words, vault } = await signup();
  const doc = await store.ownDocument(fp);
  assert.ok(typeof doc === 'object');
  const backup = await store.exportAll(fp, true);
  const contents = createVaultContents(backup.identity, { classical: backup.keys!, pq: backup.pq_keys },
    { contacts: [], edges: [] } as never, {}, backup.vault);
  return { fp, words, doc, vault, backup, contents };
}
