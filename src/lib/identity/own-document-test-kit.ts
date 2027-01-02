import assert from 'node:assert/strict';
import { BrowserIdentity } from './browser-identity';
import * as store from './client-store';
import { createVaultContents } from '../sync/vault';
import { marksSecret } from './keys-from';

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
  // With a second secret no backup holds the keys: then the identity alone, and the envelope the sign-up made.
  const keyless = marksSecret(await store.loadIdentity(fp));
  const backup = await store.exportAll(fp, !keyless);
  const contents = createVaultContents(backup.identity, { classical: backup.keys ?? { privateKey: '', passphrase: '' }, pq: backup.pq_keys ?? null },
    { contacts: [], edges: [] } as never, {}, keyless ? vault : backup.vault);
  return { fp, words, doc, vault, backup, contents };
}
