import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

test('a refused first document stops preparation before any write and wipes secrets', async t => {
  const load = createRequire(__filename);
  const chain = load('./identity-chain') as typeof import('./identity-chain');
  const mod = load.cache[load.resolve('./identity-chain')]!;
  const secrets: Uint8Array[] = [];
  mod.exports = { ...chain, encodeFirst(input: Parameters<typeof chain.encodeFirst>[0]) {
    secrets.push(input.rootSecret.sign, input.rootSecret.sig, input.everydaySecret.sign, input.everydaySecret.sig);
    return { ok: false, reason: 'signature' };
  } };
  t.after(() => { mod.exports = chain; });
  const { BrowserIdentity } = load('./browser-identity') as typeof import('./browser-identity');
  const original = crypto.getRandomValues.bind(crypto);
  let master: Uint8Array | undefined;
  t.mock.method(crypto, 'getRandomValues', (array: Uint8Array) => {
    if (array.length === 32 && !master) master = array;
    return original(array);
  });
  const writes: string[] = [];
  for (const op of ['put', 'add'] as const) {
    const write = IDBObjectStore.prototype[op];
    t.mock.method(IDBObjectStore.prototype, op, function(this: IDBObjectStore, row: unknown, key?: IDBValidKey) {
      writes.push(this.name);
      return write.call(this, row, key);
    });
  }
  await assert.rejects(new BrowserIdentity().generateIdentity({ name: 'test', email: '' }, { unlockPassphrase: 'synthetic passphrase' }), /document refused/);
  assert.deepEqual(writes, []);
  assert.equal(secrets.length, 4);
  assert.ok(master && !master.some(Boolean));
  for (const secret of secrets) assert.ok(!secret.some(Boolean));
});
