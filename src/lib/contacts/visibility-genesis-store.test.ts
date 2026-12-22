// A NEW identity and the global visibility default, on the REAL generateIdentity and the real store (fake-indexeddb, real sealing).
//   The mint writes the default 'on' only if absent. If that ONE write fails the mint still succeeds, the default stays ABSENT ('not set yet'), a new contact is HIDDEN (pending),
//   and NOTHING sets it to 'on' by itself later: not an unlock, not a read, not an add. A failed new identity must never look like a device that chose ON.
//
// Run: npx tsx --test src/lib/contacts/visibility-genesis-store.test.ts
import 'fake-indexeddb/auto';
import { test, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, addContact, getContactByFingerprint, readVisibilityDefault, hasIdentity, getActiveFingerprint, loadIdentity,
} from '@/lib/identity/client-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { describeVisibilityDefault, startKnowChoice } from './visibility-default';
import { readKnowChoice, readVisibility } from './contact-visibility';

beforeEach(async () => {
  mock.restoreAll();
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
});

/** Makes ONLY the write of the visibility-default row fail (a put on the settings store whose key is the default's), as a full disk or a refused quota would. */
function failDefaultWrite(): { hits: () => number } {
  const real = IDBObjectStore.prototype.put;
  let hits = 0;
  mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, value: unknown, key?: IDBValidKey) {
    if (typeof value === 'object' && value !== null && String((value as { key?: unknown }).key ?? '').startsWith('visibility_default:')) {
      hits += 1;
      throw new DOMException('quota', 'QuotaExceededError');
    }
    return real.call(this, value, key);
  });
  return { hits: () => hits };
}

const mint = () => new BrowserIdentity().generateIdentity({ name: 'Fresh', email: 'fresh@example.com' } as never, { unlockPassphrase: 'session-pass' });
const someone = async () => { const p: HybridRecipient = await mintHybridRecipient(); return p; };
const contactOf = (p: HybridRecipient) => ({ name: 'Someone', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0 }) as never;

test('G-1 the default write FAILS: the identity is still made and active, and the default reads NOT SET (absent), never off and never on', async () => {
  const f = failDefaultWrite();
  const gen = await mint();
  assert.ok(f.hits() >= 1, 'the failing write was really attempted');
  assert.equal(await hasIdentity(), true);
  assert.equal(await getActiveFingerprint(), gen.fingerprint);
  assert.ok(await loadIdentity(gen.fingerprint), 'the identity is stored');
  const read = await readVisibilityDefault(gen.fingerprint);
  assert.deepEqual(read, { state: 'absent' });
  assert.equal(describeVisibilityDefault(read), 'not-set');
});

test('G-2 the SAME state and a new contact through the real add: HIDDEN and PENDING (the default is not set), not shown', async () => {
  failDefaultWrite();
  const gen = await mint();
  const p = await someone();
  await addContact(gen.fingerprint, contactOf(p));
  const md = (await getContactByFingerprint(gen.fingerprint, p.fingerprint))?.metadata;
  assert.equal(readKnowChoice(md), 'pending');
  assert.equal(readVisibility(md), 'hidden');
  assert.equal(startKnowChoice(await readVisibilityDefault(gen.fingerprint)), 'pending');
});

test('G-3 the mint that WORKS writes ON under the SAME fingerprint it returned (the row is read back by that fingerprint), and a new contact is then SHOWN', async () => {
  const gen = await mint();
  assert.deepEqual(await readVisibilityDefault(gen.fingerprint), { state: 'ok', rec: { v: 1, value: 'on' } });
  assert.deepEqual(await readVisibilityDefault('f'.repeat(64)), { state: 'absent' }, 'no other fingerprint holds it');
  const p = await someone();
  await addContact(gen.fingerprint, contactOf(p));
  assert.equal(readVisibility((await getContactByFingerprint(gen.fingerprint, p.fingerprint))?.metadata), 'visible');
});

test('G-4 NO SILENT REPAIR: after a failed write, a lock + unlock, reads, loading the identity and adding contacts never set the default; it stays not set', async () => {
  failDefaultWrite();
  const gen = await mint();
  mock.restoreAll(); // the disk is fine again: a repair that tried would now SUCCEED, so "absent" below can only mean nothing tried
  for (let round = 0; round < 2; round += 1) {
    lockSession();
    await initSessionKey('session-pass');
    await loadIdentity(gen.fingerprint);
    await hasIdentity();
    assert.deepEqual(await readVisibilityDefault(gen.fingerprint), { state: 'absent' }, `round ${round}`);
    await addContact(gen.fingerprint, contactOf(await someone()));
  }
  assert.deepEqual(await readVisibilityDefault(gen.fingerprint), { state: 'absent' });
  assert.equal(describeVisibilityDefault(await readVisibilityDefault(gen.fingerprint)), 'not-set');
});
