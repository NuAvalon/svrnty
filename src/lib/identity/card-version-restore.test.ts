// src/lib/identity/card-version-restore.test.ts
// After a backup is restored on a new phone, contacts take the next update again, though they have seen a higher number than the backup holds.
// Run: npx tsx --test src/lib/identity/card-version-restore.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { mintFixtureOwner } from './owner-keys-test-fixture';
import { applyVerifiedContactUpdate } from '../contacts/apply-contact-update';

const NOW = Date.UTC(2026, 11, 28, 12);
before(async () => { await store.initSessionKey('card-version-restore-passphrase'); });
/** What a contact that last applied `seen` does with an update numbered `next`. */
const fate = (fp: string, seen: number, next: number): string => {
  try {
    applyVerifiedContactUpdate({ fingerprint: fp, version: seen } as never, { fingerprint: fp, version: next, epoch: 0, changed_fields: [], delta: {} } as never, new Date(NOW).toISOString());
    return 'taken';
  } catch (e) {
    return String((e as { reason?: string }).reason ?? e);
  }
};

test('CR1 a new phone, a backup made at number 5, contacts have seen 9: the first update is taken', async () => {
  const o = await mintFixtureOwner('cr-new');
  assert.equal(await store.loadIdentity(o.fingerprint), null, 'control: nothing is on this phone');
  const vault = { version: '1.0', exported_at: new Date(NOW).toISOString(), identity: { ...o.identity, card_version: 5 }, contacts: [], trustGraph: { contacts: [] }, keys: {} };
  await store.importVaultContentsReport(vault as never, o.fingerprint);
  assert.equal((await store.loadIdentity(o.fingerprint))?.card_version, 5, 'control: the backup\'s own number');
  assert.equal(fate(o.fingerprint, 9, 6), 'stale-version', 'control: a plain counter would be dropped');
  const next = (await store.bumpIdentityCardVersion(o.fingerprint, NOW))?.card_version as number;
  assert.equal(next, NOW / 1000);
  assert.equal(fate(o.fingerprint, 9, next), 'taken');
  assert.equal((await store.loadIdentity(o.fingerprint))?.card_version, next, 'stored before anything is sent');
});

test('CR2 two tabs that take a number in the same moment get two different ones', async () => {
  const o = await mintFixtureOwner('cr-tabs');
  await store.storeIdentity(o.fingerprint, { ...o.identity, card_version: 5 });
  const got = await Promise.all([1, 2, 3, 4].map(() => store.bumpIdentityCardVersion(o.fingerprint, NOW)));
  assert.deepEqual(got.map((d) => d?.card_version).sort(), [0, 1, 2, 3].map((n) => NOW / 1000 + n));
});
