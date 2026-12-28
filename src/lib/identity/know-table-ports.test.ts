// src/lib/identity/know-table-ports.test.ts
// Gate for createKnowTablePorts: the received Know tables over the real client-store against fake-indexeddb (a test double: real-browser
// behaviour is not covered here). The store's own rules are tested in know-table-store.test.ts; this file shows the real wiring of it:
// rows per owner, the row-id key, and that a locked session fails the call instead of reading as a damaged row.
// What the last line does NOT show: that the port's own unlocked() is wired. With the session locked before the call, the row-id key refuses first;
// unlocked() only decides for a lock that lands mid-call, and that case is tested with ports in memory (know-table-store.test.ts).
// Run: npx tsx --test src/lib/identity/know-table-ports.test.ts
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createKnowTablePorts, initSessionKey, lockSession } from '@/lib/identity/client-store';

const PASS = 'know-table-ports-test-passphrase';
const O1 = 'a1'.repeat(32), O2 = 'b2'.repeat(32);
const A = '12'.repeat(32), B = 'fe'.repeat(32);

test('real store: a row is made once per contact and per owner, a forgotten row can be made again, and a locked session fails the call', async () => {
  await initSessionKey(PASS);
  assert.equal(await createKnowTablePorts(O1).open(A), 'opened');
  assert.equal(await createKnowTablePorts(O1).open(A), 'present', 'a second store over the same records sees the row');
  assert.equal(await createKnowTablePorts(O1).open(B), 'opened', 'another contact has their own row');
  assert.equal(await createKnowTablePorts(O2).open(A), 'opened', 'another owner has their own rows');
  assert.equal(await createKnowTablePorts(O1).tableOf(A), null, 'an opened row holds no table');
  await createKnowTablePorts(O1).forget(A);
  assert.equal(await createKnowTablePorts(O1).open(A), 'opened', 'forgotten, then made again');
  assert.equal(await createKnowTablePorts(O2).open(A), 'present', 'the other owner\'s row was not touched');
  // Locked: the call fails with the store's own error; it never answers, and never treats the row as damaged.
  const held = createKnowTablePorts(O1);
  lockSession();
  await assert.rejects(held.open(A), { name: 'KnowTableError', code: 'storage' });
  await assert.rejects(createKnowTablePorts(O1).open(A));
});
