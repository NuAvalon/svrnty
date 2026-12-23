// src/lib/contacts/exportable-store.test.ts
// The real store (fake-indexeddb, a test double: the browser run is not covered here): a REMOVED contact is not in the list the export reads, and a BLOCKED one that is still in the book is
// left out and counted. Complements exportable.test.ts, which runs the rules on plain records.
// Run: NODE_PATH=<a node_modules that has fake-indexeddb> npx tsx --test src/lib/contacts/exportable-store.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initSessionKey, addContact, removeContact, getAllContacts, updateContact } from '@/lib/identity/client-store';
import { exportable } from './exportable';

const OWNER = 'ab'.repeat(32);
const person = (i: number, over: Record<string, unknown> = {}) =>
  ({ name: `Store${i}`, email: `s${i}@example.org`, public_key: '', fingerprint: '', trust_level: 'known', ...over }) as never;

test('S1 a removed contact is gone from the list the export reads; a blocked one is still there and is left out and counted; the kept ones are the rest', async () => {
  await initSessionKey('exportable-store-test-passphrase');
  const keep = await addContact(OWNER, person(1));
  const blocked = await addContact(OWNER, person(2));
  const removed = await addContact(OWNER, person(3));
  await updateContact(blocked.id, { blocked: true } as never);
  await removeContact(removed.id);
  const all = await getAllContacts(OWNER);
  assert.deepEqual(all.map((c) => c.name).sort(), ['Store1', 'Store2'], 'the removed contact is not in the store list; the blocked one is');
  const r = exportable(all, 'book');
  assert.deepEqual(r.records.map((c) => c.name), ['Store1']);
  assert.equal(r.leftOut, 1, 'only the blocked one is counted: the removed one is simply absent');
  assert.equal(r.records[0].id, keep.id);
});
