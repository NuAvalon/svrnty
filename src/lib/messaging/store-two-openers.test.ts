// src/lib/messaging/store-two-openers.test.ts: the chat screen, the mail poll and a second tab can all open a brand-new notes database at the same moment. They must end up with ONE
// salt, the stored one.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initNotesStore, lockNotesStore, putThread, listThreads } from './store';

const owner = (n: number) => n.toString(16).padStart(64, '0');
const thread = (id: string) => ({ thread_id: id, kind: 'direct', participants: [], created_at: '2026-01-01T00:00:00Z', last_activity: '2026-01-01T00:00:00Z' }) as unknown as Parameters<typeof putThread>[0];

async function readableAfterTheNextUnlock(n: number, openers: number): Promise<boolean> {
  lockNotesStore();
  await Promise.all(Array.from({ length: openers }, () => initNotesStore('pw', owner(n), { reconcile: false })));
  await putThread(thread(`t${n}`));
  assert.equal((await listThreads()).length, 1, 'control: readable while the store is still open');
  lockNotesStore();
  await initNotesStore('pw', owner(n), { reconcile: false });
  return (await listThreads()).length === 1;
}

test('one opener on a new identity: what was written is there after the next unlock', async () => {
  for (let i = 1; i <= 3; i++) assert.ok(await readableAfterTheNextUnlock(i, 1));
});

for (const openers of [2, 3]) {
  test(`${openers} openers at the same moment on a new identity share one salt`, async () => {
    let missing = 0;
    for (let i = 0; i < 12; i++) if (!(await readableAfterTheNextUnlock(openers * 100 + i, openers))) missing++;
    assert.equal(missing, 0, `${missing} of 12 read back empty after the next unlock`);
  });
}

test('an existing database keeps its salt, whoever opens it', async () => {
  assert.ok(await readableAfterTheNextUnlock(900, 1));
  lockNotesStore();
  await Promise.all([initNotesStore('pw', owner(900), { reconcile: false }), initNotesStore('pw', owner(900), { reconcile: false })]);
  assert.equal((await listThreads()).length, 1);
});
