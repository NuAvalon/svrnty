// src/lib/identity/inbox-queue-backup.test.ts
// A row of the queue of fetched letters rides in no export and no backup. In a file of its own because a real backup derives a real key, which takes most of a minute.
//   npx tsx --test src/lib/identity/inbox-queue-backup.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { exportAll, getInboxQueue, initSessionKey, issueGatePass, passBookForPage } from '@/lib/identity/client-store';

const PASS = 'inbox-queue-backup-test-passphrase';
const ANN = 'a1'.repeat(32);

test('Q25 no export and no backup holds a queue row, in any form (the control finds it on the disk)', async () => {
  await initSessionKey(PASS);
  const bi = new BrowserIdentity();
  const { fingerprint: o } = await bi.generateIdentity({ name: 'Queue', email: 'queue@example.com' } as never, { unlockPassphrase: PASS });
  const { passId } = await issueGatePass(o, ANN);
  const saved = await getInboxQueue(o).append({
    letters: [{ env: 'envelope-id-to-look-for', who: ANN, passId, at: 1, body: new TextEncoder().encode('waiting'), nonce: crypto.getRandomValues(new Uint8Array(16)), keepUntilEpoch: 110 }],
    nowEpoch: 100, book: (await passBookForPage(o)).row, limits: { letters: 10, bytes: 1e6, shareLetters: 10, shareBytes: 1e6 },
  });
  assert.deepEqual(saved, { end: 'done', answers: ['saved'], number: 1 });
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  const rows = await new Promise<Array<{ key: string; value: string }>>((ok, no) => { const q = db.transaction('settings').objectStore('settings').getAll(IDBKeyRange.bound('inq', 'inq\uffff')); q.onsuccess = () => ok(q.result); q.onerror = () => no(q.error); });
  db.close();
  assert.equal(rows.length, 2, 'control: the page and the state are on the disk');
  const sealed = rows.map((r) => (JSON.parse(r.value) as { ciphertext: string }).ciphertext.slice(0, 40));
  const forms: Record<string, unknown> = { plain: await exportAll(o, false), withKeys: await exportAll(o, true), encrypted: await decryptBackup((await bi.exportEncryptedBackup(o, PASS)) as never, PASS) };
  for (const [name, form] of Object.entries(forms)) {
    const all = JSON.stringify(form);
    assert.ok(all.includes(o), `${name}: control, it is this owner's`);
    for (const needle of ['inq:', 'inq_state', 'envelope-id-to-look-for', ...sealed]) assert.ok(!all.includes(needle), `${name}: ${needle}`);
  }
});
