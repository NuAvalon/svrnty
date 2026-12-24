// src/lib/identity/consumed-answers-export.test.ts: M2, the used-answer record. On a restored device the Gate's intake is what stops an OLD answer: no issued code is held there,
// so the answer is dropped before any hold. That holds only while NO export, backup or vault carries the issued codes (or the consumed answers). This test turns red the day a
// "keep my invites across a restore" change starts carrying them, instead of quietly reopening a rollback to an old pair key.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  initSessionKey, exportAll, commitExtra, OWNER_SEALED_SETTINGS, recordIssuedGrowCode, recordAcceptedJoiner, giverSetRows,
} from '@/lib/identity/client-store';
import { casRetry } from '@/lib/identity/contact-cas';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { createKeyVault, decryptVault, type PrivateKeyBundle } from '@/lib/crypto/recovery';

const PASS = 'consumed-answers-test-passphrase';
const CODE = 'zqcode' + 'x'.repeat(10) + 'qz'; // distinctive, searchable
const NONCE = 'zqnonce' + 'y'.repeat(10) + 'qz';
const peer = '5c'.repeat(32);

async function rawSettingKeys(): Promise<string[]> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    const rows = await new Promise<Array<{ key: string }>>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
    return rows.map((r) => r.key);
  } finally { db.close(); }
}

test('no export or backup carries the issued codes or the consumed answers (the restore layer for the used-answer refusal)', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Ca', email: 'ca@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  await initSessionKey(PASS);
  await recordIssuedGrowCode(fp, CODE, 1);
  await recordAcceptedJoiner(fp, CODE, peer);
  const set = { pass: 'a1'.repeat(32), passId: 'b2'.repeat(16), seq: 1, mailboxId: 'mbx2_' + 'c3'.repeat(32), pairKey: 'd4'.repeat(32) };
  await casRetry('consumed-answers-test', () => commitExtra(() => giverSetRows(fp, { fingerprint: peer, inviteNonce: NONCE, publicKeyArmored: 'unused' }, set, () => {})));
  // controls: both are really at rest on this device
  const keys = await rawSettingKeys();
  assert.ok(keys.includes(`atrest:codes:${fp}`), 'control: the sealed issued codes row exists');
  assert.ok(keys.includes(`consumed_answers:${fp}`), 'control: the consumed answers row exists');
  const rec = OWNER_SEALED_SETTINGS.find((s) => s.name === 'consumed-answers');
  assert.equal(rec?.settingKey(fp), `consumed_answers:${fp}`);
  const exported = JSON.stringify([await exportAll(fp, false), await exportAll(fp, true), await bi.exportSovereignBackup(fp, true)]);
  for (const needle of [CODE, NONCE, 'issued_grow_codes', 'atrest:codes', 'atrest:gate', 'consumed_answers', 'gate:consumed-answers']) assert.equal(exported.includes(needle), false, 'no export carries ' + needle);
  assert.ok(JSON.stringify({ c: CODE }).includes(CODE), 'control: the search finds a planted code');
});

test('the key vault carries exactly the key bundle it is given (nothing from the settings store)', async () => {
  const bundle = { classical_private_key: 'k', classical_passphrase: 'p', pq_signing_secret_key: 's', pq_kem_secret_key: 'm' } as unknown as PrivateKeyBundle;
  const { vault, masterSecret } = await createKeyVault(bundle, 2, 3, 'f'.repeat(64));
  const back = await decryptVault(vault, masterSecret);
  assert.deepEqual(Object.keys(back).sort(), Object.keys(bundle).sort(), 'the vault holds the bundle and nothing else');
  assert.equal(JSON.stringify(vault).includes('issued_grow_codes') || JSON.stringify(vault).includes('consumed'), false);
});
