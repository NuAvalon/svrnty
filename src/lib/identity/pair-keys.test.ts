// src/lib/identity/pair-keys.test.ts
// #1105 M1b: the PAIR KEY K (one per person), stored at Admit in an owner-sealed record. Rulings: Flint 607 S2 (K only in sealed records, listed with
// its static test; the plaintext backup output scanned for K) and S3 (per pair the FIRST stored K wins; a different K is refused and reported, never
// overwritten), Flint 611 (a Remove/Block deletes the person's K in the same commit as both passes, so a re-Grow can store a fresh one: the delete is
// here, M4 calls it), Archie 610 (NOT in the vault for M1; the vault is M6, before Step 3).
// Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/pair-keys.test.ts   (the double resolves from node_modules after `npm ci`)

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  lockSession,
  clearAll,
  exportAll,
  OWNER_SEALED_SETTINGS,
  parsePairKeys,
  readPairKeys,
  getPairKey,
  setPairKey,
  deletePairKey,
  type PairKeyEntry,
} from '@/lib/identity/client-store';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import { BrowserIdentity } from '@/lib/identity/browser-identity';

const REPO = join(__dirname, '..', '..', '..');
const clientStore = (): string => readFileSync(join(REPO, 'src/lib/identity/client-store.ts'), 'utf8');
const PASS = 'pair-keys-test-passphrase';
let n = 0;
// Owners are 'NNee' repeated, peers 'NN' repeated: an owner fingerprint (it is in every row's setting KEY) can never equal a peer
// or contain a peer's needle, so a search for the peer tests the sealed VALUE, not a fixture collision (K6 tripped on owner 7 == peer 7).
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
// Keys WITH hex letters, so an upper-cased copy really differs.
const keyOf = (i: number): string => (`a${(i % 16).toString(16)}` + 'cd').repeat(16);
const unlocked = async (): Promise<void> => { await initSessionKey(PASS); };

const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64');
const toUrl = (s: string): string => s.replace(/\+/g, '-').replace(/\//g, '_');
function needles(secret: Uint8Array): string[] {
  const out: string[] = [bytesToHex(secret), bytesToHex(secret).toUpperCase(), Array.from(secret).join(',')];
  for (let k = 0; k < 3; k++) {
    const enc = b64(Buffer.concat([Buffer.alloc(k), secret])).replace(/=+$/, '');
    const cut = enc.slice(Math.ceil((k * 8) / 6), enc.length - ((k + secret.length) % 3 === 0 ? 0 : 1));
    out.push(cut, toUrl(cut));
  }
  return out;
}
const appearsIn = (haystack: unknown, secret: Uint8Array): boolean => {
  const isBytes = haystack instanceof Uint8Array || haystack instanceof ArrayBuffer;
  const bytes = isBytes ? Buffer.from(haystack instanceof ArrayBuffer ? new Uint8Array(haystack) : (haystack as Uint8Array)) : null;
  const text = bytes ? bytes.toString('latin1') + bytes.toString('base64') : JSON.stringify(haystack, (_k, v) => (v instanceof Uint8Array ? { __u8: Array.from(v) } : v));
  return (bytes ? bytes.includes(Buffer.from(secret)) : false) || needles(secret).some((x) => text.includes(x));
};
async function rawSettingsRows(): Promise<Array<{ key: string; value: unknown }>> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  } finally { db.close(); }
}
async function putRawSetting(key: string, value: unknown): Promise<void> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
const pairRowOf = async (o: string) => (await rawSettingsRows()).find((r) => r.key === `pair_keys:${o}`);

test('K0 control: the byte search finds a key in a structure, as raw bytes and as base64, and finds nothing for another', () => {
  const s = hexToBytes(keyOf(1));
  assert.ok(appearsIn({ x: keyOf(1) }, s));
  assert.ok(appearsIn({ y: b64(s) }, s));
  assert.ok(appearsIn(new Uint8Array(Buffer.concat([Buffer.alloc(5), s])), s));
  assert.equal(appearsIn({ x: keyOf(2) }, s), false);
});

test('K1 the strict reader: exact fields, a canonical person id, 64 lower-case hex, one entry per person; anything else is null', () => {
  const good: PairKeyEntry = { peer: peerOf(1), key: keyOf(1) };
  assert.notEqual(good.key.toUpperCase(), good.key);
  assert.deepEqual(parsePairKeys([good, { peer: peerOf(2), key: keyOf(2) }]), [good, { peer: peerOf(2), key: keyOf(2) }]);
  assert.deepEqual(parsePairKeys([]), []);
  const bad: unknown[] = [
    null, {}, 'x', [null], [[]], [{ ...good, extra: 1 }], [{ peer: good.peer }], [{ key: good.key }],
    [{ ...good, peer: '' }], [{ ...good, peer: good.peer.slice(2) }], [{ ...good, peer: 'AB'.repeat(32) }], [{ ...good, peer: 7 }],
    [{ ...good, key: good.key.slice(2) }], [{ ...good, key: good.key + '00' }], [{ ...good, key: good.key.toUpperCase() }], [{ ...good, key: 'g'.repeat(64) }], [{ ...good, key: null }],
    [good, { peer: good.peer, key: keyOf(3) }], // two entries for one person
  ];
  for (const [i, b] of bad.entries()) assert.equal(parsePairKeys(b), null, `bad shape #${i} refused`);
});

test('K2 store and read; FIRST K WINS (S3): a different K for the same person is a CONFLICT that writes nothing; the same K again is SAME and writes nothing', async () => {
  await unlocked();
  const o = owner();
  assert.deepEqual(await readPairKeys(o), { state: 'absent' });
  assert.equal(await getPairKey(o, peerOf(1)), null);
  assert.equal(await setPairKey(o, peerOf(1), keyOf(1)), 'stored');
  assert.equal(await setPairKey(o, peerOf(2), keyOf(2)), 'stored');
  assert.equal(await getPairKey(o, peerOf(1)), keyOf(1));
  assert.equal(await getPairKey(o, peerOf(2)), keyOf(2));
  const before = JSON.stringify(await rawSettingsRows());
  assert.equal(await setPairKey(o, peerOf(1), keyOf(9)), 'conflict');
  assert.equal(await getPairKey(o, peerOf(1)), keyOf(1), 'NEG: the first K is kept');
  assert.equal(await setPairKey(o, peerOf(1), keyOf(1)), 'same');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'neither the conflict nor the repeat wrote anything');
});

test('K3 delete (the M4 reset, Flint 611): one person only; the others stay; a fresh K can then be stored; deleting an absent person or an absent record writes NOTHING', async () => {
  await unlocked();
  const o = owner();
  await setPairKey(o, peerOf(1), keyOf(1));
  await setPairKey(o, peerOf(2), keyOf(2));
  assert.equal(await deletePairKey(o, peerOf(1)), 'deleted');
  assert.equal(await getPairKey(o, peerOf(1)), null);
  assert.equal(await getPairKey(o, peerOf(2)), keyOf(2), 'the other person is untouched');
  assert.equal(await setPairKey(o, peerOf(1), keyOf(7)), 'stored', 'after the reset a new K is accepted (re-Grow)');
  assert.equal(await getPairKey(o, peerOf(1)), keyOf(7));
  const r = await readPairKeys(o);
  assert.ok(r.state === 'ok' && !r.value.some((e) => e.key === keyOf(1)), 'NEG: the deleted K is gone from the record');
  const before = JSON.stringify(await rawSettingsRows());
  assert.equal(await deletePairKey(o, peerOf(5)), 'absent', 'a person with no K');
  const fresh = owner();
  assert.equal(await deletePairKey(fresh, peerOf(1)), 'absent', 'no record at all');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'no-op deletes wrote nothing');
  assert.equal(await pairRowOf(fresh), undefined, 'no record was created by a delete');
});

test('K4 a bad person or key is refused BEFORE anything is read or written, and the error never carries the key', async () => {
  await unlocked();
  const o = owner();
  const k = keyOf(4);
  for (const [peer, key] of [[peerOf(1).toUpperCase().replace(/[0-9]/g, 'A'), k], [peerOf(1).slice(0, 40), k], [peerOf(1), k.toUpperCase()], [peerOf(1), k.slice(2)], [peerOf(1), 'zz'.repeat(32)]] as const) {
    await assert.rejects(setPairKey(o, peer, key), (e: Error) => { assert.equal(e.message.includes(k) || e.message.includes(k.toUpperCase()), false, 'no key in the message'); return true; });
  }
  await assert.rejects(deletePairKey(o, 'AB'.repeat(32)), /canonical/);
  assert.equal(await pairRowOf(o), undefined, 'nothing written for a refused input');
});

test('K5 fail closed: locked refuses to read, write or delete; an unreadable row is reported, never read as empty; get/set never write over it; delete RESETS it (Flint 635, Archie 636)', async () => {
  await unlocked();
  const o = owner();
  await setPairKey(o, peerOf(1), keyOf(1));
  const before = JSON.stringify(await rawSettingsRows());
  lockSession();
  await assert.rejects(setPairKey(o, peerOf(2), keyOf(2)), /locked/i);
  await assert.rejects(getPairKey(o, peerOf(1)), /locked/i, 'locked: no answer, not null');
  await assert.rejects(deletePairKey(o, peerOf(1)), /locked/i);
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'refused calls changed nothing');
  await unlocked();
  const other = owner(); // a row sealed for another owner, planted under this owner's key: unreadable here
  await setPairKey(other, peerOf(5), keyOf(5));
  await putRawSetting(`pair_keys:${o}`, (await pairRowOf(other))!.value);
  assert.deepEqual(await readPairKeys(o), { state: 'unreadable' });
  const planted = JSON.stringify(await rawSettingsRows());
  await assert.rejects(getPairKey(o, peerOf(1)), /unreadable/i, 'never read as "no key"');
  await assert.rejects(setPairKey(o, peerOf(2), keyOf(2)), /unreadable/i);
  assert.equal(JSON.stringify(await rawSettingsRows()), planted, 'get and set never write over an unreadable record');
  // Remove / Block must never be stoppable by our own storage fault: the delete REPLACES the unreadable record with an empty sealed list and says so.
  assert.equal(await deletePairKey(o, peerOf(9)), 'reset', 'reset even for a person the record may not hold');
  assert.deepEqual(await readPairKeys(o), { state: 'absent' }, 'the unreadable row is gone: no K for anyone (fails closed)');
  assert.equal(await pairRowOf(o), undefined, 'deleted, not rewritten');
  assert.ok(await pairRowOf(other), 'control: the other owner\'s row is untouched');
  assert.equal(await setPairKey(o, peerOf(1), keyOf(3)), 'stored', 'a re-Grow can store a fresh K after the reset');
  assert.equal(await deletePairKey(o, peerOf(1)), 'deleted', 'and a readable record is back to the normal delete');
});

test('K6 sealed at rest and listed: the stored row holds no form of a key or a person; the record has its own reserved id in OWNER_SEALED_SETTINGS; clearAll removes it', async () => {
  await unlocked();
  const o = owner();
  await setPairKey(o, peerOf(7), keyOf(7));
  const row = await pairRowOf(o);
  assert.ok(row, 'control: the row exists');
  for (const secret of [keyOf(7), peerOf(7)]) assert.equal(appearsIn(await rawSettingsRows(), hexToBytes(secret)), false, 'no form of ' + secret.slice(0, 6));
  const rec = OWNER_SEALED_SETTINGS.find((s) => s.name === 'pair-keys');
  assert.ok(rec, 'listed');
  assert.equal(rec!.settingKey(o), `pair_keys:${o}`);
  assert.equal(new Set(OWNER_SEALED_SETTINGS.map((s) => s.recordId)).size, OWNER_SEALED_SETTINGS.length, 'its reserved id is its own');
  assert.match(clientStore(), /const PAIR_KEYS_RECORD_ID = 'trust:pair-keys';/);
  await clearAll('I understand this deletes all keys');
  await unlocked();
  assert.equal((await rawSettingsRows()).some((r) => r.key === `pair_keys:${o}`), false, 'clearAll removed the record');
});

test('K7 NO export carries K, in any form (S2): exportAll with and without keys, the sovereign plaintext backup, the encrypted backup outer bytes and decrypted; the control finds it', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Pk', email: 'pk@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  await setPairKey(fp, peerOf(1), keyOf(1));
  await setPairKey(fp, peerOf(2), keyOf(2));
  assert.equal((await readPairKeys(fp)).state, 'ok', 'keys exist to look for');
  assert.ok(appearsIn({ planted: keyOf(1) }, hexToBytes(keyOf(1))), 'control');
  const file = await bi.exportEncryptedBackup(fp, PASS);
  const structures: Record<string, unknown> = {
    plain: await exportAll(fp, false),
    withKeys: await exportAll(fp, true),
    sovereign: await bi.exportSovereignBackup(fp, true),
    encryptedFile: file,
    decrypted: await decryptBackup(file, PASS),
  };
  for (const [name, structure] of Object.entries(structures)) {
    for (const i of [1, 2]) assert.equal(appearsIn(structure, hexToBytes(keyOf(i))), false, `${name} holds no form of K`);
    assert.equal(Object.keys(structure as object).some((k) => /pair_?key/i.test(k)), false, `${name} has no key that names the pair keys`);
  }
});

test('K8 static: K is in NO vault or export path yet (M6 adds the vault, under its own review), and no console call touches the record', () => {
  const src = clientStore();
  const exportBody = src.slice(src.indexOf('export async function exportAll('), src.indexOf('\n}\n', src.indexOf('export async function exportAll(')));
  assert.ok(exportBody.length > 0);
  assert.doesNotMatch(exportBody, /pair_?key|PAIR_KEYS/i);
  const vault = readFileSync(join(REPO, 'src/lib/sync/vault.ts'), 'utf8');
  assert.doesNotMatch(vault, /pair_?key/i, 'the vault does not carry K in M1 (Archie 610: M6)');
  const block = src.slice(src.indexOf('const PAIR_KEYS_RECORD_ID'), src.indexOf('export async function deletePairKey('));
  assert.ok(block.length > 0, 'the record block exists');
  assert.doesNotMatch(block, /\bconsole\./);
});
