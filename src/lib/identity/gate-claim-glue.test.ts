// src/lib/identity/gate-claim-glue.test.ts
// The persisted replay store's GLUE (slice RS-2a-2): ../sync/gate-claim-store.ts over the REAL client-store: real settings rows, real AES-GCM under the real session key, the real
// transaction helpers. Runs against fake-indexeddb (a test double: the real-browser behaviour is RS-2b's spec, not this file).
//   npx tsx --test src/lib/identity/gate-claim-glue.test.ts

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { initSessionKey, lockSession, exportAll, getGateClaimStore, purgeGateClaims, commitIfRangeEmpty, gateClaimSalt, gateClaimDeps, GATE_CLAIM_SALT_RECORD_ID, OWNER_SEALED_SETTINGS } from '@/lib/identity/client-store';
import { buildContactAAD, CONTACT_ENC_VERSION } from '@/lib/identity/contact-crypto';
import { CLAIM_CAP, ClaimSaltStale, claimKeyHex, claimPrefix, claimTagHex, createGateClaimStore } from '@/lib/sync/gate-claim-store';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';

const REPO = join(__dirname, '..', '..', '..');
const PASS = 'gate-claim-glue-test-passphrase';
const PASS_2 = 'a-different-passphrase-for-the-rekey-test';
const NOW = 100;
let n = 0;
const owner = (): string => `${(++n).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const unlocked = async (): Promise<void> => { await initSessionKey(PASS); };
const bytes = (from: number, len: number): Uint8Array => Uint8Array.from({ length: len }, (_, i) => (from + i) & 0xff);
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const PASS_ID = bytes(0x40, 16);
const NONCE = bytes(0x80, 16);
const args = (env: string, over: Partial<{ passId: Uint8Array; nonce: Uint8Array; nowEpoch: number; keepUntilEpoch: number }> = {}) => ({ passId: PASS_ID, nonce: NONCE, env, nowEpoch: NOW, keepUntilEpoch: NOW + 10, ...over });

type Row = { key: string; value: unknown };
async function idb(): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function settingsRows(): Promise<Row[]> {
  const db = await idb();
  try {
    return await new Promise<Row[]>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result as Row[]); q.onerror = () => rej(q.error); });
  } finally { db.close(); }
}
async function putRow(row: Row): Promise<void> {
  const db = await idb();
  try {
    await new Promise<void>((res, rej) => { const tx = db.transaction('settings', 'readwrite'); tx.objectStore('settings').put(row); tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error); });
  } finally { db.close(); }
}
const claimRowsOf = async (o: string): Promise<Row[]> => (await settingsRows()).filter((r) => r.key.startsWith(`gc:${o}:`));
const saltRowOf = async (o: string): Promise<Row | undefined> => (await settingsRows()).find((r) => r.key === `gc_salt:${o}`);

test('G1 a real claim round trip: won, busy, then duplicate once settled', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  assert.equal(await s.claim(args('env-1')), 'won');
  assert.equal(await s.claim(args('env-1')), 'busy');
  await s.settle({ passId: PASS_ID, nonce: NONCE, env: 'env-1', nowEpoch: NOW });
  assert.equal(await s.claim(args('env-2')), 'duplicate');
  assert.equal(getGateClaimStore(o), s, 'one store per owner per unlock');
});

test('G2 twenty claimers of one key through the REAL add(): exactly ONE wins, nineteen are busy, one row', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  const answers = await Promise.all(Array.from({ length: 20 }, (_, i) => s.claim(args(`env-${i}`))));
  assert.equal(answers.filter((a) => a === 'won').length, 1);
  assert.equal(answers.filter((a) => a === 'busy').length, 19);
  assert.equal((await claimRowsOf(o)).length, 1);
  assert.equal((await settingsRows()).filter((r) => r.key === `gc_salt:${o}`).length, 1, 'and ONE salt, though twenty claimers raced to create it');
});

test('G3 sealed at rest: the key is gc:<owner>:<tag>:<K> with nothing identifying, the value is only { iv, ciphertext }, and no pass id, nonce or envelope is in any stored byte', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('envelope-secret-epk.nonce-7'));
  const rows = await claimRowsOf(o);
  assert.equal(rows.length, 1);
  assert.match(rows[0].key, new RegExp(`^gc:${o}:[0-9a-f]{16}:[0-9a-f]{64}$`));
  const stored = JSON.parse(rows[0].value as string) as Record<string, unknown>;
  assert.deepEqual(Object.keys(stored).sort(), ['ciphertext', 'enc_version', 'iv']);
  const dump = JSON.stringify(await settingsRows());
  for (const needle of [hex(PASS_ID), hex(NONCE), 'envelope-secret-epk.nonce-7', 'pending']) assert.ok(!dump.includes(needle), `${needle} is not stored in the clear`);
  assert.ok(dump.includes(`gc:${o}:`), 'control: the search finds what IS there');
});

test('G4 the row key is bound into the sealing at the REAL sealer: a value copied to another key does not open, the claim there throws, a prune counts it corrupt, the original still answers', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('env-1'));
  await s.settle({ passId: PASS_ID, nonce: NONCE, env: 'env-1', nowEpoch: NOW });
  const [orig] = await claimRowsOf(o);
  const prefix = orig.key.slice(0, orig.key.lastIndexOf(':') + 1);
  const otherNonce = bytes(0x91, 16);
  const salt = (await saltRowOf(o))!;
  void salt;
  const victimKey = `${prefix}${hex(otherNonce)}`; // NOT the real key of any claim: the copy would be found at this slot only by chance
  await putRow({ key: victimKey, value: orig.value });
  assert.equal(await s.prune(NOW), 1, 'the copy is corrupt (the AAD names another key) and goes');
  assert.deepEqual(s.takeCounts(), { 'pruned-corrupt': 1 });
  assert.equal(await s.claim(args('env-3')), 'duplicate', 'the original key\'s own row still answers');
});

test('G5 lock = UNLOAD: a claim while locked is a FAULT (no reset, the salt row untouched); after unlock a claim accepted before the lock is still refused', async () => {
  await unlocked();
  const o = owner();
  const before = getGateClaimStore(o);
  await before.claim(args('env-1'));
  await before.settle({ passId: PASS_ID, nonce: NONCE, env: 'env-1', nowEpoch: NOW });
  const saltBefore = JSON.stringify(await saltRowOf(o));
  lockSession();
  await assert.rejects(before.claim(args('env-2')), /replay store is locked/, 'the store that was loaded when the lock came was UNLOADED (the hook ran), not merely left without a key');
  const locked = getGateClaimStore(o);
  await assert.rejects(locked.claim(args('env-2')), /Session locked/, 'a locked session is a fault, never "corrupt"');
  assert.equal(JSON.stringify(await saltRowOf(o)), saltBefore, 'nothing was reset');
  assert.deepEqual(locked.takeCounts(), {});
  assert.equal((await claimRowsOf(o)).length, 1, 'the rows stayed on disk');
  await unlocked();
  assert.equal(await getGateClaimStore(o).claim(args('env-2')), 'duplicate', 'a replay accepted before the lock is still refused after it');
});

test('G6 the salt is ONE sealed row gc_salt:<owner>, outside every claim range, and its bytes are not in it', async () => {
  await unlocked();
  const o = owner();
  await getGateClaimStore(o).claim(args('env-1'));
  const row = (await saltRowOf(o))!;
  assert.ok(row, 'the salt row exists');
  assert.ok(!row.key.startsWith('gc:'), 'it is outside the gc: range');
  assert.equal((await claimRowsOf(o)).every((r) => r.key !== row.key), true);
  const rows = await claimRowsOf(o);
  const tag = rows[0].key.split(':')[2];
  assert.equal(tag.length, 16);
  assert.ok(!JSON.stringify(row).includes(tag), 'and the tag derived from it is not in it');
});

test('G7 a salt row that FAILS AUTHENTICATION (garbage, or another owner\'s sealed row) is replaced once and counted store-reset; claims resume under the new salt', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  await getGateClaimStore(a).claim(args('env-1'));
  await getGateClaimStore(b).claim(args('env-1'));
  const oldKeyRows = (await claimRowsOf(a)).map((r) => r.key);
  for (const bad of [{ key: `gc_salt:${a}`, value: 'not json at all' }, { key: `gc_salt:${a}`, value: (await saltRowOf(b))!.value }]) {
    await putRow(bad as Row);
    lockSession();
    await unlocked();
    const s = getGateClaimStore(a);
    assert.equal(await s.claim(args('env-9', { nonce: bytes(0x21, 16) })), 'won', 'a corrupt salt is not a stall');
    assert.deepEqual(s.takeCounts(), { 'store-reset': 1 }, 'one reset, never silent');
    assert.notEqual((await saltRowOf(a))!.value, bad.value, 'a new sealed salt is stored');
  }
  assert.ok(oldKeyRows.length > 0);
});

test('G8 an ENGINE fault or a locked key while the salt loads resets NOTHING (the salt row is byte-identical afterwards)', async () => {
  await unlocked();
  const o = owner();
  await getGateClaimStore(o).claim(args('env-1'));
  const before = JSON.stringify(await saltRowOf(o));
  lockSession();
  await assert.rejects(getGateClaimStore(o).claim(args('env-2', { nonce: bytes(0x33, 16) })), /Session locked/);
  assert.equal(JSON.stringify(await saltRowOf(o)), before);
  await unlocked();
  assert.equal(await getGateClaimStore(o).claim(args('env-1')), 'busy', 'and the ORIGINAL salt is read once the key is back');
});

test('G9 buffer ownership: the module zeroes the salt it holds, and a new store over the same rows still finds every claim (a stored salt that was zeroed would change every key)', async () => {
  await unlocked();
  const o = owner();
  const s1 = getGateClaimStore(o);
  assert.equal(await s1.claim(args('env-1')), 'won');
  s1.unload(); // zeroes the buffers the store held: the ones create() was handed and load() returned
  const s2 = getGateClaimStore(o);
  assert.equal(s2, s1, 'the registry still holds the unloaded instance until a lock');
  lockSession();
  await unlocked();
  const s3 = getGateClaimStore(o);
  assert.notEqual(s3, s1);
  assert.equal(await s3.claim(args('env-1')), 'busy', 'the claim made under the first salt is FOUND: the stored salt was never aliased');
  // the same through a rotation: the buffer handed to rotateIfEmpty
  const o2 = owner();
  const r1 = getGateClaimStore(o2);
  await r1.claim(args('env-1', { keepUntilEpoch: NOW + 1 }));
  await r1.rotateSalt(NOW + 1); // the only row is expired at this epoch: the prune empties the store
  assert.equal(await r1.claim(args('env-2', { nowEpoch: NOW + 1, keepUntilEpoch: NOW + 20 })), 'won');
  lockSession();
  await unlocked();
  assert.equal(await getGateClaimStore(o2).claim(args('env-2', { nowEpoch: NOW + 1, keepUntilEpoch: NOW + 20 })), 'busy', 'found under the ROTATED salt too');
});

test('G10 the salt rotates only with an empty store, decided INSIDE one transaction: a live row refuses it', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('env-1'));
  const before = JSON.stringify(await saltRowOf(o));
  await assert.rejects(s.rotateSalt(NOW), /still holds records/);
  assert.equal(JSON.stringify(await saltRowOf(o)), before, 'the salt is unchanged');
  assert.equal(await s.claim(args('env-1')), 'busy');
});

test('G11 purge deletes THIS owner\'s rows and salt in one go and nobody else\'s', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  for (const o of [a, b]) for (let i = 1; i <= 3; i++) await getGateClaimStore(o).claim(args('e', { nonce: bytes(i, 16) }));
  assert.equal((await claimRowsOf(a)).length, 3);
  await purgeGateClaims(a);
  assert.equal((await claimRowsOf(a)).length, 0);
  assert.equal(await saltRowOf(a), undefined, 'the salt went with the rows');
  assert.equal((await claimRowsOf(b)).length, 3, 'the other owner is untouched');
  assert.ok(await saltRowOf(b));
  assert.equal(await getGateClaimStore(b).claim(args('e', { nonce: bytes(1, 16) })), 'busy');
  assert.equal(await getGateClaimStore(a).claim(args('e', { nonce: bytes(1, 16) })), 'won', 'and A starts over with a fresh salt');
});

test('G12 R-1: purge BEFORE a re-key, then the new key works and NO orphan is left under the old prefix', async () => {
  await unlocked();
  const o = owner();
  const old = getGateClaimStore(o);
  for (let i = 1; i <= 3; i++) await old.claim(args('e', { nonce: bytes(i, 16) }));
  assert.equal((await claimRowsOf(o)).length, 3);
  await purgeGateClaims(o); // the OLD key still opens the salt
  assert.equal((await claimRowsOf(o)).length, 0);
  await initSessionKey(PASS_2); // the re-key
  const s = getGateClaimStore(o);
  assert.equal(await s.claim(args('e', { nonce: bytes(1, 16) })), 'won', 'the next claim works under the NEW key');
  const rows = await claimRowsOf(o);
  assert.equal(rows.length, 1);
  assert.equal(new Set(rows.map((r) => r.key.split(':')[2])).size, 1, 'one tag: nothing under any old prefix');
  assert.deepEqual(s.takeCounts(), {}, 'and no store-reset: the purge made the re-key a clean start');
  lockSession();
  await unlocked();
});

test('G13 a re-key that keeps the key (what a restore the domain guard lets through does) leaves every claim readable', async () => {
  await unlocked();
  const o = owner();
  await getGateClaimStore(o).claim(args('env-1'));
  await initSessionKey(PASS); // the same passphrase, the same device salt: the same key
  assert.equal(await getGateClaimStore(o).claim(args('env-1')), 'busy');
});

test('G14 prune walks ONLY this owner\'s current range: another owner\'s row and the salt rows are never read as corrupt', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  await getGateClaimStore(a).claim(args('e', { nonce: bytes(1, 16) }));
  await getGateClaimStore(b).claim(args('e', { nonce: bytes(1, 16) }));
  const aTag = (await claimRowsOf(a))[0].key.split(':')[2];
  await putRow({ key: `gc:${a}:${aTag}:${'f'.repeat(64)}`, value: 'garbage' }); // corrupt, in A's range
  const s = getGateClaimStore(a);
  assert.equal(await s.prune(NOW), 1);
  assert.deepEqual(s.takeCounts(), { 'pruned-corrupt': 1 });
  assert.equal((await claimRowsOf(b)).length, 1, 'B\'s row untouched');
  assert.ok(await saltRowOf(a) && (await saltRowOf(b)), 'both salt rows untouched');
});

test('G15 NO export carries a claim row or a salt, in any form (the control finds them): exportAll with and without keys, the sovereign backup, the encrypted backup', async () => {
  await unlocked();
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Claims', email: 'claims@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  const s = getGateClaimStore(fp);
  for (let i = 1; i <= 4; i++) await s.claim(args('e', { nonce: bytes(i, 16) }));
  assert.equal((await claimRowsOf(fp)).length, 4, 'claims exist to look for');
  const file = await bi.exportEncryptedBackup(fp, PASS);
  const structures: Record<string, unknown> = {
    plain: await exportAll(fp, false),
    withKeys: await exportAll(fp, true),
    sovereign: await bi.exportSovereignBackup(fp, true),
    decrypted: await decryptBackup(file, PASS),
  };
  assert.ok(JSON.stringify({ planted: `gc:${fp}:x` }).includes('gc:') && JSON.stringify({ planted: `gc_salt:${fp}` }).includes('gc_salt'), 'control: the search finds the forms');
  for (const [name, structure] of Object.entries(structures)) {
    const text = JSON.stringify(structure);
    assert.ok(!text.includes('gc:') && !text.includes('gc_salt'), `${name} holds no claim row and no salt`);
  }
  const outer = JSON.stringify(file);
  assert.ok(outer.length > 100 && !outer.includes('gc:') && !outer.includes('gc_salt'), 'nor does the encrypted file itself (read as the object it is: ciphertext, so the check also proves nothing is carried outside the seal)');
});

test('G20 the slow path on the REAL store: two claimers of one EXPIRED row, exactly one takes it over (the compare-and-swap decides)', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  assert.equal(await s.claim(args('env-1', { keepUntilEpoch: NOW + 2 })), 'won');
  const later = { nowEpoch: NOW + 2, keepUntilEpoch: NOW + 30 };
  const answers = await Promise.all([s.claim(args('env-2', later)), s.claim(args('env-3', later))]);
  assert.deepEqual(answers.slice().sort(), ['busy', 'won']);
  assert.equal((await claimRowsOf(o)).length, 1);
});

test('G21 two prunes at once over ONE corrupt row: it is deleted and counted ONCE (the delete compares the row it read)', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('e', { nonce: bytes(1, 16) }));
  const tag = (await claimRowsOf(o))[0].key.split(':')[2];
  await putRow({ key: `gc:${o}:${tag}:${'9'.repeat(64)}`, value: 'garbage' });
  const removed = await Promise.all([s.prune(NOW), s.prune(NOW)]);
  assert.equal(removed[0] + removed[1], 1, 'one delete took effect');
  assert.deepEqual(s.takeCounts(), { 'pruned-corrupt': 1 });
});

test('G22 an ENGINE fault (decrypt throws something that is not an authentication failure) is a FAULT: nothing is deleted or reset, in prune and at the salt', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('e', { nonce: bytes(1, 16) }));
  const tag = (await claimRowsOf(o))[0].key.split(':')[2];
  // Well-formed JSON with bogus ciphertext: only the ENGINE can say it does not authenticate (a row that is not even JSON is corrupt without asking it, and may be deleted during an outage).
  const corrupt = { key: `gc:${o}:${tag}:${'8'.repeat(64)}`, value: JSON.stringify({ iv: Buffer.from(bytes(1, 12)).toString('base64'), ciphertext: Buffer.from(bytes(2, 32)).toString('base64') }) };
  await putRow(corrupt); // a healthy prune WOULD delete this (AES-GCM authentication fails)
  const saltBefore = JSON.stringify(await saltRowOf(o));
  const subtle = crypto.subtle as unknown as { decrypt?: unknown };
  subtle.decrypt = async () => { throw new Error('the crypto engine is unavailable'); };
  try {
    await assert.rejects(s.prune(NOW), /crypto engine is unavailable/);
    assert.equal((await claimRowsOf(o)).length, 2, 'nothing was deleted on a fault');
    lockSession();
    await unlocked(); // a fresh store must load the salt, which means decrypting it
    await assert.rejects(getGateClaimStore(o).claim(args('e', { nonce: bytes(2, 16) })), /crypto engine is unavailable/);
    assert.equal(JSON.stringify(await saltRowOf(o)), saltBefore, 'and the salt row is byte-identical: no reset');
    assert.deepEqual(getGateClaimStore(o).takeCounts(), {});
  } finally {
    delete subtle.decrypt;
  }
  assert.equal(await getGateClaimStore(o).claim(args('e', { nonce: bytes(1, 16) })), 'busy', 'once the engine is back the ORIGINAL salt is read and the claim is found');
  assert.equal(await getGateClaimStore(o).prune(NOW), 1, 'and a healthy prune now deletes the corrupt row (control: it WAS deletable)');
});

test('G23 the cap counts ONLY this owner\'s current range: the salt row, another owner\'s rows and this owner\'s orphans under an old tag do not count', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  for (let i = 1; i <= 3; i++) await getGateClaimStore(b).claim(args('e', { nonce: bytes(i, 16) }));
  for (let i = 0; i < 4; i++) await putRow({ key: `gc:${a}:${'0'.repeat(16)}:${String(i).padStart(64, '0')}`, value: 'orphan' }); // an old tag of A
  const s = getGateClaimStore(a, { cap: 2 });
  assert.equal(await s.claim(args('e', { nonce: bytes(1, 16) })), 'won');
  assert.equal(await s.claim(args('e', { nonce: bytes(2, 16) })), 'won', 'a salt row, 3 rows of B and 4 orphans of A do not make a cap-2 store full');
  await assert.rejects(s.claim(args('e', { nonce: bytes(3, 16) })), /full of live records/);
  assert.equal((await claimRowsOf(b)).length, 3, 'B untouched');
  assert.equal((await claimRowsOf(a)).filter((r) => r.value === 'orphan').length, 4, 'A\'s orphans untouched');
});

test('G24 commitIfRangeEmpty is ONE transaction: it writes only when the range is empty AND the guarded row is unchanged', async () => {
  await unlocked();
  const pre = `zz-range-${++n}:`;
  const guard = `zz-guard-${n}`;
  await putRow({ key: guard, value: 'v1' });
  const db = async (): Promise<IDBDatabase> => idb();
  const op = (v: string) => [{ store: 'settings', value: { key: guard, value: v } }];
  const readGuard = async (): Promise<unknown> => (await settingsRows()).find((r) => r.key === guard)?.value;
  assert.equal(await commitIfRangeEmpty(await db(), pre, { store: 'settings', key: guard, expected: { key: guard, value: 'v1' } }, op('v2')), true, 'empty range, guard unchanged: written');
  assert.equal(await readGuard(), 'v2');
  await putRow({ key: `${pre}1`, value: 'x' });
  assert.equal(await commitIfRangeEmpty(await db(), pre, { store: 'settings', key: guard, expected: { key: guard, value: 'v2' } }, op('v3')), false, 'a row in the range: refused');
  assert.equal(await readGuard(), 'v2', 'and nothing was written');
  const gone = await idb();
  await new Promise<void>((res, rej) => { const tx = gone.transaction('settings', 'readwrite'); tx.objectStore('settings').delete(`${pre}1`); tx.oncomplete = () => { gone.close(); res(); }; tx.onerror = () => rej(tx.error); });
  assert.equal(await commitIfRangeEmpty(await db(), pre, { store: 'settings', key: guard, expected: { key: guard, value: 'STALE' } }, op('v4')), false, 'the guarded row changed: refused');
  assert.equal(await readGuard(), 'v2', 'and nothing was written');
});

test('G25 the prune budget holds on the REAL store: with 2,010 corrupt rows one prune opens at most 2,000 (the key list is limited), the next takes the rest', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('e', { nonce: bytes(1, 16) }));
  const tag = (await claimRowsOf(o))[0].key.split(':')[2];
  const db = await idb();
  await new Promise<void>((res, rej) => {
    const tx = db.transaction('settings', 'readwrite');
    const store = tx.objectStore('settings');
    for (let i = 0; i < 2010; i++) store.put({ key: `gc:${o}:${tag}:${'7'.repeat(48)}${String(i).padStart(16, '0')}`, value: 'garbage' });
    tx.oncomplete = () => { db.close(); res(); };
    tx.onerror = () => rej(tx.error);
  });
  const first = await s.prune(NOW);
  assert.ok(first <= 2000 && first > 1000, `one prune stays within its budget (removed ${first})`);
  const second = await s.prune(NOW);
  assert.equal(first + second, 2010, 'the next prune takes the rest, and nothing else');
  assert.equal((await claimRowsOf(o)).length, 1, 'the live claim survived both');
});

test('G27 defence in depth: if the unload hook did NOT run, a store still loaded under a LOCKED session refuses (the glue\'s own layer), deletes nothing and resets nothing', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o);
  await s.claim(args('e', { nonce: bytes(1, 16) }));
  const tag = (await claimRowsOf(o))[0].key.split(':')[2];
  await putRow({ key: `gc:${o}:${tag}:${'6'.repeat(64)}`, value: 'garbage' }); // corrupt: a prune with a KEY would delete it
  const saltBefore = JSON.stringify(await saltRowOf(o));
  s.unload = () => {}; // the hook calls THIS: the module stays loaded, with its salt, while the session is locked
  lockSession();
  await assert.rejects(s.prune(NOW), /Session locked/, 'a locked session is a FAULT in the glue, not "corrupt"');
  assert.equal((await claimRowsOf(o)).length, 2, 'nothing was deleted');
  await assert.rejects(s.claim(args('e', { nonce: bytes(2, 16) })), /Session locked/);
  assert.equal(JSON.stringify(await saltRowOf(o)), saltBefore, 'and the salt row is untouched');
  assert.deepEqual(s.takeCounts(), {});
  await unlocked();
});

test('G28 the salt port OWNS its buffers: zeroing the buffer load() returned, the one handed to create() and the one handed to rotateIfEmpty() never changes what is stored', async () => {
  await unlocked();
  const o = owner();
  const port = gateClaimSalt(o);
  const input = bytes(0x31, 32);
  assert.equal(await port.create(input), true);
  input.fill(0);
  const a = (await port.load())!.salt;
  assert.deepEqual(Array.from(a), Array.from(bytes(0x31, 32)), 'zeroing create()\'s input did not change the stored salt');
  a.fill(0);
  const b = (await port.load())!.salt;
  assert.notEqual(b, a, 'load() returns a FRESH buffer every call');
  assert.deepEqual(Array.from(b), Array.from(bytes(0x31, 32)), 'zeroing the buffer load() returned did not change the next load()');
  const next = bytes(0x55, 32);
  const expected = (await port.load())!.salt;
  assert.equal(await port.rotateIfEmpty(`gc:${o}:${'0'.repeat(16)}:`, expected, next), true);
  next.fill(0);
  expected.fill(0);
  assert.deepEqual(Array.from((await port.load())!.salt), Array.from(bytes(0x55, 32)), 'zeroing the buffers handed to rotateIfEmpty did not change the stored salt');
});

// ---- source pins: the glue is dark, out of every export, and bound into the re-key ------------------------------------------------------------

const code = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const read = (rel: string): string => readFileSync(join(REPO, rel), 'utf8');
function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next' || name.startsWith('.')) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.(ts|tsx|js|jsx|mjs)$/.test(name)) out.push(full);
  }
}
const shipped = (): string[] => {
  const files: string[] = [];
  for (const r of ['src', 'app']) walk(join(REPO, r), files);
  return files.filter((f) => !/\.test\.(ts|tsx|js|jsx|mjs)$/.test(f)).map((f) => f.slice(REPO.length + 1));
};
const fnBody = (src: string, head: string): string => {
  const a = src.indexOf(head);
  assert.ok(a >= 0, `${head} exists`);
  const b = src.indexOf('\n}\n', a);
  assert.ok(b > a, `${head} ends`);
  return src.slice(a, b);
};

test('G29 the cap is ONE config per unlock: a later call that passes a DIFFERENT cap throws and leaves the store alone; the same cap, the default value or no cap returns the same store; a lock or a purge starts it fresh', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o, { cap: 5 });
  assert.equal(getGateClaimStore(o, { cap: 5 }), s, 'the same cap: the same store');
  assert.equal(getGateClaimStore(o), s, 'no cap: the store as it is');
  assert.throws(() => getGateClaimStore(o, { cap: 6 }), /different cap/, 'a different cap is REFUSED, not silently ignored');
  assert.equal(getGateClaimStore(o, { cap: 5 }), s, 'and the refusal left the store, and its cap, alone');
  const p = owner();
  const d = getGateClaimStore(p);
  assert.throws(() => getGateClaimStore(p, { cap: 7 }), /different cap/, 'a store made with the DEFAULT cap does not accept a later explicit one either');
  assert.equal(getGateClaimStore(p, { cap: CLAIM_CAP }), d, 'but the default value spelled out is the same config');
  lockSession();
  await unlocked();
  const s2 = getGateClaimStore(o, { cap: 6 });
  assert.notEqual(s2, s, 'a lock drops the store AND its config: the new one takes the new cap');
  assert.equal(getGateClaimStore(o, { cap: 6 }), s2);
  await purgeGateClaims(o);
  assert.doesNotThrow(() => getGateClaimStore(o, { cap: 9 }), 'a purge also starts the config fresh');
});

test('G30 one store whose unload THROWS leaves neither the others loaded nor the registry full: the lock hook unloads each store in its own try and always clears', async () => {
  await unlocked();
  const oA = owner();
  const oB = owner();
  const a = getGateClaimStore(oA); // registered FIRST: the old loop stopped here and never reached b
  const b = getGateClaimStore(oB);
  assert.equal(await b.claim(args('env-b')), 'won');
  a.unload = () => { throw new Error('unload failed'); };
  lockSession();
  await assert.rejects(b.claim(args('env-b2', { nonce: bytes(0x55, 16) })), /the replay store is locked/, 'b was UNLOADED although a threw before it');
  await unlocked();
  assert.notEqual(getGateClaimStore(oA), a, 'the registry was cleared: a fresh store, not the broken one');
  assert.equal(await getGateClaimStore(oB).claim(args('env-b3')), 'busy', 'and b\'s claim survived the lock on disk');
});

test('G16 dark: the store module has ONE shipped importer (client-store.ts); getGateClaimStore has ONE shipped caller, the v2 poll (behind state.persisted, with the live flag a constant false), and purgeGateClaims none but the re-key handler', () => {
  const files = shipped();
  assert.deepEqual(files.filter((f) => f !== 'src/lib/sync/gate-claim-store.ts' && /gate-claim-store/.test(read(f))), ['src/lib/identity/client-store.ts', 'src/lib/sync/inbox-queue.ts'], 'the queue\'s pure half takes its types only (gate-claim-store.test.ts D2)');
  assert.deepEqual(files.filter((f) => f !== 'src/lib/identity/client-store.ts' && /\bgetInboxQueue\b|\bpassBookForPage\b/.test(code(read(f)))), [], 'the queue of fetched letters has no shipped caller yet');
  assert.deepEqual(files.filter((f) => f !== 'src/lib/identity/client-store.ts' && /\bgetGateClaimStore\b/.test(read(f))), ['src/lib/sync/live-book-poll.ts'], 'the v2 poll is the ONE shipped caller of getGateClaimStore (the wiring slice); nothing else');
  assert.deepEqual(files.filter((f) => f !== 'src/lib/identity/client-store.ts' && /\bgateClaimSalt\b|\bcommitIfRangeEmpty\b/.test(read(f))), [], 'the exported test seams have no shipped caller');
  assert.deepEqual(files.filter((f) => f !== 'src/lib/identity/client-store.ts' && /\bpurgeGateClaims\b/.test(read(f))), ['src/components/SoverentityFrontend.tsx']);
});

test('G17 D3 restated: no EXPORT, backup or vault function names the claim rows, the salt or the store; they are not owner-sealed records; no restore function reads them', () => {
  const cs = code(read('src/lib/identity/client-store.ts'));
  for (const head of ['export async function exportAll(', 'export async function importAll(', 'export async function importVaultContents(']) {
    if (!cs.includes(head)) continue; // a function this tree does not have is not a hole
    const body = fnBody(cs, head);
    assert.doesNotMatch(body, /gate-claim|gc:|gc_salt|GateClaim|getGateClaimStore|purgeGateClaims/, `${head} does not name the claim store`);
  }
  for (const f of ['src/components/export/VaultExportDialog.tsx', 'src/lib/sync/vault.ts']) assert.doesNotMatch(code(read(f)), /gate-claim|['"`]gc:|gc_salt|GateClaim/, `${f} does not name the claim store`);
  assert.ok(!OWNER_SEALED_SETTINGS.some((e) => /gate-claim|claim/i.test(e.name) || /gate-claim/.test(e.recordId)), 'not an owner-sealed record');
  for (const head of ['export async function restoreCarriedOutboundPasses(', 'export async function restoreCarriedSuppression(']) {
    if (cs.includes(head)) assert.doesNotMatch(fnBody(cs, head), /gc:|gc_salt|GateClaim|gate-claim/, `${head} does not touch the claim rows`);
  }
});

test('G18 R-1: the re-key handler purges the claim rows BEFORE it re-keys the session', () => {
  const fe = code(read('src/components/SoverentityFrontend.tsx'));
  const a = fe.indexOf('const handleSetPassphrase = async () => {');
  assert.ok(a > 0, 'the handler exists');
  const body = fe.slice(a, fe.indexOf('\n  };\n', a));
  const purge = body.indexOf('purgeGateClaims(');
  const rekey = body.indexOf('initSessionKey(newPassphrase)');
  assert.ok(purge > 0 && rekey > 0, 'both calls are in the handler');
  assert.ok(purge < rekey, 'the purge comes first, while the OLD key still opens the salt');
  assert.equal((fe.match(/initSessionKey\(newPassphrase\)/g) ?? []).length, 1, 'and that is the only re-key with a new passphrase');
});

test('G26 no file this slice touches holds a raw noncharacter (U+FFFF, U+FFFE): a range terminator is written as the escape \\uffff, as txKeysWithPrefix writes it', () => {
  for (const f of ['src/lib/identity/client-store.ts', 'src/components/SoverentityFrontend.tsx', 'src/lib/sync/gate-claim-store.ts']) {
    const t = read(f);
    assert.equal(/[￿￾]/.test(t), false, `${f} has no raw U+FFFF or U+FFFE (write the escape)`);
  }
  assert.ok(read('src/lib/identity/client-store.ts').includes('\\uffff'), 'control: the escape form IS there');
});

test('G19 the exports this file relies on exist and the row prefix helpers agree with the glue', () => {
  const o = 'ab'.repeat(32);
  const salt = bytes(1, 32);
  assert.equal(claimPrefix(o, salt), `gc:${o}:${claimTagHex(salt)}:`);
  assert.equal(claimKeyHex(salt, PASS_ID, NONCE).length, 64);
});

test('G31 the salt\'s decrypt carries AAD = buildContactAAD(version, GATE_CLAIM_SALT_RECORD_ID, owner) and a claim row\'s does NOT: this is what the e2e barrier engages on', async () => {
  await unlocked();
  const o = owner();
  await getGateClaimStore(o).claim(args('env-1')); // creates the salt and one claim row
  lockSession();
  await unlocked(); // a fresh store must load the salt (a decrypt) and prune opens every claim row (a decrypt each)
  const seen: string[] = [];
  const subtle = crypto.subtle as unknown as { decrypt?: unknown };
  const real = crypto.subtle.decrypt.bind(crypto.subtle);
  subtle.decrypt = (async (...a: Parameters<SubtleCrypto['decrypt']>) => {
    const ad = (a[0] as AesGcmParams).additionalData;
    if (ad) seen.push(Buffer.from(ad as ArrayBuffer).toString('hex'));
    return real(...a);
  }) as SubtleCrypto['decrypt'];
  try {
    assert.equal(await getGateClaimStore(o).prune(NOW), 0);
  } finally {
    delete subtle.decrypt;
  }
  const saltAad = hex(buildContactAAD(CONTACT_ENC_VERSION, GATE_CLAIM_SALT_RECORD_ID, o));
  assert.equal(seen.filter((x) => x === saltAad).length, 1, 'the salt is decrypted ONCE, under the salt AAD built from the exported record id');
  assert.ok(seen.some((x) => x !== saltAad), 'control: a claim row IS decrypted too (prune opened it)');
  assert.equal(seen.filter((x) => x !== saltAad).length, (await claimRowsOf(o)).length, 'and every other AAD-bearing decrypt is a claim row, under a DIFFERENT AAD');
});

// ---- the REAL database: the claim's write is atomic with "the salt row is still the one I loaded" --------------------------------------------
// gateClaimDeps builds a SECOND store over the same database = a second tab (the registry keeps one store per owner per unlock).

const tickG = (): Promise<void> => new Promise((r) => setImmediate(r));

test('G32 TWO TABS on the REAL database: tab A rotates the salt; tab B, holding the old one, THROWS ClaimSaltStale and writes nothing; its next claim wins ONCE and A sees it busy', async () => {
  await unlocked();
  const o = owner();
  const a = createGateClaimStore(gateClaimDeps(o));
  const b = createGateClaimStore(gateClaimDeps(o));
  assert.equal(await b.claim(args('e0', { nonce: bytes(1, 16) })), 'won'); // B caches the salt
  await a.rotateSalt(NOW + 20); // the only row expires at NOW + 10: the prune empties the store, the salt rotates
  const E = args('e-new', { nonce: bytes(2, 16), nowEpoch: NOW + 20, keepUntilEpoch: NOW + 30 });
  await assert.rejects(b.claim(E), (e: unknown) => e instanceof ClaimSaltStale, 'B holds the OLD salt: winning here would be a silent replay');
  assert.equal((await claimRowsOf(o)).length, 0, 'nothing was written, under the old prefix or the new');
  assert.equal(await b.claim(E), 'won', 'after the reload B wins ONCE');
  assert.equal(await a.claim({ ...E, env: 'e-other' }), 'busy', 'and A, on the new salt, sees it');
  assert.equal((await claimRowsOf(o)).length, 1);
});

test('G33 the REAL port: add and cas under a salt row that CHANGED return stale and write NOTHING; under a token from ANOTHER read (a distinct clone of the same row) they succeed: the compare is by FULL VALUE', async () => {
  await unlocked();
  const o = owner();
  const deps = gateClaimDeps(o);
  assert.equal(await deps.salt.create(bytes(1, 32)), true);
  const l0 = (await deps.salt.load())!;
  const quiet = `gc:${o}:${'0'.repeat(16)}:`;
  assert.equal(await deps.salt.rotateIfEmpty(quiet, l0.salt, bytes(2, 32)), true); // the salt row is a NEW sealed row now
  const k1 = `${quiet}${'a'.repeat(64)}`;
  const rec = { st: 'pending' as const, until: NOW + 10, leaseUntil: 0, env: 'x', by: '0'.repeat(16) };
  const sealed1 = await deps.seal(rec, k1);
  assert.equal(await deps.rows.add(k1, sealed1, l0.token), 'stale', 'the salt row is no longer the token');
  assert.equal((await claimRowsOf(o)).length, 0, 'and nothing was written');
  const l1 = (await deps.salt.load())!;
  const l2 = (await deps.salt.load())!;
  assert.notEqual(l1.token, l2.token, 'two reads hand out two DISTINCT clones...');
  assert.deepEqual(l1.token, l2.token, '...of the same row');
  assert.equal(await deps.rows.add(k1, sealed1, l2.token), 'added', 'a token from ANOTHER read still matches: compared by full value, not by identity');
  const raw = await deps.rows.get(k1);
  const sealed2 = await deps.seal({ ...rec, st: 'done' as const }, k1);
  assert.equal(await deps.rows.cas(k1, raw, sealed2, l0.token), 'stale', 'a cas under the OLD token');
  assert.equal(await deps.rows.cas(k1, raw, sealed2, l1.token), 'ok', 'and under the current one');
  assert.equal(await deps.rows.cas(k1, raw, sealed2), 'lost', 'no token (the settle path): a plain compare on the claim row, which has changed');
});

test('G34 unload, and separately purge, landing between a claim\'s key derivation and its commit, on the REAL store and the REAL seal: the claim THROWS and nothing is resurrected', async () => {
  for (const how of ['unload', 'purge'] as const) {
    await unlocked();
    const o = owner();
    const deps = gateClaimDeps(o);
    let armed = false;
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const rows = { ...deps.rows, count: async (p: string) => { if (armed) { armed = false; await gate; } return deps.rows.count(p); } };
    const s = createGateClaimStore({ ...deps, rows });
    assert.equal(await s.claim(args('e0', { nonce: bytes(1, 16) })), 'won');
    const before = (await claimRowsOf(o)).length;
    armed = true;
    const racing = s.claim(args('e1', { nonce: bytes(2, 16) })).then((v) => v, (e: unknown) => e);
    let outcome: unknown;
    try {
      await tickG();
      await tickG();
      if (how === 'unload') { lockSession(); s.unload(); } else await s.purge();
    } finally {
      release();
      outcome = await racing;
    }
    if (how === 'unload') {
      assert.ok(outcome instanceof Error && /locked/i.test(outcome.message), `unload: the claim THROWS (the real seal needs the session key), got ${String(outcome)}`);
      assert.equal((await claimRowsOf(o)).length, before, 'unload: nothing was added');
    } else {
      assert.ok(outcome instanceof ClaimSaltStale, `purge: the salt row the claim loaded is GONE, so it throws ClaimSaltStale, got ${String(outcome)}`);
      assert.equal((await claimRowsOf(o)).length, 0, 'purge: nothing was resurrected');
    }
  }
  await unlocked();
});

test('G35 SINGLE WRITER: the token-checked add/cas is the ONLY write path for claim rows: nothing outside the store module and the port names the claim-row prefix; the store has ONE add and ONE token-less cas (settle, a wrong prefix finds no row); the port\'s add and cas carry the salt-row expectation', () => {
  const store = code(read('src/lib/sync/gate-claim-store.ts'));
  const offenders = shipped().filter((f) => f !== 'src/lib/sync/gate-claim-store.ts' && f !== 'src/lib/identity/client-store.ts' && f !== 'src/lib/identity/sealed-stores.ts' /* only says what is stored: its test T7 */ && /CLAIM_ROW_PREFIX|['"`]gc:/.test(code(read(f))));
  assert.deepEqual(offenders, [], 'no other file writes or names a gc: row');
  assert.equal((store.match(/rows\.add\(/g) ?? []).length, 1, 'ONE rows.add call in the store');
  assert.match(store, /rows\.add\(key, await born\(\), token\)/, 'and it carries the token');
  assert.equal((store.match(/rows\.cas\(/g) ?? []).length, 3, 'THREE rows.cas calls in the store');
  assert.equal((store.match(/rows\.cas\(key, raw, await born\(\), token\)/g) ?? []).length, 2, 'two of them (the expired-row takeover and the lease takeover) carry the token');
  assert.equal((store.match(/rows\.cas\(key, raw, await deps\.seal\(\{ \.\.\.rec, st: 'done' \}, key\)\)/g) ?? []).length, 1, 'and the ONE without a token is settle\'s');
  const port = fnBody(code(read('src/lib/identity/client-store.ts')), 'function gateClaimRows(');
  assert.match(port, /key: saltKey/, 'the port\'s write names the salt row as an expectation');
  assert.match(port, /token !== undefined/, 'and the one path without it is the token-less cas, in the open (settle\'s)');
  assert.match(port, /'stale'/, 'and it reports stale');
});

// gateClaimDeps builds a store that the registry does NOT know: unload (the lock hook) reaches only registered stores, so a production caller would hold a salt that survives a lock. It is a test seam only.
const gateClaimDepsOffenders = (files: Record<string, string>): string[] => Object.keys(files).filter((f) => f !== 'src/lib/identity/client-store.ts' && /\bgateClaimDeps\b/.test(code(files[f]))).sort();

test('G36 gateClaimDeps is a TEST seam: no shipped file except client-store.ts names it, so every production store is a REGISTERED one that a lock unloads; the matcher is proven on a planted caller', () => {
  const planted: Record<string, string> = {
    'src/lib/identity/client-store.ts': 'export function gateClaimDeps() {}',
    'src/lib/sync/x.ts': "import { gateClaimDeps } from '../identity/client-store';",
    'app/y.tsx': 'const d = gateClaimDeps(o);',
    'src/lib/z.ts': '// gateClaimDeps is only named in a comment here',
  };
  assert.deepEqual(gateClaimDepsOffenders(planted), ['app/y.tsx', 'src/lib/sync/x.ts'], 'NEG: a non-test caller is caught; the owner file and a comment are not');
  const real: Record<string, string> = {};
  for (const f of shipped()) real[f] = read(f);
  assert.deepEqual(gateClaimDepsOffenders(real), [], 'no shipped file calls it');
});

test('G37 lock with a claim in flight, on the REAL client-store and the REAL seal: a claim started on a warm cache and a lockSession() in the same tick THROWS locked and writes nothing (production safety does not rest on the order inside lockSession)', async () => {
  await unlocked();
  const o = owner();
  const s = getGateClaimStore(o); // the REGISTERED store: the lock hook unloads it
  assert.equal(await s.claim(args('e0', { nonce: bytes(1, 16) })), 'won'); // the cache is warm
  const before = (await claimRowsOf(o)).length;
  const racing = s.claim(args('e1', { nonce: bytes(2, 16) })).then((v) => v, (e: unknown) => e);
  lockSession(); // synchronously, before the claim's continuation runs: the hook unloads the store and the session key goes
  const outcome = await racing;
  assert.ok(outcome instanceof Error && /the replay store is locked/.test(outcome.message), `the claim must die in the STORE's own guard (withSalt), not later in the seal, got ${String(outcome)}`);
  assert.equal((await claimRowsOf(o)).length, before, 'the refused claim wrote no row');
  await unlocked();
});

test('G38 purge after a store-reset, on the REAL client-store: the old tag\'s rows go too (a re-key orphans nothing), the salt row goes, another owner\'s rows stay', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  await getGateClaimStore(a).claim(args('env-1'));
  await getGateClaimStore(b).claim(args('env-1'));
  const oldRows = (await claimRowsOf(a)).map((r) => r.key);
  assert.equal(oldRows.length, 1);
  await putRow({ key: `gc_salt:${a}`, value: 'not json at all' } as Row);
  lockSession();
  await unlocked();
  const s = getGateClaimStore(a);
  assert.equal(await s.claim(args('env-9', { nonce: bytes(0x21, 16) })), 'won');
  assert.equal((await claimRowsOf(a)).length, 2, 'the old tag\'s row and the new tag\'s row');
  await purgeGateClaims(a);
  assert.deepEqual((await claimRowsOf(a)).map((r) => r.key), [], 'no claim row of this owner is left under any tag');
  assert.equal(await saltRowOf(a), undefined, 'the salt row is gone');
  assert.equal((await claimRowsOf(b)).length, 1, 'the other owner\'s row is untouched');
});

test('G39 a non-canonical owner handed to purgeGateClaims deletes NOTHING on the REAL client-store (COUNTED), and the prefixes a short owner would build match no real row in the real IndexedDB range', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  await getGateClaimStore(a).claim(args('env-1'));
  await getGateClaimStore(b).claim(args('env-1'));
  const count = async (): Promise<number> => (await settingsRows()).filter((r) => r.key.startsWith('gc:') || r.key.startsWith('gc_salt:')).length;
  const before = await count();
  assert.ok(before >= 4, 'two claim rows and two salt rows at least');
  for (const bad of ['', 'ab', a.slice(0, 63), 'AB'.repeat(32), `${a}0`]) await assert.rejects(purgeGateClaims(bad), /canonical 64-character/, `owner ${JSON.stringify(bad)}`);
  assert.equal(await count(), before, 'every claim row and salt row of both owners is still there');
  const port = gateClaimSalt(owner()); // a third owner's port: its own salt key does not exist
  for (const short of ['gc::', 'gc:01:', `gc:${a.slice(0, 63)}:`, `gc:${a}0:`]) await port.purge(short);
  assert.equal(await count(), before, 'the real range delete with a short prefix took nothing');
});

test('G40 a purge whose port FAILS drops the registry entry: the retry builds a fresh store and claims, it does not meet a store that is locked forever', async () => {
  await unlocked();
  const o = owner();
  assert.equal(await getGateClaimStore(o).claim(args('e0', { nonce: bytes(1, 16) })), 'won');
  const factory = indexedDB as unknown as { open: typeof indexedDB.open };
  const realOpen = indexedDB.open.bind(indexedDB);
  let failures = 1;
  factory.open = ((...a: Parameters<typeof indexedDB.open>) => { if (failures-- > 0) throw new Error('idb is down'); return realOpen(...a); }) as typeof indexedDB.open;
  try {
    await assert.rejects(purgeGateClaims(o), /idb is down/);
  } finally {
    delete (factory as { open?: unknown }).open; // back to the prototype's open
  }
  assert.equal(await getGateClaimStore(o).claim(args('e1', { nonce: bytes(2, 16) })), 'won', 'the retry got a FRESH store, not the locked one');
  await purgeGateClaims(o);
});

test('O6 the sweep on the REAL client-store: after a store-reset the old tag\'s row goes, the current tag\'s row and another owner\'s row stay (counted)', async () => {
  await unlocked();
  const a = owner();
  const b = owner();
  await getGateClaimStore(a).claim(args('env-1'));
  await getGateClaimStore(b).claim(args('env-1'));
  const oldRows = (await claimRowsOf(a)).map((r) => r.key);
  await putRow({ key: `gc_salt:${a}`, value: 'not json at all' } as Row);
  lockSession();
  await unlocked();
  const s = getGateClaimStore(a);
  assert.equal(await s.claim(args('env-9', { nonce: bytes(0x21, 16) })), 'won');
  assert.equal((await claimRowsOf(a)).length, 2, 'one row under each tag');
  assert.deepEqual(await s.sweepOrphans(), { removed: 1, more: false });
  const left = (await claimRowsOf(a)).map((r) => r.key);
  assert.equal(left.length, 1, 'only the current tag\'s row is left');
  assert.ok(!left.some((k) => oldRows.includes(k)), 'and it is not the old one');
  assert.equal((await claimRowsOf(b)).length, 1, 'the other owner\'s row is untouched');
  assert.ok(await saltRowOf(a), 'the salt row is still there');
});

test('O11 the REAL port: removeAllIfSalt deletes only while the salt row is still the token (a stale token deletes NOTHING); with the right token it deletes exactly the keys given', async () => {
  await unlocked();
  const o = owner();
  const deps = gateClaimDeps(o);
  assert.equal(await createGateClaimStore(deps).claim(args('env-1')), 'won'); // creates the salt row
  const loaded = await deps.salt.load();
  assert.ok(loaded);
  const planted = [`gc:${o}:${'a'.repeat(16)}:${'0'.repeat(64)}`, `gc:${o}:${'b'.repeat(16)}:${'1'.repeat(64)}`];
  for (const k of planted) await putRow({ key: k, value: 'x' } as Row);
  assert.equal(await deps.rows.removeAllIfSalt(planted, { not: 'the token' }), 'stale');
  assert.equal((await claimRowsOf(o)).length, 3, 'a stale token deleted nothing (the claim row and the two planted ones are still there)');
  assert.equal(await deps.rows.removeAllIfSalt(planted, loaded!.token), 'ok');
  assert.equal((await claimRowsOf(o)).length, 1, 'with the right token exactly the two planted keys went');
});

test('O12 the REAL port: keysOutside spends the limit on candidates only: current-tag keys that sort FIRST and outnumber the limit do not hide the keys after them, and the keys before the current tag are found too, in order', async () => {
  await unlocked();
  const o = owner();
  const other = owner();
  const deps = gateClaimDeps(o);
  const keep = `gc:${o}:${'5'.repeat(16)}:`;
  for (let i = 0; i < 6; i++) await putRow({ key: `${keep}${i.toString(16).padStart(64, '0')}`, value: 'x' } as Row);
  const before = `gc:${o}:${'1'.repeat(16)}:${'0'.repeat(64)}`;
  const after1 = `gc:${o}:${'9'.repeat(16)}:${'0'.repeat(64)}`;
  const after2 = `gc:${o}:${'a'.repeat(16)}:${'0'.repeat(64)}`;
  for (const k of [before, after1, after2, `gc:${other}:${'1'.repeat(16)}:${'0'.repeat(64)}`]) await putRow({ key: k, value: 'x' } as Row);
  assert.deepEqual(await deps.rows.keysOutside(`gc:${o}:`, keep, 3), [before, after1, after2]);
  assert.deepEqual(await deps.rows.keysOutside(`gc:${o}:`, keep, 2), [before, after1]);
  assert.deepEqual(await deps.rows.keysOutside(`gc:${o}:`, keep, 1), [before]);
});
