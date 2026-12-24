// src/lib/identity/contacts-at-rest.test.ts
// Run: npx tsx --test src/lib/identity/contacts-at-rest.test.ts
//
// Contacts at rest (#828), over fake-indexeddb: the Gate queue and the issued Grow-code bag are sealed per owner.
// Behavioral anchors:
//   A1 writes land only as {iv,ciphertext} rows under reserved atrest:* AAD ids; no fp/code/name is readable in them
//   A3 locked writes THROW — never plaintext, never a silent drop
//   A4 reads throw on anything but genuine absence; a corrupt codes row drops the poll cycle
//   A5 a legacy plaintext row answers only while the sealed row is absent; a malformed legacy row is never "empty"
//   A7 the first unlocked write migrates the legacy bag into the same sealed write and leaves the old row in place
//   A8 exportAll carries neither store
//   A9 only the fixed person-facing lines cross the glass
//   A11/M9 a session key alone cannot write — the owner's own key record must open under it
// Static guards pin the migration order, the sealed-write list and the component error routing.

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ATREST_COPY,
  AtRestLockedError,
  AtRestUnreadableError,
  describeAtRestError,
  enqueueGateArrival,
  exportAll,
  getGateArrival,
  initSessionKey,
  loadGateArrivals,
  loadIssuedCodeMap,
  lockSession,
  recordAcceptedJoiner,
  recordIssuedGrowCode,
  removeGateArrival,
  storeIdentity,
  storeKey,
  storePQKeys,
  addContact,
} from './client-store';
import { decryptContactRecord, encryptContactRecord } from './contact-crypto';
import { dropCycleOnThrow, pollLiveBookOnce } from '../sync/live-book-poll';
import { mintHybridRecipient, pqBundleOf } from '../sync/hybrid-test-fixture';
import { buildJoinerResponse, encryptJoinerResponseTo } from '../trust/joiner-response';

const OWNER = 'a1'.repeat(32);
const OTHER = 'b2'.repeat(32);
const MIGR = 'c3'.repeat(32);
const PASS = 'contacts-at-rest-pass';
const DB_VERSION = 5;

const clientStore = () => readFileSync(new URL('./client-store.ts', import.meta.url), 'utf8');

async function openDb(): Promise<IDBDatabase> {
  return await new Promise((res, rej) => {
    const r = indexedDB.open('svrnty', DB_VERSION);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}

async function rawSetting(key: string): Promise<any> {
  const db = await openDb();
  try {
    return await new Promise((res, rej) => {
      const tx = db.transaction('settings', 'readonly');
      const req = tx.objectStore('settings').get(key);
      req.onsuccess = () => res(req.result ?? null);
      req.onerror = () => rej(req.error);
    });
  } finally {
    db.close();
  }
}

async function rawPutSetting(key: string, value: unknown): Promise<void> {
  const db = await openDb();
  try {
    await new Promise<void>((res, rej) => {
      const tx = db.transaction('settings', 'readwrite');
      tx.objectStore('settings').put({ key, value });
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  } finally {
    db.close();
  }
}

/** The session key initSessionKey derives from PASS, re-derived test-side for sealing crafted rows. */
async function sessionKey(): Promise<CryptoKey> {
  const saltRow = await rawSetting('key_encryption_salt');
  const salt = Uint8Array.from(Buffer.from(saltRow.value, 'base64'));
  const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 600_000, hash: 'SHA-256' },
    km,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Decrypt a sealed at-rest row with the session key initSessionKey derives from PASS. */
async function unseal(recordId: string, ownerFp: string): Promise<any> {
  const row = await rawSetting(`${recordId}:${ownerFp}`);
  assert.ok(row?.value?.ciphertext, `no sealed row for ${recordId}`);
  return decryptContactRecord(await sessionKey(), recordId, ownerFp, row.value);
}

const arrival = (fp: string) => ({
  fingerprint: fp,
  displayName: `name-${fp.slice(0, 4)}`,
  publicKeyArmored: 'PUB',
  epoch: 1,
  inviteNonce: 'NONCE1',
  mintChannel: 'remote' as const,
  arrivedAt: '2026-11-11T00:00:00Z',
  direction: 'inbound_joiner' as const,
});

const codeEntry = () => ({ acceptUntil: Date.now() + 60_000, accepted: [], cap: 1, channel: 'remote' as const });

test.before(async () => {
  await initSessionKey(PASS);
  // A11/M9: a write is allowed only while the owner's own key record opens under this session.
  await storeKey(OWNER, 'PRIV', PASS);
  await storeKey(OTHER, 'PRIV', PASS);
});

test('A1: gate + codes writes land as sealed rows; no fp/code/name is readable in them', async () => {
  await recordIssuedGrowCode(OWNER, 'CODE42', 2, 'remote');
  await enqueueGateArrival(OWNER, arrival('fp-joiner-aaaa'));

  for (const key of [`atrest:codes:${OWNER}`, `atrest:gate:${OWNER}`]) {
    const row = await rawSetting(key);
    assert.ok(row?.value?.iv && row.value.ciphertext, `${key} must be a sealed {iv,ciphertext} record`);
    const blob = JSON.stringify(row.value);
    for (const plain of ['CODE42', 'fp-joiner-aaaa', 'name-fp-j', 'NONCE1']) {
      assert.ok(!blob.includes(plain), `${key} leaks ${plain} readable at rest`);
    }
  }
  assert.equal(await rawSetting('issued_grow_codes'), null, 'no plaintext codes row is written');
  assert.equal(await rawSetting('grow_gate_arrivals'), null, 'no plaintext gate row is written');
});

test('A1 (static): the two reserved ids are namespaced owner-sealed records, never contact ids', () => {
  const src = clientStore();
  assert.match(src, /const ATREST_CODES_RECORD_ID = 'atrest:codes';/);
  assert.match(src, /const ATREST_GATE_RECORD_ID = 'atrest:gate';/);
  assert.match(src, /\{ name: 'atrest-codes', recordId: ATREST_CODES_RECORD_ID, settingKey: atrestCodesSettingKey \}/);
  assert.match(src, /\{ name: 'atrest-gate', recordId: ATREST_GATE_RECORD_ID, settingKey: atrestGateSettingKey \}/);
  assert.doesNotMatch(src, /txUpdateSettingPair|saveIssuedCodeMap|saveGateMap/, 'the old plaintext write paths are gone');
  assert.doesNotMatch(src, /value:\s*\{\s*key:\s*(ISSUED_GROW_CODES_KEY|GROW_GATE_ARRIVALS_KEY)/, 'no write op may target the legacy plaintext rows');

  // Namespace separation: contact rows mint random UUIDs, so a contact id can never collide with a reserved atrest:* AAD id.
  const idSites = src.match(/id:\s*crypto\.randomUUID\(\)|const id = crypto\.randomUUID\(\)/g) ?? [];
  assert.ok(idSites.length >= 2, 'contact/shard ids must mint via crypto.randomUUID()');
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  assert.match(crypto.randomUUID(), uuid);
  for (const reserved of ['atrest:codes', 'atrest:gate']) {
    assert.ok(!uuid.test(reserved), `${reserved} must not be UUID-shaped`);
    assert.ok(reserved.includes(':'), 'a reserved id carries a namespace UUIDs never contain');
  }
});

test('A1 (behavioral): contact ids are random UUIDs, so a reserved atrest:* id can never collide with one', async () => {
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const contact = (n: string) => ({ name: n, email: '', fingerprint: '', public_key: '', trust_level: 'known', epoch: 0, version: 0 }) as never;
  const a = await addContact(OWNER, contact(`uuid-a-${Date.now()}`));
  const b = await addContact(OWNER, contact(`uuid-b-${Date.now()}`));
  assert.match(a.id, uuid);
  assert.match(b.id, uuid);
  assert.notEqual(a.id, b.id, 'two minted contact ids are independent random values');
  for (const reserved of ['atrest:codes', 'atrest:gate']) assert.ok(!uuid.test(reserved));
});

test('A2 (static): the sealed path derives no new key material and has no plaintext map write', () => {
  const src = clientStore();
  const region = src.slice(src.indexOf('Contacts at rest (#828)'));
  assert.doesNotMatch(region, /deriveKey|importKey|generateKey/, 'the sealed path must reuse the existing session key only');
  assert.doesNotMatch(region, /JSON\.stringify\(map\)|JSON\.stringify\(bag\)/, 'no plaintext map write may remain in the sealed region');
  assert.match(region, /encryptContactRecord\(snap\.key, ATREST_CODES_RECORD_ID, ownerFingerprint, value\)/);
  assert.match(region, /encryptContactRecord\(snap\.key, ATREST_GATE_RECORD_ID, ownerFingerprint, value\)/);
});

test('R2: concurrent issued-code writes both land, and the compare-and-commit inputs are pinned in one transaction', async () => {
  const fp = 'b0'.repeat(32);
  await storeKey(fp, 'PRIV', PASS);
  await Promise.all([
    recordIssuedGrowCode(fp, 'RACEA1', 1, 'remote'),
    recordIssuedGrowCode(fp, 'RACEB1', 1, 'remote'),
  ]);
  const bag = await unseal('atrest:codes', fp);
  assert.ok(bag.RACEA1, 'the first concurrent write is present');
  assert.ok(bag.RACEB1, 'the second concurrent write is present: a lost compare retries, never last-writer-wins');

  const src = clientStore();
  const at = src.indexOf('async function updateIssuedCodeMap(');
  const body = src.slice(at, src.indexOf('\n}\n', at));
  assert.match(body, /await casRetry\('issued-codes'/, 'a lost compare decides again on the newer rows');
  const commit = body.slice(body.indexOf('return sealedCommit('));
  for (const pin of [
    /\{ store: 'settings', key, expected: sealedRow \}/,
    /key: ISSUED_GROW_CODES_KEY, expected: legacyRow/,
    /key: ISSUED_NOTICES_EXPIRED_KEY, expected: countsRow/,
    /epochExpectOf\(snap\)/,
    /value: \{ key, value: payload \}/,
    /key: ISSUED_NOTICES_EXPIRED_KEY, value: JSON\.stringify\(counts\)/,
  ]) assert.match(commit, pin);
  assert.doesNotMatch(body, /txUpdateSettingPair|txPut\(/, 'the issued-code bag has no plaintext or unpinned write path');
});

test('R3 (static): release reads only the owner\'s OWN bag, never an inherited key', () => {
  const src = clientStore();
  const at = src.indexOf('export function releaseAcceptedInMap(');
  assert.ok(at >= 0, 'releaseAcceptedInMap exists');
  const body = src.slice(at, src.indexOf('\n}\n', at));
  assert.match(body, /Object\.hasOwn\(map, ownerFp\)/, 'release must not index a prototype or inherited owner key');
});

test('A3: locked writes throw AtRestLockedError and write nothing', async () => {
  lockSession();
  try {
    await assert.rejects(() => recordIssuedGrowCode(OWNER, 'LOCKX1', 1, 'remote'), AtRestLockedError);
    await assert.rejects(() => enqueueGateArrival(OWNER, arrival('fp-locked')), AtRestLockedError);
    await assert.rejects(() => removeGateArrival(OWNER, 'fp-joiner-aaaa'), AtRestLockedError);
    const codes = await unseal('atrest:codes', OWNER); // the earlier row itself still opens: the locked write did not replace it
    assert.ok(codes.CODE42);
    assert.equal(codes.LOCKX1, undefined);
    const gate = await unseal('atrest:gate', OWNER);
    assert.equal(gate['fp-locked'], undefined);
  } finally {
    await initSessionKey(PASS);
  }
});

test("A11/M9: a session key alone cannot write — the owner's own key record must open under it", async () => {
  const noKey = 'd4'.repeat(32);
  await assert.rejects(() => recordIssuedGrowCode(noKey, 'NOKEY1', 1, 'remote'), AtRestLockedError);
  await assert.rejects(() => enqueueGateArrival(noKey, arrival('fp-no-key')), AtRestLockedError);
  assert.equal(await rawSetting(`atrest:codes:${noKey}`), null, 'nothing was written for an unverified owner');
  assert.equal(await rawSetting(`atrest:gate:${noKey}`), null);

  lockSession();
  await initSessionKey('the-wrong-passphrase');
  await assert.rejects(() => recordIssuedGrowCode(OTHER, 'WRONG1', 1, 'remote'), AtRestLockedError, 'the wrong passphrase must not seal a row the real passphrase cannot open');
  assert.equal(await rawSetting(`atrest:codes:${OTHER}`), null, 'nothing was sealed under the wrong key');
  lockSession();
  await initSessionKey(PASS);
});

test('A4: absent → empty; corrupt / locked → throw; the poll cycle drops on a bad codes read', async () => {
  const absent = await loadIssuedCodeMap(OTHER);
  assert.deepEqual(Object.keys(absent), [], 'absent reads empty');
  assert.equal(Object.getPrototypeOf(absent), null, 'the empty map is null-prototype too');
  assert.deepEqual(await loadGateArrivals(OTHER), []);

  const key = `atrest:codes:${OWNER}`;
  const good = await rawSetting(key);
  assert.ok(good?.value?.ciphertext, 'control: a sealed codes row exists');
  await rawPutSetting(key, {});
  await assert.rejects(() => loadIssuedCodeMap(OWNER), AtRestUnreadableError, 'a present row with no usable payload is unreadable, never absent');
  await rawPutSetting(key, { ...good.value, ciphertext: 'AAAA' + good.value.ciphertext.slice(4) });
  await assert.rejects(() => loadIssuedCodeMap(OWNER), AtRestUnreadableError);
  await assert.rejects(() => recordAcceptedJoiner(OWNER, 'CODE42', 'fp-x'), AtRestUnreadableError);

  // Wrong shape is unreadable too, even when the GCM tag verifies: an array is not a bag, and an unknown field is never silently dropped.
  await rawPutSetting(key, await encryptContactRecord(await sessionKey(), 'atrest:codes', OWNER, ['not', 'a', 'map']));
  await assert.rejects(() => loadIssuedCodeMap(OWNER), AtRestUnreadableError);
  await rawPutSetting(key, await encryptContactRecord(await sessionKey(), 'atrest:codes', OWNER, { BAD: { ...codeEntry(), unknownField: true } }));
  await assert.rejects(() => loadIssuedCodeMap(OWNER), AtRestUnreadableError, 'an unknown codes field must stop the read rather than be erased by the next write');

  const gateKey = `atrest:gate:${OWNER}`;
  const goodGate = await rawSetting(gateKey);
  assert.ok(goodGate?.value?.ciphertext, 'control: a sealed gate row exists');
  await rawPutSetting(gateKey, await encryptContactRecord(await sessionKey(), 'atrest:gate', OWNER, ['not', 'a', 'map']));
  await assert.rejects(() => loadGateArrivals(OWNER), AtRestUnreadableError);
  const mismatched = arrival('fp-arrival-body');
  await rawPutSetting(gateKey, await encryptContactRecord(await sessionKey(), 'atrest:gate', OWNER, { 'fp-different-key': mismatched }));
  await assert.rejects(() => loadGateArrivals(OWNER), AtRestUnreadableError, 'a gate row keyed one way and naming another is never silently re-keyed');
  await rawPutSetting(gateKey, goodGate.value);

  let dropped = false;
  const cycle = { key: () => ({}) as any, drop: () => { dropped = true; }, get ended() { return dropped; } };
  await assert.rejects(() => dropCycleOnThrow(cycle, () => loadIssuedCodeMap(OWNER)), AtRestUnreadableError);
  assert.ok(dropped, 'a failed codes read must drop the unlock cycle (the envelope is kept, retried)');
  await rawPutSetting(key, good.value);
  await assert.doesNotReject(() => loadIssuedCodeMap(OWNER));

  lockSession();
  assert.deepEqual(Object.keys(await loadIssuedCodeMap(OTHER)), [], 'a genuinely absent codes row is empty even while locked');
  assert.deepEqual(await loadGateArrivals(OTHER), [], 'a genuinely absent gate row is empty even while locked');
  await assert.rejects(() => loadIssuedCodeMap(OWNER), AtRestLockedError);
  await assert.rejects(() => loadGateArrivals(OWNER), AtRestLockedError);
  await initSessionKey(PASS);
});

test('A5/A7: a legacy bag answers while sealed is absent, a bad legacy bag stops the write, and the first write migrates + seals it', async () => {
  await rawPutSetting('issued_grow_codes', '');
  await assert.rejects(() => loadIssuedCodeMap(OTHER), AtRestUnreadableError, 'an empty legacy row is malformed, never empty');
  const legacyCodes = { [OTHER]: { LEGACY9: codeEntry() } };
  await rawPutSetting('issued_grow_codes', JSON.stringify(legacyCodes));
  const map = await loadIssuedCodeMap(OTHER); // OTHER has no sealed row yet
  assert.equal(map[OTHER]?.LEGACY9?.acceptUntil > 0, true, 'the legacy row answers while sealed is absent');

  await rawPutSetting('issued_grow_codes', '{not-json');
  await assert.rejects(() => loadIssuedCodeMap(OTHER), AtRestUnreadableError);
  await assert.rejects(() => recordIssuedGrowCode(OTHER, 'NEW1AA', 1, 'remote'), AtRestUnreadableError);
  assert.equal(await rawSetting(`atrest:codes:${OTHER}`), null, 'a failed read must not produce a write');

  await rawPutSetting('issued_grow_codes', JSON.stringify(legacyCodes));
  const legacyGate = { [OTHER]: { 'fp-legacy-peer': arrival('fp-legacy-peer') } };
  await rawPutSetting('grow_gate_arrivals', JSON.stringify(legacyGate));
  assert.equal((await loadGateArrivals(OTHER))[0]?.fingerprint, 'fp-legacy-peer');

  await recordIssuedGrowCode(OTHER, 'NEWCODE', 3, 'remote');
  const sealed = await unseal('atrest:codes', OTHER);
  assert.ok(sealed.NEWCODE, 'the new code is sealed');
  assert.ok(sealed.LEGACY9, 'the legacy bag migrates into the same sealed write');
  assert.ok((await rawSetting('issued_grow_codes'))?.value.includes('LEGACY9'), 'the old codes row is left in place (A7)');

  await enqueueGateArrival(OTHER, arrival('fp-new-peer'));
  const gateSealed = await unseal('atrest:gate', OTHER);
  assert.ok(gateSealed['fp-legacy-peer'], 'the legacy gate bag migrates');
  assert.ok(gateSealed['fp-new-peer'], 'the new arrival is sealed');
  assert.ok((await rawSetting('grow_gate_arrivals'))?.value.includes('fp-legacy-peer'), 'the old gate row is left in place (A7)');
  assert.ok(await getGateArrival(OTHER, 'fp-legacy-peer'));
});

test('A5: unlock migration seals a verified owner\'s legacy bags while the sealed rows are absent', async () => {
  await storeIdentity(MIGR, { identity: { fingerprint: MIGR, public_key: 'PUB' } } as never);
  await storeKey(MIGR, 'private-key-material', 'key-pass');
  const codes = (JSON.parse((await rawSetting('issued_grow_codes'))?.value ?? '{}') as Record<string, unknown>);
  codes[MIGR] = { MIGCODE: codeEntry() };
  await rawPutSetting('issued_grow_codes', JSON.stringify(codes));
  const gate = (JSON.parse((await rawSetting('grow_gate_arrivals'))?.value ?? '{}') as Record<string, unknown>);
  gate[MIGR] = { 'fp-migrated-peer': arrival('fp-migrated-peer') };
  await rawPutSetting('grow_gate_arrivals', JSON.stringify(gate));
  assert.equal(await rawSetting(`atrest:codes:${MIGR}`), null, 'control: no sealed codes row before unlock');
  assert.equal(await rawSetting(`atrest:gate:${MIGR}`), null, 'control: no sealed gate row before unlock');

  lockSession();
  await initSessionKey(PASS);
  assert.ok((await unseal('atrest:codes', MIGR)).MIGCODE, 'the unlock migration seals the legacy codes bag');
  assert.ok((await unseal('atrest:gate', MIGR))['fp-migrated-peer'], 'and the legacy gate bag');
  assert.ok((await rawSetting('issued_grow_codes'))?.value.includes('MIGCODE'), 'both plaintext rows are still left in place');
});

test('T3: a removal persists a sealed empty bag — a removed legacy arrival never reappears', async () => {
  const FP3 = 'e7'.repeat(32);
  await storeKey(FP3, 'PRIV', PASS);
  const prior = await rawSetting('grow_gate_arrivals');
  const merged = {
    ...(prior?.value ? JSON.parse(prior.value) : {}),
    [FP3]: { 'fp-ghost': arrival('fp-ghost') },
  };
  await rawPutSetting('grow_gate_arrivals', JSON.stringify(merged));
  assert.equal((await loadGateArrivals(FP3))[0]?.fingerprint, 'fp-ghost', 'control: the legacy row answers before the seal');

  await removeGateArrival(FP3, 'fp-ghost');
  assert.deepEqual(await loadGateArrivals(FP3), [], 'the removal held');
  assert.deepEqual(await unseal('atrest:gate', FP3), {}, 'the sealed EMPTY bag persists the removal; the legacy row cannot resurrect fp-ghost');
});

test('T4: unlock migration never overwrites a corrupt sealed row with legacy plaintext', async () => {
  const FP4 = 'f4'.repeat(32);
  await storeIdentity(FP4, { identity: { fingerprint: FP4, public_key: 'P' } } as never);
  await storeKey(FP4, 'PRIV', PASS);
  await enqueueGateArrival(FP4, arrival('fp-sealed4'));
  const key = `atrest:gate:${FP4}`;
  const good = await rawSetting(key);
  assert.ok(good?.value?.ciphertext, 'control: a valid sealed row exists');
  await rawPutSetting(key, { ...good.value, ciphertext: 'AAAA' + good.value.ciphertext.slice(4) });
  const corruptBytes = JSON.stringify((await rawSetting(key)).value);

  const prior = await rawSetting('grow_gate_arrivals');
  await rawPutSetting('grow_gate_arrivals', JSON.stringify({
    ...(prior?.value ? JSON.parse(prior.value) : {}),
    [FP4]: { 'fp-legacy4': arrival('fp-legacy4') },
  }));
  lockSession();
  await initSessionKey(PASS); // FP4 is verified, so the migration runs — but the corrupt sealed row is not a writeable absence
  assert.equal(JSON.stringify((await rawSetting(key)).value), corruptBytes, 'corrupt sealed bytes remain byte-identical; repair-over is forbidden');
});

test('T5: unlock migration leaves the legacy plaintext rows byte-identical', async () => {
  const FP5 = 'a0'.repeat(32);
  await storeIdentity(FP5, { identity: { fingerprint: FP5, public_key: 'P' } } as never);
  await storeKey(FP5, 'PRIV', PASS);

  const priorGate = await rawSetting('grow_gate_arrivals');
  const gateText = JSON.stringify({
    ...(priorGate?.value ? JSON.parse(priorGate.value) : {}),
    [FP5]: { 'fp-legacy5': arrival('fp-legacy5') },
  });
  await rawPutSetting('grow_gate_arrivals', gateText);
  const priorCodes = await rawSetting('issued_grow_codes');
  const codesText = JSON.stringify({
    ...(priorCodes?.value ? JSON.parse(priorCodes.value) : {}),
    [FP5]: { FP5CODE: codeEntry() },
  });
  await rawPutSetting('issued_grow_codes', codesText);

  lockSession();
  await initSessionKey(PASS);
  assert.ok(await rawSetting(`atrest:gate:${FP5}`), 'the sealed gate row now exists');
  assert.ok(await rawSetting(`atrest:codes:${FP5}`), 'the sealed codes row now exists');
  assert.equal((await rawSetting('grow_gate_arrivals'))?.value, gateText, 'the legacy gate row is byte-identical');
  assert.equal((await rawSetting('issued_grow_codes'))?.value, codesText, 'the legacy codes row is byte-identical');
});

test('A8: exportAll carries neither at-rest store', async () => {
  await storeIdentity(OWNER, { identity: { fingerprint: OWNER, public_key: 'PUB' } } as never);
  const backup = JSON.stringify(await exportAll(OWNER));
  for (const marker of ['CODE42', 'LEGACY9', 'fp-joiner', 'fp-legacy-peer', 'atrest:', 'issued_grow_codes', 'grow_gate_arrivals']) {
    assert.ok(!backup.includes(marker), `export leaks ${marker}`);
  }
});

test('A9: describeAtRestError maps to exactly the two lines; unknown errors pass through', () => {
  assert.equal(describeAtRestError(new AtRestLockedError('x')), 'Unlock svrnty to continue.');
  assert.equal(describeAtRestError(new AtRestUnreadableError('x')), "Your invite records couldn't be read on this device. Nothing was changed.");
  assert.equal(describeAtRestError(new Error('decrypt failed record atrest:codes:fp')), null);
  assert.equal(describeAtRestError('nope'), null);
  assert.equal(ATREST_COPY.lockedList, 'Unlock to see your invites');
});

test('A9 (static): person-facing callers route at-rest errors through describeAtRestError, and the gate list never draws a failed read as empty', () => {
  const read = (rel: string) => readFileSync(new URL(`../../components/${rel}`, import.meta.url), 'utf8');
  assert.match(read('JoinerCeremony.tsx'), /describeAtRestError\(/);
  const gate = read('GrowGatePanel.tsx');
  assert.match(gate, /describeAtRestError\(/);
  assert.match(gate, /ATREST_COPY\.lockedList/);
  assert.match(gate, /loadError\s*\?/, 'a failed list render shows the mapped line, not the empty copy');
  assert.match(read('GrowSheet.tsx'), /describeAtRestError\(/);
});

test('A5 (static): unlock migration runs with the other unlock heals, after mailbox ensure, verified-owners only', () => {
  const src = clientStore();
  const init = src.slice(src.indexOf('export async function initSessionKey('));
  const body = init.slice(0, init.indexOf('\n}'));
  assert.ok(body.indexOf('ensureDeviceMailboxesOnUnlock()') < body.indexOf('migrateAtRestStoresOnUnlock()'), 'migration runs with the other unlock heals');
  const mig = src.slice(src.indexOf('async function migrateAtRestStoresOnUnlock('));
  assert.match(mig.slice(0, mig.indexOf('\n}')), /_unlockVerifiedOwners/, 'migration writes only for session-verified owners');
});

test('T6: a corrupt codes row drops a full poll before the mailbox is touched; after the row opens again the joiner is accepted once', async () => {
  const [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]);
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storePQKeys(alice.fingerprint, pqBundleOf(alice));
  const code = 'PqLLab';
  await recordIssuedGrowCode(alice.fingerprint, code, 1, 'remote');

  const signed = await buildJoinerResponse({
    joinerFp: bob.fingerprint,
    joinerEpoch: 0,
    joinerPubKeyArmored: bob.publicKeyArmored,
    joinerName: 'Bob Poll',
    giverFp: alice.fingerprint,
    inviteNonce: code,
    ts: '2026-12-01T00:00:00Z',
    joinerPqKemPublicKey: bob.pqKemPublicKey,
    joinerPqSigPublicKey: bob.pqSigPublicKey,
  } as never, bob.privateKeyArmored, bob.passphrase);
  const blob = await encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey);
  const calls = { queue: 0, ack: 0 };
  const fetchImpl = (async (url: RequestInfo | URL) => {
    const u = String(url);
    if (u.includes('/queue')) {
      calls.queue++;
      return new Response(JSON.stringify([{ envelope_id: 'env-atrest-poll', blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (u.includes('/ack')) {
      calls.ack++;
      return new Response('{"deleted":1}', { status: 200, headers: { 'content-type': 'application/json' } });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  const identity = {
    identity: { fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored },
    post_quantum: { kem_public_key: alice.pqKemPublicKey, sig_public_key: alice.pqSigPublicKey },
  };

  // A4 negative, at the real poll boundary: the per-cycle load throws before deps exist, the cycle is dropped,
  // and the mailbox is never even listed — the joiner's envelope stays for the retry rather than being ack-deleted as a non-joiner.
  const sealedKey = `atrest:codes:${alice.fingerprint}`;
  const goodRow = await rawSetting(sealedKey);
  assert.ok(goodRow?.value?.ciphertext, 'control: the newly minted code is sealed');
  await rawPutSetting(sealedKey, { ...goodRow.value, ciphertext: 'AAAA' + goodRow.value.ciphertext.slice(4) });
  await assert.rejects(() => pollLiveBookOnce(identity, { fetchImpl }), AtRestUnreadableError);
  assert.equal(calls.queue, 0, 'the corrupt read stops the poll before the mailbox is listed');
  assert.equal(calls.ack, 0, 'nothing is ack-deleted');
  await rawPutSetting(sealedKey, goodRow.value);

  assert.equal(await pollLiveBookOnce(identity, { fetchImpl }), 'ok');
  assert.equal(calls.queue, 1);
  assert.equal(calls.ack, 1, 'the accepted response is acked only after its writes');

  const storedCode = code;
  const bag = await unseal('atrest:codes', alice.fingerprint) as Record<string, { accepted?: string[] }>;
  assert.deepEqual(bag[storedCode]?.accepted, [bob.fingerprint], 'the verified joiner is accepted exactly once, under the issued code');
  const gate = await unseal('atrest:gate', alice.fingerprint) as Record<string, { displayName?: string; fingerprint?: string }>;
  assert.equal(gate[bob.fingerprint]?.displayName, 'Bob Poll', 'the Gate arrival is sealed under the verified joiner fingerprint');
  assert.deepEqual(await getGateArrival(alice.fingerprint, bob.fingerprint), gate[bob.fingerprint], 'the public reader returns the same strict sealed arrival');

  const legacyCodes = JSON.parse((await rawSetting('issued_grow_codes'))?.value ?? '{}') as Record<string, unknown>;
  const legacyGate = JSON.parse((await rawSetting('grow_gate_arrivals'))?.value ?? '{}') as Record<string, unknown>;
  assert.equal(Object.hasOwn(legacyCodes, alice.fingerprint), false, 'the poll wrote no plaintext owner slice of the codes row');
  assert.equal(Object.hasOwn(legacyGate, alice.fingerprint), false, 'nor of the gate row');

  const atRestText = JSON.stringify((await rawSetting(`atrest:codes:${alice.fingerprint}`))?.value) + JSON.stringify((await rawSetting(`atrest:gate:${alice.fingerprint}`))?.value);
  for (const plain of [storedCode, bob.fingerprint, 'Bob Poll']) {
    assert.ok(!atRestText.includes(plain), `the sealed poll writes leak ${plain} readable at rest`);
  }
});

