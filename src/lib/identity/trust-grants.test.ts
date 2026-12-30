// src/lib/identity/trust-grants.test.ts
// Trust only for mutual contacts: the owner's own GRANT, kept in an owner-sealed record (never on the contact row, so nothing a file, an import
// or an update carries can plant it), and the writes that keep the in-memory mirror honest. The decision itself (the AND, the mirror) is in
// src/lib/trust/effective-trust.test.ts; this file is the sealed record, the grant call that re-reads the two pass lists at write time, the two
// readers of who holds a pass, the change hook, and the wiring from the store to the mirror.
// Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
// Run: npx tsx --test src/lib/identity/trust-grants.test.ts   (the double resolves from node_modules after `npm ci`)

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { hexToBytes } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  lockSession,
  clearAll,
  exportAll,
  OWNER_SEALED_SETTINGS,
  issueGatePass,
  removeGatePassesOfPeer,
  setOutboundGatePass,
  deleteOutboundGatePass,
  parseTrustGrants,
  readTrustGrants,
  listTrustGrants,
  grantTrust,
  revokeTrust,
  listOutboundGatePassPeers,
  listIssuedGatePassPeers,
  onTrustEvidenceChange,
  blockLatchPortsFor,
  isPeerLatched,
  isPeerLatchedAnySource,
  setActiveFingerprint,
  recordRemovedContact,
  revokeLatchedTrustForOwner,
  revokeGrantsTheRecordContradicts,
  type OutboundGatePass,
} from '@/lib/identity/client-store';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { clearTrustMirror, effectiveTrusted } from '@/lib/trust/effective-trust';
import { blockWithLatch, removeWithLatch } from '@/lib/trust/block-latch';
import { refreshTrustMirror, latchedAmong } from '@/lib/trust/effective-trust-store';

const REPO = join(__dirname, '..', '..', '..');
const clientStore = (): string => readFileSync(join(REPO, 'src/lib/identity/client-store.ts'), 'utf8');
const PASS = 'trust-grants-test-passphrase';
let n = 0;
// Owners are 'NNee' repeated, peers 'NN' repeated: an owner fingerprint (it is in every row's setting KEY) can never equal a peer, so a search
// for a peer tests the sealed VALUE and not a fixture collision.
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const unlocked = async (): Promise<void> => { await initSessionKey(PASS); };
// An owner who is the ACTIVE identity, made so the real way: the switch fires the notice that names the owner whose mirror may load. A synthetic owner nobody notified
// is the state an evidence write must NOT reload for (a write for an owner who is no longer, or never was, the active one).
const activeOwner = async (): Promise<string> => { const o = owner(); await setActiveFingerprint(o); return o; };
const NOT_LATCHED = async (): Promise<boolean | null> => false;
const outboundOf = (i: number): OutboundGatePass => ({
  peer: peerOf(i),
  passId: (i.toString(16).padStart(2, '0') + '00').repeat(8),
  pass: ('00' + i.toString(16).padStart(2, '0')).repeat(16),
  peerMailboxId: 'mbx2_' + i.toString(16).padStart(2, '0').repeat(32),
  seq: 1,
});
/** They admitted me (a pass FROM them is held). */
const theyAdmittedMe = (o: string, i: number): Promise<void> => setOutboundGatePass(o, outboundOf(i), NOT_LATCHED);
/** I admitted them (a pass was issued TO them). */
const iAdmittedThem = async (o: string, i: number): Promise<void> => { await issueGatePass(o, peerOf(i)); };
const mutual = async (o: string, i: number): Promise<void> => { await theyAdmittedMe(o, i); await iAdmittedThem(o, i); };

async function openSettings(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function rawSettingsRows(): Promise<Array<{ key: string; value: unknown }>> {
  const db = await openSettings();
  try {
    return await new Promise((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  } finally { db.close(); }
}
async function putRawSetting(key: string, value: unknown): Promise<void> {
  const db = await openSettings();
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key, value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
}
const grantsRowOf = async (o: string) => (await rawSettingsRows()).find((r) => r.key === `trust_grants:${o}`);

/** What the change hook saw. The hook list is append-only, so ONE recorder serves the whole file. */
const fired: string[] = [];
onTrustEvidenceChange((o) => { fired.push(o); });

test('G1 one-sided: neither pass held, and no grant is written', async () => {
  await unlocked();
  const o = owner();
  assert.deepEqual(await grantTrust(o, peerOf(1)), { ok: false, reason: 'not-mutual' });
  assert.equal(await grantsRowOf(o), undefined, 'nothing was written');
  assert.deepEqual(await listTrustGrants(o), []);
});

test('G2 each single pass is not enough: only theirs, or only mine, refuses and writes nothing', async () => {
  await unlocked();
  const o = owner();
  await theyAdmittedMe(o, 1);
  assert.deepEqual(await grantTrust(o, peerOf(1)), { ok: false, reason: 'not-mutual' }, 'only their pass');
  await iAdmittedThem(o, 2);
  assert.deepEqual(await grantTrust(o, peerOf(2)), { ok: false, reason: 'not-mutual' }, 'only my pass');
  assert.equal(await grantsRowOf(o), undefined);
});

test('G2b the two passes must be about the SAME person', async () => {
  await unlocked();
  const o = owner();
  await theyAdmittedMe(o, 1);
  await iAdmittedThem(o, 2);
  assert.deepEqual(await grantTrust(o, peerOf(1)), { ok: false, reason: 'not-mutual' });
  assert.deepEqual(await grantTrust(o, peerOf(2)), { ok: false, reason: 'not-mutual' });
  assert.equal(await grantsRowOf(o), undefined);
});

test('G3 control: a mutual pair can be granted, the grant is listed, and granting again changes nothing', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  fired.length = 0;
  assert.deepEqual(await grantTrust(o, peerOf(1)), { ok: true, changed: true });
  assert.deepEqual(await listTrustGrants(o), [peerOf(1)]);
  assert.deepEqual(fired, [o], 'the hook fired once for the write');
  assert.deepEqual(await grantTrust(o, peerOf(1)), { ok: true, changed: false }, 'the same grant again');
  assert.deepEqual(fired, [o], 'no write, no hook');
});

test('G4 only a canonical person id can be granted: anything else is refused before any read', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  for (const bad of [peerOf(0xab).toUpperCase() /* a peer WITH hex letters, so the upper-cased copy really differs */, peerOf(1).slice(1), peerOf(1) + 'a', '', ' ' + peerOf(1), 5, null, undefined, {}]) {
    assert.deepEqual(await grantTrust(o, bad as string), { ok: false, reason: 'bad-peer' }, JSON.stringify(bad));
  }
  assert.equal(await grantsRowOf(o), undefined, 'nothing was written');
});

test('G5 locked: every call that reads or writes the record throws and writes nothing', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  lockSession();
  await assert.rejects(() => listTrustGrants(o), /locked|unreadable|refus/i);
  await assert.rejects(() => grantTrust(o, peerOf(1)), /locked|unreadable|refus/i);
  await assert.rejects(() => listOutboundGatePassPeers(o), /locked|unreadable|refus/i);
  await assert.rejects(() => listIssuedGatePassPeers(o), /locked|unreadable|refus/i);
  await unlocked();
  assert.equal(await grantsRowOf(o), undefined);
});

test('G6 an unreadable grants row: reading and granting throw and never write over it; revoking resets it (dropping every grant fails closed)', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  await putRawSetting(`trust_grants:${o}`, { not: 'a sealed record' });
  const before = JSON.stringify(await grantsRowOf(o));
  assert.equal((await readTrustGrants(o)).state, 'unreadable');
  await assert.rejects(() => listTrustGrants(o), /unreadable|refus/i);
  await assert.rejects(() => grantTrust(o, peerOf(1)), /unreadable|refus/i);
  assert.equal(JSON.stringify(await grantsRowOf(o)), before, 'the row bytes did not change');
  fired.length = 0;
  assert.equal(await revokeTrust(o, peerOf(1)), 'revoked', 'a revoke is never stopped by our own storage fault');
  assert.deepEqual(fired, [o], 'the reset told the mirror: every grant is gone');
  assert.equal(await grantsRowOf(o), undefined, 'the unreadable row is gone: no grant for anyone');
  assert.deepEqual(await listTrustGrants(o), []);
});

test('G7 an unreadable pass list is a THROW, never "not mutual" (an unreadable list is not an empty one), and nothing is written', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  await putRawSetting(`gate_outbound:${o}`, { not: 'a sealed record' });
  await assert.rejects(() => grantTrust(o, peerOf(1)), /unreadable|refus/i);
  await assert.rejects(() => listOutboundGatePassPeers(o), /unreadable|refus/i);
  assert.equal(await grantsRowOf(o), undefined);
});

test('G8 revoking is never gated by the evidence: a granted person (mutual or not any more), an absent one, and a bad id all work', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  fired.length = 0;
  assert.equal(await revokeTrust(o, peerOf(1)), 'revoked', 'a granted, mutual person');
  assert.deepEqual(await listTrustGrants(o), []);
  assert.deepEqual(fired, [o], 'the hook fired once for the revoke');
  assert.equal(await revokeTrust(o, peerOf(1)), 'absent', 'nothing left to revoke');
  assert.equal(await revokeTrust(o, peerOf(9)), 'absent', 'a person never granted');
  assert.equal(await revokeTrust(o, 'not an id'), 'absent', 'not a person id: nothing to revoke, no throw');
  assert.deepEqual(fired, [o], 'an absent revoke writes nothing and fires nothing');
  // The part that matters: granted, then the pair stops being mutual (a block or a remove took my pass away): the grant is still there and Trust must still come off.
  await grantTrust(o, peerOf(1));
  await removeGatePassesOfPeer(o, peerOf(1));
  assert.deepEqual(await listTrustGrants(o), [peerOf(1)], 'the grant outlives the pass: it is a fact on its own');
  assert.equal(await revokeTrust(o, peerOf(1)), 'revoked', 'a granted person who is no longer mutual can still be un-trusted');
  assert.deepEqual(await listTrustGrants(o), []);
});

test('G9 the grants are sealed at rest and listed among the owner-sealed records', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 5);
  await grantTrust(o, peerOf(5));
  const row = await grantsRowOf(o);
  assert.ok(row, 'the row exists');
  assert.equal(JSON.stringify(row.value).includes(peerOf(5)), false, 'the person id is not in the row in the clear');
  assert.ok(OWNER_SEALED_SETTINGS.some((s) => s.name === 'trust-grants' && s.settingKey(o) === `trust_grants:${o}`), 'listed under its own name and key');
});

test('G10 the strict reader: exact canonical ids, no repeat, nothing else is a list', () => {
  assert.deepEqual(parseTrustGrants([]), []);
  assert.deepEqual(parseTrustGrants([peerOf(1), peerOf(2)]), [peerOf(1), peerOf(2)]);
  for (const bad of [null, undefined, {}, 'x', [null], [5], [peerOf(1), peerOf(1)], [peerOf(0xab).toUpperCase() /* a peer WITH hex letters, so the upper-cased copy really differs */], [peerOf(1).slice(1)], [peerOf(1) + '0'], [[peerOf(1)]], [{ peer: peerOf(1) }]]) {
    assert.equal(parseTrustGrants(bad), null, JSON.stringify(bad));
  }
});

test('G11 K7: NO export or backup carries a grant, in any form (the vault does not carry it either)', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Tg', email: 'tg@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  const needle = hexToBytes(peerOf(0xab));
  await mutual(fp, 0xab);
  await grantTrust(fp, peerOf(0xab));
  assert.deepEqual(await listTrustGrants(fp), [peerOf(0xab)], 'a grant exists to look for');
  const file = await bi.exportEncryptedBackup(fp, PASS);
  const structures: Record<string, unknown> = {
    plain: await exportAll(fp, false),
    withKeys: await exportAll(fp, true),
    sovereign: await bi.exportSovereignBackup(fp, true),
    encryptedFile: file,
    decrypted: await decryptBackup(file, PASS),
  };
  const hex = peerOf(0xab);
  for (const [name, structure] of Object.entries(structures)) {
    const text = JSON.stringify(structure, (_k, v) => (v instanceof Uint8Array ? Array.from(v).join(',') : v));
    assert.equal(text.includes(hex), false, `${name} holds no form of the granted person's id`);
    assert.equal(text.includes(Array.from(needle).join(',')), false, `${name} holds no byte form of it either`);
    assert.doesNotMatch(text, /trust_?grants?/i, `${name} has nothing that names the grants`);
  }
  const src = clientStore();
  const exportBody = src.slice(src.indexOf('export async function exportAll('), src.indexOf('\n}\n', src.indexOf('export async function exportAll(')));
  assert.ok(exportBody.length > 0);
  assert.doesNotMatch(exportBody, /trust_?grants|TRUST_GRANTS/i, 'exportAll does not read the record');
  const vault = readFileSync(join(REPO, 'src/lib/sync/vault.ts'), 'utf8');
  assert.doesNotMatch(vault, /trust_?grants/i, 'the vault does not carry grants (a restore comes back untrusted; Trust is given again)');
});

test('G12 clearAll removes the record', async () => {
  await unlocked();
  const o = owner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  assert.ok(await grantsRowOf(o));
  await clearAll('I understand this deletes all keys');
  assert.equal(await grantsRowOf(o), undefined);
});

test('G13 the two readers of who holds a pass: canonical ids only, no pass bytes, absent is empty', async () => {
  await unlocked();
  const o = owner();
  assert.deepEqual(await listOutboundGatePassPeers(o), []);
  assert.deepEqual(await listIssuedGatePassPeers(o), []);
  await theyAdmittedMe(o, 1);
  await theyAdmittedMe(o, 2);
  await iAdmittedThem(o, 2);
  await iAdmittedThem(o, 2); // a second pass to the same person: still ONE entry, or the mirror would refuse the list as repeating
  await iAdmittedThem(o, 3);
  assert.deepEqual([...(await listOutboundGatePassPeers(o))].sort(), [peerOf(1), peerOf(2)]);
  assert.deepEqual([...(await listIssuedGatePassPeers(o))].sort(), [peerOf(2), peerOf(3)]);
  for (const list of [await listOutboundGatePassPeers(o), await listIssuedGatePassPeers(o)]) {
    for (const e of list) assert.equal(typeof e, 'string', 'a bare id, not an entry carrying a pass');
  }
});

test('G14 the change hook fires ONCE per successful write of any of the three records, and never for a refused or empty one', async () => {
  await unlocked();
  const o = owner();
  fired.length = 0;
  await theyAdmittedMe(o, 1);
  assert.deepEqual(fired, [o], 'setOutboundGatePass');
  await iAdmittedThem(o, 1);
  assert.deepEqual(fired, [o, o], 'issueGatePass');
  await grantTrust(o, peerOf(1));
  assert.deepEqual(fired, [o, o, o], 'grantTrust');
  await revokeTrust(o, peerOf(1));
  assert.deepEqual(fired, [o, o, o, o], 'revokeTrust');
  await removeGatePassesOfPeer(o, peerOf(1));
  assert.deepEqual(fired, [o, o, o, o, o], 'removeGatePassesOfPeer');
  fired.length = 0;
  await grantTrust(o, peerOf(1)); // not mutual any more: refused
  await revokeTrust(o, peerOf(9)); // absent
  await removeGatePassesOfPeer(o, peerOf(9)); // nothing to remove
  assert.deepEqual(fired, [], 'refused and empty writes fire nothing');
  lockSession();
  await assert.rejects(() => issueGatePass(o, peerOf(2)));
  assert.deepEqual(fired, [], 'a failed write fires nothing');
  await unlocked();
});

test('G15 wiring: a pass write makes the mirror read false at once, and a refresh makes it true again; a lock clears it', async () => {
  await unlocked();
  clearTrustMirror();
  const o = owner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'not loaded yet: untrusted');
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'grant + their pass + my pass');
  await removeGatePassesOfPeer(o, peerOf(1));
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'the write invalidated the mirror at once: no stale true');
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'the refresh sees my pass gone');
  await iAdmittedThem(o, 1);
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'a new pass, same grant: trusted again');
  lockSession();
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'a lock clears the mirror');
  await unlocked();
});

test('G15c the pass FROM them counts on its own: a granted person I issued a pass to stops reading trusted when their pass to me is gone', async () => {
  await unlocked();
  clearTrustMirror();
  const o = owner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'grant + their pass + my pass');
  await deleteOutboundGatePass(o, peerOf(1)); // their pass to me is gone (my block or remove drops it); the grant and my pass are still there
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'the write invalidated the mirror at once');
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'and the reload sees their pass gone: grant + my pass alone are not trust');
  await theyAdmittedMe(o, 1);
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'their pass is back: trusted again');
  lockSession();
  await unlocked();
});

test('G15b the change hook ITSELF reloads the mirror: after a pass write, with no explicit refresh, a mutual granted person reads trusted again', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1)); // the hook fires: invalidate, then a reload in the background
  const until = async (want: boolean): Promise<boolean> => {
    for (let i = 0; i < 100; i++) {
      if (effectiveTrusted(o, peerOf(1)) === want) return true;
      await new Promise((r) => setTimeout(r, 10));
    }
    return false;
  };
  assert.equal(await until(true), true, 'the hook reloaded the mirror after the grant');
  await removeGatePassesOfPeer(o, peerOf(1));
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'invalidated at once');
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'and the reload sees my pass gone: it stays false');
  await iAdmittedThem(o, 1);
  assert.equal(await until(true), true, 'a new pass: the hook reloads and the person reads trusted again');
  lockSession();
  await unlocked();
});

test('G16 a contact row can never make anyone trusted: only the three sealed lists count', async () => {
  await unlocked();
  clearTrustMirror();
  const o = owner();
  await theyAdmittedMe(o, 1); // one-sided: their pass only
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false);
  const src = readFileSync(join(REPO, 'src/lib/trust/effective-trust-store.ts'), 'utf8');
  assert.doesNotMatch(src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, ''), /\.(trusted|trust_level|trusted_since|verified_at)\b|getAllContacts|getContact/, 'the store wiring never reads a contact row');
});

test('G17 static: EVERY writer of the three sealed lists tells the mirror (the factories are wrapped, nothing else seals or writes those rows)', () => {
  const src = clientStore();
  const lines = src.split('\n');
  const setRowsAt = src.indexOf('export async function joinerSetRows(');
  const inJoinerSetRows = (l: string): boolean => { const at = src.indexOf(l); return at > setRowsAt && at < src.indexOf('\n}\n', setRowsAt); };
  const giverAt = src.indexOf('export async function giverSetRows(');
  const inGiverSetRows = (l: string): boolean => { const at = src.indexOf(l); return giverAt >= 0 && at > giverAt && at < src.indexOf('\n}\n', giverAt); };
  const leaveAt = src.indexOf('export async function personSetsLeaveRows(');
  const inPersonSetsLeave = (l: string): boolean => { const at = src.indexOf(l); return leaveAt >= 0 && at > leaveAt && at < src.indexOf('\n}\n', leaveAt); };
  const LEAVE_LINES: Record<string, string> = {
    gatePassesSettingKey: "await one('pass-book', gatePassesSettingKey(ownerFingerprint), GATE_PASSES_RECORD_ID, parseGateBook,",
    gateOutboundSettingKey: "await one('outbound-passes', gateOutboundSettingKey(ownerFingerprint), GATE_OUTBOUND_RECORD_ID, parseOutboundGatePasses,",
  };
  const GIVER_KEYS_LINE = 'book: gatePassesSettingKey(ownerFingerprint), out: gateOutboundSettingKey(ownerFingerprint), pair: pairKeysSettingKey(ownerFingerprint),';
  // The backup (links-backup.ts): readLinksForVault only reads the rows, restoreCarriedLinks writes both lists in one commit. Pinned below: it tells the mirror itself.
  const inFn = (sig: string) => (l: string): boolean => { const at = src.indexOf(sig); const i = src.indexOf(l); return at >= 0 && i > at && i < src.indexOf('\n}\n', at); };
  const inVaultRead = inFn('export async function readLinksForVault(');
  const inTestHook = inFn('export async function _writeGateBookForTests('); // tests only: no shipped file may name it
  const inVaultRestore = inFn('export async function restoreCarriedLinks(');
  // The joiner taking the giver's set, and the giver retiring a leaving set: each names its keys on ONE line, inside its own function and nowhere else in the store.
  const body = (start: string): string => { const at = src.indexOf(start); assert.ok(at >= 0, `${start} is defined`); return src.slice(at, src.indexOf('\n}\n', at)); };
  const acceptRows = body('export async function giverSetAcceptRows(');
  const retireRows = body('export async function leavingSetRetireRows(');
  const ACCEPT_KEYS_LINE = 'book: gatePassesSettingKey(ownerFingerprint), out: gateOutboundSettingKey(ownerFingerprint),';
  const RETIRE_KEYS_LINE = 'const keys = { book: gatePassesSettingKey(ownerFingerprint), sets: secondSetsSettingKey(ownerFingerprint) };';
  // The sweep of waiting sets that are over: their passes leave the book in its one commit, and it tells the mirror itself.
  const sweepRows = body('export async function endWaitingSetsForOwner(');
  const SWEEP_KEY_LINE = 'const passBookKey = gatePassesSettingKey(ownerFingerprint);';
  // Know's stamp of a shared read: the keys of the rows it compares, named on ONE line inside its own function. Pinned below: neither it nor its one reader writes or seals.
  const stampKeys = body('export function knowSharedReadStampKeys(');
  const stampRead = body('export async function knowSharedReadStamp(');
  const STAMP_KEYS_LINE = 'pairKeysSettingKey(ownerFingerprint), secondSetsSettingKey(ownerFingerprint), gatePassesSettingKey(ownerFingerprint), gateOutboundSettingKey(ownerFingerprint),';
  // The queue of fetched letters READS the pass book and compares its row in the page's commit: one line in each of two functions, and neither seals or writes it.
  const pageBook = body('export async function passBookForPage(');
  const queuePorts = body('function inboxQueuePorts(');
  const PAGE_BOOK_LINES = ["const row = (await txGet<SealedRow>('settings', gatePassesSettingKey(ownerFingerprint))) ?? null;", "const book: Expect = { store: 'settings', key: gatePassesSettingKey(ownerFingerprint), expected: c.book as StoredRow };"];
  assert.doesNotMatch(pageBook, /sealGatePasses|updateGatePasses|sealedCommit|txPut|value:/);
  assert.doesNotMatch(queuePorts, /sealGatePasses|updateGatePasses/);
  assert.ok(queuePorts.includes("const rows = [...c.marks.map((m) => m.sealed), c.state.sealed, c.row.sealed] as object[];") && queuePorts.includes("rows.map((value) => ({ store: 'settings', value }))"), 'the commit writes the marks, the state and the page, and nothing else');
  assert.ok(sweepRows.includes('if (report.ended > 0) fireTrustEvidenceChange(ownerFingerprint);'), 'the sweep tells the mirror after a commit that took passes');
  const onlyIn = (fn: string, l: string): boolean => fn.split('\n').includes(l) && lines.filter((x) => x === l).length === 1;
  const uses = (name: string): string[] => lines.filter((l) => new RegExp(`\\b${name}\\b`).test(l));
  for (const [keyFn, factory] of [['gatePassesSettingKey', 'updateGatePasses'], ['gateOutboundSettingKey', 'updateOutboundGatePasses'], ['trustGrantsSettingKey', 'updateTrustGrants']] as const) {
    for (const l of uses(keyFn)) {
      // The joiner's Accept: its set rows (a pass for the giver, in the same commit as the contact) are the one other writer of the pass book. Pinned below: its only caller tells the mirror.
      if (keyFn === 'gatePassesSettingKey' && l.trim() === 'const bookKey = gatePassesSettingKey(ownerFingerprint);' && inJoinerSetRows(l)) continue;
      // The giver's Admit (M2): its set rows (a pass for the joiner + the joiner's pass as my outbound entry, in the same commit as the contact) are the other writer of the
      // pass book and the one other writer of the outbound list. Pinned below: its only caller tells the mirror.
      if ((keyFn === 'gatePassesSettingKey' || keyFn === 'gateOutboundSettingKey') && l.trim() === GIVER_KEYS_LINE && inGiverSetRows(l)) continue;
      // M4, Remove and Block: the person's rows leave the pass book and the outbound list in the same commit as the delete or the flag. Pinned below: both callers tell the mirror.
      if (LEAVE_LINES[keyFn] !== undefined && l.trim() === LEAVE_LINES[keyFn] && inPersonSetsLeave(l)) continue;
      if (keyFn === 'gatePassesSettingKey' && inTestHook(l)) continue;
      // The joiner's set rows READ the outbound list (the number of the current set) and pin it; pinned below: they never seal it.
      if (keyFn === 'gateOutboundSettingKey' && l.trim() === 'const outKey = gateOutboundSettingKey(ownerFingerprint);' && inJoinerSetRows(l)) continue;
      if (keyFn !== 'trustGrantsSettingKey' && (inVaultRead(l) || inVaultRestore(l))) continue;
      // The joiner taking the giver's set (their pass as my outbound entry; on a completed set the old set's passes leave the book), in one commit. Pinned below: its only
      // caller tells the mirror.
      if ((keyFn === 'gatePassesSettingKey' || keyFn === 'gateOutboundSettingKey') && l.trim() === ACCEPT_KEYS_LINE && onlyIn(acceptRows, l)) continue;
      // The giver retiring a leaving set (its pass leaves the book). Pinned below: its one caller tells the mirror.
      if (keyFn === 'gatePassesSettingKey' && l.trim() === RETIRE_KEYS_LINE && onlyIn(retireRows, l)) continue;
      if (keyFn === 'gatePassesSettingKey' && l.trim() === SWEEP_KEY_LINE && onlyIn(sweepRows, l)) continue;
      if (keyFn === 'gatePassesSettingKey' && ((l.trim() === PAGE_BOOK_LINES[0] && onlyIn(pageBook, l)) || (l.trim() === PAGE_BOOK_LINES[1] && onlyIn(queuePorts, l)))) continue;
      // Know's stamp only READS the stored forms of the pass book and the outbound list, to tell whether a read it shares is still good.
      if ((keyFn === 'gatePassesSettingKey' || keyFn === 'gateOutboundSettingKey') && l.trim() === STAMP_KEYS_LINE && onlyIn(stampKeys, l)) continue;
      const ok = new RegExp(`^function ${keyFn}\\(`).test(l) || /readSealed\(/.test(l) || /notifyingUpdate\(/.test(l) || /settingKey: /.test(l) || (keyFn === 'trustGrantsSettingKey' && /const key = trustGrantsSettingKey\(/.test(l));
      assert.ok(ok, `${keyFn} is used outside a definition, a read, the notifying factory, the list or the reset: ${l.trim().slice(0, 110)}`);
    }
    const def = lines.find((l) => new RegExp(`^const ${factory} = `).test(l));
    assert.ok(def, `${factory} is defined`);
    assert.ok(lines[lines.indexOf(def!) + 1].includes('notifyingUpdate('), `${factory} is built through notifyingUpdate`);
  }
  // M4: personSetsLeaveRows has exactly two callers, and each tells the mirror after its commit when the person's rows changed.
  const leaveCalls = lines.filter((l) => /personSetsLeaveRows\(/.test(l) && !/export async function personSetsLeaveRows\(/.test(l));
  assert.equal(leaveCalls.length, 4, 'client-store calls personSetsLeaveRows four times: removeContact, its road for a book that cannot be sealed, withBlockOfBackup and the plaintext import\'s Block');
  assert.ok(src.includes('if (ok) fireTrustEvidenceChange(owner);'), 'the unsealed road tells the mirror after its second commit');
  assert.ok(src.includes('if (setsWrote) fireTrustEvidenceChange(ownerFingerprint);'), 'withBlockOfBackup tells the mirror after a commit that changed the person\'s rows');
  assert.ok(src.includes('setsWrote = sets.took;') && src.includes('if (setsWrote) fireTrustEvidenceChange(owner);'), 'removeContact tells the mirror after a commit that changed the person\'s rows');
  const blockWiring = readFileSync(new URL('../trust/block-latch-wiring.ts', import.meta.url), 'utf8');
  assert.equal((blockWiring.match(/personSetsLeaveRows\(/g) ?? []).length, 1, 'block-latch-wiring calls personSetsLeaveRows once (blockContactWithSets)');
  assert.ok(blockWiring.includes('if (setsWrote) fireTrustEvidenceChange(ownerFingerprint);'), 'Block tells the mirror after a commit that changed the person\'s rows');
  // Each record is sealed through its own seal function, used only inside its factory: no second way to write the row.
  for (const [seal, n] of [['sealGatePasses', 11], ['sealOutboundGatePasses', 6], ['sealTrustGrants', 3]] as const) {
    assert.equal(uses(seal).length, n, `${seal}: its definition and its factory, nothing else (sealGatePasses: and the tests' book at a chosen mark, and the joiner's, the giver's and the leaving person's set rows; sealOutboundGatePasses: and the giver's and the leaving person's; both: and the restore of the links, and the accept of a giver's set; sealGatePasses: and the retiring of a leaving set)`);
  }
  // A link made anew ends Trust for that person: the third use of sealTrustGrants, in the commit that completes the set. It only takes a name off, and its one caller tells the mirror
  // ('completed', pinned below).
  const ending = body('export async function endVerifyAndTrustWithin(');
  assert.equal((ending.match(/\bsealTrustGrants\(ownerFingerprint, held\.value\.filter\(\(g\) => g !== peer\), snap\)/g) ?? []).length, 1);
  assert.equal((src.match(/\bendVerifyAndTrustWithin\(/g) ?? []).length, 1, 'called from nowhere else in the store');
  const back = src.slice(src.indexOf('export async function restoreCarriedLinks('), src.indexOf('\n}\n', src.indexOf('export async function restoreCarriedLinks(')));
  assert.equal((back.match(/\bseal(Outbound)?GatePasses\(/g) ?? []).length, 2, 'the restore seals each list once');
  assert.match(back, /if \(await sealedCommit\([^\n]*\n\s*fireTrustEvidenceChange\(ownerFingerprint\);/, 'and tells the mirror after its commit');
  assert.doesNotMatch(stampKeys + stampRead, /sealedCommit|commitExtra|txPut|txAdd|txDelete|\bseal[A-Z]\w*\(|objectStore\(|readwrite|openDB\(/, "Know's stamp writes nothing and seals nothing");
  assert.equal((src.match(/\bknowSharedReadStampKeys\(/g) ?? []).length, 2, "the stamp's key list: its definition and the stamp reader, nothing else in the store");
  assert.equal(lines.filter((x) => x.trim() === STAMP_KEYS_LINE).length, 1, "the stamp's key line stands once in the store");
  assert.ok(stampKeys.split('\n').some((x) => x.trim() === STAMP_KEYS_LINE), 'and that once is inside knowSharedReadStampKeys');
  // The key names leave the list only into the one read: the reader hands them to txGetTogether and to nothing else, and no shipped file outside the store names the list.
  assert.equal((stampRead.match(/\bknowSharedReadStampKeys\(/g) ?? []).length, 1);
  assert.ok(stampRead.includes("await txGetTogether(knowSharedReadStampKeys(ownerFingerprint).map((key) => ({ store: 'settings', key })));"), 'the reader hands the keys to the one read');
  assert.equal((stampKeys.match(/\b[A-Za-z_]\w*\(/g) ?? []).filter((c) => !/SettingKey\($|^holdIndexKey\($|^indexV2MarkerKey\($|^knowSharedReadStampKeys\($/.test(c)).length, 0, 'the list calls nothing but the key names');
  const shipped = (dir: string): string[] => readdirSync(join(REPO, dir), { withFileTypes: true }).flatMap((e) => {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) return shipped(rel);
    return /\.(ts|tsx)$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [rel] : [];
  });
  assert.deepEqual(shipped('src').filter((f) => /\bknowSharedReadStampKeys\b/.test(readFileSync(join(REPO, f), 'utf8'))), ['src/lib/identity/client-store.ts'], "no shipped file outside the store names the stamp's key list");
  const vaultRead = src.slice(src.indexOf('export async function readLinksForVault('), src.indexOf('\n}\n', src.indexOf('export async function readLinksForVault(')));
  assert.doesNotMatch(vaultRead, /sealedCommit|txPut|txAdd|txDelete/, 'the export writes nothing');
  const setRows = src.slice(src.indexOf('export async function joinerSetRows('), src.indexOf('\n}\n', src.indexOf('export async function joinerSetRows(')));
  assert.equal((setRows.match(/\bsealGatePasses\(/g) ?? []).length, 2, 'two uses of sealGatePasses in the joiner\'s set rows: a new set, and the same invite again when one of the person\'s sets was over');
  assert.equal((sweepRows.match(/\bsealGatePasses\(/g) ?? []).length, 1, 'one seal of the book in the sweep');
  assert.doesNotMatch(setRows, /\bsealOutboundGatePasses\(|key: outKey, value:/, 'and they never write the outbound list');
  // Its writes go into ONE commit the joiner's Accept makes, and that Accept tells the mirror on a NEW set (a reused set wrote nothing), through the real fireTrustEvidenceChange.
  const accept = readFileSync(new URL('../trust/joiner-accept.ts', import.meta.url), 'utf8');
  assert.match(accept, /if \(!d\.reused\) deps\.evidenceChanged\(owner\);/);
  const real = readFileSync(new URL('../trust/joiner-accept-real.ts', import.meta.url), 'utf8');
  assert.match(real, /evidenceChanged: fireTrustEvidenceChange,/);
  assert.equal((src.match(/\bjoinerSetRows\(/g) ?? []).length, 1, 'joinerSetRows is called from nowhere else in the store');
  // The giver's set rows (M2): one seal of the book and one of the outbound list, called from nowhere else in the store; its only caller (giver-admit.ts) tells the
  // mirror after a commit that wrote them ('new' / 'new-leaving'), through the real fireTrustEvidenceChange.
  const giverRows = src.slice(giverAt, src.indexOf('\n}\n', giverAt));
  assert.equal((giverRows.match(/\bsealGatePasses\(/g) ?? []).length, 1, 'one seal of the book in the giver\'s set rows');
  assert.equal((giverRows.match(/\bsealOutboundGatePasses\(/g) ?? []).length, 1, 'one seal of the outbound list in the giver\'s set rows');
  // The Admit reaches them through heldSetAdmitRows (the set held for the person at the commit): that is the one call in the store, and the store calls heldSetAdmitRows nowhere.
  assert.equal((src.match(/\bgiverSetRows\(/g) ?? []).length, 2, 'giverSetRows: its definition and one caller, heldSetAdmitRows');
  assert.equal((body('export async function heldSetAdmitRows(').match(/\bgiverSetRows\(/g) ?? []).length, 1);
  assert.equal((src.match(/\bheldSetAdmitRows\(/g) ?? []).length, 1, 'heldSetAdmitRows is called from nowhere else in the store');
  const giverAdmit = readFileSync(new URL('../trust/giver-admit.ts', import.meta.url), 'utf8');
  assert.match(giverAdmit, /if \(road === 'new' \|\| road === 'new-leaving'\) deps\.evidenceChanged\(owner\);/);
  assert.match(giverAdmit, /rows: heldSetAdmitRows, evidenceChanged: fireTrustEvidenceChange \}/);
  // The joiner taking the giver's set: one seal of the outbound list and one of the book, called from nowhere else in the store; its only caller (giver-set-accept.ts)
  // tells the mirror after a commit that wrote ('stored' / 'completed'; 'unchanged' wrote nothing), through the real fireTrustEvidenceChange.
  assert.equal((acceptRows.match(/\bsealGatePasses\(/g) ?? []).length, 1, 'one seal of the book in the accept of a giver\'s set');
  assert.equal((acceptRows.match(/\bsealOutboundGatePasses\(/g) ?? []).length, 1, 'one seal of the outbound list in the accept of a giver\'s set');
  assert.equal((src.match(/\bgiverSetAcceptRows\(/g) ?? []).length, 1, 'giverSetAcceptRows is called from nowhere else in the store');
  const giverSetAccept = readFileSync(new URL('../trust/giver-set-accept.ts', import.meta.url), 'utf8');
  assert.match(giverSetAccept, /if \(taken !== 'unchanged'\) deps\.evidenceChanged\(owner\);/);
  assert.match(giverSetAccept, /rows: giverSetAcceptRows, commit: commitExtra, commitEnding: endVerifyAndTrustWithin, evidenceChanged: fireTrustEvidenceChange,/);
  // Both commits (the plain one and the one that also ends Verify and Trust) come before that one line, so neither can skip it.
  const told = giverSetAccept.indexOf("if (taken !== 'unchanged') deps.evidenceChanged(owner);");
  for (const c of ['await deps.commitEnding(', 'deps.commit(build)']) assert.ok(giverSetAccept.indexOf(c) > 0 && giverSetAccept.indexOf(c) < told, `${c} comes before the mirror is told`);
  // The giver retiring a leaving set: one seal of the book, and ONE caller, giverSetAnswered, which tells the mirror after a commit that retired something. No other
  // source file names it.
  assert.equal((retireRows.match(/\bsealGatePasses\(/g) ?? []).length, 1, 'one seal of the book in the retiring of a leaving set');
  assert.equal((retireRows.match(/\bsealOutboundGatePasses\(/g) ?? []).length, 0);
  assert.equal((src.match(/\bleavingSetRetireRows\(/g) ?? []).length, 2, 'leavingSetRetireRows: its definition and one caller, giverSetAnswered');
  const answered = body('export async function giverSetAnswered(');
  assert.match(answered, /await leavingSetRetireRows\(/);
  assert.match(answered, /if \(retired\) fireTrustEvidenceChange\(ownerFingerprint\);/, 'and that caller tells the mirror');
  const sources = (dir: string): string[] => readdirSync(join(REPO, dir), { withFileTypes: true }).flatMap((e) => {
    const p = `${dir}/${e.name}`;
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : sources(p);
    return /\.(ts|tsx)$/.test(e.name) && !/\.(test|spec)\.tsx?$/.test(e.name) ? [p] : [];
  });
  const namers = [...sources('src'), ...sources('app')].filter((f) => /\bleavingSetRetireRows\b/.test(readFileSync(join(REPO, f), 'utf8')));
  assert.deepEqual(namers, ['src/lib/identity/client-store.ts'], 'no source file but the store names leavingSetRetireRows');
  // The one write that does not go through a factory (the reset of an unreadable grants row) is reached from revokeTrust, which tells the mirror itself.
  const revoke = src.slice(src.indexOf('export async function revokeTrust('), src.indexOf('\n}\n', src.indexOf('export async function revokeTrust(')));
  assert.match(revoke, /resetUnreadableTrustGrants\(/);
  assert.match(revoke, /fireTrustEvidenceChange\(/);
  const notifying = src.slice(src.indexOf('function notifyingUpdate<'), src.indexOf('\n}\n', src.indexOf('function notifyingUpdate<')));
  assert.match(notifying, /if \(wrote\) fireTrustEvidenceChange\(/);
});

// ── A LATCHED person (Block or Remove set the live beacon latch) is not trusted ──────────────────────────────────────────────────────────────────

const latchKeyOf = (o: string, pairId: string, source: 'local' | 'remote' = 'local'): string => `beacon_latch:${o}:${source}:${pairId}`;
const untilTrusted = async (o: string, peer: string, want: boolean): Promise<boolean> => {
  for (let i = 0; i < 100; i++) {
    if (effectiveTrusted(o, peer) === want) return true;
    await new Promise((r) => setTimeout(r, 10));
  }
  return false;
};

test('S-L1 a real latch makes a mutual, granted person read untrusted at once and after a refresh; another person is untouched; clearing it brings the person back', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await mutual(o, 2);
  await grantTrust(o, peerOf(1));
  await grantTrust(o, peerOf(2));
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'control: 1 is trusted');
  assert.equal(effectiveTrusted(o, peerOf(2)), true, 'control: 2 is trusted');
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  const pid = await pairIdFor(peerOf(1));
  await latch.setLatched(pid, 'local');
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'at once: the latch write dropped the mirror, no stale true');
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'after a reload: still false, the lists alone would say true');
  assert.equal(effectiveTrusted(o, peerOf(2)), true, 'the other person is untouched');
  await latch.clearLatched(pid, 'local');
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'cleared: false at once, never trusted on facts that changed');
  assert.equal(await untilTrusted(o, peerOf(1), true), true, 'and the change notice reloads the mirror on its own: trusted again, no explicit refresh');
  lockSession();
  await unlocked();
});

test('S-L2 the latch writers tell the mirror: once per write that landed, never for the idempotent second set or a clear of nothing', async () => {
  await unlocked();
  const o = owner();
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  const pid = await pairIdFor(peerOf(1));
  fired.length = 0;
  await latch.setLatched(pid, 'local');
  assert.deepEqual(fired, [o], 'set');
  await latch.setLatched(pid, 'local');
  assert.deepEqual(fired, [o], 'set again: already removed, nothing written');
  await latch.clearLatched(pid, 'local');
  assert.deepEqual(fired, [o, o], 'clear');
  await latch.clearLatched(pid, 'local');
  assert.deepEqual(fired, [o, o], 'clear again: nothing to clear');
  fired.length = 0;
});

test('S-L3 an unreadable latch row is a latch: a garbage row, or a row that is not a string, makes the person untrusted (not "no latch")', async () => {
  await unlocked();
  clearTrustMirror();
  for (const [label, planted, source] of [['garbage text', '%%not-a-blob%%', 'local'], ['not a string', 5, 'local'], ['garbage text in the REMOTE row', '%%not-a-blob%%', 'remote']] as const) {
    const o = owner();
    await mutual(o, 1);
    await grantTrust(o, peerOf(1));
    assert.equal(await refreshTrustMirror(o), true);
    assert.equal(effectiveTrusted(o, peerOf(1)), true, `${label}: control, no latch row`);
    await putRawSetting(latchKeyOf(o, await blockLatchPortsFor(o).pairIdFor(peerOf(1)), source), planted);
    assert.equal(await refreshTrustMirror(o), true, `${label}: the load itself succeeds`);
    assert.equal(effectiveTrusted(o, peerOf(1)), false, `${label}: an unreadable latch fails closed`);
  }
  lockSession();
  await unlocked();
});

test('S-R1 a REMOTE latch row (the peer removed us) makes a mutual, granted person untrusted too, at once and after a refresh; clearing it brings the person back; the send gate still reads the local side only', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'control');
  const { pairIdFor, latch } = blockLatchPortsFor(o);
  const pid = await pairIdFor(peerOf(1));
  await latch.setLatched(pid, 'remote');
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'at once: the remote write dropped the mirror');
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'after a reload: the lists alone would say true');
  assert.equal(await isPeerLatchedAnySource(o, peerOf(1)), true, 'the either-side read sees it');
  assert.equal(await isPeerLatched(o, peerOf(1)), false, 'the send gate reads the local side only and is unchanged');
  await latch.clearLatched(pid, 'remote');
  assert.equal(await untilTrusted(o, peerOf(1), true), true, 'cleared: the notice reloads the mirror and the person is trusted again');
  lockSession();
  await unlocked();
});

test('S-R2 a Block is silent: it writes only the LOCAL row (no remote row appears), and one owner blocking someone changes nothing for another owner who trusts that someone', async () => {
  await unlocked();
  clearTrustMirror();
  const a = owner();
  const b = owner();
  await mutual(a, 1);
  await grantTrust(a, peerOf(1));
  assert.equal(await refreshTrustMirror(a), true);
  assert.equal(effectiveTrusted(a, peerOf(1)), true, 'control: a trusts person 1');
  const pb = blockLatchPortsFor(b);
  const pid = await pb.pairIdFor(peerOf(1));
  await pb.latch.setLatched(pid, 'local'); // what a Block does on the BLOCKER's device
  assert.equal(await pb.latch.kindOf(pid, 'remote'), null, 'no remote row appears next to the local one');
  assert.equal(await pb.latch.kindOf(pid, 'local'), 'removed', 'control: the local row is there');
  assert.equal(effectiveTrusted(a, peerOf(1)), true, "another owner's Block does not move a's answer");
  assert.equal(await refreshTrustMirror(a), true);
  assert.equal(effectiveTrusted(a, peerOf(1)), true, 'and not after a reload either');
  lockSession();
  await unlocked();
});

test('S-R3 isPeerLatchedAnySource refuses a non-canonical id before any lookup, counts any kind of row as a latch, and lets an unreadable pair id THROW', async () => {
  const o = owner();
  const asked: string[] = [];
  const ports = {
    pairIdFor: async (p: string) => { asked.push(p); return `pair-${p.slice(0, 4)}`; },
    exactKindOf: async (pairId: string, source: 'local' | 'remote') => (source === 'local' && pairId === `pair-${peerOf(2).slice(0, 4)}` ? 'frozen' : null),
  };
  for (const bad of ['A'.repeat(64), 'a'.repeat(63), '', ' ' + peerOf(1)]) await assert.rejects(() => isPeerLatchedAnySource(o, bad, ports), /canonical/, JSON.stringify(bad));
  assert.deepEqual(asked, [], 'nothing was looked up for a bad id');
  assert.equal(await isPeerLatchedAnySource(o, peerOf(2), ports), true, 'a frozen row is a latch');
  assert.equal(await isPeerLatchedAnySource(o, peerOf(1), ports), false, 'control: no row');
  await assert.rejects(() => isPeerLatchedAnySource(o, peerOf(1), { pairIdFor: async () => { throw new Error('locked'); }, exactKindOf: async () => null }), /locked/);
});

test('S-L4 latchedAmong: asked about each person, answers the ones latched; a person whose latch THROWS counts as latched; nobody asked about is never added', async () => {
  const o = owner();
  const asked: Array<[string, string]> = [];
  const isLatched = async (owner_: string, peer: string): Promise<boolean> => {
    asked.push([owner_, peer]);
    if (peer === peerOf(2)) throw new Error('the pair id could not be derived');
    return peer === peerOf(3);
  };
  assert.deepEqual(await latchedAmong(o, [peerOf(1), peerOf(2), peerOf(3)], isLatched), [peerOf(2), peerOf(3)], 'the thrower and the latched one, in the order asked');
  assert.deepEqual(asked, [[o, peerOf(1)], [o, peerOf(2)], [o, peerOf(3)]], 'each person asked once, with the owner');
  assert.deepEqual(await latchedAmong(o, [], isLatched), [], 'nobody asked: nobody answered');
  assert.deepEqual(await latchedAmong(o, [peerOf(1)], async () => false), [], 'control: a clean answer is not latched');
});

test('G18 static: EVERY writer of the latch tells the mirror (createBeaconLatch takes the notice as a required 4th argument, and nothing builds one without it)', () => {
  const callsOf = (code: string): string[] => {
    const out: string[] = [];
    for (let at = code.indexOf('createBeaconLatch('); at >= 0; at = code.indexOf('createBeaconLatch(', at + 1)) {
      const before = code.slice(Math.max(0, at - 24), at);
      if (/function\s+$/.test(before)) continue; // the definition
      let depth = 0;
      let i = at + 'createBeaconLatch'.length;
      const args: string[] = [];
      let cur = '';
      for (; i < code.length; i++) {
        const ch = code[i];
        if (ch === '(' || ch === '[' || ch === '{') { if (depth++ === 0) continue; }
        else if (ch === ')' || ch === ']' || ch === '}') { if (--depth === 0) { args.push(cur); break; } }
        else if (ch === ',' && depth === 1) { args.push(cur); cur = ''; continue; }
        cur += ch;
      }
      out.push(args.map((a) => a.trim()).filter((a) => a !== '').join(' | '));
    }
    return out;
  };
  const walk = (dir: string): string[] => readdirSync(join(REPO, dir), { withFileTypes: true }).flatMap((e) => {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) return walk(rel);
    return /\.(ts|tsx)$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [rel] : [];
  });
  const found: Array<[string, string]> = [];
  for (const f of walk('src')) {
    const code = readFileSync(join(REPO, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    for (const c of callsOf(code)) found.push([f, c]);
  }
  assert.deepEqual(found.map(([f]) => f).sort(), ['src/lib/identity/client-store.ts', 'src/lib/trust/beacon-wire.ts'], 'exactly two non-test callers build a latch');
  for (const [f, c] of found) assert.equal(c.split(' | ').length, 4, `${f}: createBeaconLatch(${c}) passes the owner and the notice`);
  const byFile = new Map(found);
  assert.match(byFile.get('src/lib/identity/client-store.ts')!, /\| fireTrustEvidenceChange$/, 'the real latch tells the trust-evidence hooks');
  assert.match(byFile.get('src/lib/trust/beacon-wire.ts')!, /\| deps\.onLatchChange$/, 'the wire passes the notice it was given');
  const wireSrc = readFileSync(join(REPO, 'src/lib/trust/beacon-wire.ts'), 'utf8');
  assert.match(wireSrc, /\n\s+onLatchChange: \(owner: string\) => void;/, 'and the wire cannot be built without one (a required dependency, not an optional one)');
  assert.match(clientStore(), /export function fireTrustEvidenceChange\(/, 'the notifier is exported for the ports');
  // beacon-ports.ts: the two writers call it only after the swap landed.
  const ports = readFileSync(join(REPO, 'src/lib/trust/beacon-ports.ts'), 'utf8');
  const setL = ports.slice(ports.indexOf('async setLatched('), ports.indexOf('async clearLatched('));
  const clearL = ports.slice(ports.indexOf('async clearLatched('), ports.indexOf('\n  };', ports.indexOf('async clearLatched(')));
  assert.match(setL, /if \(await kv\.swap\(key, cur, await sealer\.seal\(aadOf\(source, pairId\), row\('removed'\)\)\)\) \{\s*notify\(\);\s*return;\s*\}/, 'setLatched tells after a landed swap');
  assert.match(clearL, /if \(await kv\.swap\(key, cur, undefined\)\) \{\s*notify\(\);\s*return;\s*\}/, 'clearLatched tells after a landed swap');
  assert.equal((ports.match(/\bnotify\(\)/g) ?? []).length, 2, 'and nowhere else');
});

test('G19 static: no non-test code writes or clears a latch under any source but the literal local one today (the first remote writer must meet the authentication rule and edit this list on purpose)', () => {
  const walk = (dir: string): string[] => readdirSync(join(REPO, dir), { withFileTypes: true }).flatMap((e) => {
    const rel = `${dir}/${e.name}`;
    if (e.isDirectory()) return walk(rel);
    return /\.(ts|tsx|mjs)$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [rel] : [];
  });
  const sites: string[] = [];
  for (const f of walk('src')) {
    const code = readFileSync(join(REPO, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    for (const m of code.matchAll(/\.(setLatched|clearLatched)\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
      const args = m[2].trim();
      const second = args.slice(args.lastIndexOf(',') + 1).trim();
      sites.push(`${f} ${m[1]} ${second}`);
    }
  }
  assert.ok(sites.length >= 6, `the scan found the known writers (${sites.length})`);
  assert.deepEqual(sites.filter((x) => !/ 'local'$/.test(x)), [], 'every non-test latch write names the local source as a literal');
});

// ── Every ending that ends trust takes the sealed grant with it (Block and Remove, through the SAME ports the screens use: blockLatchPortsFor) ─────────────────────────────
// The contact-row delete and the screen's own flag write are stubbed (they have nothing to do with the grant); the latch, the outbound passes and the grants are the real store.
const BLOCK_ARGS = { writeBlockFlag: async (): Promise<void> => undefined, applySuppression: async () => ({ wrote: true, outcome: 'added' as const }) };

test('S-E1 BLOCK takes the sealed grant away: later, with the latch cleared and the pair mutual again, the person reads untrusted until a NEW Trust tap; another person keeps theirs', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await mutual(o, 2);
  await grantTrust(o, peerOf(1));
  await grantTrust(o, peerOf(2));
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'control: trusted before the Block');
  const ports = blockLatchPortsFor(o);
  const r = await blockWithLatch({ peerDurableId: peerOf(1), ...ports, ...BLOCK_ARGS });
  assert.equal(r.finished, true);
  assert.deepEqual(await listTrustGrants(o), [peerOf(2)], 'the blocked person lost the grant; the other person kept theirs');
  await ports.latch.clearLatched(await ports.pairIdFor(peerOf(1)), 'local'); // what the beacon client's Trust tap will do once it is live
  await theyAdmittedMe(o, 1); // their pass came back: the pair is mutual again
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'mutual again and no latch: STILL untrusted, nobody decided again');
  assert.equal(effectiveTrusted(o, peerOf(2)), true, 'the other person is untouched');
  assert.deepEqual(await grantTrust(o, peerOf(1)), { ok: true, changed: true }, 'a new Trust tap grants again');
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true);
  lockSession();
  await unlocked();
});

test('S-E2 REMOVE takes the sealed grant away the same way', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await mutual(o, 2);
  await grantTrust(o, peerOf(1));
  await grantTrust(o, peerOf(2));
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), true, 'control');
  const ports = blockLatchPortsFor(o);
  const r = await removeWithLatch({ durableId: peerOf(1), ...ports, recordRemoved: async () => undefined, removeContactRecord: async () => undefined });
  assert.equal(r.finished, true);
  assert.deepEqual(await listTrustGrants(o), [peerOf(2)]);
  await ports.latch.clearLatched(await ports.pairIdFor(peerOf(1)), 'local');
  await theyAdmittedMe(o, 1);
  assert.equal(await refreshTrustMirror(o), true);
  assert.equal(effectiveTrusted(o, peerOf(1)), false, 'removed, added back, mutual again: untrusted until a new Trust tap');
  assert.equal(effectiveTrusted(o, peerOf(2)), true);
  lockSession();
  await unlocked();
});

test('S-E3 a drop that fails does not skip the other: with the outbound-pass record unreadable the Block says it did not finish AND the grant is gone', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await mutual(o, 2);
  await grantTrust(o, peerOf(1));
  await grantTrust(o, peerOf(2));
  await putRawSetting(`gate_outbound:${o}`, { not: 'a sealed record' }); // dropping a pass from it now throws
  const r = await blockWithLatch({ peerDurableId: peerOf(1), ...blockLatchPortsFor(o), ...BLOCK_ARGS });
  assert.deepEqual([r.finished, r.reason], [false, 'outbound-drop-failed'], 'reported, never hidden');
  assert.deepEqual(await listTrustGrants(o), [peerOf(2)], 'and the revoke still ran');
  lockSession();
  await unlocked();
});

test('S-E4 the unlock sweep takes the grant of every person the stored records latch, and only theirs; a second run finds nothing', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  for (const i of [1, 2, 3]) { await mutual(o, i); await grantTrust(o, peerOf(i)); }
  await recordRemovedContact(o, peerOf(1)); // a Remove whose revoke never ran: the removed list names the person, the grant is still there
  assert.deepEqual(await listTrustGrants(o), [peerOf(1), peerOf(2), peerOf(3)], 'control');
  assert.deepEqual(await revokeLatchedTrustForOwner(o), { outcome: 'dropped', dropped: 1 });
  assert.deepEqual(await listTrustGrants(o), [peerOf(2), peerOf(3)]);
  assert.deepEqual(await revokeLatchedTrustForOwner(o), { outcome: 'nothing-to-drop', dropped: 0 });
  lockSession();
  await unlocked();
});

test('S-E5 nobody latched touches nothing, and a latch set that cannot be known revokes NOTHING (never read as everyone)', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  for (const i of [1, 2]) { await mutual(o, i); await grantTrust(o, peerOf(i)); }
  assert.deepEqual(await revokeLatchedTrustForOwner(o), { outcome: 'nothing-to-drop', dropped: 0 });
  assert.deepEqual(await listTrustGrants(o), [peerOf(1), peerOf(2)], 'nobody latched: untouched');
  await putRawSetting(`removed_contacts:${o}`, { not: 'a sealed record' }); // the removed list can no longer be read: who is latched is UNKNOWN
  assert.deepEqual(await revokeLatchedTrustForOwner(o), { outcome: 'unknown', dropped: 0 });
  assert.deepEqual(await listTrustGrants(o), [peerOf(1), peerOf(2)], 'unknown: untouched');
  lockSession();
  await unlocked();
});

test('S-E7 the sweep never writes over an unreadable grants record: it says so, and the row is exactly as it was', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  await recordRemovedContact(o, peerOf(1)); // someone IS latched, so the sweep has something to do
  const junk = { not: 'a sealed record' };
  await putRawSetting(`trust_grants:${o}`, junk); // the grants record can no longer be opened
  assert.deepEqual(await revokeLatchedTrustForOwner(o), { outcome: 'unreadable', dropped: 0 });
  assert.deepEqual((await grantsRowOf(o))?.value, junk, 'untouched: never written over');
  lockSession();
  await unlocked();
});

test('S-E8 the record sweep never writes over an unreadable grants record either: it says so, and the row is exactly as it was', async () => {
  await unlocked();
  clearTrustMirror();
  const o = await activeOwner();
  await mutual(o, 1);
  await grantTrust(o, peerOf(1));
  const junk = { not: 'a sealed record' };
  await putRawSetting(`trust_grants:${o}`, junk); // the grants record can no longer be opened
  assert.deepEqual(await revokeGrantsTheRecordContradicts(o, async () => [{ fingerprint: peerOf(1), trust_level: 'unverified' }]), { outcome: 'unreadable', dropped: 0 });
  assert.deepEqual((await grantsRowOf(o))?.value, junk, 'untouched: never written over');
  lockSession();
  await unlocked();
});

test('S-E6 source pins: the one drop port both screens use revokes the grant, and the unlock repair runs the trust sweep right after the outbound one', () => {
  const src = clientStore();
  const port = src.slice(src.indexOf('export function blockLatchPortsFor'), src.indexOf('export function blockLatchPortsFor') + 600);
  assert.match(port, /dropOutbound: \(durableId\) => dropPersonsPassAndTrust\(ownerFingerprint, durableId\)/);
  const fn = src.slice(src.indexOf('async function dropPersonsPassAndTrust'), src.indexOf('async function dropPersonsPassAndTrust') + 700);
  assert.ok(fn.indexOf('deleteOutboundGatePass(') > 0 && fn.indexOf('revokeTrust(') > 0, 'both drops are in it');
  assert.match(fn, /try \{ await deleteOutboundGatePass[^\n]*catch[^\n]*\n\s*try \{ await revokeTrust[^\n]*catch/, 'each is attempted whatever the other did');
  const rep = src.slice(src.indexOf('async function repairBlocksOnUnlock'), src.indexOf('async function repairBlocksOnUnlock') + 1800);
  assert.ok(rep.indexOf('dropLatchedOutboundForOwner(owner)') > 0 && rep.indexOf('revokeLatchedTrustForOwner(owner)') > rep.indexOf('dropLatchedOutboundForOwner(owner)'), 'the trust sweep follows the outbound sweep');
});

test('S-E9 (c) removeGatePassesOfPeer has NO live caller: a pass withdrawn is not an ending the app performs today; the day it gains a caller it must take the grant away too (the S-E1 pattern)', () => {
  const calls: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(join(REPO, dir))) {
      const rel = `${dir}/${name}`;
      const st = statSync(join(REPO, rel));
      if (st.isDirectory()) { if (name !== 'node_modules' && !name.startsWith('.')) walk(rel); continue; }
      if (!/\.(ts|tsx)$/.test(name) || /\.test\.(ts|tsx)$/.test(name)) continue;
      readFileSync(join(REPO, rel), 'utf8').split('\n').forEach((l, i) => {
        if (/removeGatePassesOfPeer\s*\(/.test(l) && !/export async function removeGatePassesOfPeer/.test(l) && !/^\s*(\/\/|\*|\/\*)/.test(l)) calls.push(`${rel}:${i + 1}`);
      });
    }
  };
  walk('src'); walk('app');
  assert.deepEqual(calls, [], 'a live caller appeared: it ends a pass, so it must revoke the grant of that person as well');
});
