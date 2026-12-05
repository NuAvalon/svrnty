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
import { readFileSync } from 'node:fs';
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
  type OutboundGatePass,
} from '@/lib/identity/client-store';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import { BrowserIdentity } from '@/lib/identity/browser-identity';
import { clearTrustMirror, effectiveTrusted } from '@/lib/trust/effective-trust';
import { refreshTrustMirror } from '@/lib/trust/effective-trust-store';

const REPO = join(__dirname, '..', '..', '..');
const clientStore = (): string => readFileSync(join(REPO, 'src/lib/identity/client-store.ts'), 'utf8');
const PASS = 'trust-grants-test-passphrase';
let n = 0;
// Owners are 'NNee' repeated, peers 'NN' repeated: an owner fingerprint (it is in every row's setting KEY) can never equal a peer, so a search
// for a peer tests the sealed VALUE and not a fixture collision.
const owner = (): string => `${(++n % 256).toString(16).padStart(2, '0')}ee`.repeat(16);
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const unlocked = async (): Promise<void> => { await initSessionKey(PASS); };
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
  const o = owner();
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
  const uses = (name: string): string[] => lines.filter((l) => new RegExp(`\\b${name}\\b`).test(l));
  for (const [keyFn, factory] of [['gatePassesSettingKey', 'updateGatePasses'], ['gateOutboundSettingKey', 'updateOutboundGatePasses'], ['trustGrantsSettingKey', 'updateTrustGrants']] as const) {
    for (const l of uses(keyFn)) {
      const ok = new RegExp(`^function ${keyFn}\\(`).test(l) || /readSealed\(/.test(l) || /notifyingUpdate\(/.test(l) || /settingKey: /.test(l) || (keyFn === 'trustGrantsSettingKey' && /const key = trustGrantsSettingKey\(/.test(l));
      assert.ok(ok, `${keyFn} is used outside a definition, a read, the notifying factory, the list or the reset: ${l.trim().slice(0, 110)}`);
    }
    const def = lines.find((l) => new RegExp(`^const ${factory} = `).test(l));
    assert.ok(def, `${factory} is defined`);
    assert.ok(lines[lines.indexOf(def!) + 1].includes('notifyingUpdate('), `${factory} is built through notifyingUpdate`);
  }
  // Each record is sealed through its own seal function, used only inside its factory: no second way to write the row.
  for (const [seal, n] of [['sealGatePasses', 2], ['sealOutboundGatePasses', 2], ['sealTrustGrants', 2]] as const) {
    assert.equal(uses(seal).length, n, `${seal}: its definition and its factory, nothing else`);
  }
  // The one write that does not go through a factory (the reset of an unreadable grants row) is reached from revokeTrust, which tells the mirror itself.
  const revoke = src.slice(src.indexOf('export async function revokeTrust('), src.indexOf('\n}\n', src.indexOf('export async function revokeTrust(')));
  assert.match(revoke, /resetUnreadableTrustGrants\(/);
  assert.match(revoke, /fireTrustEvidenceChange\(/);
  const notifying = src.slice(src.indexOf('function notifyingUpdate<'), src.indexOf('\n}\n', src.indexOf('function notifyingUpdate<')));
  assert.match(notifying, /if \(wrote\) fireTrustEvidenceChange\(/);
});
