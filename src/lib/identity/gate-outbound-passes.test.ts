// src/lib/identity/gate-outbound-passes.test.ts
// The OUTBOUND passes: the ones other people issued TO the owner, which the owner presents to write to them. They are lost with the device unless the passphrase-sealed vault carries
// them (the mailbox root is not in any backup, so the INBOUND book is never carried; these are different: a restore that does not bring them back cannot send to anyone gated).
// Runs the real client-store against fake-indexeddb (a test double: the real-browser behaviour is not covered here).
//
// What is pinned: one owner-sealed record per owner, listed among the sealed records, strict reader (exact fields, widths, lower-case hex, one entry per person, a v2 mailbox id);
// replacing one person's pass leaves the others and the old pass is gone; a locked session or an unreadable row fails closed and is never overwritten; the export reader says
// 'unreadable' and never looks like 'none'; the vault carries the list (round trip, one flipped byte fails the whole vault) and NO other export carries it, in any form, outside the
// seal; a restore applies it STRICTLY (a bad member is refused and REPORTED, nothing half-imported), never lowers a pass this device already holds, and says so when contacts exist
// but the member is absent.
// Run: npx tsx --test src/lib/identity/gate-outbound-passes.test.ts   (the double resolves from node_modules after `npm ci`)

import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import {
  initSessionKey,
  lockSession,
  clearAll,
  exportAll,
  OWNER_SEALED_SETTINGS,
  parseOutboundGatePasses,
  parseGatePasses,
  deleteOutboundGatePass,
  dropLatchedOutboundForOwner,
  blockLatchPortsFor,
  readOutboundGatePasses,
  getOutboundGatePass,
  setOutboundGatePass,
  restoreCarriedOutboundPasses,
  latchedPeersForRestore,
  restoreCarriedSuppression,
  recordRemovedContact,
  type OutboundGatePass,
  type OutboundRestoreReport,
} from '@/lib/identity/client-store';
import { createVaultContents, packVault, unpackVault } from '@/lib/sync/vault';
import { latchTargets, rebuildLatchesFromCarry } from '@/lib/trust/block-latch';
import { decryptBackup } from '@/lib/crypto/encrypted-backup';
import { BrowserIdentity } from '@/lib/identity/browser-identity';

const REPO = join(__dirname, '..', '..', '..');
const CS = 'src/lib/identity/client-store.ts';
const clientStore = (): string => readFileSync(join(REPO, CS), 'utf8');
const noComments = (t: string): string => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const PASS = 'gate-outbound-test-passphrase';
const VAULT_PASS = 'a-long-vault-passphrase-for-the-test-1';
let n = 0;
const owner = (): string => `${(++n).toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const peerOf = (i: number): string => `${i.toString(16).padStart(2, '0')}`.repeat(32).slice(0, 64);
const entry = (i: number, tag = 0): OutboundGatePass => ({
  peer: peerOf(i),
  passId: (i.toString(16).padStart(2, '0') + tag.toString(16).padStart(2, '0')).repeat(8),
  pass: (tag.toString(16).padStart(2, '0') + i.toString(16).padStart(2, '0')).repeat(16),
  peerMailboxId: 'mbx2_' + i.toString(16).padStart(2, '0').repeat(32),
  seq: tag, // the issuer's sequence: a higher tag is a newer pass
});
const R = (o: Partial<OutboundRestoreReport> & { state: OutboundRestoreReport['state'] }): OutboundRestoreReport => ({ added: 0, replaced: 0, kept: 0, refusedLower: 0, conflicts: 0, skippedLatched: 0, droppedHeldLatched: 0, ...o });
const NONE: ReadonlySet<string> = new Set<string>(); // nobody latched
const NOT_LATCHED = async (): Promise<boolean | null> => false; // the live latch says: nobody (4d-1 W2: setOutboundGatePass REQUIRES the port)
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
  const text = haystack instanceof Uint8Array || haystack instanceof ArrayBuffer
    ? Buffer.from(haystack instanceof ArrayBuffer ? new Uint8Array(haystack) : haystack).toString('latin1') + Buffer.from(haystack instanceof ArrayBuffer ? new Uint8Array(haystack) : haystack).toString('base64')
    : JSON.stringify(haystack, (_k, v) => (v instanceof Uint8Array ? { __u8: Array.from(v) } : v));
  const raw = haystack instanceof Uint8Array || haystack instanceof ArrayBuffer ? Buffer.from(haystack instanceof ArrayBuffer ? new Uint8Array(haystack) : haystack).includes(Buffer.from(secret)) : false;
  return raw || needles(secret).some((x) => text.includes(x));
};
async function rawSettingsRows(): Promise<unknown[]> {
  const db = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise<unknown[]>((res, rej) => { const q = db.transaction('settings', 'readonly').objectStore('settings').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  } finally { db.close(); }
}
const settingKeys = async (): Promise<string[]> => (await rawSettingsRows() as Array<{ key: string }>).map((r) => r.key);

test('O0 control: the byte search finds a secret in a structure, in raw bytes and in base64 of bytes, and finds nothing for another', () => {
  const s = crypto.getRandomValues(new Uint8Array(32));
  const other = crypto.getRandomValues(new Uint8Array(32));
  assert.ok(appearsIn({ x: bytesToHex(s) }, s));
  assert.ok(appearsIn(new Uint8Array(Buffer.concat([Buffer.alloc(7), s, Buffer.alloc(3)])), s), 'raw bytes inside a byte array');
  assert.ok(appearsIn({ y: b64(s) }, s));
  assert.equal(appearsIn(new Uint8Array(Buffer.concat([Buffer.alloc(7), other])), s), false);
  assert.equal(appearsIn({ x: bytesToHex(other) }, s), false);
});

test('O1 the strict reader: exact fields, exact widths, lower-case hex, a v2 mailbox id, one entry per person; anything else is null', () => {
  // hex WITH letters, so that an upper-cased copy really differs (digit-only hex upper-cases to itself and would test nothing)
  const good: OutboundGatePass = { ...entry(1), passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peerMailboxId: 'mbx2_' + 'ef'.repeat(32) };
  assert.notEqual(good.passId.toUpperCase(), good.passId);
  assert.notEqual(good.pass.toUpperCase(), good.pass);
  assert.deepEqual(parseOutboundGatePasses([good, entry(2)]), [good, entry(2)]);
  assert.deepEqual(parseOutboundGatePasses([]), []);
  assert.deepEqual(parseOutboundGatePasses([{ ...good, seq: 4294967295 }]), [{ ...good, seq: 4294967295 }], 'the top of the range is accepted');
  const bad: unknown[] = [
    null, {}, 'x', [null], [[]], [{ ...good, extra: 1 }], [{ peer: good.peer, passId: good.passId, pass: good.pass }],
    [{ ...good, peer: '' }], [{ ...good, peer: 7 }],
    [{ ...good, passId: good.passId.slice(1) }], [{ ...good, passId: good.passId.toUpperCase() }], [{ ...good, passId: 'g'.repeat(32) }],
    [{ ...good, pass: good.pass.slice(2) }], [{ ...good, pass: good.pass.toUpperCase() }], [{ ...good, pass: good.pass + '00' }],
    [{ ...good, peerMailboxId: good.peerMailboxId.slice(1) }], [{ ...good, peerMailboxId: 'mbx_' + 'ab'.repeat(32) }], [{ ...good, peerMailboxId: 'mbx2_' + 'AB'.repeat(32) }],
    [{ ...good, peerMailboxId: 'mbx2_' + 'ab'.repeat(33) }], [{ ...good, peerMailboxId: undefined }],
    [{ peer: good.peer, passId: good.passId, pass: good.pass, peerMailboxId: good.peerMailboxId }], // no seq
    [{ ...good, seq: -1 }], [{ ...good, seq: 1.5 }], [{ ...good, seq: 4294967296 }], [{ ...good, seq: '3' }], [{ ...good, seq: NaN }], [{ ...good, seq: Infinity }], [{ ...good, seq: null }],
    [good, { ...entry(2), peer: good.peer }], // two entries for one person
  ];
  for (const [i, b] of bad.entries()) assert.equal(parseOutboundGatePasses(b), null, `bad shape #${i} refused`);
});

test('O2 setting, reading and REPLACING one person: the others are untouched and the old pass is gone (NEG)', async () => {
  await unlocked();
  const o = owner();
  assert.deepEqual(await readOutboundGatePasses(o), { state: 'absent' });
  assert.equal(await getOutboundGatePass(o, peerOf(1)), null, 'no entry: null');
  await setOutboundGatePass(o, entry(1), NOT_LATCHED);
  await setOutboundGatePass(o, entry(2), NOT_LATCHED);
  assert.deepEqual(await getOutboundGatePass(o, peerOf(1)), entry(1));
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2));
  await setOutboundGatePass(o, entry(1, 9), NOT_LATCHED); // person 1 re-issues: a new pass, a new id
  assert.deepEqual(await getOutboundGatePass(o, peerOf(1)), entry(1, 9));
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2), 'the other person is untouched');
  const r = await readOutboundGatePasses(o);
  assert.equal(r.state, 'ok');
  if (r.state === 'ok') {
    assert.equal(r.value.length, 2, 'one entry per person');
    assert.equal(r.value.some((e) => e.pass === entry(1).pass || e.passId === entry(1).passId), false, 'NEG: the old pass and the old id of the replaced person are gone');
  }
  // NEVER LOWER: an older sequence than the one held is refused, the same sequence with another pass is refused, the same pass again is a no-op
  const heldRows = JSON.stringify(await rawSettingsRows());
  await assert.rejects(setOutboundGatePass(o, entry(1, 4), NOT_LATCHED), /older/i, 'lower sequence refused');
  await assert.rejects(setOutboundGatePass(o, { ...entry(1, 9), pass: 'ab'.repeat(32) }, NOT_LATCHED), /same sequence/i, 'equal sequence, different pass refused');
  assert.equal(JSON.stringify(await rawSettingsRows()), heldRows, 'neither refusal wrote anything');
  await setOutboundGatePass(o, entry(1, 9), NOT_LATCHED);
  assert.deepEqual(await getOutboundGatePass(o, peerOf(1)), entry(1, 9), 'the same pass again: no change');
  await assert.rejects(setOutboundGatePass(o, { ...entry(3), pass: 'zz' }, NOT_LATCHED), /./, 'a bad entry is refused');
  assert.equal(await getOutboundGatePass(o, peerOf(3)), null, 'and nothing was written for it');
});

test('O3 fail closed: locked refuses to read or write; an unreadable row is reported, never read as empty and never overwritten', async () => {
  await unlocked();
  const o = owner();
  await setOutboundGatePass(o, entry(1), NOT_LATCHED);
  const before = JSON.stringify(await rawSettingsRows());
  lockSession();
  await assert.rejects(setOutboundGatePass(o, entry(2), NOT_LATCHED), /locked/i);
  await assert.rejects(getOutboundGatePass(o, peerOf(1)), /./, 'locked: no answer, not null');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'a refused write changed nothing');
  await unlocked();
  const other = owner(); // a row sealed for another owner, planted under this owner's key: unreadable
  await setOutboundGatePass(other, entry(5), NOT_LATCHED);
  const rows = (await rawSettingsRows()) as Array<{ key: string; value: unknown }>;
  const mine = rows.find((r) => r.key.endsWith(o))!;
  const theirs = rows.find((r) => r.key.endsWith(other))!;
  assert.ok(mine && theirs);
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: mine.key, value: theirs.value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  assert.deepEqual(await readOutboundGatePasses(o), { state: 'unreadable' });
  const planted = JSON.stringify(await rawSettingsRows());
  await assert.rejects(setOutboundGatePass(o, entry(2), NOT_LATCHED), /unreadable/i);
  assert.equal(JSON.stringify(await rawSettingsRows()), planted, 'an unreadable record is never written over');
});

test('O4 sealed at rest and listed: the stored row holds no form of a pass, an id, a person or a mailbox id; the record is in OWNER_SEALED_SETTINGS', async () => {
  await unlocked();
  const o = owner();
  const e = entry(7, 3);
  await setOutboundGatePass(o, e, NOT_LATCHED);
  const rows = await rawSettingsRows();
  assert.ok(rows.length > 0);
  for (const secret of [e.pass, e.passId, e.peer, e.peerMailboxId.slice(5)]) assert.equal(appearsIn(rows, hexToBytes(secret)), false, 'no form of ' + secret.slice(0, 6));
  assert.ok(OWNER_SEALED_SETTINGS.some((s) => s.name === 'gate-outbound-passes'), 'listed');
  const entryRec = OWNER_SEALED_SETTINGS.find((s) => s.name === 'gate-outbound-passes')!;
  assert.notEqual(entryRec.recordId, OWNER_SEALED_SETTINGS.find((s) => s.name === 'gate-passes')!.recordId, 'its own reserved id, distinct from the inbound book');
  assert.notEqual(entryRec.settingKey(o), OWNER_SEALED_SETTINGS.find((s) => s.name === 'gate-passes')!.settingKey(o));
  await clearAll('I understand this deletes all keys');
  await unlocked();
  assert.equal((await settingKeys()).some((k) => k.endsWith(o) && /outbound/.test(k)), false, 'clearAll removed the record');
});

test('O5 the vault carries the list: pack and unpack gives the same list back, and ONE flipped byte of the vault file fails the whole unpack (V1, V4)', async () => {
  const list = [entry(1), entry(2, 4)];
  const contents = createVaultContents(
    { version: '1', created_at: 'x', identity: { name: 'n', email: 'e@x.y', fingerprint: peerOf(9), public_key: 'k' }, verification: { status: 'unverified', method: null, verified_at: null } } as never,
    { classical: { privateKey: 'p', passphrase: 'q' }, pq: {}, gate_outbound: list } as never,
    { contacts: [] } as never,
  );
  const file = await packVault(contents, VAULT_PASS);
  const back = await unpackVault(file, VAULT_PASS);
  assert.deepEqual((back.contents.keys as { gate_outbound?: unknown }).gate_outbound, list, 'round trip: same passes, same ids, same mailbox ids');
  const bytes = new Uint8Array(file);
  for (const at of [bytes.length - 5, Math.floor(bytes.length / 2), 40]) {
    const flipped = new Uint8Array(bytes);
    flipped[at] ^= 0x01;
    await assert.rejects(unpackVault(flipped.buffer, VAULT_PASS), /./, `byte ${at} flipped: the whole vault fails`);
  }
  for (const e of list) for (const secret of [e.pass, e.passId]) assert.equal(appearsIn(bytes, hexToBytes(secret)), false, 'no form of a pass or an id in the vault file bytes (outside the seal)');
});

test('O6 NO other export carries it, in any form: exportAll (with and without keys), the sovereign plaintext backup, the encrypted backup (outer bytes and decrypted) hold none; the control finds them', async () => {
  const bi = new BrowserIdentity();
  const gen = await bi.generateIdentity({ name: 'Out', email: 'out@example.com' } as never, { unlockPassphrase: PASS });
  const fp = gen.fingerprint;
  const e1 = entry(1, 5);
  const e2 = entry(2, 6);
  await setOutboundGatePass(fp, e1, NOT_LATCHED);
  await setOutboundGatePass(fp, e2, NOT_LATCHED);
  assert.equal((await readOutboundGatePasses(fp)).state, 'ok', 'passes exist to look for');
  for (const e of [e1, e2]) assert.ok(appearsIn({ planted: e.pass }, hexToBytes(e.pass)) && appearsIn({ planted: e.passId }, hexToBytes(e.passId)), 'control: the search finds THIS pass and THIS id if present');
  const file = await bi.exportEncryptedBackup(fp, PASS);
  const structures: Record<string, unknown> = {
    plain: await exportAll(fp, false),
    withKeys: await exportAll(fp, true),
    sovereign: await bi.exportSovereignBackup(fp, true),
    encryptedFile: file,
    decrypted: await decryptBackup(file, PASS),
  };
  for (const [name, structure] of Object.entries(structures)) {
    for (const e of [e1, e2]) {
      assert.equal(appearsIn(structure, hexToBytes(e.pass)), false, `${name} holds no form of a pass`);
      assert.equal(appearsIn(structure, hexToBytes(e.passId)), false, `${name} holds no form of a pass id`);
      assert.equal(appearsIn(structure, hexToBytes(e.peerMailboxId.slice(5))), false, `${name} holds no form of a mailbox id`);
    }
    assert.equal(Object.keys(structure as object).some((k) => /gate|outbound|pass_?book/i.test(k)), false, `${name} has no key that names the outbound passes`);
  }
});

test('O7 the restore, STRICT: a good member is applied; a bad member is REFUSED and REPORTED and nothing at all is imported (not half)', async () => {
  await unlocked();
  const o = owner();
  const r = await restoreCarriedOutboundPasses(o, [entry(1), entry(2)], 2, NONE);
  assert.deepEqual(r, R({ state: 'restored', added: 2 }));
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2));
  const o2 = owner();
  const bad = [entry(1), { ...entry(2), pass: 'not-hex' }];
  const r2 = await restoreCarriedOutboundPasses(o2, bad, 2, NONE);
  assert.deepEqual(r2, R({ state: 'refused' }));
  assert.deepEqual(await readOutboundGatePasses(o2), { state: 'absent' }, 'a bad member leaves NOTHING: the good first entry was not imported either');
  for (const shape of ['x', 5, {}, [{ ...entry(1), extra: true }], [entry(1), entry(1)]]) {
    const o3 = owner();
    assert.equal((await restoreCarriedOutboundPasses(o3, shape, 1, NONE)).state, 'refused', 'refused: ' + JSON.stringify(shape).slice(0, 30));
    assert.deepEqual(await readOutboundGatePasses(o3), { state: 'absent' });
  }
});

test('O8 NEVER LOWER, per person, by the issuer sequence: an older vault entry never replaces a newer held one; a newer one does; equal+different is KEPT and REPORTED; a locked or unreadable device changes nothing', async () => {
  await unlocked();
  const o = owner();
  await setOutboundGatePass(o, entry(1, 8), NOT_LATCHED); // person 1 re-issued after the backup: held is
  await setOutboundGatePass(o, entry(2, 2), NOT_LATCHED);
  await setOutboundGatePass(o, entry(3, 5), NOT_LATCHED);
  const carried = [entry(1, 0), entry(2, 6), { ...entry(3, 5), pass: 'cd'.repeat(32) }, entry(4, 1)];
  const r = await restoreCarriedOutboundPasses(o, carried, 4, NONE);
  assert.deepEqual(r, R({ state: 'restored', added: 1, replaced: 1, kept: 2, refusedLower: 1, conflicts: 1 }));
  assert.deepEqual(await getOutboundGatePass(o, peerOf(1)), entry(1, 8), 'STALE does not win: the older carried pass for person 1 was refused');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2, 6), 'a NEWER carried pass replaces the held one');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(3)), entry(3, 5), 'equal sequence, different pass: the held one stays');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(4)), entry(4, 1), 'a person not held is added');
  const again = await restoreCarriedOutboundPasses(o, [entry(1, 0), entry(2, 6), entry(4, 1)], 3, NONE);
  assert.deepEqual(again, R({ state: 'restored', kept: 3, refusedLower: 1 }), 'a second restore changes nothing');
  assert.equal(((await readOutboundGatePasses(o)) as { value: unknown[] }).value.length, 4, 'one entry per person throughout');
  lockSession();
  const before = JSON.stringify(await rawSettingsRows());
  await assert.rejects(restoreCarriedOutboundPasses(o, [entry(5)], 1, NONE), /locked/i);
  assert.equal(JSON.stringify(await rawSettingsRows()), before);
  await unlocked();
  const o2 = owner(); // an unreadable record here is never written over by a restore
  await setOutboundGatePass(o2, entry(1), NOT_LATCHED);
  const rows = (await rawSettingsRows()) as Array<{ key: string; value: unknown }>;
  const mine = rows.find((x) => x.key.endsWith(o2))!;
  const alien = rows.find((x) => x.key.endsWith(o))!;
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: mine.key, value: alien.value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  const planted = JSON.stringify(await rawSettingsRows());
  await assert.rejects(restoreCarriedOutboundPasses(o2, [entry(2)], 1, NONE), /unreadable/i);
  assert.equal(JSON.stringify(await rawSettingsRows()), planted, 'unreadable: nothing written');
});

test('O9 V3, the stated limit: contacts exist but the member is absent => the report SAYS so (a restore of an older vault cannot bring the passes back); no contacts and no member is just none', async () => {
  await unlocked();
  const o = owner();
  assert.deepEqual(await restoreCarriedOutboundPasses(o, undefined, 0, NONE), R({ state: 'none' }));
  assert.deepEqual(await restoreCarriedOutboundPasses(o, undefined, 3, NONE), R({ state: 'missing' }));
  assert.deepEqual(await readOutboundGatePasses(o), { state: 'absent' }, 'neither wrote anything');
  assert.deepEqual(await restoreCarriedOutboundPasses(o, [], 3, NONE), R({ state: 'restored' }), 'an empty list is a real (empty) member, not a missing one');
});

const hexOf = (i: number): string => peerOf(i); // 64 lowercase hex: a durable id
const carriedSuppression = (persons: string[], removed: string[] = []): unknown => ({ v: 1, global: false, groups: [], persons, removed });
const rawHas = async (secret: string): Promise<boolean> => appearsIn(await rawSettingsRows(), hexToBytes(secret));

test('O12 L1, a blocked person gets NO stored pass: the restore skips every peer in the backup\'s latch set, counts them (a count only), and leaves no byte of their pass, id or mailbox id (NEG with a byte search); the carried record alone is enough', async () => {
  await unlocked();
  const o = owner();
  const blocked = entry(7, 2);
  const fine = entry(8, 2);
  // the backup's record is applied to the device first, as importVaultContentsReport does
  await restoreCarriedSuppression(o, carriedSuppression([hexOf(7)]), new Date().toISOString());
  const latched = await latchedPeersForRestore(o, carriedSuppression([hexOf(7)]));
  assert.ok(latched && latched.has(hexOf(7)) && !latched.has(hexOf(8)), 'control: the blocked person is in the set, the other is not');
  const r = await restoreCarriedOutboundPasses(o, [blocked, fine], 2, latched);
  assert.deepEqual(r, R({ state: 'restored', added: 1, skippedLatched: 1 }));
  assert.equal(await getOutboundGatePass(o, hexOf(7)), null, 'no row for the blocked person');
  assert.deepEqual(await getOutboundGatePass(o, hexOf(8)), fine, 'the other person is stored');
  for (const secret of [blocked.pass, blocked.passId, blocked.peerMailboxId.slice(5)]) assert.equal(await rawHas(secret), false, 'no form of the blocked person\'s ' + secret.slice(0, 6) + ' in any stored row');
  assert.equal(JSON.stringify(await readOutboundGatePasses(o)).includes(blocked.pass), false);
  // the DEVICE has no record (the apply failed or was skipped): the backup's own carried record still filters
  const o2 = owner();
  const latched2 = await latchedPeersForRestore(o2, carriedSuppression([hexOf(7)]));
  assert.ok(latched2 && latched2.has(hexOf(7)), 'the carried record alone puts the person in the set');
  assert.deepEqual(await restoreCarriedOutboundPasses(o2, [blocked], 1, latched2), R({ state: 'restored', skippedLatched: 1 }));
  assert.deepEqual(await readOutboundGatePasses(o2), { state: 'absent' }, 'nothing at all was written for a member whose only person is blocked');
  // a peer written in another case, or with spaces, is still the same person
  const o3 = owner();
  const odd = { ...entry(7, 3), peer: '  ' + hexOf(7).toUpperCase() + ' ' };
  // FLIPPED by 4d-1 W1: `peer` is the canonical durable id in the READER, so a padded or upper-case peer is no longer "compared trimmed and lower-cased": the whole member is REFUSED and nothing is stored
  assert.deepEqual(await restoreCarriedOutboundPasses(o3, [odd], 1, new Set([hexOf(7)])), R({ state: 'refused' }), 'a non-canonical peer refuses the member (4d-1 W1); it used to be skipped as the same person');
  assert.deepEqual(await readOutboundGatePasses(o3), { state: 'absent' }, 'and nothing was written');
  // a person who is NOT in the set is stored whether or not anyone is blocked (control for the filter)
  assert.deepEqual(await restoreCarriedOutboundPasses(owner(), [entry(9, 1)], 1, new Set([hexOf(1)])), R({ state: 'restored', added: 1 }));
});

test('O13 ONE definition of who a restore latches (block-latch.ts latchTargets): every person in the record, every removed id whose contact is NOT back in the book, nothing else; the re-latch and the outbound filter BOTH call it, and the real re-latch latches exactly that set over the fixtures', async () => {
  const a = hexOf(1), b = hexOf(2), c = hexOf(3), d = hexOf(4);
  const ids = (persons: string[], removed: string[], bookIds: string[]): string[] => [...latchTargets({ persons, removed, bookIds }).ids].sort();
  assert.deepEqual(ids([a], [b, c], [c]), [a, b].sort(), 'c is removed but back in the book: not latched');
  assert.deepEqual(ids([], [], [a, b]), [], 'nobody blocked, nobody removed: empty');
  assert.deepEqual(ids([a, a.toUpperCase()], [], []), [a], 'a person in the record is latched whether or not they are in the book; case is folded');
  assert.deepEqual(ids([a], [a], [a]), [a], 'a PERSON in the record always latches even when also removed and present');
  assert.deepEqual(latchTargets({ persons: ['not-hex'], removed: ['x'], bookIds: [] }), { ids: new Set(), malformed: 2 }, 'ids that are not a canonical fingerprint are counted malformed and never latched');
  // AGREEMENT: the real re-latch, over the same fixtures, latches exactly latchTargets' set
  const fixtures: Array<[string[], string[], string[]]> = [[[a], [b, c], [c]], [[], [], [a, b]], [[a], [a], [a]], [[], [b, c, d], []], [[a, b], [c], [a, b, c, d]], [[], [b], [b.toUpperCase()]]];
  for (const [persons, removed, bookIds] of fixtures) {
    const got = new Set<string>();
    await rebuildLatchesFromCarry({ persons, removed, bookIds, pairIdFor: async (id) => id, latch: { setLatched: async (pairId: string) => { got.add(pairId); } } as never });
    assert.deepEqual([...got].sort(), ids(persons, removed, bookIds), 'the re-latch latches the same set: ' + JSON.stringify({ persons: persons.length, removed: removed.length, book: bookIds.length }));
  }
  // STATIC: neither side keeps its own copy of the rule
  const code = noComments(clientStore());
  const outboundSet = /export async function latchedPeersForRestore\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(outboundSet.length > 300, 'latchedPeersForRestore found');
  assert.match(outboundSet, /latchTargets\(\{ persons, removed, bookIds \}\)\.ids/, 'the outbound filter takes its set from latchTargets');
  assert.doesNotMatch(outboundSet, /new Set\(|DURABLE_ID|inBook|\.has\(/, 'and keeps no copy of the rule (no set built here, no id test, no book test)');
  assert.match(outboundSet, /if \(bookIds === null\) return null;/, 'an unreadable book is unknown (the re-latch skips removed ids then; here that refuses the member)');
  const latchSrc = noComments(readFileSync(join(REPO, 'src/lib/trust/block-latch.ts'), 'utf8'));
  const rebuild = /export async function rebuildLatchesFromCarry\([\s\S]*?\n\}\n/.exec(latchSrc)?.[0] ?? '';
  assert.ok(rebuild.length > 200, 'rebuildLatchesFromCarry found');
  assert.match(rebuild, /latchTargets\(a\)/, 'the re-latch takes its targets from latchTargets');
  assert.doesNotMatch(rebuild, /inBook|DURABLE_ID/, 'and keeps no copy of the rule');
});

test('O14 fail closed: a carried record that does not parse, a stored record that cannot be read, or an unreadable removed list means the latch set is UNKNOWN and the WHOLE outbound member is refused (nothing stored, nothing unfiltered)', async () => {
  await unlocked();
  const o = owner();
  assert.deepEqual([...(await latchedPeersForRestore(o, undefined)) ?? ['X']], [], 'no carried record and nothing stored: an empty set, not unknown');
  assert.equal(await latchedPeersForRestore(o, { v: 1, global: false, groups: [], persons: ['not-hex'], removed: [] }), null, 'a carried record that does not parse: unknown');
  assert.equal(await latchedPeersForRestore(o, 'garbage'), null);
  // refused, nothing stored
  assert.deepEqual(await restoreCarriedOutboundPasses(o, [entry(1), entry(2)], 2, null), R({ state: 'refused' }));
  assert.deepEqual(await readOutboundGatePasses(o), { state: 'absent' }, 'nothing written, not even the unfiltered people');
  // a STORED suppression record that cannot be opened (another owner's sealed row planted under this key)
  const other = owner();
  await restoreCarriedSuppression(other, carriedSuppression([hexOf(5)]), new Date().toISOString());
  const rows = (await rawSettingsRows()) as Array<{ key: string; value: unknown }>;
  const theirs = rows.find((x) => x.key.startsWith('suppression') && x.key.endsWith(other)) ?? rows.find((x) => x.key.endsWith(other) && /suppress/i.test(x.key));
  assert.ok(theirs, 'the other owner\'s suppression row exists');
  const victim = owner();
  await restoreCarriedSuppression(victim, carriedSuppression([hexOf(6)]), new Date().toISOString());
  const mine = ((await rawSettingsRows()) as Array<{ key: string }>).find((x) => x.key === theirs!.key.replace(other, victim))!;
  assert.ok(mine, 'the victim\'s suppression row exists');
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: mine.key, value: theirs!.value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  assert.equal(await latchedPeersForRestore(victim, undefined), null, 'a stored record that cannot be read: unknown');
  // an unreadable removed list
  const rem = owner();
  await recordRemovedContact(rem, hexOf(3));
  const remRows = (await rawSettingsRows()) as Array<{ key: string; value: unknown }>;
  const remRow = remRows.find((x) => x.key.endsWith(rem) && /remov/i.test(x.key));
  assert.ok(remRow, 'the removed-list row exists');
  const rem2 = owner();
  await recordRemovedContact(rem2, hexOf(4));
  const rem2Row = ((await rawSettingsRows()) as Array<{ key: string }>).find((x) => x.key === remRow!.key.replace(rem, rem2))!;
  const db2 = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db2.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: rem2Row.key, value: remRow!.value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db2.close();
  assert.equal(await latchedPeersForRestore(rem2, undefined), null, 'an unreadable removed list: unknown');
  // a removed id with an EMPTY book is latched (a removed contact who is not back is not stored)
  const ok = await latchedPeersForRestore(rem, undefined);
  assert.ok(ok && ok.has(hexOf(3)), 'the removed id is in the set while the book is empty');
});

test('O10 wiring: the vault member is read for export (an unreadable one is NOT sent as none), carried next to the beacon, and applied by the restore after the contacts; nothing else touches it', () => {
  const code = noComments(clientStore());
  const imp = /export async function importVaultContentsReport\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(imp.length > 500, 'importVaultContentsReport found');
  assert.match(imp, /restoreCarriedOutboundPasses\(/, 'the restore applies the member');
  assert.ok(imp.indexOf('restoreCarriedOutboundPasses(') > imp.indexOf('restoreVaultContacts('), 'after the contacts (it needs their count)');
  assert.match(imp, /outbound/, 'the report carries the outcome');
  assert.match(imp, /latchedPeersForRestore\(fp, /, 'the restore computes who the re-latch will latch, from the backup\'s own carried record and the stored records');
  assert.match(imp, /restoreCarriedOutboundPasses\(fp, [^;]*, latched\)/, 'and hands that set to the outbound restore (never a default)');
  const dlg = noComments(readFileSync(join(REPO, 'src/components/export/VaultExportDialog.tsx'), 'utf8'));
  assert.match(dlg, /readOutboundGatePasses\(/, 'the export dialog reads the list');
  assert.match(dlg, /\.\.\.linkMembers,/, 'and carries the link members next to the beacon');
  assert.match(dlg, /readOutboundGatePasses\(fingerprint\)[\s\S]{0,200}?setOutboundUnreadable\(r\.state === 'unreadable'\); setLinksLeftOut\(l\.links_left_out === true\);/, 'an unreadable list sets the notice (this effect, not the beacon one next to it)');
  assert.match(dlg, /\{outboundUnreadable && !linksLeftOut && \(/, 'and the notice is rendered when it is set, unless the wider one says more');
  assert.match(dlg, /\{linksLeftOut && \([\s\S]{0,300}?\{LINKS_LEFT_OUT_NOTICE\}/, 'links left out: the wider notice');
  assert.match(dlg, /\{OUTBOUND_PASSES_UNREADABLE_NOTICE\}/, 'with its text');
  const members = /export async function readLinksForVault\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.match(members, /if \(!readable\) return \{ \.\.\.members, links_left_out: true \};\s*if \(out\.state === 'ok' && out\.value\.length > 0\) members\.gate_outbound = out\.value;/, 'only a readable, non-empty list is carried, and never when the rest of the links is left out');
  assert.equal(members.match(/gate_outbound/g)?.length, 1, 'and it is set in that one place');
  const exportBody = /export async function exportAll\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.doesNotMatch(exportBody, /Outbound|gate_outbound/, 'exportAll never names the outbound passes');
  const vaultSrc = noComments(readFileSync(join(REPO, 'src/lib/sync/vault.ts'), 'utf8'));
  assert.match(vaultSrc, /gate_outbound\?:/, 'the vault key type has the optional member');
});

// ---- 4d-1: the store hardening (W1, W2, L3) and the unlock sweep ----

async function plantUnreadable(o: string): Promise<void> {
  // a row sealed for ANOTHER owner, planted under this owner's key (as O3 does): the list reads 'unreadable'
  const other = owner();
  await setOutboundGatePass(other, entry(5), NOT_LATCHED);
  const rows = (await rawSettingsRows()) as Array<{ key: string; value: unknown }>;
  const mine = rows.find((r) => r.key.endsWith(o))!;
  const theirs = rows.find((r) => r.key.endsWith(other))!;
  assert.ok(mine && theirs, 'both rows exist');
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: mine.key, value: theirs.value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  assert.deepEqual(await readOutboundGatePasses(o), { state: 'unreadable' });
}

test('W1 `peer` is the canonical durable id (64 lower-case hex) in BOTH readers: a padded, upper-case, short, long, prefixed or non-hex peer is refused, and ONE such entry refuses the whole list', () => {
  const base = peerOf(0xab); // letters, so an upper-cased copy really differs
  assert.notEqual(base.toUpperCase(), base);
  const bad = [' ' + base, base + ' ', base.toUpperCase(), base.slice(1), base + 'a', 'g'.repeat(64), '0x' + base.slice(2), base.slice(0, 32) + '\n' + base.slice(33)];
  for (const [i, b] of bad.entries()) {
    assert.equal(parseOutboundGatePasses([{ ...entry(0xab), peer: b }]), null, `outbound reader, bad peer #${i}`);
    assert.equal(parseOutboundGatePasses([entry(2), { ...entry(0xab), peer: b }]), null, `outbound reader, the whole list is refused, #${i}`);
    assert.equal(parseGatePasses([{ passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peer: b, seq: 1 }]), null, `inbound book reader, bad peer #${i}`);
  }
  assert.deepEqual(parseOutboundGatePasses([entry(0xab)]), [entry(0xab)], 'control: the canonical peer is accepted (outbound)');
  assert.equal(parseGatePasses([{ passId: 'ab'.repeat(16), pass: 'cd'.repeat(32), peer: base, seq: 1 }])?.length, 1, 'control: and in the inbound book');
});

test('W2a the latch gates the way IN: setOutboundGatePass REFUSES a latched person, an UNKNOWN answer and a throwing port, writes nothing, asks once for exactly this peer, never asks for an invalid entry, and the port is REQUIRED (omitted = refused, never "not latched")', async () => {
  await unlocked();
  const o = owner();
  const e = entry(5, 1);
  const ports: Array<[string, () => Promise<boolean | null>]> = [['latched', async () => true], ['unknown (null)', async () => null], ['throws', async () => { throw new Error('the latch cannot be read'); }]];
  for (const [name, port] of ports) {
    await assert.rejects(setOutboundGatePass(o, e, port), /latch/i, name);
    assert.deepEqual(await readOutboundGatePasses(o), { state: 'absent' }, `${name}: nothing was written`);
  }
  const seen: string[] = [];
  await setOutboundGatePass(o, e, async (peer) => { seen.push(peer); return false; });
  assert.deepEqual(seen, [e.peer], 'asked once, for exactly this peer');
  assert.deepEqual(await getOutboundGatePass(o, e.peer), e, 'control: a person who is not latched is stored');
  await assert.rejects((setOutboundGatePass as unknown as (o: string, e: OutboundGatePass) => Promise<void>)(o, entry(6, 1)), /latch/i, 'the port is required');
  assert.equal(await getOutboundGatePass(o, peerOf(6)), null);
  let asked = 0;
  await assert.rejects(setOutboundGatePass(o, { ...entry(7, 1), pass: 'zz' }, async () => { asked++; return false; }), /./);
  assert.equal(asked, 0, 'an invalid entry is refused before the latch is asked');
});

test('W2b the restore also DROPS a HELD row whose person is in the latch set, in the same update, and counts it (a count only); nothing latched changes nothing; a REFUSED restore touches nothing (the unlock sweep is what tidies that)', async () => {
  await unlocked();
  const o = owner();
  await setOutboundGatePass(o, entry(1, 1), NOT_LATCHED);
  await setOutboundGatePass(o, entry(2, 1), NOT_LATCHED);
  const r = await restoreCarriedOutboundPasses(o, [entry(3, 1)], 3, new Set([peerOf(1)]));
  assert.deepEqual(r, R({ state: 'restored', added: 1, droppedHeldLatched: 1 }));
  assert.equal(await getOutboundGatePass(o, peerOf(1)), null, 'the held row of the latched person is gone');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2, 1), 'the other held row stays');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(3)), entry(3, 1), 'the carried row is added');
  for (const secret of [entry(1, 1).pass, entry(1, 1).passId, entry(1, 1).peerMailboxId.slice(5)]) assert.equal(await rawHas(secret), false, 'no form of the dropped row is left in any stored row');
  // an EMPTY carried member still drops a held latched row (the update runs)
  const o2 = owner();
  await setOutboundGatePass(o2, entry(1, 1), NOT_LATCHED);
  assert.deepEqual(await restoreCarriedOutboundPasses(o2, [], 1, new Set([peerOf(1)])), R({ state: 'restored', droppedHeldLatched: 1 }));
  assert.deepEqual(await readOutboundGatePasses(o2), { state: 'ok', value: [] });
  // control: nobody latched: nothing dropped, and a restore that changes nothing writes nothing
  const o3 = owner();
  await setOutboundGatePass(o3, entry(1, 1), NOT_LATCHED);
  const before = JSON.stringify(await rawSettingsRows());
  assert.deepEqual(await restoreCarriedOutboundPasses(o3, [entry(1, 1)], 1, NONE), R({ state: 'restored', kept: 1 }));
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'nothing changed, nothing written');
  // a REFUSED restore (latch set unknown) leaves a held row alone
  assert.deepEqual(await restoreCarriedOutboundPasses(o3, [entry(2, 1)], 1, null), R({ state: 'refused' }));
  assert.deepEqual(await getOutboundGatePass(o3, peerOf(1)), entry(1, 1));
});

test('L3s deleteOutboundGatePass removes ONLY that person in one update; an absent person or an absent list is a no-op that WRITES NOTHING; an unreadable list and a locked session THROW (never "nothing to delete"); a non-canonical peer is refused', async () => {
  await unlocked();
  const o = owner();
  await setOutboundGatePass(o, entry(1, 1), NOT_LATCHED);
  await setOutboundGatePass(o, entry(2, 1), NOT_LATCHED);
  await deleteOutboundGatePass(o, peerOf(1));
  assert.equal(await getOutboundGatePass(o, peerOf(1)), null, 'the person\'s row is gone');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2, 1), 'the other row is untouched');
  for (const secret of [entry(1, 1).pass, entry(1, 1).passId, entry(1, 1).peerMailboxId.slice(5)]) assert.equal(await rawHas(secret), false, 'no form of the deleted row remains');
  const before = JSON.stringify(await rawSettingsRows());
  await deleteOutboundGatePass(o, peerOf(9)); // no row for this person
  await deleteOutboundGatePass(owner(), peerOf(1)); // no list at all
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'a delete that deletes nothing writes nothing');
  await assert.rejects(deleteOutboundGatePass(o, ' ' + peerOf(2)), /./, 'a non-canonical peer is refused, never matched loosely');
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2, 1));
  const u = owner();
  await setOutboundGatePass(u, entry(1, 1), NOT_LATCHED);
  await plantUnreadable(u);
  const planted = JSON.stringify(await rawSettingsRows());
  await assert.rejects(deleteOutboundGatePass(u, peerOf(1)), /unreadable/i, 'an unreadable list is not "nothing to delete"');
  assert.equal(JSON.stringify(await rawSettingsRows()), planted, 'and it is never written over');
  lockSession();
  await assert.rejects(deleteOutboundGatePass(o, peerOf(2)), /locked/i);
  await unlocked();
});

test('S1 the UNLOCK SWEEP: dropLatchedOutboundForOwner deletes the row of every person the stored records latch (the restore\'s own rule), in one update, and leaves everyone else; counts only', async () => {
  await unlocked();
  const o = owner();
  for (const i of [1, 2, 3]) await setOutboundGatePass(o, entry(i, 1), NOT_LATCHED);
  await restoreCarriedSuppression(o, carriedSuppression([hexOf(1)]), new Date().toISOString()); // person 1 is blocked
  await recordRemovedContact(o, hexOf(2)); // person 2 was removed and is not back in the book
  const r = await dropLatchedOutboundForOwner(o);
  assert.deepEqual(r, { outcome: 'dropped', dropped: 2 });
  assert.equal(await getOutboundGatePass(o, hexOf(1)), null);
  assert.equal(await getOutboundGatePass(o, hexOf(2)), null);
  assert.deepEqual(await getOutboundGatePass(o, hexOf(3)), entry(3, 1), 'a person nobody latched keeps their row');
  for (const secret of [entry(1, 1).pass, entry(2, 1).pass]) assert.equal(await rawHas(secret), false, 'no form of a dropped pass remains');
  assert.deepEqual(await dropLatchedOutboundForOwner(o), { outcome: 'nothing-to-drop', dropped: 0 }, 'run again: nothing left to do');
  // nobody latched: nothing dropped, nothing written
  const o2 = owner();
  await setOutboundGatePass(o2, entry(1, 1), NOT_LATCHED);
  const before = JSON.stringify(await rawSettingsRows());
  assert.deepEqual(await dropLatchedOutboundForOwner(o2), { outcome: 'nothing-to-drop', dropped: 0 });
  assert.equal(JSON.stringify(await rawSettingsRows()), before);
  // no list at all
  assert.deepEqual(await dropLatchedOutboundForOwner(owner()), { outcome: 'nothing-to-drop', dropped: 0 });
});

test('S2 (4d-1) the sweep FAILS CLOSED in the right direction: when the latch set is UNKNOWN it deletes NOTHING (not everyone, not nobody-by-default: it says so), and an unreadable outbound list is reported, never written over', async () => {
  await unlocked();
  const o = owner();
  await setOutboundGatePass(o, entry(1, 1), NOT_LATCHED);
  await setOutboundGatePass(o, entry(2, 1), NOT_LATCHED);
  // make the owner's stored suppression record unreadable (another owner's sealed row planted under this key, as O14 does)
  const other = owner();
  await restoreCarriedSuppression(other, carriedSuppression([hexOf(5)]), new Date().toISOString());
  await restoreCarriedSuppression(o, carriedSuppression([hexOf(1)]), new Date().toISOString());
  const rows = (await rawSettingsRows()) as Array<{ key: string; value: unknown }>;
  const theirs = rows.find((x) => x.key.startsWith('suppression') && x.key.endsWith(other)) ?? rows.find((x) => x.key.endsWith(other) && /suppress/i.test(x.key));
  assert.ok(theirs, 'the other owner\'s suppression row exists');
  const mine = rows.find((x) => x.key === theirs!.key.replace(other, o));
  assert.ok(mine, 'this owner\'s suppression row exists');
  const db = await new Promise<IDBDatabase>((res, rej) => { const q = indexedDB.open('svrnty'); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); });
  await new Promise<void>((res, rej) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: mine!.key, value: theirs!.value }); t.oncomplete = () => res(); t.onerror = () => rej(t.error); });
  db.close();
  assert.equal(await latchedPeersForRestore(o, undefined), null, 'control: the latch set is unknown');
  const before = JSON.stringify(await rawSettingsRows());
  assert.deepEqual(await dropLatchedOutboundForOwner(o), { outcome: 'unknown', dropped: 0 }, 'unknown: reported as such');
  assert.equal(JSON.stringify(await rawSettingsRows()), before, 'nothing was deleted and nothing written');
  assert.deepEqual(await getOutboundGatePass(o, hexOf(2)), entry(2, 1), 'not everyone was dropped');
  // an unreadable outbound list: reported, never written over
  const u = owner();
  await setOutboundGatePass(u, entry(1, 1), NOT_LATCHED);
  await recordRemovedContact(u, hexOf(1));
  await plantUnreadable(u);
  const planted = JSON.stringify(await rawSettingsRows());
  assert.deepEqual(await dropLatchedOutboundForOwner(u), { outcome: 'unreadable', dropped: 0 });
  assert.equal(JSON.stringify(await rawSettingsRows()), planted);
});

test('S3 (4d-1) ONE rule for "drop the latched rows": the restore\'s held-row drop and the unlock sweep both call the pure withoutLatched, the sweep takes its set from latchedPeersForRestore, and neither keeps its own copy of the rule; the unlock repair runs the sweep AFTER the re-latch; the new writers/deleters have no shipped caller but the block path', () => {
  const code = noComments(clientStore());
  const helper = /function withoutLatched\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(helper.length > 80, 'withoutLatched found');
  assert.doesNotMatch(helper, /await |readSealed|indexedDB/, 'it is pure');
  const restore = /export async function restoreCarriedOutboundPasses\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.match(restore, /withoutLatched\(/, 'the restore drops held rows through the shared helper');
  const sweep = /export async function dropLatchedOutboundForOwner\([\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(sweep.length > 200, 'the sweep found');
  assert.match(sweep, /latchedPeersForRestore\(\w+, undefined\)/, 'the sweep takes its set from the restore\'s own rule');
  assert.match(sweep, /withoutLatched\(/, 'and drops through the same helper');
  assert.doesNotMatch(sweep, /latchTargets|new Set\(|DURABLE_ID|\.toLowerCase\(\)/, 'no private copy of the rule');
  const unlock = /async function repairBlocksOnUnlock\(\)[\s\S]*?\n\}\n/.exec(code)?.[0] ?? '';
  assert.ok(unlock.indexOf('dropLatchedOutboundForOwner(') > unlock.indexOf('relatchBlocksForOwner('), 'the sweep runs after the re-latch, at unlock');
  assert.ok(unlock.indexOf('dropLatchedOutboundForOwner(') > 0);
});

test('L3w (4d-1) the REAL port the Block and Remove helpers receive deletes THIS owner\'s row for that person and nobody else\'s, and does nothing for a person with no row', async () => {
  await unlocked();
  const o = owner();
  const other = owner();
  await setOutboundGatePass(o, entry(1, 1), NOT_LATCHED);
  await setOutboundGatePass(o, entry(2, 1), NOT_LATCHED);
  await setOutboundGatePass(other, entry(1, 1), NOT_LATCHED);
  await blockLatchPortsFor(o).dropOutbound(peerOf(1));
  assert.equal(await getOutboundGatePass(o, peerOf(1)), null);
  assert.deepEqual(await getOutboundGatePass(o, peerOf(2)), entry(2, 1));
  assert.deepEqual(await getOutboundGatePass(other, peerOf(1)), entry(1, 1), 'another owner on this device is untouched');
  await blockLatchPortsFor(o).dropOutbound(peerOf(9)); // no row: no error
});

function walk(dir: string, out: string[]): void {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.next') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
}
test('O11 dark: nothing outside the store, the vault export dialog and the tests calls the outbound writers or the restore yet', () => {
  const files: string[] = [];
  walk(join(REPO, 'src'), files);
  const names = /\b(setOutboundGatePass|getOutboundGatePass|restoreCarriedOutboundPasses)\b/;
  const offenders = files
    .filter((f) => /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f))
    .filter((f) => !f.endsWith('/identity/client-store.ts'))
    .filter((f) => names.test(readFileSync(f, 'utf8')));
  assert.deepEqual(offenders, [], 'no shipped caller yet (the senders come in a later commit)');
});
