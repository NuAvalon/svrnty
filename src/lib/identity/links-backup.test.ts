// src/lib/identity/links-backup.test.ts
// The backup keeps every link. A person's set moves whole or not at all, and the mailbox root comes back last. The real client-store, vault and restore against fake-indexeddb.
import 'fake-indexeddb/auto';
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { bytesToHex } from '@noble/hashes/utils.js';
import { BrowserIdentity } from './browser-identity';
import * as store from './client-store';
import { mergeCarriedLinks, NO_LINKS, type LinkLists } from './links-backup';
import { createVaultContents, packVault, unpackVault, type VaultContents } from '../sync/vault';
import { formatVaultRestoreReport } from '../contacts/restore-report';
import { isPassExchangeLive } from '../claim-gates';
import { isMailboxV2Live } from '../sync/mailbox-v2-transport';
import { restoreIdentityFromSeed } from '../../components/recovery/seedVaultRestore';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';

const PASS = 'test device with no network';
const web = () => { const m = new Map<string, string>(); return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => { m.set(k, v); }, removeItem: (k: string) => { m.delete(k); }, clear: () => m.clear(), key: () => null, length: 0 }; };
Object.assign(globalThis, { localStorage: web(), sessionStorage: web() });

const hex = (b: string, n: number): string => b.repeat(n);
const K1 = hex('a1', 32);
const K2 = hex('b2', 32);
const free = async (): Promise<boolean | null> => false;
const wipe = async (): Promise<void> => { store.lockSession(); await store.clearAll('I understand this deletes all keys'); };
const outFor = (peer: string, tag = '11', seq = 5): store.OutboundGatePass => ({ peer, passId: hex(tag, 16), pass: hex(tag, 32), peerMailboxId: 'mbx2_' + hex(tag, 32), seq });

type Contact = Parameters<typeof store.addContact>[1];
/** Real people: the store refuses a contact whose fingerprint does not come from their keys. */
let people: Promise<Contact[]> | null = null;
const mintPeople = async (): Promise<Contact[]> => {
  const out: Contact[] = [];
  for (const name of ['Bea', 'Cal']) {
    await wipe();
    const { fingerprint } = await new BrowserIdentity().generateIdentity({ name, email: `${name}@example.test` }, { unlockPassphrase: PASS });
    const d = await store.loadIdentity(fingerprint);
    out.push({ fingerprint, name, public_key: d.identity.public_key, pq_kem_public_key: d.post_quantum.kem_public_key, pq_sig_public_key: d.post_quantum.sig_public_key, trust_level: 'unverified' } as unknown as Contact);
  }
  return out;
};
const contacts = (): Promise<Contact[]> => (people ??= mintPeople());

/** An owner with a full link to Bea: a pass each way, K, and a second set still waiting. */
/** An end date inside a set's life: a restore puts it back as it is. */
const SOON = Math.floor(Date.now() / 1000) + 24 * 60 * 60;
async function linked() {
  const [bea, cal] = await contacts();
  await wipe();
  const { fingerprint: me, seedPhrase } = await new BrowserIdentity().generateIdentity({ name: 'Ada', email: 'ada@example.test' }, { unlockPassphrase: PASS });
  await store.addContact(me, bea);
  await store.addContact(me, cal);
  await store.issueGatePass(me, bea.fingerprint);
  const second = await store.issueGatePass(me, bea.fingerprint);
  await store.setPairKey(me, bea.fingerprint, K1);
  await store.setOutboundGatePass(me, outFor(bea.fingerprint), free);
  await store._writeSecondSetsForTests(me, [{ peer: bea.fingerprint, passId: second.passId, key: K2, state: 'waiting', until: SOON }]);
  return { me, bea: bea.fingerprint, cal: cal.fingerprint, seedPhrase };
}
/**
 * What a restore reads out of a backup. A vault is JSON under a slow key derivation (about 15 s each way here), so only L1 seals and opens a real one (`sealed`); the others take the
 * same contents through the same JSON.
 */
async function backup(me: string, change: (k: Record<string, unknown>) => void = () => undefined, suppression?: unknown, sealed = false): Promise<VaultContents> {
  const b = await store.exportAll(me, true);
  const keys: Record<string, unknown> = { classical: b.keys!, pq: await store.loadPQKeys(me), ...(await store.readLinksForVault(me)) };
  change(keys);
  const contents = createVaultContents(b.identity, keys as never, { contacts: b.contacts, edges: [], ...(suppression ? { suppression } : {}) } as never, { safeWord: '' }, null);
  return sealed ? (await unpackVault(await packVault(contents, PASS), PASS)).contents : JSON.parse(JSON.stringify(contents)) as VaultContents;
}
const lists = async (me: string) => ({
  issued: await store.readIssuedGatePasses(me), out: await store.readOutboundGatePasses(me), pair: await store.readPairKeys(me), second: await store.readSecondSets(me),
});
const rootOf = async (me: string): Promise<string | null> => { const r = await store.loadMailboxAuthRoot(me); return r ? bytesToHex(r.root) : null; };
const dropRow = async (name: string, key: string): Promise<void> => {
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => { const t = db.transaction(name, 'readwrite'); t.objectStore(name).delete(key); t.oncomplete = () => ok(); t.onerror = () => no(t.error); });
  db.close();
};

test('L1 an empty device gets every part of the link back, the same mailbox root and the same device mailbox', async () => {
  const { me } = await linked();
  const before = await lists(me);
  const root = await rootOf(me);
  const mbx = (await store.getMyDeviceMailbox(me))!.fp;
  const hwm = await store.readGateHighWater(me);
  assert.ok(root && before.issued.state === 'ok' && before.issued.value.length === 2);
  const file = await backup(me, undefined, undefined, true);
  await wipe();
  const r = await restoreIdentityFromVaultReport(file, PASS);
  assert.deepEqual([r.links.state, r.links.restored, r.links.conflicts, r.mailboxRoot], ['restored', 1, 0, 'restored']);
  assert.equal(formatVaultRestoreReport(r.contacts, r.linksInFile), null, 'everything came back: nothing to say');
  assert.deepEqual(await lists(me), before);
  assert.equal(await rootOf(me), root);
  assert.equal((await store.getMyDeviceMailbox(me))!.fp, mbx);
  assert.equal(await store.readGateHighWater(me), hwm);
  assert.deepEqual((await store.readRestoreMark(me)).state, 'ok');
});

test('L2 the same backup again changes nothing', async () => {
  const { me } = await linked();
  const file = await backup(me);
  const before = await lists(me);
  const root = await rootOf(me);
  const r = await restoreIdentityFromVaultReport(file, PASS);
  assert.deepEqual([r.links.restored, r.links.same, r.links.conflicts, r.mailboxRoot], [0, 1, 0, 'kept']);
  assert.deepEqual(await lists(me), before);
  assert.equal(await rootOf(me), root);
});

test('L3 links missing, malformed or with one bad entry: none of them is written, and no root', async () => {
  const { me } = await linked();
  const bad: Array<[string, (k: Record<string, unknown>) => void, string]> = [
    ['missing', (k) => { delete k.links; }, 'missing'],
    ['another version', (k) => { k.links = { ...(k.links as object), v: 2 }; }, 'refused'],
    ['one bad key', (k) => { (k.links as { pair: Array<{ key: string }> }).pair[0].key = 'xyz'; }, 'refused'],
    ['a bad outbound entry', (k) => { (k.gate_outbound as Array<{ seq: number }>)[0].seq = -1; }, 'refused'],
  ];
  const files: Array<[string, VaultContents, string]> = [];
  for (const [name, change, state] of bad) files.push([name, await backup(me, change), state]);
  for (const [name, file, state] of files) {
    await wipe();
    const r = await restoreIdentityFromVaultReport(file, PASS);
    assert.equal(r.links.state, state, name);
    assert.equal(r.mailboxRoot, 'missing', name);
    assert.equal(await rootOf(me), null, `${name}: no root without the links`);
    assert.equal((await store.readPairKeys(me)).state, 'absent', name);
    assert.equal((await store.readIssuedGatePasses(me)).state, 'absent', name);
  }
});

test('L4 the commit of the links fails: no root is left behind', async () => {
  const { me } = await linked();
  const file = await backup(me);
  await wipe();
  const put = IDBObjectStore.prototype.put;
  let hit = 0;
  IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...a: Parameters<typeof put>) {
    if (String((a[0] as { key?: unknown })?.key ?? '').startsWith('pair_keys:')) { hit += 1; throw new Error('disk'); }
    return put.apply(this, a);
  } as typeof put;
  let r;
  try { r = await restoreIdentityFromVaultReport(file, PASS); } finally { IDBObjectStore.prototype.put = put; }
  assert.ok(hit > 0, 'control: the write was reached');
  assert.deepEqual([r.links.state, r.mailboxRoot], ['refused', 'missing']);
  assert.equal(await rootOf(me), null);
  assert.equal((await store.readIssuedGatePasses(me)).state, 'absent', 'nothing of the same commit is left either');
});

test('L5 a person held here under another key keeps everything as it is, the pass from them included', async () => {
  const { me, bea } = await linked();
  const file = await backup(me);
  await store.deletePairKey(me, bea);
  await store._writeSecondSetsForTests(me, []);
  await store.removeGatePassesOfPeer(me, bea);
  await store.issueGatePass(me, bea);
  await store.setPairKey(me, bea, hex('c3', 32));
  const kept = await lists(me);
  // the backup's pass from them has a higher sequence: alone it would replace the held one
  const newer = structuredClone(file);
  (newer.keys.gate_outbound as store.OutboundGatePass[])[0] = outFor(bea, '77', 99);
  const r = await restoreIdentityFromVaultReport(newer, PASS);
  assert.deepEqual([r.links.restored, r.links.same, r.links.conflicts], [0, 0, 1]);
  assert.deepEqual(await lists(me), kept);
});

test('L6 another root is held: refused, said, and the held one stays', async () => {
  const { me } = await linked();
  const file = await backup(me);
  await dropRow('mailbox_auth', me);
  await store.storeMailboxAuthRoot(me, { generation: 1, counter: 0, root: new Uint8Array(32).fill(7) });
  const r = await restoreIdentityFromVaultReport(file, PASS);
  assert.deepEqual([r.links.state, r.mailboxRoot], ['other-mailbox', 'refused']);
  assert.equal(await rootOf(me), hex('07', 32));
});

test('L7 a removed person gets no pass, no key and no set back', async () => {
  const { me, bea } = await linked();
  const file = await backup(me);
  const latched = new Set([bea]);
  await wipe();
  await store.initSessionKey(PASS);
  const r = await store.restoreCarriedLinks(me, file.keys.links, file.keys.gate_outbound, latched);
  assert.deepEqual([r.state, r.latched, r.restored], ['restored', 1, 0]);
  assert.equal((await store.readPairKeys(me)).state, 'absent');
  assert.equal((await store.readOutboundGatePasses(me)).state, 'absent');
  assert.equal((await store.restoreCarriedLinks(me, file.keys.links, file.keys.gate_outbound, null)).state, 'refused', 'who is blocked is unknown: nothing goes in');
});

test('L8 one record that cannot be read leaves out the links and the root together, and says so', async () => {
  const { me } = await linked();
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => { const t = db.transaction('settings', 'readwrite'); t.objectStore('settings').put({ key: `pair_keys:${me}`, value: { iv: 'AAAA', ciphertext: 'AAAA', enc_version: 1 } }); t.oncomplete = () => ok(); t.onerror = () => no(t.error); });
  db.close();
  const m = await store.readLinksForVault(me);
  assert.deepEqual([m.links, m.mailbox_auth, m.links_left_out], [undefined, undefined, true]);
  assert.equal(m.gate_outbound, undefined, 'nor the passes from other people: half a link is worse than none');
});

test('L9 the plain export, the vault\'s header and its recovery part hold no link secret', async () => {
  const { me } = await linked();
  const secrets = [K1, K2, (await rootOf(me))!, hex('11', 32)];
  const issued = await store.readIssuedGatePasses(me);
  if (issued.state === 'ok') secrets.push(...issued.value.map((e) => e.pass));
  for (const withKeys of [false, true]) {
    const text = JSON.stringify(await store.exportAll(me, withKeys), (_k, v) => (v instanceof Uint8Array ? bytesToHex(v) : v));
    for (const s of secrets) assert.equal(text.includes(s) || text.includes(Buffer.from(s, 'hex').toString('base64').slice(0, 40)), false);
  }
  const b = await store.exportAll(me, true);
  const packed = await packVault(createVaultContents(b.identity, { classical: b.keys!, pq: null, ...(await store.readLinksForVault(me)) } as never, { contacts: [], edges: [] } as never, { safeWord: '' }, null), PASS);
  const bytes = Buffer.from(new Uint8Array(packed));
  for (const s of secrets) assert.equal(bytes.includes(Buffer.from(s, 'hex')) || bytes.includes(s) || bytes.includes(Buffer.from(s, 'hex').toString('base64')), false);
});

test('L10 the vault carries exactly these link members', async () => {
  const { me } = await linked();
  const m = await store.readLinksForVault(me);
  assert.deepEqual(Object.keys(m).sort(), ['device_mailbox', 'gate', 'gate_outbound', 'links', 'mailbox_auth']);
  assert.deepEqual(Object.keys(m.gate!).sort(), ['answers', 'choices', 'codes', 'used', 'v', 'waiting']);
  assert.deepEqual(Object.keys(m.links!).sort(), ['hwm', 'issued', 'pair', 'second', 'v']);
});

test('L11 an older identity: an old file gets its first mailbox at unlock AND the line; links the file lost get no new mailbox in silence', async () => {
  const { me } = await linked();
  const d = await store.loadIdentity(me);
  delete d.seed_derived;
  await store.storeIdentity(me, d, 'words');
  const strip = (extra: (k: Record<string, unknown>) => void) => (k: Record<string, unknown>) => { const root = k.mailbox_auth; delete k.links; delete k.mailbox_auth; delete k.gate_outbound; k.root = root; extra(k); delete k.root; };
  const old = await backup(me, strip(() => undefined));
  const lost: Array<[string, VaultContents]> = [
    ['left out', await backup(me, strip((k) => { k.links_left_out = true; }))],
    ['a root but no links', await backup(me, strip((k) => { k.mailbox_auth = k.root; }))],
    ['passes from others but no links', await backup(me, (k) => { delete k.links; delete k.mailbox_auth; })],
  ];
  const reopen = async (): Promise<void> => { store.lockSession(); await store.initSessionKey(PASS); };
  for (const [name, file] of lost) {
    await wipe();
    await restoreIdentityFromVaultReport(file, PASS);
    await reopen();
    assert.equal(await rootOf(me), null, name);
    assert.equal(store.mailboxRootLost(me), true, name);
    assert.equal(await store.readRestoredLinksLine(me, true), null, `${name}: the lost-mailbox line is the one shown`);
  }
  await wipe();
  await restoreIdentityFromVaultReport(old, PASS);
  await reopen();
  assert.ok(await rootOf(me), 'a new root');
  assert.equal(store.mailboxRootLost(me), false);
  assert.match((await store.readRestoredLinksLine(me, true))!, /^This backup was made on .+ will need to link with you again\.$/, 'and never without the line');
  assert.match(store.restoredLinksLine({ v: 1, restored_at: 1, made_at: null, links: 'old-file' })!, /^This backup is from an older version of svrnty\. Anyone you linked with after you made it/, 'a file without a date');
});

test('L14 an identity without links still writes the field, empty; its restore, and any other, shows the backup\'s date', async () => {
  await contacts();
  await wipe();
  const { fingerprint: me } = await new BrowserIdentity().generateIdentity({ name: 'Eve', email: 'eve@example.test' }, { unlockPassphrase: PASS });
  const file = await backup(me);
  assert.deepEqual(file.keys.links, { v: 1, hwm: 0, issued: [], pair: [], second: [] });
  assert.equal(await store.readRestoredLinksLine(me, true), null, 'control: nothing was restored here');
  await wipe();
  await restoreIdentityFromVaultReport(file, PASS);
  const line = (await store.readRestoredLinksLine(me, true))!;
  assert.match(line, /^This backup was made on .+\. Anyone you linked with after that will need to link with you again\.$/);
  assert.ok(line.includes(String(new Date(file.sync.lastModified).getFullYear())));
  if (!isPassExchangeLive()) assert.equal(await store.readRestoredLinksLine(me, isPassExchangeLive()), null, 'while nobody can link, no line; this restore\'s mark shows it from switch-on');
});

test('L15 neither switch may go on before the backup carries the links', () => {
  if (isPassExchangeLive() || isMailboxV2Live()) assert.ok(typeof store.readLinksForVault === 'function' && typeof store.restoreCarriedLinks === 'function' && /links\?: CarriedLinks/.test(readFileSync(join(__dirname, '..', 'sync', 'vault.ts'), 'utf8')));
  const panel = readFileSync(join(__dirname, '..', '..', 'components', 'GrowGatePanel.tsx'), 'utf8');
  assert.match(panel, /<RestoredLinksLine ownerFp=\{ownerFp\} \/>/, 'the line is drawn on the Gate panel');
});

test('L16 the same key is held but its passes are gone (a block took them): the backup\'s second set replaces the orphan, never sits beside it', async () => {
  const { me, bea } = await linked();
  const file = await backup(me);
  const good = await lists(me);
  assert.ok(good.second.state === 'ok' && good.issued.state === 'ok');
  for (const state of ['waiting', 'leaving'] as const) {
    const orphan = { peer: bea, passId: hex('77', 16), key: hex('c3', 32), state };
    const held: LinkLists = { book: { hwm: 9, passes: [] }, outbound: [], pair: [{ peer: bea, key: K1 } as LinkLists['pair'][number]], second: [orphan] };
    const carried: LinkLists = { book: { hwm: 5, passes: good.issued.value }, outbound: [], pair: held.pair, second: good.second.value };
    const { next, report } = mergeCarriedLinks(held, carried, new Set(), new Set([bea]));
    assert.deepEqual([report.same, report.conflicts], [1, 0], state);
    assert.deepEqual(next.second, good.second.value, `${state}: one second set, the one whose pass is in the book`);
    assert.equal(next.book.hwm, 9);
  }
  // through the real store: the passes are taken, an orphan stays, the same file comes back
  await dropRow('settings', `gate_passes:${me}`);
  await store._writeSecondSetsForTests(me, [{ peer: bea, passId: hex('77', 16), key: hex('c3', 32), state: 'waiting' }]);
  await restoreIdentityFromVaultReport(file, PASS);
  assert.deepEqual(await store.readSecondSets(me), good.second);
});

test('L17 a backup that says its links were left out brings no pass back alone', async () => {
  const { me } = await linked();
  const file = await backup(me, (k) => { delete k.links; delete k.mailbox_auth; k.links_left_out = true; });
  assert.ok((file.keys as { gate_outbound?: unknown[] }).gate_outbound?.length, 'control: a pass from someone is in this file');
  await wipe();
  const r = await restoreIdentityFromVaultReport(file, PASS);
  assert.equal(r.links.state, 'missing');
  assert.match(formatVaultRestoreReport(r.contacts, r.linksInFile)!, /links weren't saved or can't be read, so none came back/);
  const back = await store.readOutboundGatePasses(me);
  assert.ok(back.state === 'absent' || (back.state === 'ok' && back.value.length === 0), 'half a set is worse than none');
});

const reopen = async (): Promise<void> => { store.lockSession(); await store.initSessionKey(PASS); };
const markOf = async (me: string) => { const m = await store.readRestoreMark(me); return m.state === 'ok' ? m.value.links : m.state; };

test('L18 the words alone on a new phone: the mailbox is back without its passes, so letters are held and the owner is told', async () => {
  const { me, seedPhrase } = await linked();
  const root = await rootOf(me);
  await restoreIdentityFromSeed(seedPhrase, PASS, 'lost_locked');
  assert.equal(await markOf(me), 'absent', 'the words again on the same phone: nothing is missing, no mark');
  assert.equal((await store.readIssuedGatePasses(me)).state, 'ok');
  await dropRow('mailbox_auth', me);
  await restoreIdentityFromSeed(seedPhrase, PASS, 'lost_locked');
  assert.equal(await rootOf(me), root, 'only the root was gone');
  assert.equal(await markOf(me), 'absent', 'the links are all here: no mark');
  await wipe();
  await restoreIdentityFromSeed(seedPhrase, PASS, 'lost_locked');
  assert.equal(await rootOf(me), root, 'the same mailbox');
  assert.equal(await markOf(me), 'words-only');
  assert.equal(await store.restoreIsRecent(me), true, 'a letter under a pass this phone lacks is held');
  assert.match((await store.readRestoredLinksLine(me, true))!, /^Your 24 words brought back your identity, but not your contacts or links\. /);
  assert.equal(await store.readRestoredLinksLine(me, false), null, 'while nobody can link, no line');
});

test('L19 the words first, then a backup: the root is already here, and the mark follows the file', async () => {
  const { me, seedPhrase } = await linked();
  const full = await backup(me);
  const leftOut = await backup(me, (k) => { delete k.links; delete k.gate_outbound; delete k.mailbox_auth; k.links_left_out = true; });
  const old = await backup(me, (k) => { delete k.links; delete k.gate_outbound; delete k.mailbox_auth; });
  const cases: Array<[string, VaultContents, string, RegExp]> = [
    ['restored', full, 'kept', /^This backup was made on /], ['missing', leftOut, 'missing', /links weren't saved or can't be read/], ['old-file', old, 'missing', /^This backup was made on /],
  ];
  for (const [want, file, root, line] of cases) {
    await wipe();
    await restoreIdentityFromSeed(seedPhrase, PASS, 'lost_locked');
    const r = await restoreIdentityFromVaultReport(file, PASS);
    assert.equal(r.mailboxRoot, root, want);
    assert.equal(await markOf(me), want);
    assert.equal(await store.restoreIsRecent(me), true, want);
    await reopen();
    assert.match((await store.readRestoredLinksLine(me, true))!, line, want);
  }
  // a phone that lost nothing gets no mark from its own backup
  const again = await linked();
  const r = await restoreIdentityFromVaultReport(await backup(again.me), PASS);
  assert.deepEqual([r.links.restored, r.mailboxRoot, await markOf(again.me)], [0, 'kept', 'absent']);
});

/** An older identity with a link, its newer backup, and a phone that restored an older file and was unlocked: it holds a random root of its own. */
async function onAnotherRoot() {
  const { me, bea, cal } = await linked();
  const d = await store.loadIdentity(me);
  delete d.seed_derived;
  await store.storeIdentity(me, d, 'words');
  const root = await rootOf(me);
  const newer = await backup(me);
  const old = await backup(me, (k) => { delete k.links; delete k.gate_outbound; delete k.mailbox_auth; });
  await wipe();
  await restoreIdentityFromVaultReport(old, PASS);
  await reopen();
  const fresh = await rootOf(me);
  assert.ok(fresh && fresh !== root, 'control: unlock gave another root');
  return { me, bea, cal, root, fresh, newer };
}

test('L20 another root is held but never gave out a pass: the backup\'s root replaces it together with the links', async () => {
  const { me, bea, root, newer } = await onAnotherRoot();
  const r = await restoreIdentityFromVaultReport(newer, PASS);
  assert.deepEqual([r.links.state, r.links.restored, r.mailboxRoot], ['restored', 1, 'restored']);
  assert.equal(await rootOf(me), root, 'the mailbox her contacts write to');
  assert.equal(await store.getPairKey(me, bea), K1);
  assert.equal(await markOf(me), 'restored');
  assert.equal(formatVaultRestoreReport(r.contacts, r.linksInFile, r.links), null, 'all of it came back');
});

test('L21 another root is in use, or the identity comes from its words: the root and every link here stay, and the owner is told', async () => {
  const { me, cal, fresh, newer } = await onAnotherRoot();
  await store.issueGatePass(me, cal);
  const before = await lists(me);
  const r = await restoreIdentityFromVaultReport(newer, PASS);
  assert.deepEqual([r.links.state, r.links.restored, r.mailboxRoot], ['other-mailbox', 0, 'refused']);
  assert.equal(await rootOf(me), fresh);
  assert.deepEqual(await lists(me), before, 'no link goes in under a mailbox its people do not know');
  assert.match(formatVaultRestoreReport(r.contacts, r.linksInFile, r.links)!, /^This phone already uses a different mailbox for you, so it kept its own\. Anyone who linked with you on the phone this backup came from will need to link with you again\.$/);
  // seed-derived: a root that never gave out a pass is still not replaced
  const seed = await linked();
  const file = await backup(seed.me);
  for (const key of ['gate_passes', 'gate_outbound', 'pair_keys', 'second_sets']) await dropRow('settings', `${key}:${seed.me}`);
  await dropRow('mailbox_auth', seed.me);
  await store.storeMailboxAuthRoot(seed.me, { generation: 1, counter: 0, root: new Uint8Array(32).fill(7) });
  assert.equal(await store.readGateHighWater(seed.me), 0, 'control: no pass was given out here');
  const s = await restoreIdentityFromVaultReport(file, PASS);
  assert.deepEqual([s.links.state, s.mailboxRoot, await rootOf(seed.me)], ['other-mailbox', 'refused', hex('07', 32)]);
});

test('L24 an identity record here that cannot be read: the file alone does not decide, the held root stays', async () => {
  const { me, fresh, newer } = await onAnotherRoot();
  const db = await new Promise<IDBDatabase>((ok, no) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
  await new Promise<void>((ok, no) => { const t = db.transaction('identities', 'readwrite'); t.objectStore('identities').put({ fingerprint: me, data: {} }); t.oncomplete = () => ok(); t.onerror = () => no(t.error); });
  db.close();
  const r = await restoreIdentityFromVaultReport(newer, PASS);
  assert.deepEqual([r.links.state, r.mailboxRoot, await rootOf(me)], ['other-mailbox', 'refused', fresh]);
});

test('L25 the mark of a second secret says the same as the seed mark: the held root stays, whether the row or the file carries it', async () => {
  for (const where of ['row', 'file']) {
    const { me, fresh, newer } = await onAnotherRoot();
    const d = await store.loadIdentity(me);
    assert.equal(d.seed_derived, undefined, 'control: the seed mark is gone');
    await store.storeIdentity(me, d, where === 'row' ? 'words+secret' : 'words');
    const file = where === 'row' ? newer : { ...newer, identity: { ...newer.identity, keys_from: 'words+secret' } } as VaultContents;
    const r = await restoreIdentityFromVaultReport(file, PASS);
    assert.deepEqual([r.links.state, r.mailboxRoot, await rootOf(me)], ['other-mailbox', 'refused', fresh], where);
  }
});

test('L22 the replaced root and the links are ONE commit: when it fails, both stay as they were', async () => {
  const { me, fresh, newer } = await onAnotherRoot();
  const put = IDBObjectStore.prototype.put;
  IDBObjectStore.prototype.put = function (this: IDBObjectStore, v: unknown, k?: IDBValidKey) {
    if (this.name === 'mailbox_auth') throw new DOMException('full', 'QuotaExceededError');
    return k === undefined ? put.call(this, v) : put.call(this, v, k);
  } as typeof put;
  try { assert.equal((await restoreIdentityFromVaultReport(newer, PASS)).links.state, 'refused'); } finally { IDBObjectStore.prototype.put = put; }
  assert.equal(await rootOf(me), fresh);
  assert.equal((await store.readPairKeys(me)).state, 'absent');
  assert.equal((await store.readIssuedGatePasses(me)).state, 'absent');
});

test('L23 which mark stays: links that came back win, a loss is not forgotten while no mailbox is here, the later date counts', () => {
  const m = (links: store.RestoreMark['links'], made_at: string | null = null, restored_at = 1): store.RestoreMark => ({ v: 1, restored_at, made_at, links });
  const A = '2026-12-01T00:00:00.000Z';
  const B = '2027-01-05T00:00:00.000Z';
  assert.deepEqual(store.nextRestoreMark(null, m('words-only'), true), m('words-only'));
  assert.deepEqual(store.nextRestoreMark(m('words-only'), m('old-file', A, 2), true), m('old-file', A, 2));
  assert.deepEqual(store.nextRestoreMark(m('restored', B), m('old-file', A, 2), true), m('restored', B, 2));
  assert.deepEqual(store.nextRestoreMark(m('restored', B), m('restored', A, 2), true), m('restored', B, 2));
  assert.deepEqual(store.nextRestoreMark(m('restored', A), m('restored', B, 2), true), m('restored', B, 2));
  assert.deepEqual(store.nextRestoreMark(m('missing', B), m('restored', A, 2), true), m('restored', A, 2));
  assert.deepEqual(store.nextRestoreMark(m('missing', B), m('restored', A, 2), false), m('missing', B, 2));
});

test('L13 a restore is recent for exactly the relay\'s hold, never without a restore, and a mark that cannot be read counts as recent', async () => {
  const { me } = await linked();
  assert.equal(await store.restoreIsRecent(me), false);
  const file = await backup(me);
  await wipe();
  await restoreIdentityFromVaultReport(file, PASS);
  const m = await store.readRestoreMark(me);
  assert.ok(m.state === 'ok');
  const end = m.value.restored_at * 1000 + 30 * 24 * 60 * 60 * 1000;
  assert.deepEqual([await store.restoreIsRecent(me, end - 1), await store.restoreIsRecent(me, end)], [true, false]);
  store.lockSession();
  assert.equal(await store.restoreIsRecent(me, end), true);
});

test('L26 words-only identity, a file without the seed mark brought in twice: the mark stays on the row, and so does the held root', async () => {
  const { me } = await linked();
  const file = await backup(me);
  delete (file.identity as { seed_derived?: unknown }).seed_derived;
  for (const key of ['gate_passes', 'gate_outbound', 'pair_keys', 'second_sets']) await dropRow('settings', `${key}:${me}`);
  await dropRow('mailbox_auth', me);
  await store.storeMailboxAuthRoot(me, { generation: 1, counter: 0, root: new Uint8Array(32).fill(7) });
  assert.equal((await store.loadIdentity(me)).seed_derived, true, 'control: the row has the seed mark');
  for (const round of ['first', 'second']) {
    const r = await restoreIdentityFromVaultReport(structuredClone(file), PASS);
    assert.deepEqual([r.mailboxRoot, await rootOf(me), (await store.loadIdentity(me)).seed_derived], ['refused', hex('07', 32), true], round);
  }
});

const P = hex('0a', 32);
const Q = hex('0b', 32);
const pass = (peer: string, tag: string, seq = 1): store.IssuedGatePass => ({ passId: hex(tag, 16), pass: hex(tag, 32), peer, seq });
const all = new Set([P, Q]);
const none = new Set<string>();

test('L12 the rule: what is held is never overwritten or mixed', () => {
  const back: LinkLists = { book: { hwm: 9, passes: [pass(P, '01')] }, outbound: [outFor(P, '02', 4)], pair: [{ peer: P, key: K1 }], second: [] };
  const run = (held: Partial<LinkLists>, known: ReadonlySet<string> = all) => mergeCarriedLinks({ ...NO_LINKS, ...held }, back, none, known);
  assert.deepEqual(run({}).next, back);
  assert.equal(run({}, none).report.noContact, 1);
  assert.deepEqual(run({}, none).next.pair, []);
  // no key here, but a pass the backup does not have
  const stray = run({ outbound: [outFor(P, '03', 9)] });
  assert.deepEqual([stray.report.conflicts, stray.next.outbound, stray.next.pair], [1, [outFor(P, '03', 9)], []]);
  // no key here, and what is held is part of the backup's set
  assert.deepEqual(run({ outbound: [outFor(P, '02', 4)] }).next, back);
  // the same key: a newer pass from them comes in, an older one does not
  assert.equal(run({ pair: back.pair, outbound: [outFor(P, '05', 3)] }).next.outbound[0].seq, 4);
  assert.equal(run({ pair: back.pair, outbound: [outFor(P, '05', 8)] }).next.outbound[0].seq, 8);
  // the backup's pass id names another person's pass here
  const clash = run({ book: { hwm: 1, passes: [pass(Q, '01')] } });
  assert.deepEqual([clash.report.conflicts, clash.next.book.passes.length, clash.next.pair], [1, 1, []]);
  // the mark never goes down
  assert.equal(run({ book: { hwm: 50, passes: [] } }).next.book.hwm, 50);
});

test('L25 the mark "the link is made anew" on a waiting set goes through the backup; a file without it restores as before and says nothing of it', async () => {
  const { me, bea } = await linked();
  const plain = await store.readSecondSets(me);
  assert.ok(plain.state === 'ok' && !('anew' in plain.value[0]));
  const older = await backup(me);
  const marked = [{ ...plain.value[0], anew: true as const }];
  await store._writeSecondSetsForTests(me, marked);
  const newer = await backup(me);
  for (const [file, want] of [[older, plain.value], [newer, marked]] as const) {
    await wipe();
    const r = await restoreIdentityFromVaultReport(file, PASS);
    assert.deepEqual([r.links.state, r.links.restored, r.mailboxRoot], ['restored', 1, 'restored']);
    assert.deepEqual(await store.readSecondSets(me), { state: 'ok', value: want });
    assert.ok(await store.getPairKey(me, bea));
  }
});
