// src/lib/identity/gate-waiting-document.test.ts
// The first-identity document of somebody waiting at the Gate. Real store, real sealed rows, fake-indexeddb.
// Run: npx tsx --test src/lib/identity/gate-waiting-document.test.ts
import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { BrowserIdentity } from './browser-identity';
import * as store from './client-store';
import { mintHeadlessAgent } from './headless-mint';
import { encodeFirst, readFirst } from './identity-chain';
import { deriveIdentityKeyMaterial } from './seed-keys';
import { messageKeys } from './identity-document-carry';
import { admitWithVisibility, VisibilityChoiceChanged } from '../contacts/pending-visibility';
import { visibilityStart } from '../contacts/visibility-start';
import { decideGenesisInit } from '../trust/piece2-genesis';
import { createVaultContents, type VaultContents } from '../sync/vault';
import { restoreIdentityFromVaultReport } from '../../components/recovery/vaultPassphraseRestore';
import { clearAllHolds } from '../trust/carried-pass-hold';
import { dismissGateArrival } from '../trust/grow-gate';
import { blockGateArrival } from '../trust/gate-block';
import { encryptContactRecord } from './contact-crypto';
import { gateExistingIdentityLine } from '../contacts/identity-collision-copy';
import type { CarriedGate, CarriedGateDocuments } from './gate-backup';

const PASS = 'gate document test passphrase';
const web = () => { const m = new Map<string, string>(); return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => { m.set(k, v); }, removeItem: (k: string) => { m.delete(k); }, clear: () => m.clear(), key: () => null, length: 0 }; };
Object.assign(globalThis, { localStorage: web(), sessionStorage: web() });

async function mint() {
  const { introduction, secret_material: s } = await mintHeadlessAgent({ throwaway: true });
  const id = introduction.card.identity;
  return {
    fp: id.fingerprint,
    pub: id.public_key,
    kem: id.pq_kem_public_key,
    sig: id.pq_sig_public_key,
    keys: Buffer.from(await messageKeys(id.public_key, id.pq_kem_public_key, id.pq_sig_public_key)),
    secret: { sign: s.ed25519Seed, sig: s.mldsa87Secret },
  };
}
type Person = Awaited<ReturnType<typeof mint>>;
let ann: Person, bo: Person, cy: Person, root: Person, authority: Person;
function documentWithRoot(rootPerson: Person, who: Person) {
  const made = encodeFirst({
    rootKeys: rootPerson.keys,
    rootSecret: rootPerson.secret,
    everydayKeys: who.keys,
    everydaySecret: who.secret,
    authorityPubs: Buffer.concat([authority.keys.subarray(0, 32), authority.keys.subarray(-2592)]),
  });
  assert.ok(made.ok);
  const parsed = readFirst(made.value.first);
  assert.ok(parsed.ok);
  return {
    first: made.value.first,
    firstKeys: made.value.firstKeys,
    did: Buffer.from(parsed.value.did).toString('hex'),
    current_fp: Buffer.from(parsed.value.fingerprint).toString('hex'),
    root: Buffer.from(parsed.value.stateHash).toString('hex'),
  };
}
const documentOf = (who: Person) => documentWithRoot(root, who);
type Document = ReturnType<typeof documentOf>;
let annDoc: Document, annDoc2: Document, boDoc: Document, cyDoc: Document;
before(async () => {
  [ann, bo, cy, root, authority] = await Promise.all([mint(), mint(), mint(), mint(), mint()]);
  annDoc = documentOf(ann);
  annDoc2 = documentWithRoot(cy, ann);
  boDoc = documentOf(bo);
  cyDoc = documentOf(cy);
});

const newPhone = (): void => {
  store.lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  clearAllHolds();
};
async function owner(): Promise<string> {
  newPhone();
  const { fingerprint: me } = await new BrowserIdentity().generateIdentity({ name: 'Ada', email: 'ada@example.test' }, { unlockPassphrase: PASS });
  await store.updateSuppressionRecord(me)(decideGenesisInit);
  await store.recordIssuedGrowCode(me, 'link', 8, 'remote');
  await store.recordIssuedGrowCode(me, 'other', 8, 'remote');
  return me;
}
const hx = (n: number, bytes: number) => n.toString(16).padStart(2, '0').repeat(bytes);
const pass = (n: number, seq = n): store.GiverCarriedSet => ({ pass: hx(n, 32), passId: hx(n, 16), seq, mailboxId: 'mbx2_' + hx(n + 64, 32), pairKey: hx(n + 128, 32) });
const arrival = (who: Person, pin?: string): store.GateArrival => ({
  fingerprint: who.fp,
  displayName: 'Ann',
  publicKeyArmored: who.pub,
  pqKemPublicKey: who.kem,
  pqSigPublicKey: who.sig,
  epoch: 0,
  inviteNonce: 'link',
  mintChannel: 'remote',
  arrivedAt: new Date().toISOString(),
  direction: 'inbound_joiner',
  ...(pin ? { nextAuthorityCommitment: pin } : {}),
});
const take = (me: string, who: Person, set: store.GiverCarriedSet | null, document?: Document) =>
  store.takeAnswerAtGate(me, arrival(who), 'link', who.fp, set, false, document ? { first: document.first, firstKeys: document.firstKeys } : null);
async function documentRow(me: string, who: Person) {
  return store.readGateDocumentRow(me, who.fp);
}
async function settings<T>(f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await new Promise<IDBDatabase>((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  try {
    return await new Promise<T>((res, rej) => { const t = d.transaction('settings', 'readwrite'); const q = f(t.objectStore('settings')); t.oncomplete = () => res(q.result); t.onabort = () => rej(t.error); });
  } finally { d.close(); }
}
const rowsWithPrefix = async (prefix: string) => ((await settings((s) => s.getAll())) as Array<{ key: string }>).filter((r) => r.key.startsWith(prefix));
const codeRows = async () => JSON.stringify(await rowsWithPrefix('atrest:codes:'));
const contact = async (me: string, who: Person) => (await store.getAllContacts(me)).find((r) => r.fingerprint === who.fp);
async function admit(me: string, who: Person, document: Parameters<typeof admitWithVisibility>[6] = {}) {
  const a = (await store.getGateArrival(me, who.fp))!;
  const s = await visibilityStart(me, a);
  return admitWithVisibility(a, s.visible, { name: 'Ann', tags: [], notes: '' }, s.expected, { answered: s.stored, defaultState: s.defaultState }, undefined, document);
}
const identitySetting = () => store.OWNER_SEALED_SETTINGS.find((x) => x.name === 'proven-identities')!;
async function seedIdentities(me: string, entries: unknown[]) {
  const setting = identitySetting();
  await store.commitExtra(async (snap) => ({ expects: [], ops: [{ store: 'settings', value: { key: setting.settingKey(me), value: await encryptContactRecord(snap.key, setting.recordId, me, entries) } }] }));
}
const addPlain = (me: string, who: Person, name = 'Book name') => store.addContact(me, { name, email: '', fingerprint: who.fp, public_key: who.pub, pq_kem_public_key: who.kem, pq_sig_public_key: who.sig, trust_level: 'unverified' } as never);
const restart = async () => { store.lockSession(); await store.initSessionKey(PASS); };
async function ownerAsDocumentRoot() {
  newPhone();
  const browser = new BrowserIdentity();
  const pending = await browser.prepareIdentity({ name: 'Self Root', email: 'self-root@example.test' });
  const material = deriveIdentityKeyMaterial(pending.masterSecret, 0);
  const rootKeys = Buffer.concat([material.sign.public, material.enc.public, material.kem.publicKey, material.sig.publicKey]);
  const rootSecret = { sign: material.sign.secret.slice(), sig: material.sig.secretKey.slice() };
  const selfRoot = { fp: material.fingerprint, pub: '', kem: '', sig: '', keys: rootKeys, secret: rootSecret };
  const document = documentWithRoot(selfRoot, ann);
  material.sign.secret.fill(0);
  material.enc.secret.fill(0);
  material.kem.secretKey.fill(0);
  material.sig.secretKey.fill(0);
  rootSecret.sign.fill(0);
  rootSecret.sig.fill(0);
  const words = pending.seedPhrase.split(' ');
  const { fingerprint: me } = await browser.commitIdentity(pending, pending.positions.map((index) => ({ index, word: words[index] })), PASS);
  assert.equal(me, selfRoot.fp);
  return { me, document };
}
const blockList = async (me: string, persons: string[]) => store.updateSuppressionRecord(me)((r) => {
  assert.ok(r.state === 'ok');
  return { write: { ...r.value, persons }, result: null };
});
const corruptSuppression = async (me: string) => settings((s) => s.put({ key: `suppression:${me}`, value: { broken: true } }));

async function writePendingVisibilityMap(me: string, map: store.PendingVisibilityMap) {
  const key = store.pendingVisibilitySettingKey(me);
  await store.commitExtra(async (snap) => ({
    expects: [{ store: 'settings', key, expected: (await store.readPendingVisibilityRecord(me)).row }],
    ops: [await store.pendingVisibilityPutOp(me, map, null, snap)],
  }));
}

async function waitingVaultFile() {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  await take(me, bo, pass(2), boDoc);
  await take(me, cy, pass(3), cyDoc);
  const exported = await store.exportAll(me, true);
  const suppression = await store.exportSuppressionCarry(me);
  const file = createVaultContents(exported.identity, { classical: exported.keys!, pq: await store.loadPQKeys(me), ...(await store.readLinksForVault(me)) } as never,
    { contacts: exported.contacts, edges: [], ...(suppression ? { suppression } : {}) } as never, { safeWord: '' }, null) as WaitingVaultFile;
  return { me, file };
}
const clone = <T>(x: T): T => structuredClone(x);
const deleteDocumentRow = async (me: string, who: Person) => {
  const read = await documentRow(me, who);
  if (read.row) await settings((s) => s.delete(read.key));
};
type WaitingVaultFile = VaultContents & {
  keys: VaultContents['keys'] & { gate: CarriedGate; gate_documents: CarriedGateDocuments };
};

const restoreOnEmptyPhone = async (file: VaultContents) => {
  newPhone();
  return restoreIdentityFromVaultReport(file, PASS);
};

test('R3 a lock during the document-row read is thrown closed', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  assert.ok((await documentRow(me, ann)).document, 'control: the row opens while unlocked');
  const read = store.readGateDocumentRow(me, ann.fp);
  store.lockSession(); // the call has passed its first unlocked check; the lock lands before the row is opened
  await assert.rejects(read, /session locked/i);
  await store.initSessionKey(PASS);
  assert.ok((await documentRow(me, ann)).document, 'the same row opens again after unlock');
});

test('G2 a new answer stores its document; a newer answer without one removes the older row', async () => {
  const me = await owner();
  assert.equal((await take(me, ann, pass(1), annDoc)).taken, 'new');
  assert.deepEqual((await documentRow(me, ann)).document && Buffer.from((await documentRow(me, ann)).document!.first).equals(Buffer.from(annDoc.first)), true);
  assert.equal((await take(me, ann, pass(2, 2))).taken, 'replaced');
  assert.equal((await documentRow(me, ann)).row, null);
  assert.equal((await take(me, ann, pass(3, 3), annDoc)).taken, 'replaced');
  assert.ok((await documentRow(me, ann)).document);
});

test('G2/U2 a repeat fills an absent row in its own pinned commit and leaves the invite map byte for byte the same', async () => {
  const me = await owner();
  assert.equal((await take(me, bo, pass(1))).taken, 'new');
  assert.equal((await documentRow(me, bo)).row, null);
  const before = await codeRows();
  assert.equal((await store.takeAnswerAtGate(me, { ...arrival(bo), inviteNonce: 'other' }, 'other', bo.fp, pass(1), true, { first: boDoc.first, firstKeys: boDoc.firstKeys })).taken, 'same');
  assert.ok((await documentRow(me, bo)).document, 'the repeat document row is there');
  assert.equal(await codeRows(), before, 'the invite map was not written by the document commit');
});

test('E a document row written after this answer read its row is read again before this answer writes over it', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  const firstBytes = (await documentRow(me, ann)).row;
  assert.ok(firstBytes);
  await take(me, ann, pass(2, 2), annDoc);
  const newerBytes = (await documentRow(me, ann)).row;
  assert.ok(newerBytes);
  assert.notDeepEqual(newerBytes, firstBytes, 'the same document is sealed afresh, so the two writes are different bytes');
  await settings((s) => s.put(firstBytes));

  let reads = 0;
  store.setGateAnswerDocumentReadForTests(async (read, person) => {
    reads += 1;
    assert.equal(person, ann.fp);
    if (reads === 1) {
      assert.deepEqual(read.row, firstBytes);
      await settings((s) => s.put(newerBytes));
    }
  });
  try {
    const taken = await take(me, ann, pass(3, 3), annDoc);
    assert.equal(taken.taken, 'replaced');
  } finally {
    store.setGateAnswerDocumentReadForTests(null);
  }
  assert.ok(reads >= 2, 'the exact row pin lost, so the answer really read the row again');
  assert.ok((await documentRow(me, ann)).document, 'the retry saw the newer row before this answer wrote over it');
});

test('E a no-change answer that would fill an absent row reads again when one lands in between', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  const landedBytes = (await documentRow(me, ann)).row;
  assert.ok(landedBytes);
  const rowKey = (landedBytes as { key: string }).key;
  await settings((s) => s.delete(rowKey)); // the person still waits; only their document row is absent

  let reads = 0;
  store.setGateAnswerDocumentReadForTests(async (read, person) => {
    reads += 1;
    assert.equal(person, ann.fp);
    if (reads === 1) {
      assert.equal(read.row, null);
      await settings((s) => s.put(structuredClone(landedBytes)));
    }
  });
  try {
    const taken = await store.takeAnswerAtGate(me, { ...arrival(ann), inviteNonce: 'other' }, 'other', ann.fp, pass(1), false, { first: annDoc.first, firstKeys: annDoc.firstKeys });
    assert.equal(taken.taken, 'same');
  } finally {
    store.setGateAnswerDocumentReadForTests(null);
  }
  assert.ok(reads >= 2, 'the absent-row pin lost, so the fill decision really read again');
  assert.deepEqual((await settings((s) => s.get(rowKey))) ?? null, landedBytes, 'the row that landed in between stays byte for byte; it is not overwritten by the older look');
});

test('G2 an older no-change answer does not overwrite the row bytes already held', async () => {
  const me = await owner();
  await take(me, cy, pass(5, 5), cyDoc);
  const before = (await documentRow(me, cy)).row;
  assert.equal((await take(me, cy, pass(4, 4), cyDoc)).taken, 'older');
  assert.deepEqual((await documentRow(me, cy)).row, before);
});

test('G3 removeGateArrival and the Admit cleanup delete exactly the waiting-document row', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  await store.removeGateArrival(me, ann.fp);
  assert.equal((await documentRow(me, ann)).row, null);
  await take(me, bo, pass(2), boDoc);
  const outcome = await admit(me, bo);
  assert.deepEqual(outcome, { kind: 'recorded' });
  assert.equal((await documentRow(me, bo)).row, null);
  assert.equal((await contact(me, bo))?.did, boDoc.did);
});

test('G4/U7 a held-DID collision on somebody new throws as itself: nothing written, the person and row wait', async () => {
  const me = await owner();
  await addPlain(me, bo);
  await seedIdentities(me, [{ did: annDoc.did, current_fp: bo.fp, root: annDoc.root }]);
  await take(me, ann, pass(1), annDoc);
  const before = await rowsWithPrefix('atrest:gate:');
  await assert.rejects(admit(me, ann), (e: unknown) => e instanceof store.AdmitIdentityCollisionError && e.collision === 'held-did');
  assert.equal(await contact(me, ann), undefined);
  assert.notEqual(await store.getGateArrival(me, ann.fp), null, 'still waiting');
  assert.ok((await documentRow(me, ann)).document, 'the document row stays');
  assert.deepEqual(await rowsWithPrefix('atrest:gate:'), before);
});


test('U7 held-number and own-DID collisions on somebody new throw as themselves and write nothing', async () => {
  const me = await owner();
  await addPlain(me, bo);
  await seedIdentities(me, [{ did: ann.fp, current_fp: bo.fp, root: annDoc.root }]);
  await take(me, ann, pass(1), annDoc);
  const before = await rowsWithPrefix('');
  await assert.rejects(admit(me, ann), (e: unknown) => e instanceof store.AdmitIdentityCollisionError && e.collision === 'held-number');
  assert.equal(await contact(me, ann), undefined);
  assert.ok(await store.getGateArrival(me, ann.fp));
  assert.deepEqual(await rowsWithPrefix(''), before, 'the whole store is byte for byte the same');

  const self = await ownerAsDocumentRoot();
  const fakeOwner = self.me;
  const selfAnnDoc = self.document;
  await store.updateSuppressionRecord(fakeOwner)(decideGenesisInit);
  await store.recordIssuedGrowCode(fakeOwner, 'link', 8, 'remote');
  await store.takeAnswerAtGate(fakeOwner, arrival(ann), 'link', ann.fp, pass(1), false, { first: selfAnnDoc.first, firstKeys: selfAnnDoc.firstKeys });
  const ownBefore = await rowsWithPrefix('');
  const a = (await store.getGateArrival(fakeOwner, ann.fp))!;
  const start = await visibilityStart(fakeOwner, a);
  await assert.rejects(
    admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: start.stored, defaultState: start.defaultState }, undefined, {}),
    (e: unknown) => e instanceof store.AdmitIdentityCollisionError && e.collision === 'own-did',
  );
  assert.deepEqual(await rowsWithPrefix(''), ownBefore, 'own-did writes nothing either');
});

test('G5 somebody already here is let in, a collision is returned for the screen, and the Gate row still goes', async () => {
  const me = await owner();
  await addPlain(me, ann);
  await addPlain(me, bo);
  await seedIdentities(me, [{ did: annDoc.did, current_fp: bo.fp, root: annDoc.root }]);
  await take(me, ann, pass(1), annDoc);
  const outcome = await admit(me, ann);
  assert.equal(outcome?.kind, 'collision');
  assert.equal(outcome?.kind === 'collision' ? outcome.collision : null, 'held-did');
  assert.equal((await contact(me, ann))?.did, undefined, 'nothing recorded');
  assert.equal(await store.getGateArrival(me, ann.fp), null);
  assert.equal((await documentRow(me, ann)).row, null);
});

test('G6/G7 collision lines resolve the held person and answerer names exactly', async () => {
  const me = await owner();
  await addPlain(me, ann, 'Answerer');
  await addPlain(me, bo, 'Held Person');
  await seedIdentities(me, [{ did: ann.fp, current_fp: bo.fp, root: annDoc.root }]);
  await take(me, ann, pass(1), annDoc);
  const outcome = await admit(me, ann);
  assert.equal(outcome?.kind, 'collision');
  assert.equal(outcome?.kind === 'collision' ? outcome.collision : null, 'held-number');
  assert.equal(outcome?.kind === 'collision' ? outcome.heldId : null, (await contact(me, bo))?.id);
  assert.equal(gateExistingIdentityLine('Answerer'), "svrnty didn't take the identity in Answerer's answer. Ask Answerer in person before you do anything else.");
});

test('G5 a different authority pin on the present contact row means no recording and no sentence outcome', async () => {
  const me = await owner();
  const c = await addPlain(me, ann);
  await store.updateContact(c.id, { next_authority_commitment: 'aa'.repeat(32) });
  await store.takeAnswerAtGate(me, { ...arrival(ann, 'bb'.repeat(32)) }, 'link', ann.fp, pass(1), false, { first: annDoc.first, firstKeys: annDoc.firstKeys });
  const outcome = await admit(me, ann);
  assert.deepEqual(outcome, { kind: 'none' });
  assert.equal((await contact(me, ann))?.did, undefined);
});

test('G7 the unlock sweep removes an orphan row, but an unreadable Gate sweeps nothing', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  const gateRows = await rowsWithPrefix('atrest:gate:');
  assert.ok(gateRows[0]);
  await settings((s) => s.delete(gateRows[0].key));
  assert.deepEqual(await store.sweepGateDocumentsForOwner(me), { outcome: 'swept', swept: 1 });
  assert.equal((await documentRow(me, ann)).row, null);

  await take(me, bo, pass(2), boDoc);
  const row = (await rowsWithPrefix('atrest:gate:'))[0];
  assert.ok(row);
  await settings((s) => s.put({ ...row, value: { broken: true } }));
  assert.deepEqual(await store.sweepGateDocumentsForOwner(me), { outcome: 'unreadable', swept: 0 });
  assert.ok((await documentRow(me, bo)).row, 'the damaged Gate means nothing was swept');
});

test('F a document row written during the sweep is not deleted unseen, and a later answer keeps it', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  const orphanBytes = (await documentRow(me, ann)).row;
  assert.ok(orphanBytes);
  await store.removeGateArrival(me, ann.fp);
  assert.equal((await documentRow(me, ann)).row, null);
  await settings((s) => s.put(structuredClone(orphanBytes))); // an orphan row of exactly the shape the sweep deletes

  let attempts = 0;
  store.setGateDocumentSweepBeforeCommitForTests(async (rows, ownerFingerprint) => {
    attempts += 1;
    assert.equal(ownerFingerprint, me);
    assert.deepEqual(rows.map((r) => r.key), [(orphanBytes as { key: string }).key]);
    if (attempts === 1) {
      // The write that makes the sweep's exact row comparison lose. The Gate rows are not moved here, so ONLY the document-row pin can catch it.
      await settings((s) => s.put({ ...structuredClone(orphanBytes), value: 'answer-written-during-the-sweep' }));
    } else if (attempts === 2) {
      // Now the answer itself lands. Its Gate write makes this attempt lose too; the next look sees the person waiting and never sweeps the row.
      await store.takeAnswerAtGate(me, { ...arrival(ann), inviteNonce: 'other' }, 'other', ann.fp, pass(2, 2), false, { first: annDoc.first, firstKeys: annDoc.firstKeys });
    }
  });
  try {
    assert.deepEqual(await store.sweepGateDocumentsForOwner(me), { outcome: 'nothing-to-do', swept: 0 });
  } finally {
    store.setGateDocumentSweepBeforeCommitForTests(null);
  }
  assert.equal(attempts, 2, 'the first exact-row pin really lost, and the answer really landed inside the second attempt');
  assert.ok((await documentRow(me, ann)).document, 'the document that landed during the sweep is still there');
  assert.ok(await store.getGateArrival(me, ann.fp), 'the person waits again');
});


test('G9/U13 gate_documents ride the vault beside gate: one spoiled entry drops alone and the survivor has their DID after restore + Admit', async () => {
  const { me, file } = await waitingVaultFile();
  assert.equal(Object.keys(file.keys.gate_documents.entries).length, 3);
  delete file.keys.gate_documents.entries[cy.fp];
  file.keys.gate_documents.entries[bo.fp].first = 'not-base64!!';
  newPhone();
  const r = await restoreIdentityFromVaultReport(file, PASS);
  assert.equal(r.gate.back, 3, 'all three wait; only the documents are missing or spoiled');
  assert.ok((await documentRow(me, ann)).document, 'the good document comes back');
  assert.equal((await documentRow(me, bo)).row, null, 'the spoiled one drops alone');
  assert.deepEqual(await admit(me, ann), { kind: 'recorded' });
  assert.equal((await contact(me, ann))?.did, annDoc.did);
});


test('U12/U13 a damaged row is row-local: restore and unlock go through; the HERE row stays byte for byte', async () => {
  const { me, file } = await waitingVaultFile();
  await restoreOnEmptyPhone(clone(file));
  const damaged = 'damaged-on-purpose';
  const read = await documentRow(me, ann);
  await settings((s) => s.put({ key: read.key, value: damaged }));
  const links = await store.readLinksForVault(me);
  assert.equal(links.gate_documents?.entries[ann.fp], undefined, 'a damaged row is left out of the export');
  assert.ok(links.gate_documents?.entries[bo.fp], 'the rows that open still ride the export');
  const second = await restoreIdentityFromVaultReport(clone(file), PASS);
  assert.notEqual(second.gate.state, 'refused');
  assert.equal(((await settings((s) => s.get(read.key))) as { value?: unknown } | undefined)?.value, damaged, 'fate HERE with a row leaves the row byte for byte');
  await restart();
  assert.equal(((await settings((s) => s.get(read.key))) as { value?: unknown } | undefined)?.value, damaged, 'unlock goes through and leaves the damaged row local');
});

test('U13 a document under another person\'s name is not written; a malformed member as a whole leaves the Gate intact', async () => {
  const { me, file } = await waitingVaultFile();
  const foreign = clone(file);
  foreign.keys.gate_documents.entries[ann.fp] = foreign.keys.gate_documents.entries[cy.fp];
  newPhone();
  const wrong = await restoreIdentityFromVaultReport(foreign, PASS);
  assert.equal(wrong.gate.back, 3, 'the Gate itself comes back');
  assert.equal((await documentRow(me, ann)).row, null, 'cy\'s document under ann\'s name is not written');
  assert.ok((await documentRow(me, cy)).document, 'cy\'s own entry still comes back');

  const malformed = clone(file);
  malformed.keys.gate_documents = { v: 1, entries: [] } as unknown as CarriedGateDocuments;
  newPhone();
  const whole = await restoreIdentityFromVaultReport(malformed, PASS);
  assert.equal(whole.gate.back, 3, 'the malformed member does not refuse the Gate');
  for (const who of [ann, bo, cy]) assert.equal((await documentRow(me, who)).row, null, 'nobody has a document from an unreadable member');
});

test('U13 the restore fate table writes documents only for back and for here without a row', async () => {
  const { me, file } = await waitingVaultFile();

  // back: nobody is here, so every document comes back.
  const back = await restoreOnEmptyPhone(clone(file));
  assert.equal(back.gate.back, 3);
  for (const who of [ann, bo, cy]) assert.ok((await documentRow(me, who)).document, `back wrote ${who.fp.slice(0, 8)}`);

  // here without a row: the row is written. Delete only the document rows after the first restore; the people still wait.
  await restoreOnEmptyPhone(clone(file));
  for (const who of [ann, bo, cy]) await deleteDocumentRow(me, who);
  const here = await restoreIdentityFromVaultReport(clone(file), PASS);
  assert.equal(here.gate.here, 3);
  for (const who of [ann, bo, cy]) assert.ok((await documentRow(me, who)).document, 'here with no row wrote the document');

  // in-book, blocked and other-keys: no row is written. The rows are absent before the attempt, so a stray write would be visible.
  await restoreOnEmptyPhone(clone(file));
  for (const who of [ann, bo, cy]) await deleteDocumentRow(me, who);
  await addPlain(me, ann);
  await blockList(me, [bo.fp]);
  await store.removeGateArrival(me, bo.fp); // otherwise HERE is decided before the local block question is reached
  const negative = clone(file);
  negative.keys.gate.waiting[cy.fp].pqKemPublicKey = bo.kem;
  const refused = await restoreIdentityFromVaultReport(negative, PASS);
  assert.equal(refused.gate.inBook, 1, 'in-book count');
  assert.equal(refused.gate.blocked, 1, 'blocked count');
  assert.equal(refused.gate.otherKeys, 1, 'other-keys count');
  for (const who of [ann, bo, cy]) assert.equal((await documentRow(me, who)).row, null, 'in-book/blocked/other-keys wrote nothing');

  // cannot-tell: the file itself says its block list did not all reach it, so nobody whose fate would be back gets a document.
  await restoreOnEmptyPhone(clone(file));
  for (const who of [ann, bo, cy]) await deleteDocumentRow(me, who);
  for (const who of [ann, bo, cy]) await store.removeGateArrival(me, who.fp); // back is the fate that doubt turns into cannot-tell
  const doubted = clone(file);
  doubted.keys.gate.blocks_left_out = true;
  const cannot = await restoreIdentityFromVaultReport(doubted, PASS);
  assert.equal(cannot.gate.cannotTell, 3, 'cannot-tell count');
  for (const who of [ann, bo, cy]) assert.equal((await documentRow(me, who)).row, null, 'cannot-tell wrote nothing');
});

test('U1 every G2 outcome treats the document row by the table', async () => {
  const me = await owner();
  assert.equal((await take(me, ann, pass(1), annDoc)).taken, 'new');
  assert.ok((await documentRow(me, ann)).document, 'new writes the document');

  const before = (await documentRow(me, ann)).row;
  assert.equal((await take(me, ann, pass(1))).taken, 'same');
  assert.deepEqual((await documentRow(me, ann)).row, before, 'same leaves the row unchanged');
  assert.equal((await take(me, ann, pass(9, 0))).taken, 'older');
  assert.deepEqual((await documentRow(me, ann)).row, before, 'older leaves the row unchanged');
  assert.equal((await take(me, ann, { ...pass(10), seq: 2 ** 32 })).taken, 'out-of-range');
  assert.deepEqual((await documentRow(me, ann)).row, before, 'out-of-range leaves the row unchanged');
  assert.equal((await take(me, ann, null)).taken, 'no-set');
  assert.deepEqual((await documentRow(me, ann)).row, before, 'no-set leaves the row unchanged');

  assert.equal((await take(me, ann, pass(2, 2))).taken, 'replaced');
  assert.equal((await documentRow(me, ann)).row, null, 'a newer answer without a document deletes the older row');
  assert.equal((await take(me, ann, pass(3, 3), annDoc)).taken, 'replaced');
  assert.ok((await documentRow(me, ann)).document, 'a newer answer with a document writes it');

  assert.equal((await take(me, bo, null)).taken, 'new', 'a first answer with no set still waits');
  assert.equal((await documentRow(me, bo)).row, null);
  assert.equal((await take(me, bo, pass(4, 4), boDoc)).taken, 'refilled');
  assert.ok((await documentRow(me, bo)).document, 'refilled writes the document');

  assert.equal((await take(me, cy, pass(5, 5))).taken, 'new');
  await store.removeGateArrival(me, cy.fp);
  const notWaiting = await store.takeAnswerAtGate(me, arrival(cy), 'link', cy.fp, pass(5, 5), true, { first: cyDoc.first, firstKeys: cyDoc.firstKeys });
  assert.equal(notWaiting.taken, 'not-waiting');
  assert.equal((await documentRow(me, cy)).row, null, 'not-waiting writes nothing');

  await blockList(me, [cy.fp]);
  const blocked = await store.takeAnswerAtGate(me, arrival(cy), 'link', cy.fp, pass(6, 6), true, { first: cyDoc.first, firstKeys: cyDoc.firstKeys });
  assert.equal(blocked.taken, 'blocked');
  assert.equal((await documentRow(me, cy)).row, null, 'blocked writes nothing');
});

test('U3 Admit, No and Block each delete the document row after a restart', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  await restart();
  await dismissGateArrival(me, ann.fp);
  assert.equal((await documentRow(me, ann)).row, null, 'No deletes the row');

  await take(me, bo, pass(2), boDoc);
  await restart();
  await blockGateArrival(me, (await store.getGateArrival(me, bo.fp))!);
  assert.equal((await documentRow(me, bo)).row, null, 'Block deletes the row');

  await take(me, cy, pass(3), cyDoc);
  await restart();
  await store.removeGateArrival(me, cy.fp);
  assert.equal((await documentRow(me, cy)).row, null, 'removeGateArrival deletes the row');

  await take(me, ann, pass(4), annDoc);
  await restart();
  assert.deepEqual(await admit(me, ann), { kind: 'recorded' });
  assert.equal((await documentRow(me, ann)).row, null, 'Admit deletes the row');
});

test('U3 blockedLeavesGateRows deletes the row even when the Gate itself cannot be read', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  const gate = (await rowsWithPrefix('atrest:gate:'))[0];
  assert.ok(gate);
  await settings((s) => s.put({ ...gate, value: { broken: true } }));
  await store.commitExtra(async (snap) => await store.blockedLeavesGateRows(me, ann.fp, snap));
  assert.equal((await documentRow(me, ann)).row, null);

  const orphanKey = await store.gateDocumentRowKey(me, bo.fp);
  await store.commitExtra(async (snap) => {
    await settings((s) => s.put({ key: orphanKey, value: 'orphan-bytes' }));
    return await store.blockedLeavesGateRows(me, bo.fp, snap);
  });
  assert.equal((await documentRow(me, bo)).row, null, 'the Block cleanup deletes the row even when the Gate cannot be read');

  // Nobody of that name waits, with a readable Gate: the OTHER early return still carries the document delete.
  const me2 = await owner();
  const orphan2Key = await store.gateDocumentRowKey(me2, bo.fp);
  await settings((s) => s.put({ key: orphan2Key, value: 'orphan-bytes' }));
  await store.commitExtra(async (snap) => await store.blockedLeavesGateRows(me2, bo.fp, snap));
  assert.equal((await documentRow(me2, bo)).row, null, 'the Block cleanup deletes the row even when nobody waits');
});

test('U5 an unreadable block list admits without a DID; a lifted removal latch admits with the same answer and a DID', async () => {
  const me = await owner();
  await corruptSuppression(me);
  await take(me, ann, pass(1), annDoc);
  assert.deepEqual(await admit(me, ann), { kind: 'none' });
  assert.ok(await contact(me, ann), 'the Admit itself is allowed, as today');
  assert.equal((await contact(me, ann))?.did, undefined, 'the unreadable list means no DID is recorded');

  const me2 = await owner();
  const ports = store.blockLatchPortsFor(me2);
  await ports.latch.setLatched(await ports.pairIdFor(bo.fp), 'local');
  await take(me2, bo, pass(2), boDoc);
  assert.deepEqual(await admit(me2, bo), { kind: 'recorded' });
  assert.equal((await contact(me2, bo))?.did, boDoc.did, 'the same lifted answer is the one the DID decision uses');
});

test('U6/U8 a document answer landing inside an Admit attempt is read again; a lost first outcome is not reported', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  let writes = 0;
  const a = (await store.getGateArrival(me, ann.fp))!;
  const start = await visibilityStart(me, a);
  const more = async () => {
    writes += 1;
    if (writes === 1) await store.takeAnswerAtGate(me, { ...arrival(ann), inviteNonce: 'other' }, 'other', ann.fp, pass(2, 2), false, { first: annDoc2.first, firstKeys: annDoc2.firstKeys });
    return { expects: [], ops: [] };
  };
  const outcome = await admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: start.stored, defaultState: start.defaultState }, more, {});
  assert.deepEqual(outcome, { kind: 'recorded' }, 'the retry reads the newer document, and the first attempt\'s outcome is gone');
  assert.ok(await contact(me, ann));
  assert.equal((await contact(me, ann))?.did, annDoc2.did);
  assert.equal((await documentRow(me, ann)).row, null, 'exactly the newer row bytes read by the committed attempt were deleted');
  assert.ok(writes >= 2, 'the pin failure really made the Admit run again');
});

test('U8 a newer answer between recordFirstIdentity and the Gate cleanup is read and deleted by byte, not by name', async () => {
  const me = await owner();
  await addPlain(me, ann);
  await take(me, ann, pass(1), annDoc);
  const firstBytes = (await documentRow(me, ann)).row;
  assert.ok(firstBytes);

  // Write the newer answer NOW, keep the row bytes it wrote, and put the first row back. During the Admit only the document row
  // is moved to those newer bytes: the Gate rows do not move too, so THIS test isolates the document row's byte pin.
  await store.takeAnswerAtGate(me, { ...arrival(ann), inviteNonce: 'other' }, 'other', ann.fp, pass(2, 2), false, { first: annDoc.first, firstKeys: annDoc.firstKeys });
  const newerBytes = (await documentRow(me, ann)).row;
  assert.ok(newerBytes);
  assert.notDeepEqual(newerBytes, firstBytes);
  await settings((s) => s.put(firstBytes));

  let writes = 0;
  const a = (await store.getGateArrival(me, ann.fp))!;
  const start = await visibilityStart(me, a);
  const more = async () => {
    writes += 1;
    if (writes === 1) await settings((s) => s.put(newerBytes));
    return { expects: [], ops: [] };
  };
  const outcome = await admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: start.stored, defaultState: start.defaultState }, more, {});
  assert.deepEqual(outcome, { kind: 'recorded' });
  assert.equal((await contact(me, ann))?.did, annDoc.did);
  assert.equal((await documentRow(me, ann)).row, null, 'the newer row read by the committed attempt is the one deleted');
  assert.ok(writes >= 2, 'the stale byte pin really made the cleanup run again');
});

test('U8 a newer answer after recordFirstIdentity and before the Gate cleanup is read again and never deleted unseen', async () => {
  const me = await owner();
  await addPlain(me, ann);
  await take(me, ann, pass(1), annDoc);
  const firstBytes = (await documentRow(me, ann)).row;
  assert.ok(firstBytes);
  await store.takeAnswerAtGate(me, { ...arrival(ann), inviteNonce: 'other' }, 'other', ann.fp, pass(2, 2), false, { first: annDoc.first, firstKeys: annDoc.firstKeys });
  const newerBytes = (await documentRow(me, ann)).row;
  assert.ok(newerBytes);
  assert.notDeepEqual(newerBytes, firstBytes);
  await settings((s) => s.put(firstBytes));

  let cleanupAttempts = 0;
  let moved = false;
  store.setRecordFirstIdentityBeforeWriteForTests(async () => {
    if (!moved) {
      moved = true;
      await settings((s) => s.put(newerBytes));
    }
  });
  const a = (await store.getGateArrival(me, ann.fp))!;
  const start = await visibilityStart(me, a);
  let outcome;
  try {
    outcome = await admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: start.stored, defaultState: start.defaultState }, async () => {
      cleanupAttempts += 1;
      return { expects: [], ops: [] };
    }, {});
  } finally {
    store.setRecordFirstIdentityBeforeWriteForTests(null);
  }
  assert.deepEqual(outcome, { kind: 'recorded' });
  assert.ok(moved, 'the row really moved in the window after recordFirstIdentity had read it');
  assert.ok(cleanupAttempts >= 2, 'the stale byte pin lost, so the Gate cleanup really ran again');
  assert.equal((await contact(me, ann))?.did, annDoc.did);
  assert.equal((await documentRow(me, ann)).row, null, 'the newer row read by the committed attempt is the one deleted');
});

test('U8 created false: another add wins between attempts, and the existing-road document is still recorded', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  let writes = 0;
  const a = (await store.getGateArrival(me, ann.fp))!;
  const start = await visibilityStart(me, a);
  const more = async () => {
    writes += 1;
    if (writes === 1) await addPlain(me, ann, 'Winner');
    return { expects: [], ops: [] };
  };
  const outcome = await admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: start.stored, defaultState: start.defaultState }, more, {});
  assert.deepEqual(outcome, { kind: 'recorded' });
  assert.equal((await contact(me, ann))?.did, annDoc.did);
  assert.equal((await contact(me, ann))?.name, 'Winner', 'the add that won is the row kept');
  assert.equal(await store.getGateArrival(me, ann.fp), null);
  assert.equal((await documentRow(me, ann)).row, null);
  assert.ok(writes >= 2, 'the losing add really ran again on the row that won');
});

test('R3 a choice changed during the existing-person Admit still keeps the identity recorded first and the Gate row', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  await store.addContact(me, { name: 'Book name', email: '', fingerprint: ann.fp, public_key: ann.pub, pq_kem_public_key: ann.kem, pq_sig_public_key: ann.sig, trust_level: 'unverified', metadata: { share_settings: { know_choice: 'pending', per_contact_private: false } } } as never);
  await writePendingVisibilityMap(me, { [ann.fp]: { v: 'off', at: Date.now() } });
  const a = (await store.getGateArrival(me, ann.fp))!;
  const start = await visibilityStart(me, a);
  if (start.held !== 'no-choice' || start.savedNo !== true) throw new Error('control: the screen is an untouched no-choice contact with a saved No');

  let changed = false;
  store.setRecordFirstIdentityBeforeWriteForTests(async () => {
    if (!changed) {
      changed = true;
      await writePendingVisibilityMap(me, {});
    }
  });
  try {
    await assert.rejects(
      admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: false, kind: start.held, savedNo: start.savedNo }, undefined, {}),
      (error) => error instanceof VisibilityChoiceChanged,
    );
  } finally {
    store.setRecordFirstIdentityBeforeWriteForTests(null);
  }
  assert.ok(changed, 'the saved choice really changed in another commit during the Admit');
  assert.equal((await contact(me, ann))?.did, annDoc.did, 'the first identity recorded before the refused Admit stays recorded');
  assert.ok(await store.getGateArrival(me, ann.fp), 'the choice-changed refusal does not admit anybody or clear the Gate row');
  assert.ok((await documentRow(me, ann)).row, 'the waiting-document row is kept with the Gate row');
});

test('U10 a bad card document does not count before a good Gate document', async () => {
  const me = await owner();
  await take(me, bo, pass(1), boDoc);
  const bad = { first: new Uint8Array([1, 2, 3]), firstKeys: new Uint8Array([4, 5, 6]) };
  assert.deepEqual(await admit(me, bo, { card: bad }), { kind: 'recorded' });
  assert.equal((await contact(me, bo))?.did, boDoc.did);
});


test('U10 the card document counts before the Gate document, new and here already', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  assert.deepEqual(await admit(me, ann, { card: { first: annDoc2.first, firstKeys: annDoc2.firstKeys } }), { kind: 'recorded' });
  assert.equal((await contact(me, ann))?.did, annDoc2.did, 'the card the owner looks at wins on the new road');

  const me2 = await owner();
  await addPlain(me2, bo);
  await take(me2, bo, pass(2), boDoc);
  assert.deepEqual(await admit(me2, bo, { card: { first: annDoc2.first, firstKeys: annDoc2.firstKeys } }), { kind: 'recorded' }, 'a card document for another person is bad here, so the Gate document counts');
  assert.equal((await contact(me2, bo))?.did, boDoc.did);

  const me3 = await owner();
  await addPlain(me3, ann);
  await take(me3, ann, pass(3), annDoc);
  assert.deepEqual(await admit(me3, ann, { card: { first: annDoc2.first, firstKeys: annDoc2.firstKeys } }), { kind: 'recorded' });
  assert.equal((await contact(me3, ann))?.did, annDoc2.did, 'the card wins on the here-already road too');
});

test('U10 created false does not record when the beacon-key recheck refuses the row that won', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  let writes = 0;
  const a = (await store.getGateArrival(me, ann.fp))!;
  const start = await visibilityStart(me, a);
  const more = async () => {
    writes += 1;
    if (writes === 1) await addPlain(me, ann, 'Winner');
    return { expects: [], ops: [] };
  };
  const outcome = await admitWithVisibility(a, start.visible, { name: 'Ann', tags: [], notes: '' }, start.expected, { answered: start.stored, defaultState: start.defaultState }, more, { allowExistingRecord: async () => false });
  assert.deepEqual(outcome, { kind: 'none' });
  assert.equal((await contact(me, ann))?.did, undefined, 'the row that won was refused by the beacon-key recheck, so nothing was recorded');
  assert.equal((await contact(me, ann))?.name, 'Winner');
  assert.equal(await store.getGateArrival(me, ann.fp), null, 'the Admit itself still went through');
  assert.equal((await documentRow(me, ann)).row, null);
  assert.ok(writes >= 2, 'the created-false road really ran');
});

test('U16 the stored arrival is byte for byte the arrival shape of today', async () => {
  const me = await owner();
  const wanted = arrival(ann);
  await store.takeAnswerAtGate(me, wanted, 'link', ann.fp, pass(1), false, { first: annDoc.first, firstKeys: annDoc.firstKeys });
  assert.deepEqual(await store.getGateArrival(me, ann.fp), wanted);
  assert.deepEqual(Object.keys((await store.getGateArrival(me, ann.fp))!).sort(), Object.keys(wanted).sort());
});

test('U15 capitals canonicalize to the same row, another owner gets another name, and index migration does not move it', async () => {
  const me = await owner();
  await take(me, ann, pass(1), annDoc);
  const lower = await store.gateDocumentRowKey(me, ann.fp);
  const annRow = await documentRow(me, ann);
  const boKey = await store.gateDocumentRowKey(me, bo.fp);
  await settings((s) => s.put({ key: boKey, value: (annRow.row as { value: unknown }).value }));
  assert.equal((await documentRow(me, bo)).document, undefined, 'sealed bytes moved to another person do not open: the full row key is authenticated');
  await settings((s) => s.delete(boKey));
  assert.equal(await store.gateDocumentRowKey(me, ann.fp.toUpperCase()), lower);
  assert.notEqual(await store.gateDocumentRowKey('f'.repeat(64), ann.fp), lower);
  await settings((s) => s.delete(store.indexV2MarkerKey(me)));
  store.setIndexMigrationLocksForTests({ request: async (_name: string, _opts: unknown, cb: (lock: unknown) => Promise<unknown>) => await cb({}) } as never);
  let moved;
  try { moved = await store.migrateIndexKeysForOwner(me, { count: false }); }
  finally { store.setIndexMigrationLocksForTests(null); }
  assert.equal(moved.outcome, 'migrated');
  assert.ok((await documentRow(me, ann)).document, 'the row is still found after the committed index migration');
  assert.equal(await store.gateDocumentRowKey(me, ann.fp), lower, 'the row name did not move');
});
