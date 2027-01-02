import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { ScriptTarget, transpile } from 'typescript';
import * as store from './client-store';
import * as intake from '../trust/beacon-contact-key';
import { idFromKeys } from '../contacts/person-lookup';
import * as binding from '../trust/beacon-row-id';
import * as pinCopy from './authority-pin-copy';
import { beaconKeyConflictMessage } from './beacon-key-copy';
import { knownCardBackfill } from '../contacts/known-card-backfill';
import * as label from '../contacts/contact-label';
import * as text from '../contacts/contact-text';
import { contactRecordToEdge } from '../trust/contact-edge';
import { sortBookContacts } from '@/components/contacts/sort-book';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { MasterAddressBookList } from '@/components/contacts/MasterAddressBookList';
import { ContactActionCard } from '@/components/contacts/ContactActionCard';
import { encryptContactRecord, decryptContactRecord } from './contact-crypto';
import { mintHeadlessAgent } from './headless-mint';
import { encodeFirst, readFirst } from './identity-chain';
import { messageKeys, carryFirst } from './identity-document-carry';
import { buildCardWrapper, classifyImportedCard, cardIdentity } from './identity-card-sign';
import { beaconPublicKey } from '../crypto/beacon-key';
import { signDetached } from '../crypto/detached-envelope';
import { DOMAIN_IDENTITY_CARD, DOMAIN_MEET_ANSWER, identityCardSigningInput } from '../format/envelope';
import { buildInvitePackage, buildMeetBlock, verifyInvitePackage, deriveMeetingKeys, newMeetingRoot } from '../invite/meeting';
import { buildMeetAnswer, meetAnswerSigningInput, verifyMeetAnswer } from '../invite/meeting-answer';
import { sealDirectNote } from '../messaging/direct-session';
const b64 = (x: Uint8Array) => Buffer.from(x).toString('base64');
const bytes = (s: string) => Buffer.from(s, 'base64');
const sha = (x: Uint8Array) => createHash('sha256').update(x).digest();
function framed(x: Buffer) {
  const n = Buffer.alloc(4);
  n.writeUInt32BE(x.length);
  return Buffer.concat([n, x]);
}
function pieces(a: Buffer, b: Buffer) {
  return { identity_first: b64(a), identity_first_sig: b64(b),
    identity_first_hash: sha(Buffer.concat([Buffer.from('svrnty:identity-first:v1'), framed(a), framed(b)])).toString('hex') };
}
async function mint() {
  const { introduction, secret_material: s } = await mintHeadlessAgent({ throwaway: true });
  const card = introduction.card;
  const { fingerprint: fp, public_key: pub, pq_kem_public_key: kem, pq_sig_public_key: sig } = card.identity;
  const keys = Buffer.from(await messageKeys(pub, kem, sig));
  const priv = s.classicalPrivateKey, pw = s.classicalKpass;
  return { fp, pub, kem, sig, keys, priv, pw, s, card, secret: { sign: s.ed25519Seed, sig: s.mldsa87Secret },
    signer: { privateKeyArmored: priv, passphrase: pw, pqSigningSecret: s.mldsa87Secret } };
}
type Person = Awaited<ReturnType<typeof mint>>;
let subject: Person, other: Person, root: Person, authority: Person;
let sequence = 0;
const book = () => (++sequence).toString(16).padStart(64, '0');
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
function packet(who: Person, anchor: Person) {
  const result = encodeFirst({ rootKeys: anchor.keys, rootSecret: anchor.secret, everydayKeys: who.keys,
    everydaySecret: who.secret, authorityPubs: Buffer.concat([authority.keys.subarray(0, 32), authority.keys.subarray(-2592)]) });
  assert.ok(result.ok);
  const { first, firstKeys } = result.value;
  const parsed = readFirst(first);
  assert.ok(parsed.ok);
  const fields = carryFirst(first, firstKeys);
  assert.ok(!('refused' in fields));
  const entry = { did: hex(parsed.value.did), current_fp: who.fp, root: hex(parsed.value.stateHash) };
  const contact = { fingerprint: who.fp, public_key: who.pub, pq_kem_public_key: who.kem, pq_sig_public_key: who.sig,
    name: 'book label', email: '', trust_level: 'known' as const };
  const card = (changes = {}) => ({ ...who.card, identity: { ...who.card.identity, display_name: 'card label', next_authority_commitment: '', ...changes } });
  const wrap = (changes = {}) => buildCardWrapper(card(changes), who.priv, who.pw, fields);
  const record = (o: string) => store.recordFirstIdentity(o, first, firstKeys);
  return { contact, card, wrap, entry, first, firstKeys, fields, record };
}
type Packet = ReturnType<typeof packet>;
let proof: Packet, second: Packet, plain: Awaited<ReturnType<Packet['wrap']>>;
let db: IDBDatabase;
before(async () => {
  await store.initSessionKey('local-test-session');
  [subject, other, root, authority] = await Promise.all([mint(), mint(), mint(), mint()]);
  proof = packet(subject, root);
  second = packet(other, root);
  plain = await proof.wrap();
  db = await request(indexedDB.open('svrnty'));
});
function request<T>(r: IDBRequest<T>) {
  return new Promise<T>((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
const snapshot = () => Promise.all(Array.from(db.objectStoreNames, name => request(db.transaction(name).objectStore(name).getAll())));
const put = (name: string, value: unknown) => request(db.transaction(name, 'readwrite').objectStore(name).put(value));
const setting = store.OWNER_SEALED_SETTINGS.find(x => x.name === 'proven-identities')!;
const raw = (o: string) => request(db.transaction('settings').objectStore('settings').get(setting.settingKey(o)));
async function seed(o: string, entries: unknown) {
  await store.commitExtra(async snap => ({ expects: [], ops: [{ store: 'settings', value: {
    key: setting.settingKey(o), value: await encryptContactRecord(snap.key, setting.recordId, o, entries),
  } }] }));
}
async function opened(o: string, id?: string) {
  const sealed = id ? await request(db.transaction('contacts').objectStore('contacts').get(id)) : (await raw(o))?.value;
  if (!sealed) return undefined;
  let value: unknown;
  await store.commitExtra(async snap => {
    value = await decryptContactRecord(snap.key, id ?? setting.recordId, o, sealed);
    return { expects: [], ops: [] };
  });
  return value;
}
async function changeRow(row: store.ContactRecord, aad = row.id) {
  const { owner_fingerprint, id, ...body } = row;
  await store.commitExtra(async snap => ({ expects: [], ops: [{ store: 'contacts', value: {
    id, owner_fingerprint, ...await encryptContactRecord(snap.key, aad, owner_fingerprint, body),
  } }] }));
}
const add = (o: string, p: Packet) => store.addContactByHand(o, p.contact, undefined, p);
const read = async (o: string) => (await store.getAllContacts(o)).find(r => r.fingerprint === subject.fp);

// Exercise the actual event handler with the real classifier and store. Only the view, clock-independent
// notices and explicitly simulated races are supplied by the harness.
const screen = readFileSync('src/components/ContactManagement.tsx', 'utf8');
const body = screen.slice(screen.indexOf('const heldIdentityLine'), screen.indexOf('function isTrusted')) +
  screen.slice(screen.indexOf('const handleImportExchange'), screen.indexOf('const handleVaultExport'));
const js = transpile(body, { target: ScriptTarget.ES2022 });
async function paste(fingerprint: string, input: unknown = plain, overrides = {}) {
  let message = '', records = 0;
  const noop = () => {};
  const ports = { idFromKeys, ...store, ...intake, ...binding, ...pinCopy, beaconKeyConflictMessage, knownCardBackfill, ...label, ...text,
    fingerprint, exchangeImportData: JSON.stringify(input), cardIdentity, classifyImportedCard,
    ownBeaconFrom: () => ({ state: 'readable' }), beaconPublicKeyOf: noop, loadContacts: noop, setLoading: noop,
    setBlockedAdd: noop, refusedByList: () => false, contactFailureMessage: (e: unknown) => { throw e; },
    CONTACT_REFUSAL_MESSAGES: { importBinding: 'rejected' }, ADD_BLOCK_COPY: { addedNoList: 'unchecked' },
    setExchangeResult: (x: { message: string } | null) => { message = x?.message ?? ''; },
    recordFirstIdentity: (...args: Parameters<typeof store.recordFirstIdentity>) => {
      records++;
      return store.recordFirstIdentity(...args);
    }, ...overrides };
  await new Function(...Object.keys(ports), js + '\nreturn handleImportExchange();')(...Object.values(ports));
  return { message, records };
}

test('one transaction holds the manifest, contact and identity, including on abort', async t => {
  const o = book(), before = await snapshot();
  const writes = new Map<IDBTransaction, string[]>();
  const original = IDBObjectStore.prototype.put;
  let abort = true;
  t.mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, value: { key?: string }) {
    const tx = this.transaction;
    const keys = writes.get(tx) ?? [];
    writes.set(tx, keys);
    keys.push(value.key ?? this.name);
    const result = original.call(this, value);
    if (abort && value.key === setting.settingKey(o)) tx.abort();
    return result;
  });
  await assert.rejects(paste(o));
  assert.deepEqual(await snapshot(), before);
  abort = false;
  writes.clear();
  await paste(o);
  assert.ok([...writes.values()].some(keys => ['contacts', 'contact_manifest:' + o, setting.settingKey(o)].every(k => keys.includes(k))));
  assert.deepEqual(await opened(o), [proof.entry]);
  assert.equal((await read(o))?.did, proof.entry.did);
});

test('paste requires verified card material and normalizes capitals', async () => {
  const o = book();
  await paste(o, await proof.wrap({ fingerprint: subject.fp.toUpperCase() }));
  assert.equal((await read(o))?.did, proof.entry.did);
  assert.deepEqual(await opened(o), [proof.entry]);
  const tampered = structuredClone(plain);
  tampered.card.identity.display_name += '!';
  const b = book();
  assert.equal((await paste(b, tampered)).message, 'rejected');
  assert.equal(await raw(b), undefined);
  const valid = await classifyImportedCard(plain);
  await paste(b, plain, { classifyImportedCard: () => ({ ...valid, branch: 3, alarm: 'loud' }), addedUnverifiedContactMessage: () => 'alarm' });
  assert.equal(await raw(b), undefined);
});

test('bad signed attachments preserve the list even with an orphan for these keys', async () => {
  const first = bytes(proof.fields.identity_first), sig = bytes(proof.fields.identity_first_sig);
  const flip = (x: Buffer) => { const y = Buffer.from(x); y[y.length - 1] ^= 1; return y; };
  for (const fields of [pieces(first, sig.subarray(1)), pieces(flip(first), sig), pieces(first, flip(sig))]) {
    const unsigned = proof.card({ identity_first_hash: fields.identity_first_hash });
    const signed = await signDetached(DOMAIN_IDENTITY_CARD, identityCardSigningInput(unsigned), subject.priv, subject.pw);
    const wrapper = { type: plain.type, card: { ...unsigned, signature: signed.classical },
      identity_first: fields.identity_first, identity_first_sig: fields.identity_first_sig };
    for (const orphan of [false, true]) {
      const o = book();
      const did = book();
      if (orphan) await seed(o, [{ ...proof.entry, did }]);
      const before = await raw(o);
      await paste(o, wrapper);
      const row = await read(o);
      assert.ok(row);
      assert.equal(row.did, orphan ? did : undefined);
      assert.deepEqual(await raw(o), before);
    }
  }
  for (const bad of [{ first: flip(first), firstKeys: proof.firstKeys }, { first, firstKeys: flip(Buffer.from(proof.firstKeys)) }]) {
    const o = book();
    await store.addContactByHand(o, proof.contact, undefined, bad);
    assert.equal(await raw(o), undefined);
  }
});

test('a good document about other keys cannot supply the contact id', async () => {
  const o = book();
  await store.addContactByHand(o, proof.contact, undefined, second);
  assert.equal((await read(o))?.fingerprint, subject.fp);
  assert.equal(await raw(o), undefined);
});

test('unreadable contact stops the entire add with or without a document', async () => {
  const o = book();
  await changeRow(await store.addContact(o, second.contact), 'wrong');
  for (const doc of [undefined, proof]) {
    const before = await snapshot();
    await assert.rejects(store.addContactByHand(o, proof.contact, undefined, doc));
    assert.deepEqual(await snapshot(), before);
  }
});

test('no document preserves the hand add result and sealed body', async t => {
  const o = book(), id = '12345678-1234-4234-8234-123456789012';
  t.mock.method(crypto, 'randomUUID', () => id);
  const now = Date.now();
  t.mock.timers.enable({ apis: ['Date'], now });
  const row = await store.addContactByHand(o, proof.contact);
  const body = { ...proof.contact, added_at: new Date(now).toISOString(),
    metadata: { share_settings: { know_choice: 'pending', know_origin: 'hand' } } };
  assert.deepEqual(row, { ...body, id, owner_fingerprint: o });
  assert.deepEqual(await opened(o, id), body);
  assert.equal(await raw(o), undefined);
});

test('file, vault and address book inputs discard attachments and decoded documents', async () => {
  const input = { ...proof.contact, ...proof.fields, first: proof.first, firstKeys: proof.firstKeys };
  for (const road of [store.addContactFromFile, store.addContactFromProvenRestore, store.addContact,
    (o: string) => store.importPlaintextContacts(o, [{ ...input, id: 'file', added_at: '', owner_fingerprint: o }])]) {
    const o = book();
    await road(o, input);
    const row = await read(o);
    assert.ok(row);
    assert.equal(await raw(o), undefined);
    const body = await opened(o, row.id) as object;
    for (const key of ['first', 'firstKeys', ...Object.keys(proof.fields)]) assert.ok(!(key in body), key);
  }
});

test('card add forgets a saved Gate switch', async () => {
  const o = book();
  await store.commitExtra(async snap => ({ expects: [], ops: [
    await store.pendingVisibilityPutOp(o, { [subject.fp]: { v: 'on', at: Date.now() } }, null, snap),
  ] }));
  await paste(o);
  const result = await store.readPendingVisibilityRecord(o);
  assert.ok(result.state === 'ok' && !(subject.fp in result.map));
  assert.equal((await read(o))?.did, proof.entry.did);
});

test('orphan with the same DID and other keys cannot prevent an add', async () => {
  const o = book();
  await seed(o, [second.entry]);
  await assert.doesNotReject(add(o, proof));
  assert.deepEqual(await opened(o), [proof.entry]);
  assert.equal((await read(o))?.did, proof.entry.did);
});

test('damaged identity list stays sealed and unchanged', async () => {
  const o = book();
  await seed(o, ['unreadable']);
  const before = await raw(o);
  await add(o, proof);
  assert.ok(await read(o));
  assert.equal((await read(o))?.did, undefined);
  assert.deepEqual(await raw(o), before);
});

test('listed person is refused and a late blocked row never gets an identity', async () => {
  const o = book();
  await store.setSuppressionRecord(o, { global: false, groups: [], persons: [subject.fp] });
  const before = await snapshot();
  await assert.rejects(add(o, proof), store.AddBlockedError);
  assert.deepEqual(await snapshot(), before);
  const b = book();
  await store.addContact(b, second.contact);
  await put('contacts', { ...proof.contact, owner_fingerprint: b, id: 'unused', blocked: true });
  await add(b, proof);
  assert.equal((await read(b))?.blocked, true);
  assert.equal(await raw(b), undefined);
});

test('unreadable blocks precede even the owner DID and preserve the base add', async () => {
  for (const o of [book(), proof.entry.did]) {
    await put('settings', { key: 'suppression:' + o, value: 'broken' });
    const warnings: string[] = [];
    await assert.doesNotReject(store.addContactByHand(o, proof.contact, why => warnings.push(why), proof));
    assert.deepEqual(warnings, ['cannot-tell']);
    assert.ok(await read(o));
    assert.equal(await raw(o), undefined);
  }
});

const lineA = "This card wasn't added, and nobody in your contacts was changed. Ask book label in person before you do anything else.";
const lineB = "svrnty didn't take this card's identity for book label. Ask book label in person before you do anything else.";
const lineC = "This card carries your own identity with other keys, so it wasn't added. Nobody in your contacts was changed.";

for (const reason of ['held-did', 'held-number', 'own-did'] as const) {
  test(reason + ' refuses a new card without changing any bytes and explains a rescan', async () => {
    const candidate = reason === 'own-did' ? packet(subject, other) : proof;
    const o = reason === 'own-did' ? candidate.entry.did : book();
    const held = await store.addContact(o, second.contact);
    await store.ownerVerifyContact(held.id, 'in_person', other.fp);
    await store.updateContact(held.id, { trust_level: 'trusted' });
    await seed(o, [{ ...second.entry, did: reason === 'held-number' ? subject.fp : second.entry.did }]);
    const trusted = await store.getContact(held.id, o);
    assert.equal(trusted?.trust_level, 'trusted');
    assert.ok(trusted?.owner_verify);
    const before = await snapshot();
    await assert.rejects(add(o, candidate), (e: unknown) => e instanceof store.ContactRefused &&
      e.reason === reason && e.heldId === (reason === 'own-did' ? undefined : held.id));
    assert.deepEqual(await snapshot(), before);
    const wrapper = await candidate.wrap();
    assert.equal((await paste(o, wrapper)).message, reason === 'own-did' ? lineC : lineA);
    assert.deepEqual(await snapshot(), before);
    assert.deepEqual(await store.getContact(held.id, o), trusted);
    await store.addContact(o, candidate.contact);
    const saved = await snapshot();
    assert.deepEqual(await candidate.record(o), { refused: reason, ...(reason === 'own-did' ? {} : { heldId: held.id }) });
    assert.deepEqual(await paste(o, wrapper), { message: lineB, records: 1 });
    assert.deepEqual(await snapshot(), saved);
    assert.deepEqual(await store.getContact(held.id, o), trusted);
  });
}

const drawnList = (name: string) => renderToStaticMarkup(createElement(MasterAddressBookList,
  { rows: [{ id: 'a', name }], selectedIds: new Set<string>(), selectionMode: false, onToggleSelect: () => {}, onOpen: () => {} }));
const drawnCard = (name: string) => renderToStaticMarkup(createElement(ContactActionCard,
  { name, bondLabel: '', expanded: false, onToggleExpand: () => {}, actionsOpen: false, onActionsOpenChange: () => {}, actions: null }));
test('a name is shown without the spaces around it, in the list, on the card and in the message', async () => {
  const o = book();
  const held = await add(o, second);
  await store.updateContact(held.id, { name: ' Ada ' });
  assert.equal((await paste(o)).message, "This card wasn't added, and nobody in your contacts was changed. Ask Ada in person before you do anything else.");
  assert.match(drawnList(' Ada '), />Ada</);
  assert.match(drawnCard(' Ada '), />Ada</);
  assert.match(readFileSync('src/components/contacts/ContactDetailDialog.tsx', 'utf8'), /\{contactLabel\(contact\.name\)\}/);
});
for (const name of ['', '   ']) {
  test(`a contact named ${JSON.stringify(name)} is pointed at as the list shows it`, async () => {
    const o = book();
    const held = await add(o, second);
    await store.updateContact(held.id, { name });
    assert.equal((await paste(o)).message, 'This card wasn\'t added, and nobody in your contacts was changed. Its identity belongs to a contact listed as "Unnamed". Ask them in person before you do anything else.');
    await store.addContact(o, { ...proof.contact, name });
    assert.equal((await paste(o)).message, 'svrnty didn\'t take this card\'s identity for the contact listed as "Unnamed". Ask them in person before you do anything else.');
    assert.match(drawnList(name), />Unnamed</);
    assert.match(drawnCard(name), />Unnamed</);
  });
}

test('a different first state or DID for the same keys stays quiet', async () => {
  for (const changed of [{ root: book() }, { did: book() }]) {
    const o = book();
    await store.addContact(o, proof.contact);
    await seed(o, [{ ...proof.entry, ...changed }]);
    const before = await snapshot();
    assert.equal(await proof.record(o), 'conflict');
    assert.equal((await paste(o)).message, 'You already have "card label".');
    assert.deepEqual(await snapshot(), before);
  }
});

test('a refusal after filling in a pin uses the existing contact sentence', async () => {
  const o = book();
  await add(o, second);
  await store.addContact(o, proof.contact);
  const pin = book();
  assert.equal((await paste(o, await proof.wrap({ next_authority_commitment: pin }))).message, lineB);
  assert.equal((await read(o))?.next_authority_commitment, pin);
  assert.deepEqual(await opened(o), [second.entry]);
});

test('concurrent pastes leave one row and one identity', async () => {
  const o = book();
  await Promise.all([paste(o), paste(o)]);
  assert.equal((await store.getAllContacts(o)).length, 1);
  assert.deepEqual(await opened(o), [proof.entry]);
});

test('ordinary rescan moves Verify once and preserves Trust', async () => {
  const o = book();
  const row = await store.addContact(o, proof.contact);
  await store.ownerVerifyContact(row.id, 'in_person', subject.fp);
  await store.updateContact(row.id, { trust_level: 'trusted' });
  const before = await read(o);
  assert.equal((await paste(o)).records, 1);
  const after = await read(o);
  assert.equal(after?.did, proof.entry.did);
  assert.deepEqual(after?.owner_verify, { method: 'in_person', current_fp: subject.fp,
    owner_verified_at: (before?.owner_verify as { owner_verified_at: string }).owner_verified_at });
  assert.equal(after?.trust_level, 'trusted');
});

test('missing post-quantum keys are filled before recording once', async () => {
  const o = book();
  const row = await store.addContact(o, proof.contact);
  await changeRow({ ...row, pq_kem_public_key: undefined, pq_sig_public_key: undefined });
  assert.equal((await paste(o)).records, 1);
  const after = await read(o);
  assert.equal(after?.pq_kem_public_key, subject.kem);
  assert.equal(after?.pq_sig_public_key, subject.sig);
  assert.equal(after?.did, proof.entry.did);
});

const generation = Math.floor(Date.now() / 1000);
async function beacon(secret: bigint, offset = 0) {
  return { beacon_public_key: await beaconPublicKey(secret), beacon_key_generation: generation + offset };
}
test('refused beacon backfill and both replacement outcomes still record last', async () => {
  const wrapper = await proof.wrap(await beacon(BigInt(17)));
  for (const kind of ['backfill', 'replaced', 'refused']) {
    const o = book();
    await store.addContact(o, { ...proof.contact, ...kind === 'backfill' ? {} : await beacon(BigInt(19), -1) });
    const calls: string[] = [];
    const result = await paste(o, wrapper, {
      backfillContactBeaconKey: () => { calls.push('backfill'); return false; },
      replaceContactBeaconKey: () => { calls.push(kind); return { kind }; },
      replaceNotice: () => kind,
      recordFirstIdentity: () => { calls.push('record'); return proof.record(o); },
    });
    assert.deepEqual(calls, [kind, 'record']);
    if (kind === 'backfill') assert.match(result.message, /already have/);
    assert.equal((await read(o))?.did, proof.entry.did);
  }
});

for (const race of [false, true]) {
  for (const loud of ['alarm', 'pin', 'beacon', 'none']) {
    if (!race && loud === 'none') continue;
    test((race ? 'other tab' : 'existing row') + ' checks ' + loud + ' before recording', async () => {
      const o = book();
      const card = await proof.wrap(loud === 'pin' ? { next_authority_commitment: book() } : loud === 'beacon' ? await beacon(BigInt(17)) : {});
      const row = { ...proof.contact, ...loud === 'pin' ? { next_authority_commitment: book() } : loud === 'beacon' ? await beacon(BigInt(19)) : {} };
      await store.addContact(o, row);
      const before = await snapshot();
      const disposition = await classifyImportedCard(card);
      let lookups = 0;
      const result = await paste(o, card, { ...race ? { getContactByFingerprint: (owner: string, fp: string) => ++lookups <= 2 ? null : store.getContactByFingerprint(owner, fp) } : {},
        ...loud === 'alarm' ? { classifyImportedCard: () => ({ ...disposition, alarm: 'loud' }) } : {},
      });
      if (loud === 'none') {
        assert.equal(result.records, 1);
        assert.equal((await read(o))?.did, proof.entry.did);
      } else {
        assert.equal(result.records, 0);
        assert.deepEqual(await snapshot(), before);
        assert.equal(result.message, loud === 'pin' ? pinCopy.authorityPinConflictMessage(row.name) :
          loud === 'alarm' ? pinCopy.unverifiedCardMessage(row.name) : beaconKeyConflictMessage(row.name));
      }
    });
  }
}

test('invite classification honors receiver options', async () => {
  const here = { relayOrigin: 'https://relay.invalid', now: Date.now() };
  const meet = await buildMeetBlock({ giverFingerprint: subject.fp, keys: deriveMeetingKeys(newMeetingRoot()),
    relayOrigin: here.relayOrigin, expires: here.now + 3600000 }, subject.signer);
  const keys = await beacon(BigInt(17));
  const invite = await buildInvitePackage(proof.card(keys), meet, subject.signer, proof.fields);
  const verdict = await verifyInvitePackage(invite, here, { ownBeaconPublicKey: keys.beacon_public_key });
  assert.ok('card' in verdict);
  assert.equal(verdict.card.beaconKeyDropped, 'own-key');
});

test('the answer reader refuses a signed greeting without a document', async () => {
  const relayOrigin = 'https://relay.invalid', code = 'M7aXyz';
  const meet = await buildMeetBlock({ giverFingerprint: other.fp, keys: deriveMeetingKeys(newMeetingRoot()),
    relayOrigin, expires: Date.now() + 3600000 }, other.signer);
  const answer = await buildMeetAnswer({ meet, relayOrigin, joinerName: 'contact', joinerFp: subject.fp,
    joinerEpoch: 0, joinerPubKeyArmored: subject.pub, joinerPqKemPublicKey: subject.kem,
    joinerPqSigPublicKey: subject.sig, inviteNonce: code }, subject.signer);
  const first_message = await sealDirectNote(other.fp, 'hello', subject.s, other.s,
    { read: async () => ({ state: 'absent' }), put: async () => {}, remove: async () => false });
  assert.ok(first_message);
  const envelope = { ...answer.envelope, first_message };
  const signature = await signDetached(DOMAIN_MEET_ANSWER, meetAnswerSigningInput(envelope), subject.priv, subject.pw, subject.s.mldsa87Secret);
  const result = await verifyMeetAnswer({ ...answer, envelope, signature: signature as typeof answer.signature },
    { giverFingerprint: other.fp, box: meet.box, code, relayOrigin });
  assert.deepEqual(result, { refused: 'bad-signature' });
});

test('production builds one document, from the recovery words at one place, and carries or wraps none', () => {
  const encoders: string[] = [];
  function scan(dir: string) {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const path = dir + '/' + e.name;
      if (e.isDirectory()) scan(path);
      else if (/\.tsx?$/.test(path) && !/(\.test|-test-kit)\.tsx?$/.test(path)) {
        const source = readFileSync(path, 'utf8').replace(/function (carryFirst|buildCardWrapper|encodeFirst)\(/g, '');
        assert.doesNotMatch(source, /\b(carryFirst|buildCardWrapper)\s*\(/, path);
        encoders.push(...[...source.matchAll(/\bencodeFirst\s*\(/g)].map(() => path));
      }
    }
  }
  scan('src');
  // The one call that is allowed: encodeSeedDocument, where the root keys exist only for as long as the call takes.
  assert.deepEqual(encoders, ['src/lib/identity/seed-keys.ts']);
  const maker = readFileSync('src/lib/identity/seed-keys.ts', 'utf8').split('export function encodeSeedDocument(')[1]?.split('\n}\n')[0] ?? '';
  assert.match(maker, /\bencodeFirst\(/);
});

test('the identity write compares the list, latch, blocks, manifest and existing book rows', async t => {
  const o = book();
  const held = await store.addContact(o, second.contact);
  const checks = new Map<IDBTransaction, string[]>();
  const get = IDBObjectStore.prototype.get;
  const putRow = IDBObjectStore.prototype.put;
  let compared: string[] = [];
  t.mock.method(IDBObjectStore.prototype, 'get', function (this: IDBObjectStore, key: string) {
    const tx = this.transaction;
    const keys = checks.get(tx) ?? [];
    keys.push(key);
    checks.set(tx, keys);
    return get.call(this, key);
  });
  t.mock.method(IDBObjectStore.prototype, 'put', function (this: IDBObjectStore, value: { key?: string }) {
    if (value.key === setting.settingKey(o)) compared = checks.get(this.transaction) ?? [];
    return putRow.call(this, value);
  });
  const added = await add(o, proof);
  for (const key of [held.id, added.id, 'contact_manifest:' + o, 'suppression:' + o, setting.settingKey(o)]) {
    assert.ok(compared.includes(key), key);
  }
  assert.ok(compared.some(key => key.startsWith('beacon_latch:' + o + ':local:')));
});

test('a competing identity write during sealing forces the add to reconsider', async () => {
  const o = book();
  await store.addContact(o, second.contact);
  const subtle = crypto.subtle, original = subtle.encrypt;
  let ran = false;
  subtle.encrypt = async (...args: Parameters<SubtleCrypto['encrypt']>) => {
    const algorithm = args[0] as AesGcmParams;
    if (algorithm.additionalData && new TextDecoder().decode(algorithm.additionalData).includes(setting.recordId)) {
      subtle.encrypt = original;
      ran = true;
      await seed(o, [second.entry]);
    }
    return original.apply(subtle, args);
  };
  try {
    await assert.rejects(add(o, proof), (e: unknown) => e instanceof store.ContactRefused && e.reason === 'held-did');
  } finally {
    subtle.encrypt = original;
  }
  assert.ok(ran);
  assert.equal(await read(o), undefined);
  assert.deepEqual(await opened(o), [second.entry]);
});

const NOT_TEXT: unknown[] = [42, true, ['a'], { a: 1 }];
const drawBook = (rows: store.ContactRecord[]) => {
  for (const order of ['name-asc', 'name-desc', 'trusted-first'] as const) assert.equal(sortBookContacts(rows, order).length, rows.length);
  return rows.map(r => drawnList(r.name) + drawnCard(r.name)).join('');
};

test('a card whose name or email is not text is added without them, and the book still opens', async () => {
  for (const wrong of NOT_TEXT) {
    const o = book();
    await store.addContactByHand(o, { ...second.contact, name: 'Bo' });
    const said = await paste(o, await proof.wrap({ display_name: wrong, email: wrong }));
    assert.match(said.message, /"Unnamed"/, JSON.stringify(wrong));
    const row = await read(o);
    assert.equal(row?.name, 'Unnamed');
    assert.equal(row?.email, '');
    drawBook(await store.getAllContacts(o));
    assert.equal((await store.searchContacts(o, 'bo')).length, 1);
  }
  const o = book();
  await paste(o, await proof.wrap({ display_name: 'n'.repeat(5000), email: 'e'.repeat(5000) }));
  const row = await read(o);
  assert.deepEqual([row?.name.length, row?.email.length], [120, 254], 'a very long one is cut');
});

test('a name or email that is not text and was stored before reads as empty, and the next write puts that down', async () => {
  for (const wrong of NOT_TEXT) {
    const o = book();
    await store.addContactByHand(o, { ...second.contact, name: 'Bo' });
    const row = await store.addContactByHand(o, proof.contact);
    await changeRow({ ...row, name: wrong as string, email: wrong as string });
    assert.deepEqual((await opened(o, row.id) as store.ContactRecord).name, wrong, 'the row really holds it');
    const rows = await store.getAllContacts(o);
    assert.equal(rows.find(r => r.id === row.id)?.name, '');
    assert.equal(rows.find(r => r.id === row.id)?.email, '');
    drawBook(rows);
    assert.equal((await store.listReadableContacts(o)).unreadable, 0);
    await store.updateContact(row.id, { notes: 'x' });
    assert.equal((await opened(o, row.id) as store.ContactRecord).name, '');
    await store.removeContact(row.id);
    assert.deepEqual((await store.getAllContacts(o)).map(r => r.name), ['Bo'], 'the owner can remove them');
  }
});

test('a name from outside: one line, at most 120 characters, and one that draws nothing is no name', () => {
  const { nameFromOutside, emailFromOutside, withTextFields } = text;
  assert.equal(nameFromOutside('  Ada\n\u0007 Lovelace '), 'Ada Lovelace');
  assert.equal(nameFromOutside('x'.repeat(5_000_000)).length, 120);
  assert.equal(emailFromOutside('x'.repeat(5_000_000)).length, 254);
  for (const none of ['', '   ', '\u200b\u200b', '\u2060\ufeff\u00ad', '\u3164', '\u202e', null, undefined, ...NOT_TEXT]) assert.equal(nameFromOutside(none), 'Unnamed', JSON.stringify(none));
  assert.equal(nameFromOutside('\u200b', 'Bo'), 'Bo', 'the next one counts');
  for (const real of ['\u{1f469}\u200d\u{1f4bb}', '\u05d0\u05d1', '\u0646\u06cc\u200c\u0645', '1']) assert.equal(nameFromOutside(real), real);
  const own = { name: ' ' + 'y'.repeat(400), email: '' };
  assert.equal(withTextFields(own), own, "the owner's own text is never touched");
  assert.deepEqual(withTextFields({ id: 'a' }), { id: 'a' });
});

test('groups, notes and details of the wrong form in a contact file: the good ones stay, and the list draws', async () => {
  const drawGroups = (row: store.ContactRecord) => renderToStaticMarkup(createElement(MasterAddressBookList, {
    rows: [{ id: row.id, name: row.name, tags: contactRecordToEdge(row).tags }], selectedIds: new Set<string>(), selectionMode: false, onToggleSelect: () => {}, onOpen: () => {} }));
  const groups: Array<[unknown, unknown]> = [['abcd', []], [42, []], [{ a: 1 }, []], [[{ a: 1 }, 'Family', 7], ['Family']], [['Family'], ['Family']]];
  for (const [tags, kept] of groups) {
    const o = book();
    const file = { ...proof.contact, metadata: { tags, notes: { a: 1 }, connection_method: 'manual' }, notes: ['x'],
      contact_info: { phones: 'x', emails: [1, 'a@example.org'], urls: [{}], handles: { x: 1, y: 'ada' }, org: {}, extras: [{ label: 1, value: 'v' }, { label: 'l', value: 'v' }],
        lens_methods: { a: { kind: 'phone', value: {} }, b: { kind: 'phone', value: '1' } } } };
    await store.importPlaintextContacts(o, [file] as never);
    const row = (await read(o))!;
    assert.deepEqual(row.metadata.tags, kept, JSON.stringify(tags));
    assert.deepEqual([row.metadata.notes, row.notes, row.metadata.connection_method], ['', '', 'manual']);
    assert.deepEqual(row.contact_info, { phones: [], emails: ['a@example.org'], urls: [], handles: { y: 'ada' }, org: '', extras: [{ label: 'l', value: 'v' }], lens_methods: { b: { kind: 'phone', value: '1' } } });
    assert.equal(drawGroups(row).includes('Family'), (kept as string[]).length > 0);
    const again = await store.importPlaintextContacts(o, [file] as never);
    assert.equal((await store.getAllContacts(o)).length, 1, 'the same file again adds nobody');
    assert.equal(again.alreadyPresent, 1);
  }
});

test('a contact method keeps what else its entry holds, such as the marks of the "Was:" line, through a read and a write', async () => {
  const o = book();
  await store.importPlaintextContacts(o, [proof.contact] as never);
  const id = (await read(o))!.id;
  const methods = { mobile: { kind: 'phone', value: '+222', label: 'Mobile', was: '+111', wasKind: true }, mail: { kind: 'email', value: 'a@example.org', was: 'b@example.org' } };
  await store.updateContact(id, { contact_info: { phones: [], emails: [], lens_methods: methods } } as never);
  assert.deepEqual((await read(o))!.contact_info!.lens_methods, methods, 'read');
  await store.updateContact(id, { notes: 'x' });
  const row = (await read(o))!;
  assert.deepEqual([row.notes, row.contact_info!.lens_methods], ['x', methods], 'written again and read');
});

test('a row whose fields are all right is handed back as the same object, and none stays none', () => {
  const good = { name: 'Ada', email: '', notes: null, tags: null, metadata: { tags: ['a'], notes: 'n', other: { deep: [1] } },
    contact_info: { phones: ['1'], emails: [], urls: null, handles: { x: 'y' }, org: 'o', extras: [], lens_methods: { a: { kind: 'k', value: 'v' } }, verified_claims: [{ any: 1 }] } };
  assert.equal(text.withTextFields(good), good);
  const none = { name: 'Ada', email: '', contact_info: null, metadata: null };
  assert.equal(text.withTextFields(none), none);
});

test('a recovery piece and a scanned card take the name by the same rule', () => {
  const joiner = readFileSync('src/components/JoinerCeremony.tsx', 'utf8');
  assert.match(joiner, /owner_name: nameFromOutside\(raw\.from\?\.name\),/);
  assert.match(joiner, /name: nameFromOutside\(p\.display_name, p\.name, p\.peer_name\),/);
  assert.match(joiner, /email: emailFromOutside\(p\.email\),/);
});
