import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey } from 'openpgp';
import * as store from './client-store';
import { mintCanonicalFingerprint } from './fingerprint';
import { extractRawSign } from './raw-sign';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { createPairGate } from '../trust/beacon-pair-gate';
import { createHash } from 'node:crypto';
import { encodeFirst, readFirst } from './identity-chain';
import { decryptContactRecord, encryptContactRecord } from './contact-crypto';
import { ownerStampNames, carryStamp, currentFingerprintOf, ownerHasVerified, sealSourceOf } from '../trust/trust-recipe';
import { composePhiSeal } from '../../components/identity/IdentitySeal';
import { blockPatch } from '../contacts/metadata-patches';

const owner = 'e'.repeat(64);
const pass = 'book-test-passphrase';
async function keys() {
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error OpenPGP accepts this curve at runtime
    curve: 'ed25519', userIDs: [{ name: 'test' }], format: 'armored',
  });
  const key = await readPrivateKey({ armoredKey: privateKey });
  const { kem, signing } = generatePQKeypairBundle();
  const { fingerprint, signPub, encPub } = await mintCanonicalFingerprint({
    decryptedIdentityKey: key, kemPublicKey: kem.publicKey, sigPublicKey: signing.publicKey,
  });
  return {
    bytes: Buffer.concat([signPub, encPub, kem.publicKey, signing.publicKey]),
    secret: { sign: extractRawSign(key).seed, sig: signing.secretKey },
    pubs: Buffer.concat([signPub, signing.publicKey]),
    card: { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(kem.publicKey),
      pq_sig_public_key: uint8ToBase64(signing.publicKey), name: 'test', email: '', trust_level: 'known' as const },
  };
}
const fixtures = Promise.all([keys(), keys(), keys(), keys()]);
before(async () => { await store.initSessionKey(pass); });

test('D1 the pair gate checks current keys and asks trust under their id', async () => {
  const fingerprint = 'a'.repeat(64);
  const row = { fingerprint, did: 'b'.repeat(64), current_fp: fingerprint,
    beacon_public_key: 'key', beacon_key_generation: 1, beacon_key_signer: fingerprint };
  const gate = createPairGate({ contacts: async () => [row], deriveId: async () => fingerprint,
    pairIdOf: async () => 'pair', trustAnswer: (_, id) => id === fingerprint, stampMatches: () => true });
  assert.equal((await gate.check('pair')).ok, true);
  row.current_fp = owner;
  assert.equal((await gate.check('pair')).ok, false);
});

test('D2 trust promotion uses the held identity even with a forged patch', async () => {
  const [{ card }] = await fixtures;
  const current_fp = card.fingerprint;
  const held = { ...card, id: 'row', owner_fingerprint: owner, added_at: '', did: owner, current_fp,
    owner_verify: { current_fp, method: 'in_person' as const, owner_verified_at: new Date().toISOString() } };
  await assert.doesNotReject(store.finalizeContactUpdate(held, { ...held, trust_level: 'trusted', current_fp: owner }));
});

test('D3 Verify normalizes the compared number and the held spelling', async () => {
  const [{ card }] = await fixtures;
  const c = await store.addContact(owner, { ...card, fingerprint: card.fingerprint.toUpperCase() });
  await assert.doesNotReject(store.ownerVerifyContact(c.id, 'in_person', ' ' + card.fingerprint + ' '));
  assert.ok(ownerStampNames((await store.getContact(c.id, owner))!, card.fingerprint));
});

const setting = store.OWNER_SEALED_SETTINGS.find(x => x.name === 'proven-identities')!;
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
async function packet(daily = 0, root = 1, authority = 2) {
  const k = await fixtures;
  const result = encodeFirst({ rootKeys: k[root].bytes, rootSecret: k[root].secret,
    everydayKeys: k[daily].bytes, everydaySecret: k[daily].secret, authorityPubs: k[authority].pubs });
  assert.ok(result.ok);
  const { first, firstKeys } = result.value;
  const parsed = readFirst(first);
  assert.ok(parsed.ok);
  const entry = { did: hex(parsed.value.did), current_fp: hex(parsed.value.fingerprint), root: hex(parsed.value.stateHash) };
  const record = (o: string) => store.recordFirstIdentity(o, first, firstKeys);
  return { first, firstKeys, entry, record, card: k[daily].card };
}
const proof = packet();
let sequence = 0;
const book = () => (++sequence).toString(16).padStart(64, '0');
async function setup() {
  const o = book();
  const { card, entry, record } = await proof;
  const { id } = await store.addContact(o, card);
  const read = async () => (await store.getContact(id, o))!;
  const verify = () => store.ownerVerifyContact(id, 'in_person', ' ' + card.fingerprint.toUpperCase() + ' ');
  return { o, id, entry, read, verify, record: () => record(o) };
}
async function raw(o: string) {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open('svrnty');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  try {
    return await new Promise<store.SealedRow | undefined>((resolve, reject) => {
      const q = db.transaction('settings').objectStore('settings').get(setting.settingKey(o));
      q.onsuccess = () => resolve(q.result);
      q.onerror = () => reject(q.error);
    });
  } finally { db.close(); }
}
async function list(o: string) {
  const row = await raw(o);
  if (!row) return [];
  let result: unknown;
  await store.commitExtra(async snap => {
    result = await decryptContactRecord(snap.key, setting.recordId, o, row.value);
    return { expects: [], ops: [] };
  });
  return result;
}
async function putList(o: string, entries: unknown) {
  await store.commitExtra(async snap => ({ expects: [], ops: [{ store: 'settings', value: {
    key: setting.settingKey(o), value: await encryptContactRecord(snap.key, setting.recordId, o, entries),
  } }] }));
}
async function putContact(row: store.ContactRecord) {
  const { owner_fingerprint, id, ...body } = row;
  await store.commitExtra(async snap => ({ expects: [], ops: [{ store: 'contacts', value: {
    id, owner_fingerprint, ...await encryptContactRecord(snap.key, id, owner_fingerprint, body),
  } }] }));
}

// Full ids of the book are held in memory only, and never past a lock or a switch.
// First in the file: an unlock goes through every book in the store, so later these would be slow.
const roads: Record<string, (o: string, id: string, fp: string) => Promise<unknown>> = {
  list: o => store.getAllContacts(o),
  readable: o => store.listReadableContacts(o),
  one: (o, id) => store.getContact(id, o),
  'by number': (o, _id, fp) => store.getContactByFingerprint(o, fp),
  write: (_o, id) => store.updateContact(id, { name: 'changed' }),
  recording: async o => (await proof).record(o),
  removal: async (o, id) => store.removeContact(id),
};
for (const [road, run] of Object.entries(roads)) for (const how of ['lock', 'switch']) {
  test(`a ${how} during a read (${road}) leaves nobody remembered`, async () => {
    const { o, id, entry, record } = await setup();
    assert.equal(await record(), 'recorded');
    await store.setActiveFingerprint(o);
    const count = async (stop: number) => {
      await store.setActiveFingerprint(book()); // an empty memory, the session stays open
      await store.setActiveFingerprint(o);
      const subtle = crypto.subtle, original = subtle.decrypt;
      let n = 0;
      subtle.decrypt = async (...args: Parameters<SubtleCrypto['decrypt']>) => {
        const out = await original.apply(subtle, args);
        if (++n === stop) {
          if (how === 'lock') store.lockSession();
          else { subtle.decrypt = original; await store.setActiveFingerprint(book()); }
        }
        return out;
      };
      try { await run(o, id, entry.current_fp).catch(() => undefined); } finally { subtle.decrypt = original; }
      const left = store.rememberedPeopleForTests();
      if (how === 'lock') await store.initSessionKey(pass);
      return { n, left };
    };
    let crossed = 0;
    for (let stop = 1; stop <= 4; stop++) {
      const { n, left } = await count(stop);
      if (n >= stop) { crossed++; assert.equal(left, 0, `stopped at read ${stop}`); }
    }
    assert.ok(crossed > 0, 'the interruption came in the middle');
  });
}

test('T1 all lookups join by the keys, even beside a false spelling', async () => {
  const { o, id, read, entry, record } = await setup();
  assert.equal(setting.settingKey(o), 'proven_identities:' + o);
  assert.equal(await record(), 'recorded');
  assert.deepEqual(await list(o), [entry]);
  assert.ok(!JSON.stringify(await raw(o)).includes(entry.did));
  const other = (await fixtures)[3].card;
  await putContact({ ...await read(), ...other, fingerprint: entry.current_fp, id: 'false' });
  for (const row of [await read(), await store.getContactByFingerprint(o, entry.current_fp),
    (await store.getAllContacts(o)).find(c => c.id === id), (await store.listReadableContacts(o)).contacts.find(c => c.id === id)]) {
    assert.equal(row?.did, entry.did);
    assert.equal(row?.current_fp, entry.current_fp);
  }
  assert.equal((await store.getContact('false', o))?.did, undefined);
  await store.updateContactIf(id, c => { assert.equal(c.did, entry.did); return null; });
  await store.removeContact('false');
  await store.storeIdentity(o, { identity: { fingerprint: o } });
  assert.ok(!JSON.stringify(await store.exportAll(o)).includes(entry.did));
});

test('T2 adds, file, hand, restore, plaintext, extra writes and updates cannot supply identity fields', async () => {
  const { card, entry } = await proof;
  const forged = { ...card, ...entry, proven_identities: [entry] };
  for (const add of [store.addContact, store.addContactFromFile, store.addContactByHand, store.addContactFromProvenRestore,
    (o: string, c: typeof forged) => store.addContactWithin(o, c, async () => ({ expects: [], ops: [] })),
    (o: string, c: typeof forged) => store.importPlaintextContacts(o, [{ ...c, owner_fingerprint: o, added_at: '', id: 'file' }])]) {
    const o = book();
    await add(o, forged);
    const [row] = await store.getAllContacts(o);
    assert.equal(row.did, undefined);
    assert.equal(row.current_fp, undefined);
    assert.equal(row.proven_identities, undefined);
    await store.updateContact(row.id, forged);
    const updated = (await store.getContact(row.id, o))!;
    assert.equal(updated.did, undefined);
    assert.equal(updated.current_fp, undefined);
    assert.equal(updated.proven_identities, undefined);
    assert.equal(await raw(o), undefined);
  }
});

test('T2 full backups and vault payloads cannot install a proven list or join an imported contact', async () => {
  const { card, entry } = await proof;
  for (const [index, mode] of ['plain', 'password', 'vault'].entries()) {
    const { card: self } = (await fixtures)[index + 1];
    const o = self.fingerprint;
    const identity = { identity: self, post_quantum: {
      kem_public_key: self.pq_kem_public_key, sig_public_key: self.pq_sig_public_key,
    } };
    const contacts = [{ ...card, ...entry, proven_identities: [entry], id: 'imported', owner_fingerprint: o, added_at: '' }];
    const data = { version: '1.0' as const, exported_at: new Date().toISOString(), identity, contacts, proven_identities: [entry] };
    if (mode === 'plain') await store.importAll(data);
    else if (mode === 'password') await store.importAllWithPassword(data);
    else {
      const vault = { ...data, trustGraph: { contacts, proven_identities: [entry] }, keys: { proven_identities: [entry] } };
      await store.importVaultContentsReport(vault as unknown as Parameters<typeof store.importVaultContentsReport>[0], o);
    }
    const row = await store.getContactByFingerprint(o, card.fingerprint);
    assert.ok(row, mode);
    assert.equal(row.did, undefined);
    assert.equal(row.current_fp, undefined);
    assert.equal(await raw(o), undefined);
  }
});

test('T3 changed bytes, wrong keys, self, absent and blocked people cannot be recorded', async () => {
  const { o, id, entry, record } = await setup();
  const { first, firstKeys, record: write } = await proof;
  const bad = (bytes: Uint8Array) => { const copy = bytes.slice(); copy[copy.length - 1] ^= 1; return copy; };
  assert.ok(typeof await store.recordFirstIdentity(o, bad(first), firstKeys) === 'object');
  assert.ok(typeof await store.recordFirstIdentity(o, first, bad(firstKeys)) === 'object');
  assert.ok(typeof await store.recordFirstIdentity(o, first, (await packet(3)).firstKeys) === 'object');
  assert.deepEqual(await write(entry.did), { refused: 'own-did' });
  assert.deepEqual(await write(entry.current_fp), { refused: 'self' });
  assert.equal(await write(book()), 'no-contact');
  await store.updateContact(id, { blocked: true });
  assert.equal(await record(), 'no-contact');
  assert.equal(await raw(o), undefined);
  const listed = await setup();
  await store.setSuppressionRecord(listed.o, { global: false, groups: [], persons: [entry.current_fp] });
  assert.equal(await listed.record(), 'no-contact');
  assert.equal(await raw(listed.o), undefined);
});

test('T3 a latch that cannot be read refuses the recording', async () => {
  const { o, entry, record } = await setup();
  const { latchPin } = await store.blockStanding(o, entry.current_fp);
  assert.ok(latchPin);
  await store.commitExtra(async () => ({ expects: [], ops: [{ store: 'settings', value: { key: latchPin.key, value: 'garbage' } }] }));
  assert.equal((await store.blockStanding(o, entry.current_fp)).latch, 'unreadable');
  assert.deepEqual(await record(), { refused: 'unreadable-blocks' });
  assert.equal(await raw(o), undefined);
});

test('a Block lands on a row whose number does not fit its keys, also with that person in the list', async () => {
  const { o, id, read, record } = await setup();
  await putContact({ ...await read(), fingerprint: 'c'.repeat(64), id: 'old' });
  assert.equal(await record(), 'recorded');
  assert.equal((await store.getContact('old', o))?.did, undefined);
  await store.updateContact('old', fresh => blockPatch(fresh, true));
  assert.equal((await store.getContact('old', o))?.blocked, true);
  assert.ok(await store.getContact(id, o));
  await store.removeContact('old');
});

test('a block takes precedence over the owner DID', async () => {
  const { card, entry, record } = await proof;
  const row = await store.addContact(entry.did, card);
  await store.updateContact(row.id, { blocked: true });
  assert.equal(await record(entry.did), 'no-contact');
});

test('T4 replays and three conflicts never rewrite the sealed bytes', async () => {
  const { o, id, record } = await setup();
  const other = await packet(3);
  await store.addContact(o, other.card);
  assert.equal(await record(), 'recorded');
  const before = await raw(o);
  assert.equal(await record(), 'same');
  assert.deepEqual(await raw(o), before);
  for (const [conflict, expected] of [
    [other, { refused: 'held-did', heldId: id }], [await packet(0, 1, 3), 'conflict'], [await packet(0, 3), 'conflict'],
  ] as const) {
    assert.deepEqual(await conflict.record(o), expected);
    assert.deepEqual(await raw(o), before);
  }
});

test('T5 carry only an exact stamp, separately in each place, with its original time and method', async () => {
  const { current_fp, did } = (await proof).entry;
  const fields = { owner_verified_at: '2026-01-01', method: 'other_channel' as const };
  const good = { ...fields, fingerprint: ' ' + current_fp.toUpperCase() + ' ', extra: true };
  const moved = { ...fields, current_fp };
  assert.equal(carryStamp({}, current_fp), null);
  for (const fingerprint of [did, current_fp.slice(0, 12), '']) {
    const bad = { ...fields, fingerprint };
    assert.equal(carryStamp({ owner_verify: bad }, current_fp), null);
    assert.deepEqual(carryStamp({ owner_verify: good, metadata: { owner_verify: bad } }, current_fp), { owner_verify: moved });
    assert.deepEqual(carryStamp({ owner_verify: bad, metadata: { owner_verify: good, note: 1 } }, current_fp),
      { metadata: { owner_verify: moved, note: 1 } });
    const { record, read } = await setup();
    await putContact({ ...await read(), owner_verify: bad });
    assert.equal(await record(), 'recorded');
    assert.deepEqual((await read()).owner_verify, bad);
    assert.equal(ownerHasVerified(await read()), false);
  }
});

test('T5 recording preserves Verify and Trust in one write', async () => {
  const { id, verify, read, record, entry } = await setup();
  await verify();
  await store.updateContact(id, { trust_level: 'trusted' });
  const before = await read();
  assert.equal(await record(), 'recorded');
  const after = await read();
  assert.equal(ownerHasVerified(after), true);
  assert.equal(after.trust_level, 'trusted');
  assert.deepEqual(after.owner_verify, { current_fp: entry.current_fp, method: 'in_person', owner_verified_at: before.owner_verify.owner_verified_at });
  assert.deepEqual(after.metadata.owner_verify, after.owner_verify);
});

test('T6 record, Verify, Trust', async () => {
  const { id, verify, read, record } = await setup();
  assert.equal(await record(), 'recorded');
  await verify();
  await assert.doesNotReject(store.updateContact(id, { trust_level: 'trusted' }));
  assert.equal((await read()).trust_level, 'trusted');
});

test('T7 only the answering twin carries a stamp, both can Verify, the last removal prunes', async () => {
  const { o, id, verify, read, entry, record } = await setup();
  await verify();
  const twin = 'z-' + id;
  await putContact({ ...await read(), id: twin });
  assert.equal((await store.getContactByFingerprint(o, entry.current_fp))?.id, id);
  assert.equal(await record(), 'recorded');
  assert.equal(ownerHasVerified(await read()), true);
  const other = async () => (await store.getContact(twin, o))!;
  assert.equal((await other()).did, entry.did);
  assert.equal(ownerHasVerified(await other()), false);
  await store.ownerVerifyContact(twin, 'other_channel', entry.current_fp);
  assert.equal(ownerHasVerified(await other()), true);
  await store.removeContact(id);
  assert.deepEqual(await list(o), [entry]);
  assert.equal((await other()).did, entry.did);
  await store.removeContact(twin);
  assert.deepEqual(await list(o), []);
});

/** The row loses its keys underneath the store: no update can do it. */
const loseKeys = (row: store.ContactRecord) => putContact({ ...row, public_key: '', fingerprint: undefined as never });

test('T7 no update takes the keys off, and removing and adding the same keys cannot restore a verification', async () => {
  const { o, id, read, verify, entry, record } = await setup();
  await verify();
  assert.equal(await record(), 'recorded');
  const before = await read();
  for (const public_key of ['', '  ', undefined]) await assert.rejects(store.updateContact(id, { public_key }), /refusing to take the key off/);
  assert.deepEqual(await read(), before);
  assert.equal(ownerHasVerified(before), true);
  await store.removeContact(id);
  assert.deepEqual(await list(o), []);
  const back = await store.addContact(o, (await proof).card);
  assert.equal(await record(), 'recorded');
  const again = (await store.getContact(back.id, o))!;
  assert.equal(again.did, entry.did);
  assert.equal(ownerHasVerified(again), false);
});

test('T7 a Remove that takes an entry out rechecks a key loss on the way', async () => {
  const { o, id, record } = await setup();
  assert.equal(await record(), 'recorded');
  const other = await packet(3, 2, 1);
  const gone = await store.addContact(o, other.card);
  assert.equal(await other.record(o), 'recorded');
  const row = (await store.getContact(id, o))!;
  await duringSeal(() => store.removeContact(gone.id), () => loseKeys(row));
  assert.deepEqual(await list(o), []);
});

for (const listed of ['nobody', 'somebody else', 'the removed person']) {
  test(`T7 an edit of another contact in every attempt never stops a Remove, listed: ${listed}`, async () => {
    const { o, id, record } = await setup();
    const other = await packet(3, 2, 1);
    const kept = await store.addContact(o, other.card);
    const plain = await store.addContact(o, { ...(await fixtures)[1].card, name: 'busy' });
    if (listed === 'somebody else') assert.equal(await other.record(o), 'recorded');
    if (listed === 'the removed person') assert.equal(await record(), 'recorded');
    const before = await raw(o);
    const subtle = crypto.subtle, original = subtle.sign;
    let edits = 0, inside = false;
    subtle.sign = async (...args: Parameters<SubtleCrypto['sign']>) => {
      const mac = await original.apply(subtle, args);
      if (!inside) {
        inside = true;
        try { await store.updateContact(plain.id, { psi_try_seq: ++edits }); } finally { inside = false; }
      }
      return mac;
    };
    try { await store.removeContact(id); } finally { subtle.sign = original; }
    assert.ok(edits > 0);
    assert.equal(await store.getContact(id, o), null);
    assert.equal((await store.getContact(plain.id, o))?.psi_try_seq, edits);
    assert.ok(await store.getContact(kept.id, o));
    if (listed === 'the removed person') assert.deepEqual(await list(o), []);
    else assert.deepEqual(await raw(o), before);
  });
}

test('T7 recording prunes orphaned entries and a Block leaves the list intact', async () => {
  const { o, id, record } = await setup();
  assert.equal(await record(), 'recorded');
  const before = await raw(o);
  await store.updateContact(id, { blocked: true });
  assert.equal(await record(), 'no-contact');
  assert.deepEqual(await raw(o), before);
  await loseKeys((await store.getContact(id, o))!);
  const other = await packet(3, 2, 1);
  await store.addContact(o, other.card);
  assert.equal(await other.record(o), 'recorded');
  assert.deepEqual(await list(o), [other.entry]);
});

// Pause one operation after its reads, while sealing the first write. The
// competing operation uses real IndexedDB transactions and commits first.
async function duringSeal<T>(outer: () => Promise<T>, inner: () => Promise<unknown>) {
  const subtle = crypto.subtle;
  const original = subtle.encrypt;
  let ran = false;
  subtle.encrypt = async (...args: Parameters<SubtleCrypto['encrypt']>) => {
    subtle.encrypt = original;
    ran = true;
    await inner();
    return original.apply(subtle, args);
  };
  try { return await outer(); } finally { subtle.encrypt = original; assert.ok(ran); }
}
// The same for a Remove that has nothing to seal: pause while it signs the book.
async function duringSign<T>(outer: () => Promise<T>, inner: () => Promise<unknown>) {
  const subtle = crypto.subtle;
  const original = subtle.sign;
  let ran = false;
  subtle.sign = async (...args: Parameters<SubtleCrypto['sign']>) => {
    subtle.sign = original;
    ran = true;
    await inner();
    return original.apply(subtle, args);
  };
  try { return await outer(); } finally { subtle.sign = original; assert.ok(ran); }
}
for (const first of ['remove', 'record']) test('T7 Remove against record, first commit ' + first, async () => {
  const { o, id, record } = await setup();
  const remove = () => store.removeContact(id);
  if (first === 'remove') assert.equal(await duringSeal(record, remove), 'no-contact');
  else await duringSign(remove, async () => assert.equal(await record(), 'recorded'));
  assert.equal(await store.getContact(id, o), null);
  assert.deepEqual(await list(o), []);
});
for (const first of ['verify', 'record']) test('T8 Verify against record, first commit ' + first, async () => {
  const { verify, read, record, entry } = await setup();
  if (first === 'verify') assert.equal(await duringSeal(record, verify), 'recorded');
  else await duringSeal(verify, async () => assert.equal(await record(), 'recorded'));
  const row = await read();
  assert.equal(row.owner_verify.current_fp, entry.current_fp);
  assert.equal(ownerHasVerified(row), true);
});

test('T8 if the list put fails, carrying the stamp rolls back too', async () => {
  const { o, read, verify, record } = await setup();
  await verify();
  const before = await read();
  const put = IDBObjectStore.prototype.put;
  IDBObjectStore.prototype.put = function (value, key) {
    if (this.name === 'settings' && value.key === setting.settingKey(o)) throw new Error('list write failed');
    return put.call(this, value, key);
  };
  try { await assert.rejects(record(), /list write failed/); }
  finally { IDBObjectStore.prototype.put = put; }
  assert.deepEqual(await read(), before);
  assert.equal(await raw(o), undefined);
});

test('T8 lock before commit leaves the stamp and list alone', async () => {
  const { o, read, verify, record } = await setup();
  await verify();
  const before = await read();
  await assert.rejects(duringSeal(record, async () => store.lockSession()), /lock/i);
  await store.initSessionKey(pass);
  assert.equal(await raw(o), undefined);
  assert.deepEqual(await read(), before);
});

test('T9 a new current key changes the number and retires Verify while keeping the seal', async () => {
  const { o, read, verify, entry, record } = await setup();
  await verify();
  assert.equal(await record(), 'recorded');
  const before = await read();
  const other = (await fixtures)[3].card;
  await putContact({ ...before, ...other });
  await putList(o, [{ ...entry, current_fp: other.fingerprint }]);
  const after = await read();
  assert.equal(sealSourceOf(before), entry.did);
  assert.equal(sealSourceOf(after), entry.did);
  assert.deepEqual(composePhiSeal(sealSourceOf(before)), composePhiSeal(sealSourceOf(after)));
  assert.equal(currentFingerprintOf(after), other.fingerprint);
  assert.notEqual(currentFingerprintOf(before), currentFingerprintOf(after));
  assert.equal(ownerHasVerified(after), false);
  assert.equal(sealSourceOf(other), other.fingerprint);
  assert.equal(sealSourceOf({}), '');
});

test('T9 freeze the complete seal composition', () => {
  const digest = (s: string) => createHash('sha256').update(JSON.stringify(composePhiSeal(s))).digest('hex');
  assert.equal(digest('a'.repeat(64)), 'c7c3704b9895617948fa247c9361a48e91e3f088937c3c63d440139bde811561');
  assert.equal(digest('0123456789abcdef'.repeat(4)), '290cf181f11ddddcd1ed9ae182841454b782740dd423732c18d26c696bc963af');
});

test('T10 a broken authentication tag is never overwritten by recording', async () => {
  const { o, record, read, verify, entry } = await setup();
  await verify();
  assert.equal(await record(), 'recorded');
  const damaged = (await raw(o))!;
  damaged.value.ciphertext = 'AAAA';
  await store.commitExtra(async () => ({ expects: [], ops: [{ store: 'settings', value: damaged }] }));
  const row = await read();
  assert.equal(row.did, undefined);
  assert.equal(currentFingerprintOf(row), entry.current_fp);
  assert.equal(ownerHasVerified(row), false);
  assert.deepEqual(await record(), { refused: 'unreadable' });
  assert.deepEqual(await raw(o), damaged);
});

test('T11 a strict read throws on a list that is there but cannot be read; no list is an empty list; the default read is unchanged', async () => {
  const fresh = await setup();
  const none = await store.getAllContacts(fresh.o, undefined, 'joined-strict');
  assert.deepEqual(none.map(r => r.did), [undefined], 'no list row at all: read as an empty list, nobody has a DID, nothing thrown');
  const { o, record, verify, entry } = await setup();
  await verify();
  assert.equal(await record(), 'recorded');
  assert.deepEqual((await store.getAllContacts(o, undefined, 'joined-strict')).map(r => r.did), [entry.did], 'a readable list: the DID is joined');
  const damaged = (await raw(o))!;
  damaged.value.ciphertext = 'AAAA';
  await store.commitExtra(async () => ({ expects: [], ops: [{ store: 'settings', value: damaged }] }));
  await assert.rejects(store.getAllContacts(o, undefined, 'joined-strict'), /identity list/, 'strict: a list that cannot be read throws, never "nobody has a DID"');
  assert.deepEqual((await store.getAllContacts(o)).map(r => r.did), [undefined], 'the default read is unchanged: the DID is left out, nothing thrown');
  assert.deepEqual((await store.getAllContacts(o, [])).map(r => r.did), [undefined], 'the default read with pins is unchanged too');
});

test('T10 reject the entire malformed list, preserve it on record and reset it on Remove', async () => {
  const { o, id, verify, read, record, entry } = await setup();
  await verify();
  assert.equal(await record(), 'recorded');
  for (const bad of [null, {}, [null], [{ ...entry, extra: 1 }], [{ ...entry, did: entry.current_fp }],
    [entry, { ...entry, current_fp: owner }], [entry, { ...entry, did: owner }],
    ...Object.keys(entry).map(key => [{ ...entry, [key]: 'F'.repeat(64) }])]) {
    assert.equal(store.parseProvenIdentities(bad), null);
  }
  await putList(o, [entry, entry]);
  const before = await raw(o);
  const row = await read();
  assert.equal(row.did, undefined);
  assert.equal(currentFingerprintOf(row), entry.current_fp);
  assert.equal(ownerHasVerified(row), false);
  await store.updateContact(id, { name: 'changed' });
  assert.equal((await read()).name, 'changed');
  assert.deepEqual(await record(), { refused: 'unreadable' });
  assert.deepEqual(await raw(o), before);
  await store.removeContact(id);
  assert.deepEqual(await list(o), []);
});

test('T11 the held set covers the list and index migration preserves it', async () => {
  const { o, read, record, entry } = await setup();
  assert.equal(await record(), 'recorded');
  const before = await raw(o);
  assert.equal((await store.snapshotOwnerRows(o))['sealed:proven-identities'].n, 1);
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(o, pass), true);
  assert.equal(await store.passphraseOpensEveryHeldKeyRecord(o, pass + '-other'), false);
  store.setIndexMigrationLocksForTests({ request: async (_name, _options, cb) => cb({}) });
  try {
    assert.equal((await store.migrateIndexKeysForOwner(o)).outcome, 'migrated');
    assert.equal((await read()).did, entry.did);
    assert.deepEqual(await raw(o), before);
  } finally { store.setIndexMigrationLocksForTests(undefined); }
});

test('T2 book import and signed peer updates cannot write identity fields', async () => {
  const { importContactBook } = await import('../contacts/book-import');
  const { applyVerifiedContactUpdate } = await import('../contacts/apply-contact-update');
  const { card, entry } = await proof;
  const o = book();
  const fields = { did: entry.did, current_fp: entry.current_fp, proven_identities: [entry] };
  const report = await importContactBook([{ ...card, ...fields }], async contact => {
    for (const field of Object.keys(fields)) assert.equal(field in contact, false);
    await store.addContactFromFile(o, contact);
  });
  assert.equal(report.added, 1);
  const [row] = await store.getAllContacts(o);
  for (const [field, value] of Object.entries(fields)) {
    await assert.rejects(store.updateContact(row.id, fresh => {
      applyVerifiedContactUpdate(fresh, { fingerprint: card.fingerprint, version: 2, epoch: 1,
        changed_fields: [field], delta: { [field]: value } }, new Date().toISOString());
      return {};
    }), /field-not-allowed/);
  }
  assert.equal((await store.getContact(row.id, o))?.did, undefined);
  assert.equal(await raw(o), undefined);
});

test('T2 a current-key stamp from a restore cannot grant Trust on add', async () => {
  const { card, entry } = await proof;
  const stamp = { owner_verified_at: 'then', method: 'in_person', current_fp: entry.current_fp };
  const o = book();
  const row = await store.addContactFromProvenRestore(o, { ...card, ...entry,
    trust_level: 'trusted', owner_verify: stamp, metadata: { owner_verify: stamp } });
  assert.equal(row.trust_level, 'known');
  assert.equal(ownerHasVerified(row), false);
  assert.equal(await raw(o), undefined);
});

test('T7 a legacy Remove prunes even when the book cannot be sealed', async () => {
  const { entry, card } = await proof;
  const o = book(), id = 'old-row';
  await store.commitExtra(async () => ({ expects: [], ops: [
    { store: 'contacts', value: { ...card, id, owner_fingerprint: o } },
  ] }));
  await putList(o, [entry]);
  assert.equal((await store.getContact(id, o))?.did, entry.did);
  const sign = crypto.subtle.sign;
  crypto.subtle.sign = async () => { throw new Error('manifest unavailable'); };
  try { await store.removeContact(id); }
  finally { crypto.subtle.sign = sign; }
  assert.equal(await store.getContact(id, o), null);
  assert.deepEqual(await list(o), []);
});

test('T3 a block list that names the person lands during a recording: nothing is recorded', async () => {
  const { o, entry, record } = await setup();
  assert.equal(await duringSeal(record, () => store.setSuppressionRecord(o, { global: false, groups: [], persons: [entry.current_fp] })), 'no-contact');
  assert.equal(await raw(o), undefined);
});

test('T7 a row that only spells the number does not keep the entry', async () => {
  const { o, id, read, entry, record } = await setup();
  assert.equal(await record(), 'recorded');
  await putContact({ ...await read(), ...(await fixtures)[3].card, fingerprint: entry.current_fp, id: 'spelling' });
  await store.removeContact(id);
  assert.deepEqual(await list(o), []);
});
