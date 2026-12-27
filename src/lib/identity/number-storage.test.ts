import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { decryptContactRecord, encryptContactRecord, type EncryptedContactPayload } from './contact-crypto';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
import { importContactBook } from '../contacts/book-import';
import { applyVerifiedContactUpdate } from '../contacts/apply-contact-update';
import { CONTACT_UPDATE_ALLOWED_FIELDS } from '../trust/contact-update';
import React from 'react';
import { VerifySheet } from '@/components/verify/VerifySheet';
import { currentFingerprintOf, ownerHasVerified, formatFingerprintForVerify, VerificationKeyChanged } from '../trust/trust-recipe';
import { contactRecordToEdge } from '../trust/contact-edge';

const owner = 'c'.repeat(64), pass = 'number-test';
const claimed = { did: 'd'.repeat(64), current_fp: 'a'.repeat(64) };
const plain = { name: 'Fixture', email: '', public_key: '', fingerprint: '', trust_level: 'known' };
const keys = (k: FixtureOwner) => ({
  fingerprint: k.fingerprint, public_key: k.publicKey,
  pq_kem_public_key: k.identity.post_quantum.kem_public_key,
  pq_sig_public_key: k.identity.post_quantum.sig_public_key,
});
let db: IDBDatabase, key: CryptoKey;
function read<T>(req: IDBRequest<T>) {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
const raw = (id: string): Promise<EncryptedContactPayload> => read(db.transaction('contacts').objectStore('contacts').get(id));
const put = (row: object) => read(db.transaction('contacts', 'readwrite').objectStore('contacts').put(row));
const body = async (id: string) => decryptContactRecord<store.ContactRecord>(key, id, owner, await raw(id));
const replace = async (id: string, fields: object) => ({
  ...await raw(id), ...await encryptContactRecord(key, id, owner, { ...await body(id), ...fields }),
});

before(async () => {
  await store.initSessionKey(pass);
  db = await new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open('svrnty');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  const salt = await read(db.transaction('settings').objectStore('settings').get('key_encryption_salt'));
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  key = await crypto.subtle.deriveKey({
    name: 'PBKDF2', salt: Uint8Array.from(Buffer.from(salt.value, 'base64')), iterations: 600_000, hash: 'SHA-256',
  }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
});

function clean(row: store.ContactRecord | null | undefined, name: string) {
  assert.ok(row);
  assert.equal(row.name, name);
  assert.deepEqual(Object.keys(claimed).filter(field => field in row), []);
  return row;
}

test('add, update, card and proven restore keep the person without document claims', async () => {
  const added = await store.addContact(owner, { ...plain, ...claimed });
  clean(added, plain.name);
  clean(await store.getContact(added.id, owner), plain.name);
  await store.updateContact(added.id, { ...claimed, name: 'Updated' });
  clean(await store.getContact(added.id, owner), 'Updated');
  const card = await store.addContactByHand(owner, { ...plain, ...claimed, ...keys(await mintFixtureOwner()), name: 'Card' });
  clean(await store.getContact(card.id, owner), 'Card');
  const restored = await store.addContactFromProvenRestore(owner, { ...plain, ...claimed, name: 'Restore' });
  clean(await store.getContact(restored.id, owner), 'Restore');
});

test('plaintext backup keeps a keyless person and drops file stamps in both places', async () => {
  const stamp = { owner_verified_at: 'then', method: 'in_person', current_fp: claimed.current_fp };
  const entry = { ...plain, ...claimed, name: 'Plaintext', owner_verify: stamp, metadata: { owner_verify: stamp } };
  const report = await store.importPlaintextContacts(owner, [entry] as never);
  assert.equal(report.kept, 1);
  const row = clean((await store.getAllContacts(owner)).find(c => c.name === entry.name), entry.name);
  assert.equal(row.owner_verify, undefined);
  assert.equal(row.metadata?.owner_verify, undefined);
});

test('contact-book importer projects fields and a peer update cannot set either claim', async () => {
  const entry = { ...keys(await mintFixtureOwner()), ...claimed, name: 'Book' };
  const report = await importContactBook([entry], async contact => {
    assert.deepEqual(Object.keys(claimed).filter(field => field in contact), []);
    await store.addContactFromFile(owner, contact);
  });
  assert.equal(report.added, 1);
  const row = clean(await store.getContactByFingerprint(owner, entry.fingerprint), entry.name);
  for (const field of Object.keys(claimed)) {
    assert.equal(CONTACT_UPDATE_ALLOWED_FIELDS.has(field), false);
    await assert.rejects(store.updateContact(row.id, fresh => {
      applyVerifiedContactUpdate(fresh, { fingerprint: row.fingerprint, version: 2, epoch: 1,
        changed_fields: [field], delta: { [field]: 'unproven' } }, new Date().toISOString());
      return {};
    }), /field-not-allowed/);
    clean(await store.getContact(row.id, owner), entry.name);
  }
});

test('old sealed and plain contacts lose claims at read time', async () => {
  const row = await store.addContact(owner, plain);
  await put(await replace(row.id, claimed));
  assert.equal((await body(row.id)).did, claimed.did);
  clean(await store.getContact(row.id, owner), plain.name);
  const old = { ...plain, ...claimed, id: 'old', owner_fingerprint: 'e'.repeat(64) };
  await put(old);
  clean(await store.getContact(old.id, old.owner_fingerprint), plain.name);
});

test('open the sealed body directly after add and update', async () => {
  const row = await store.addContact(owner, { ...plain, ...claimed });
  clean(await body(row.id), plain.name);
  await store.updateContact(row.id, { ...claimed, name: 'Changed' });
  clean(await body(row.id), 'Changed');
});

for (const during of [false, true]) {
  test('changed key ' + (during ? 'between read and write' : 'before confirm'), async t => {
    const old = keys(await mintFixtureOwner()), next = keys(await mintFixtureOwner());
    const row = await store.addContact(owner, { ...plain, ...old });
    const changed = await replace(row.id, next);
    // Interleave a sealed replacement after the first CAS read and before its commit.
    if (during) {
      const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
      t.mock.method(crypto.subtle, 'encrypt', async (...args: Parameters<typeof encrypt>) => {
        await put(changed);
        return encrypt(...args);
      }, { times: 1 });
    } else await put(changed);
    await assert.rejects(store.ownerVerifyContact(row.id, 'in_person', old.fingerprint),
      error => error instanceof VerificationKeyChanged && error.current === next.fingerprint);
    const held = await body(row.id);
    assert.equal(held.fingerprint, next.fingerprint);
    assert.equal(held.owner_verify, undefined);
    assert.equal(held.metadata?.owner_verify, undefined);
    await store.ownerVerifyContact(row.id, 'in_person', next.fingerprint);
    assert.equal((await body(row.id)).owner_verify.fingerprint, next.fingerprint);
  });
}

// Exercise the sheet's actual event handlers without a camera or browser. The hook double
// retains state between renders. Assert the reset even before any passive effect could run.
test('refusal replaces the number, clears the tick and requires a new scan before retry', async t => {
  const old = keys(await mintFixtureOwner()), next = keys(await mintFixtureOwner());
  const row = await store.addContact(owner, { ...plain, ...old });
  const state: unknown[] = [];
  let cursor = 0;
  t.mock.method(React, 'useState', (initial: unknown) => {
    const index = cursor++;
    if (index === state.length) state.push(initial);
    return [state[index], (value: unknown) => { state[index] = value; }];
  });
  t.mock.method(React, 'useCallback', (fn: unknown) => fn);
  t.mock.method(React, 'useEffect', () => {});
  const original = Reflect.get(globalThis, 'React');
  Reflect.set(globalThis, 'React', React);
  t.after(() => { Reflect.set(globalThis, 'React', original); });
  let pending: Promise<void> | undefined;
  const sheet = VerifySheet({
    open: true, displayName: plain.name, fingerprint: currentFingerprintOf(contactRecordToEdge(row)),
    onClose: () => assert.fail('closed'),
    onConfirm: (method, compared) => pending = store.ownerVerifyContact(row.id, method, compared),
  })!;
  type Props = {
    children: unknown; 'data-testid'?: string; role?: string; videoTestId?: string;
    checked?: boolean; disabled?: boolean; onClick(): void;
    onChange(event: { target: { checked: boolean } }): void;
    onDecoded(text: string): { done?: boolean; error?: string };
  };
  function render() {
    cursor = 0;
    const controls = new Map<string, Props>();
    function visit(node: unknown) {
      if (Array.isArray(node)) return node.forEach(visit);
      if (!React.isValidElement<Props>(node)) return;
      const p = node.props;
      const id = p['data-testid'] || p.videoTestId || p.role;
      if (id) controls.set(id, p);
      visit(p.children);
    }
    visit(sheet.type(sheet.props));
    return (id: string) => {
      const control = controls.get(id);
      assert.ok(control, id);
      return control;
    };
  }
  assert.equal(render()('verify-fingerprint').children, formatFingerprintForVerify(old.fingerprint));
  render()('verify-path-other-channel').onClick();
  render()('verify-code-matches').onChange({ target: { checked: true } });
  await put(await replace(row.id, next));
  render()('verify-confirm').onClick();
  assert.ok(pending);
  await assert.rejects(pending, VerificationKeyChanged);
  const changed = render();
  assert.equal(changed('verify-fingerprint').children, formatFingerprintForVerify(next.fingerprint));
  assert.equal(changed('status').children, "Fixture's keys changed while you were comparing, so nothing was marked Verified. Compare the new number.");
  assert.equal((await body(row.id)).owner_verify, undefined);
  changed('verify-path-other-channel').onClick();
  assert.equal(render()('verify-code-matches').checked, false);
  render()('verify-back').onClick();
  render()('verify-path-in-person').onClick();
  render()('verify-scan-start').onClick();
  assert.ok(render()('verify-scan-video').onDecoded(old.fingerprint).error);
  assert.ok(render()('verify-confirm').disabled);
  assert.ok(render()('verify-scan-video').onDecoded(next.fingerprint).done);
  assert.equal(render()('verify-confirm').disabled, false);
  render()('verify-confirm').onClick();
  await pending;
  assert.ok(render()('verify-saved'));
  assert.equal((await body(row.id)).owner_verify.fingerprint, next.fingerprint);
});

const peerFields = {
  peer_fingerprint: 'f'.repeat(64),
  peer_public_key: 'other-public',
  peer_pq_kem_public_key: 'other-kem',
  peer_pq_sig_public_key: 'other-signature',
};

function assertNoPeerKeys(row: store.ContactRecord) {
  assert.deepEqual(Object.keys(peerFields).filter(field => field in row), []);
}

async function importOne(name: string, fields: object) {
  const entry = { ...plain, name, ...fields };
  const report = await store.importPlaintextContacts(owner, [entry] as never);
  const row = (await store.getAllContacts(owner)).find(c => c.name === name);
  return { row, report };
}

test('the map compares and stamps the stored key despite a foreign peer fingerprint in a backup', async () => {
  const held = keys(await mintFixtureOwner()), other = await mintFixtureOwner();
  const { row, report } = await importOne('Map comparison', { ...held, peer_fingerprint: other.fingerprint });
  assert.ok(row, JSON.stringify(report));
  const shown = currentFingerprintOf(contactRecordToEdge(row));
  await store.ownerVerifyContact(row.id, 'in_person', shown);
  assert.equal(shown, held.fingerprint);
  const after = await body(row.id);
  assert.equal(after.owner_verify.fingerprint, shown);
  assertNoPeerKeys(after);
});

test('a plaintext backup cannot substitute public or post-quantum keys on the edge', async () => {
  const held = keys(await mintFixtureOwner()), other = keys(await mintFixtureOwner());
  const { row, report } = await importOne('Key projection', {
    ...held, peer_public_key: other.public_key,
    peer_pq_kem_public_key: other.pq_kem_public_key, peer_pq_sig_public_key: other.pq_sig_public_key,
  });
  assert.ok(row, JSON.stringify(report));
  const edge = contactRecordToEdge(row);
  assert.equal(edge.peer_public_key, held.public_key);
  assert.equal(edge.peer_pq_kem_public_key, held.pq_kem_public_key);
  assert.equal(edge.peer_pq_sig_public_key, held.pq_sig_public_key);
  assertNoPeerKeys(row);
  assertNoPeerKeys(await body(row.id));
});

test('a clean plaintext contact retains its fingerprint and public key', async () => {
  const held = keys(await mintFixtureOwner());
  const { row } = await importOne('Clean import', held);
  assert.ok(row);
  const edge = contactRecordToEdge(row);
  assert.equal(edge.peer_fingerprint, held.fingerprint);
  assert.equal(edge.peer_public_key, held.public_key);
});

test('plaintext import still rejects a mismatched record fingerprint', async () => {
  const { row, report } = await importOne('Mismatched import', {
    ...keys(await mintFixtureOwner()), fingerprint: (await mintFixtureOwner()).fingerprint,
  });
  assert.equal(row, undefined);
  assert.equal(report.skipped, 1);
});

test('the store omits peer keys on write and filters older sealed and plain rows on read', async () => {
  const row = await store.addContact(owner, { ...plain, ...peerFields });
  assertNoPeerKeys(row);
  assertNoPeerKeys(await body(row.id));
  await store.updateContact(row.id, { ...peerFields });
  assertNoPeerKeys(await body(row.id));
  await put(await replace(row.id, peerFields));
  const sealed = await body(row.id);
  for (const [field, value] of Object.entries(peerFields)) assert.equal(sealed[field], value);
  const readBack = await store.getContact(row.id, owner);
  assert.ok(readBack);
  assertNoPeerKeys(readBack);
  const legacy = { name: 'Old contact', ...peerFields, id: 'old-peer', owner_fingerprint: 'b'.repeat(64) };
  await put(legacy);
  const old = await store.getContact(legacy.id, legacy.owner_fingerprint);
  assert.ok(old);
  assertNoPeerKeys(old);
});

test('projection alone ignores all peer keys on a record even when its own fields are empty', () => {
  for (const value of ['record', '']) {
    const edge = contactRecordToEdge({
      id: 'record', ...peerFields, metadata: { sample_fingerprint: 'f'.repeat(64) }, fingerprint: value, public_key: value,
      pq_kem_public_key: value, pq_sig_public_key: value,
    });
    assert.equal(edge.peer_fingerprint, value);
    assert.equal(edge.peer_public_key, value);
    assert.equal(edge.peer_pq_kem_public_key, value);
    assert.equal(edge.peer_pq_sig_public_key, value);
  }
  const edge = contactRecordToEdge({ id: 'edge', ...peerFields });
  for (const field of Object.keys(peerFields) as (keyof typeof peerFields)[]) assert.equal(edge[field], peerFields[field]);
});

test('a person without keys cannot take a friend\'s number from a backup file, be verified or be trusted', async () => {
  const friend = keys(await mintFixtureOwner());
  assert.ok((await importOne('Friend', friend)).row);
  const { row } = await importOne('No keys', { metadata: { sample_fingerprint: friend.fingerprint, notes: 'kept' } });
  assert.ok(row);
  assert.deepEqual([row.metadata?.sample_fingerprint, (await body(row.id)).metadata.sample_fingerprint, row.metadata?.notes], [undefined, undefined, 'kept']);
  assert.equal(contactRecordToEdge(row).peer_fingerprint, '');
  assert.equal(currentFingerprintOf(row), '');
  await assert.rejects(store.ownerVerifyContact(row.id, 'in_person', currentFingerprintOf(row)), /fingerprint/);
  await assert.rejects(store.updateContact(row.id, { trust_level: 'trusted' }), /verify-before-trust/);
});

test('a contact stored earlier with a friend\'s number in its metadata, already verified, reads back as not verified', async () => {
  const friend = keys(await mintFixtureOwner());
  const row = await store.addContact(owner, { ...plain, name: 'Earlier' });
  const stamp = { owner_verified_at: '2026-01-01T00:00:00.000Z', method: 'in_person', fingerprint: friend.fingerprint };
  await put(await replace(row.id, { trust_level: 'known', owner_verify: stamp, metadata: { sample_fingerprint: friend.fingerprint, owner_verify: stamp } }));
  assert.equal((await body(row.id)).metadata.sample_fingerprint, friend.fingerprint);
  const held = await store.getContact(row.id, owner);
  assert.ok(held);
  assert.equal(held.metadata?.sample_fingerprint, undefined);
  assert.equal(ownerHasVerified(held), false);
  assert.equal(contactRecordToEdge(held).peer_fingerprint, '');
  await assert.rejects(store.updateContact(row.id, { trust_level: 'trusted' }), /verify-before-trust/);
});

test('the readers alone ignore a number in the metadata, and a contact\'s own name and email go before the peer ones', () => {
  const row = { id: 'own', name: 'Own name', email: 'own@example.org', peer_name: 'Other name', peer_email: 'other@example.org', metadata: { sample_fingerprint: 'f'.repeat(64) } };
  const edge = contactRecordToEdge(row);
  assert.deepEqual([edge.peer_fingerprint, edge.peer_name, edge.peer_email], ['', 'Own name', 'own@example.org']);
  assert.equal(currentFingerprintOf(row), '');
  assert.equal(contactRecordToEdge({ ...row, fingerprint: '' }).peer_name, 'Own name');
});

test('confirmation refuses a foreign displayed number or an omitted comparison without stamping either location', async () => {
  const held = keys(await mintFixtureOwner()), other = await mintFixtureOwner();
  const { row } = await importOne('Refused comparison', { ...held, peer_fingerprint: other.fingerprint });
  assert.ok(row);
  await assert.rejects(store.ownerVerifyContact(row.id, 'in_person', other.fingerprint), VerificationKeyChanged);
  await assert.rejects(Reflect.apply(store.ownerVerifyContact, undefined, [row.id, 'in_person']), VerificationKeyChanged);
  const after = await body(row.id);
  assert.equal(after.owner_verify, undefined);
  assert.equal(after.metadata?.owner_verify, undefined);
});

test('the contact book passes a changed number back to the verification sheet', async t => {
  const { ContactManagement } = await import('@/components/ContactManagement');
  const { MasterAddressBookList } = await import('@/components/contacts/MasterAddressBookList');
  const row = await store.addContact(owner, { ...plain, ...keys(await mintFixtureOwner()) });
  const replacement = keys(await mintFixtureOwner());
  const state: unknown[] = [[row]];
  let cursor = 0;
  t.mock.method(React, 'useState', (initial: unknown) => {
    const index = cursor++;
    if (index === state.length) state.push(typeof initial === 'function' ? initial() : initial);
    return [state[index], (value: unknown) => { state[index] = value; }];
  });
  t.mock.method(React, 'useRef', (current: unknown) => ({ current }));
  t.mock.method(React, 'useCallback', (fn: unknown) => fn);
  t.mock.method(React, 'useMemo', (fn: () => unknown) => fn());
  t.mock.method(React, 'useEffect', () => {});
  const original = Reflect.get(globalThis, 'React');
  Reflect.set(globalThis, 'React', React);
  t.after(() => { Reflect.set(globalThis, 'React', original); });

  function render<T extends React.ElementType>(component: T) {
    cursor = 0;
    let props: React.ComponentProps<T> | undefined;
    function visit(node: unknown) {
      if (Array.isArray(node)) return node.forEach(visit);
      if (!React.isValidElement<{ children?: unknown }>(node)) return;
      if (node.type === component) props = node.props as React.ComponentProps<T>;
      visit(node.props.children);
    }
    visit(ContactManagement({ identity: { identity: { fingerprint: owner } } }));
    assert.ok(props);
    return props;
  }
  render(MasterAddressBookList).onOpen(row.id);
  const sheet = render(VerifySheet);
  assert.equal(sheet.fingerprint, row.fingerprint);
  await put(await replace(row.id, replacement));
  await assert.rejects(sheet.onConfirm('in_person', row.fingerprint),
    err => err instanceof VerificationKeyChanged && err.current === replacement.fingerprint);
});

for (const [what, foreign] of [
  ['a number in the metadata', { metadata: { notes: 'same', sample_fingerprint: 'e'.repeat(64) } }],
  ['peer key fields', { ...peerFields, metadata: { notes: 'same' } }],
] as const) {
  test('the same file twice brings a person without keys once, and a Block in it reaches them: ' + what, async () => {
    const name = 'Twice, ' + what;
    const people = async () => (await store.getAllContacts(owner)).filter(c => c.name === name);
    const first = await importOne(name, foreign);
    const second = await importOne(name, foreign);
    assert.deepEqual([first.report.kept, second.report.kept, second.report.alreadyPresent, (await people()).length], [1, 0, 1, 1]);
    const third = await importOne(name, { ...foreign, blocked: true });
    assert.deepEqual([third.report.alreadyPresent, third.report.blockTightenedHere], [1, 1]);
    assert.deepEqual((await people()).map(c => c.blocked), [true]);
  });
}
