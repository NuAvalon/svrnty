// The owner's restore matches a KEYLESS row in the backup to the one the device already holds on name, email and metadata. What the owner holds ABOUT a person (the answer
// about showing them, the old private mark kept in step with it, who added them, what their frames said about me) is not part of who they are, so it is left out of the match,
// as the block flag is. A matched row keeps the device's own values, apart from two things the backup may only TIGHTEN: a block, and the answer about showing them.
//
// Run: npx tsx --test src/lib/identity/plaintext-import-keyless-match.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, getAllContacts, importPlaintextContacts, updateContactIf, type ContactRecord } from './client-store';
import { applyVisibility, readKnowChoice, readKnowOrigin, readVisibility } from '../contacts/contact-visibility';

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => { [alice, bob] = await Promise.all([mintHybridRecipient(), mintHybridRecipient()]); });
beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const A = () => alice.fingerprint;
const keyless = (name: string, email: string, metadata?: Record<string, unknown>) =>
  ({ name, email, public_key: '', fingerprint: '', trust_level: 'known', ...(metadata ? { metadata } : {}) }) as never;
const SHOWS = (shown: boolean, seq: number) => ({ shown, roll: 1, seq });
/** One keyless row on the device, then the given metadata patch on top of what the add stamped (the patch replaces share_settings keys it names, keeps the rest). */
const onDevice = async (patch: (m: Record<string, unknown>) => Record<string, unknown> = (m) => m): Promise<ContactRecord> => {
  const c = await addContact(A(), keyless('Kay Less', 'kay@example.test'));
  await updateContactIf(c.id, (ex) => ({ metadata: patch({ ...((ex.metadata as Record<string, unknown>) || {}) }) as ContactRecord['metadata'] }));
  return c;
};
const shownHere = (m: Record<string, unknown>) => applyVisibility(m, true);
const all = () => getAllContacts(A());
const md = (share_settings: unknown, rest: Record<string, unknown> = {}) => ({ ...rest, share_settings });

test('M1 the same person with other stamps is ONE match: nothing copied, the restore counts them as already here', async () => {
  const here = await onDevice((m) => ({ ...shownHere(m), know_shows_me: SHOWS(true, 4) }));
  assert.equal(readKnowOrigin((await all())[0].metadata), 'owner', 'the add stamped who added them');
  const r = await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test', md({ know_choice: 'shown', know_origin: 'file', per_contact_private: false }, { know_shows_me: SHOWS(false, 9) }))] as never);
  assert.deepEqual([r.kept, r.alreadyPresent], [0, 1]);
  const rows = await all();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].id, here.id);
});

test('M2 a backup from before the stamps (no share_settings at all) still matches the stamped row here', async () => {
  await onDevice();
  const r = await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test')] as never);
  assert.deepEqual([r.kept, r.alreadyPresent, (await all()).length], [0, 1, 1]);
});

test('M3 the match still narrows: another name, another email, or another metadata key is a NEW row', async () => {
  await onDevice();
  const r = await importPlaintextContacts(A(), [
    keyless('Kay Other', 'kay@example.test'),
    keyless('Kay Less', 'other@example.test'),
    keyless('Kay Less', 'kay@example.test', md({ know_choice: 'shown' }, { tags: ['core'] })),
    keyless('Kay Less', 'kay@example.test', md({ know_choice: 'shown', notify: true })),
  ] as never);
  assert.deepEqual([r.kept, r.alreadyPresent, (await all()).length], [4, 0, 5]);
});

test('C2 what their frames said about me stays as the device holds it; the backup\'s value is never written', async () => {
  await onDevice((m) => ({ ...m, know_shows_me: SHOWS(true, 4) }));
  await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test', { know_shows_me: SHOWS(false, 9) })] as never);
  assert.deepEqual((await all())[0].metadata?.know_shows_me, SHOWS(true, 4));
});

test('C3 who added them stays as the device holds it; the backup\'s claim is never written', async () => {
  await onDevice();
  await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test', md({ know_origin: 'file' }))] as never);
  const meta = (await all())[0].metadata as { share_settings: Record<string, unknown> };
  assert.equal(meta.share_settings.know_origin, 'owner');
});

test('C4 the backup only tightens the answer: shown here stays shown only when the backup says shown or holds none; anything else makes them private, written well-formed', async () => {
  const cases: Array<[string, Record<string, unknown> | undefined, 'shown' | 'private']> = [
    ['backup shown', md({ know_choice: 'shown', per_contact_private: false }), 'shown'],
    ['backup holds no answer', undefined, 'shown'],
    ['backup private', md({ know_choice: 'private', per_contact_private: true }), 'private'],
    ['backup pending', md({ know_choice: 'pending' }), 'private'],
    ['backup has only the old private mark', md({ per_contact_private: true }), 'private'],
    ['backup answer unreadable', md({ know_choice: 'Shown' }), 'private'],
    ['backup old mark unreadable', md({ know_choice: 'shown', per_contact_private: 'yes' }), 'private'],
  ];
  for (const [name, backupMeta, want] of cases) {
    lockSession();
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    await onDevice(shownHere);
    const r = await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test', backupMeta)] as never);
    const rows = await all();
    assert.equal(rows.length, 1, `${name}: matched, not copied`);
    assert.equal(readKnowChoice(rows[0].metadata), want, name);
    assert.equal(readVisibility(rows[0].metadata), want === 'shown' ? 'visible' : 'hidden', name);
    assert.equal((rows[0].metadata as { share_settings: Record<string, unknown> }).share_settings.per_contact_private, want === 'private', `${name}: the old mark is kept in step with the answer`);
    assert.equal(r.hiddenAgainHere, want === 'private' ? 1 : 0, `${name}: counted only when it tightened`);
  }
});

test('C4 the backup never loosens: private here stays private under a backup that says shown, and nobody unanswered here is given an answer', async () => {
  await onDevice((m) => applyVisibility(m, false));
  let r = await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test', md({ know_choice: 'shown', per_contact_private: false }))] as never);
  assert.equal(readKnowChoice((await all())[0].metadata), 'private');
  assert.equal(r.hiddenAgainHere, 0);
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
  await onDevice();
  const before = readKnowChoice((await all())[0].metadata);
  assert.notEqual(before, 'shown');
  r = await importPlaintextContacts(A(), [keyless('Kay Less', 'kay@example.test', md({ know_choice: 'private', per_contact_private: true }))] as never);
  assert.equal(readKnowChoice((await all())[0].metadata), before, 'a row that is not shown here is left as it is');
  assert.equal(r.hiddenAgainHere, 0);
});

test('H1 the count names only people who were here before: a file holding one person twice (shown, then private) with nobody here counts nobody', async () => {
  const r = await importPlaintextContacts(A(), [
    keyless('Kay Less', 'kay@example.test', md({ know_choice: 'shown', per_contact_private: false })),
    keyless('Kay Less', 'kay@example.test', md({ know_choice: 'private', per_contact_private: true })),
  ] as never);
  assert.equal(r.hiddenAgainHere, 0);
  assert.equal(r.alreadyPresent, 0);
});

test('H2 the keyed match tightens too: shown here, private in the backup, the same person by fingerprint -> private, counted once', async () => {
  const keyed = (metadata?: Record<string, unknown>) => ({
    name: 'Bob', email: '', fingerprint: bob.fingerprint, public_key: bob.publicKeyArmored, pq_kem_public_key: bob.pqKemPublicKey,
    pq_sig_public_key: bob.pqSigPublicKey, trust_level: 'known', ...(metadata ? { metadata } : {}),
  }) as never;
  const c = await addContact(A(), keyed());
  await updateContactIf(c.id, (ex) => ({ metadata: shownHere({ ...((ex.metadata as Record<string, unknown>) || {}) }) as ContactRecord['metadata'] }));
  const r = await importPlaintextContacts(A(), [keyed(md({ know_choice: 'private', per_contact_private: true }))] as never);
  const rows = await all();
  assert.equal(rows.length, 1);
  assert.equal(readKnowChoice(rows[0].metadata), 'private');
  assert.deepEqual([r.alreadyPresent, r.hiddenAgainHere], [1, 1]);
});
