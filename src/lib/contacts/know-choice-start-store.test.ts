// The START RULE on the real store: EVERY new contact is saved with a know_choice, never absent, copied from the sealed global default in the SAME commit that creates the contact.
//   default 'on' => shown | 'off' => private | nothing chosen yet (no record, or 'unknown') => pending (reads private) | a record that cannot be read => private.
// A contact from BEFORE the setting existed (no know_choice) stays unasked and is never rewritten; a restore does not stamp. fake-indexeddb, real sealing.
//
// Run: npx tsx --test src/lib/contacts/know-choice-start-store.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, addContactFromProvenRestore, addContactFromFile, addContactWithin, importPlaintextContacts, getContactByFingerprint, commitExtra,
  writeVisibilityDefault, getAllContacts,
} from '@/lib/identity/client-store';
import { applyVisibility, readKnowChoice, readVisibility, withKnowOrigin } from './contact-visibility';

let alice: HybridRecipient;
let bob: HybridRecipient;
let carol: HybridRecipient;
let dave: HybridRecipient;
before(async () => { [alice, bob, carol, dave] = await Promise.all([mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient(), mintHybridRecipient()]); });

beforeEach(async () => {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await setActiveFingerprint(alice.fingerprint);
});

const A = () => alice.fingerprint;
const rec = (p: HybridRecipient, metadata?: Record<string, unknown>) => ({
  name: 'Someone', email: '', fingerprint: p.fingerprint, public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey,
  pq_sig_public_key: p.pqSigPublicKey, trust_level: 'known', epoch: 0, version: 0, ...(metadata ? { metadata } : {}),
}) as never;
const stored = async (p: HybridRecipient) => (await getContactByFingerprint(A(), p.fingerprint))?.metadata;
const choice = async (p: HybridRecipient) => readKnowChoice(await stored(p));
const settingKey = () => `visibility_default:${alice.fingerprint}`;
async function putRawDefault(raw: unknown) {
  const write = async () => ({ expects: [], ops: [{ store: 'settings', value: { key: settingKey(), value: raw } }] });
  assert.equal(await commitExtra(write as never), true);
}

test('S1 default ON: a new contact is saved SHOWN, with the legacy flag in step (the same bytes the owner own tap writes)', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await addContact(A(), rec(bob));
  assert.equal(await choice(bob), 'shown');
  assert.equal(readVisibility(await stored(bob)), 'visible');
  assert.deepEqual((await stored(bob)) as unknown, withKnowOrigin(applyVisibility({}, true), 'owner'));
});

test('S2 default OFF: saved PRIVATE; and nothing chosen yet (no record, or "unknown"): saved PENDING, which reads hidden and is not an answer', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'off' });
  await addContact(A(), rec(bob));
  assert.equal(await choice(bob), 'private');
  assert.deepEqual((await stored(bob)) as unknown, withKnowOrigin(applyVisibility({}, false), 'owner'));
  await writeVisibilityDefault(A(), { v: 1, value: 'unknown' });
  await addContact(A(), rec(carol));
  assert.equal(await choice(carol), 'pending');
  assert.equal(readVisibility(await stored(carol)), 'hidden');
  assert.deepEqual((await stored(carol)) as unknown, { share_settings: { know_choice: 'pending', know_origin: 'owner' } }, 'pending writes the answer key and the road, never the legacy flag, so it cannot pass for an old explicit private mark');
});

test('S3 an ABSENT default (a device nothing has written, e.g. an old device) saves PENDING, never absent; the read of the default did not write the default', async () => {
  await addContact(A(), rec(bob));
  assert.equal(await choice(bob), 'pending');
  assert.equal(readVisibility(await stored(bob)), 'hidden');
  const again = await addContact(A(), rec(carol));
  assert.equal(readKnowChoice(again.metadata), 'pending');
  await commitExtra((async () => ({ expects: [], ops: [] })) as never);
  assert.equal((await getAllContacts(A())).length, 2);
});

test('S4 a default that will not open saves PENDING (a fault is no answer, and private would be a permanent answer nobody gave): it reads hidden and nothing promotes it', async () => {
  for (const raw of ['garbage', { iv: 'x', ciphertext: 'y' }, 42]) {
    await putRawDefault(raw);
    const p = raw === 42 ? carol : raw === 'garbage' ? bob : dave;
    await addContact(A(), rec(p));
    assert.equal(await choice(p), 'pending', JSON.stringify(raw));
    assert.equal(readVisibility(await stored(p)), 'hidden', JSON.stringify(raw));
  }
});

test('S5 a record that ALREADY carries an answer (the Gate and Admit write theirs) keeps it, whatever the default says', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await addContact(A(), rec(bob, applyVisibility({}, false)));
  assert.equal(await choice(bob), 'private');
  await writeVisibilityDefault(A(), { v: 1, value: 'off' });
  await addContact(A(), rec(carol, applyVisibility({}, true)));
  assert.equal(await choice(carol), 'shown');
  await addContact(A(), rec(dave, { share_settings: { know_choice: 'pending' } }));
  assert.equal(await choice(dave), 'pending');
});

test('S6 every other key of the incoming metadata and share_settings survives the stamp', async () => {
  await addContact(A(), rec(bob, { note: 'keep', share_settings: { per_contact_private_note: 1, other: 'x' } }));
  const m = (await stored(bob)) as { note: string; share_settings: Record<string, unknown> };
  assert.equal(m.note, 'keep');
  assert.equal(m.share_settings.other, 'x');
  assert.equal(m.share_settings.per_contact_private_note, 1);
  assert.equal(m.share_settings.know_choice, 'pending');
});

test('S7 a RESTORE does not stamp: a contact with no know_choice stays UNASKED (and the restore strip keeps it so), and a stamped neighbour is not what it is', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await addContactFromProvenRestore(A(), rec(bob));
  assert.equal(await choice(bob), 'unasked');
  await addContact(A(), rec(carol));
  assert.equal(await choice(carol), 'shown');
  assert.equal(await choice(bob), 'unasked', 'adding a new person never touches the one from before');
});

test('S8 changing the default later never rewrites a contact that exists (shown, private, pending, unasked each keep their word)', async () => {
  await addContactFromProvenRestore(A(), rec(dave));
  await addContact(A(), rec(bob)); // pending
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await addContact(A(), rec(carol)); // shown
  const before = JSON.stringify(await getAllContacts(A()));
  for (const v of ['off', 'on', 'unknown'] as const) await writeVisibilityDefault(A(), { v: 1, value: v });
  assert.equal(JSON.stringify(await getAllContacts(A())), before);
  assert.deepEqual([await choice(dave), await choice(bob), await choice(carol)], ['unasked', 'pending', 'shown']);
});

test('S9 the default is READ INSIDE the commit and compared: if the owner picks ON between the read and the commit, the contact is saved SHOWN on the retry, never pending', async () => {
  let attempts = 0;
  const { record } = await addContactWithin(A(), rec(bob), async () => {
    attempts += 1;
    if (attempts === 1) await writeVisibilityDefault(A(), { v: 1, value: 'on' });
    return { expects: [], ops: [] };
  });
  assert.ok(attempts >= 2, `the first attempt must have lost the compare (attempts=${attempts})`);
  assert.equal(readKnowChoice(record.metadata), 'shown');
  assert.equal(await choice(bob), 'shown');
});

test('S10 the record a caller\'s extra rows are built from IS the stamped one (the Gate cleanup reads the record as it will be stored), on every attempt', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'off' });
  const seen: unknown[] = [];
  await addContactWithin(A(), rec(bob), async (r) => { seen.push(readKnowChoice(r.metadata)); return { expects: [], ops: [] }; });
  assert.deepEqual(seen, ['private']);
});

test('S11 a record that already carries the legacy private flag is never started SHOWN by a default of ON: the flag is kept (true, or junk that is not false); with flag false the default still applies', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await addContact(A(), rec(bob, { share_settings: { per_contact_private: true } }));
  assert.equal(readVisibility(await stored(bob)), 'hidden');
  assert.equal(((await stored(bob)) as { share_settings: { per_contact_private: unknown } }).share_settings.per_contact_private, true);
  await addContact(A(), rec(carol, { share_settings: { per_contact_private: 'yes' } }));
  assert.notEqual(await choice(carol), 'shown');
  assert.equal(readVisibility(await stored(carol)), 'hidden');
  await addContact(A(), rec(dave, { share_settings: { per_contact_private: false } }));
  assert.equal(await choice(dave), 'shown');
  await writeVisibilityDefault(A(), { v: 1, value: 'unknown' });
  const eve = await mintHybridRecipient();
  await addContact(A(), rec(eve, { share_settings: { per_contact_private: true } }));
  assert.deepEqual(((await stored(eve)) as { share_settings: unknown }).share_settings, { per_contact_private: true, know_choice: 'pending', know_origin: 'owner' }, 'pending keeps the held flag');
});

// ── one test per ROAD that makes a contact: none of them saves a contact without a know_choice ──
const withDefault = async (v: 'on' | 'off' | 'unknown' | null) => { if (v) await writeVisibilityDefault(A(), { v: 1, value: v }); };
const peopleOnRoad = async (road: (p: HybridRecipient) => Promise<unknown>) => { await road(bob); return readKnowChoice(await stored(bob)); };

for (const dflt of ['on', 'off', 'unknown', null] as const) {
  test(`R-FILE default ${dflt}: addContactFromFile saves PENDING (never shown, never absent), over a planted "shown", and keeps a private mark the file carries`, async () => {
    await withDefault(dflt);
    assert.equal(await peopleOnRoad((p) => addContactFromFile(A(), rec(p, { share_settings: { know_choice: 'shown', per_contact_private: false } }))), 'pending');
    assert.equal(readVisibility(await stored(bob)), 'hidden');
    await addContactFromFile(A(), rec(carol, { note: 'k', share_settings: { per_contact_private: true } }));
    assert.deepEqual(await stored(carol), { note: 'k', share_settings: { per_contact_private: true, know_choice: 'pending', know_origin: 'file' } });
    await addContactFromFile(A(), rec(dave));
    assert.equal(await choice(dave), 'pending');
  });
}

test('R-FILE an existing person met in a file keeps what they hold (shown stays shown, private stays private, unasked stays unasked): the file entry never rewrites', async () => {
  await addContact(A(), rec(bob, applyVisibility({}, true)));
  await addContact(A(), rec(carol, applyVisibility({}, false)));
  await addContactFromProvenRestore(A(), rec(dave));
  for (const p of [bob, carol, dave]) await addContactFromFile(A(), rec(p));
  assert.deepEqual([await choice(bob), await choice(carol), await choice(dave)], ['shown', 'private', 'unasked']);
});

test('R-HAND and R-GATE a hand-typed add and a Gate add (no answer in the record) take the default: on shown, off private, none pending', async () => {
  for (const [v, want] of [['on', 'shown'], ['off', 'private'], [null, 'pending']] as const) {
    lockSession();
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    await withDefault(v);
    assert.equal(await peopleOnRoad((p) => addContact(A(), rec(p, { connection_method: 'manual' }))), want, String(v));
  }
});

test('R-FILE-SITES every road that brings people in from a FILE calls addContactFromFile and no plain addContact (a source pin: these are components, not click tests)', () => {
  const read = (p: string) => readFileSync(join(__dirname, '..', '..', '..', p), 'utf8');
  const plainCalls = (src: string) => src.match(/\baddContact\(/g)?.length ?? 0;
  const imp = read('src/components/ImportContactsDialog.tsx');
  assert.equal(plainCalls(imp.replace(/\/\/[^\n]*/g, '')), 0, 'phone book');
  assert.match(imp, /await addKeylessContactsFromFile\(ownerFingerprint, adds\.filter\(\(c\) => !keyed\(c\)\), wrote\)/);
  assert.match(imp, /for \(const add of adds\.filter\(keyed\)\) \{\s*await addContactFromFile\(ownerFingerprint, add\);/);
  const sec = read('src/components/SecureImportExportDialogs.tsx');
  assert.equal(plainCalls(sec.replace(/\/\/[^\n]*/g, '')), 0, 'contacts file');
  assert.match(sec, /await addContactFromFile\(identityFingerprint,/);
  const cm = read('src/components/ContactManagement.tsx');
  const book = cm.slice(cm.indexOf('importContactBook(entries'), cm.indexOf('importContactBook(entries') + 400);
  assert.match(book, /addContactFromFile\(fingerprint, contact\)/);
  assert.doesNotMatch(book, /\baddContact\(/);
  const store = read('src/lib/identity/client-store.ts');
  const restore = store.slice(store.indexOf('const next = contactFromPlaintextBackup(contact)'), store.indexOf('const next = contactFromPlaintextBackup(contact)') + 2500);
  assert.match(restore, /await addContactFromFile\(ownerFingerprint, next as/);
  assert.doesNotMatch(restore, /await addContact\(/);
});

test('R-RESTORE-PLAIN the real plaintext restore (importPlaintextContacts) saves every person PENDING with the default ON, over a planted "shown"; none is shown, none is absent', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  const file = [bob, carol].map((p, i) => ({ id: `f${i}`, fingerprint: p.fingerprint, name: `P${i}`, email: '', public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey,
    trust_level: 'known', added_at: 't', metadata: { share_settings: { know_choice: 'shown', per_contact_private: false } } }));
  await importPlaintextContacts(A(), file as never);
  for (const p of [bob, carol]) { assert.equal(await choice(p), 'pending'); assert.equal(readVisibility(await stored(p)), 'hidden'); }
});

test('R-RATCHET plain addContact (the add that takes the DEFAULT) has exactly the known callers: a NEW one fails here until it is reviewed as not carrying file data', () => {
  const root = join(__dirname, '..', '..');
  const files: string[] = [];
  const walk = (d: string) => { for (const n of readdirSync(d)) { const f = join(d, n); if (statSync(f).isDirectory()) walk(f); else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n)) files.push(f); } };
  walk(root);
  const code = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
  const seen: Record<string, number> = {};
  for (const f of files) { const n = code(readFileSync(f, 'utf8')).match(/\baddContact\b/g)?.length ?? 0; if (n > 0) seen[f.slice(root.length + 1)] = n; }
  assert.deepEqual(Object.keys(seen).sort(), ['lib/identity/client-store.ts', 'lib/trust/grow-gate.ts'], JSON.stringify(seen));
  assert.equal(seen['lib/trust/grow-gate.ts'], 2, 'import + the one Gate call');
  // The card exchange is a straight-to-book add too: it goes through addContactByHand (pending, road 'hand', private until the phones are linked) and reads no default.
  // The hand-add's own entry: one screen calls it, the Add Contact dialog.
  const byHand: Record<string, number> = {};
  for (const f of files) { const n = code(readFileSync(f, 'utf8')).match(/\baddContactByHand\b/g)?.length ?? 0; if (n > 0) byHand[f.slice(root.length + 1)] = n; }
  assert.deepEqual(byHand, { 'components/ContactManagement.tsx': 3, 'lib/identity/client-store.ts': 1 }, 'import + the Add Contact dialog + the card exchange; the definition');
});

test('R-I5 pending is never promoted: a FILE contact saved while no default was chosen is still hidden after the default is switched to ON, after a lock + unlock, and after more adds', async () => {
  await addContactFromFile(A(), rec(bob));
  assert.equal(await choice(bob), 'pending');
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  lockSession();
  await initSessionKey('session-pass');
  await addContact(A(), rec(carol));
  assert.equal(await choice(carol), 'shown', 'control: a person added now follows the default');
  assert.equal(await choice(bob), 'pending');
  assert.equal(readVisibility(await stored(bob)), 'hidden');
});
