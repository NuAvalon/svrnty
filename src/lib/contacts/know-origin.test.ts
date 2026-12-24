// WHO ADDED THIS PERSON, kept apart from the answer about showing them: metadata.share_settings.know_origin = 'owner' (the owner added them: the Gate, by hand, a card
// exchange) or 'file' (they came in a file). No export carries it. It is a record of the road, kept so that a later decision has something true to stand on. ONE rule
// uses it: a person added straight to the book ('hand': by hand or from a card) stays private until the phones are linked, held by the store and shown on the card. A missing, damaged or unknown value reads as 'file' (the cautious side).
//
// Run: npx tsx --test src/lib/contacts/know-origin.test.ts
import 'fake-indexeddb/auto';
import { test, before, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { mintHybridRecipient, type HybridRecipient } from '@/lib/sync/hybrid-test-fixture';
import {
  initSessionKey, lockSession, storeKey, setActiveFingerprint, addContact, addContactByHand, addContactFromProvenRestore, addContactFromFile, addContactWithin, importPlaintextContacts,
  getContactByFingerprint, writeVisibilityDefault, updateContact, contactFromPlaintextBackup,
} from '@/lib/identity/client-store';
import { KNOW_ORIGIN_KEY, readKnowOrigin, withKnowOrigin, applyVisibility, readKnowChoice } from './contact-visibility';
import { applyShareSettingsChange, defaultShareSettings } from './contact-lane';
import { exportable } from './exportable';
import { applyVerifiedContactUpdate, CONTACT_UPDATE_ALLOWED_FIELDS as APPLY_ALLOWED, ContactUpdateApplyRejected } from './apply-contact-update';
import { CONTACT_UPDATE_ALLOWED_FIELDS as VERIFY_ALLOWED } from '../trust/contact-update';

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
const origin = async (p: HybridRecipient) => readKnowOrigin(await stored(p));
const rawOrigin = async (p: HybridRecipient) => ((await stored(p)) as { share_settings?: Record<string, unknown> } | undefined)?.share_settings?.[KNOW_ORIGIN_KEY];
const md = (share_settings: unknown, rest: Record<string, unknown> = {}) => ({ ...rest, share_settings });

test('O1 the reader: only the exact strings "owner", "hand" and "file" are read; absent, damaged, unknown, inherited and every malformed container read as "file"', () => {
  assert.equal(readKnowOrigin(md({ know_origin: 'owner' })), 'owner');
  assert.equal(readKnowOrigin(md({ know_origin: 'file' })), 'file');
  assert.equal(readKnowOrigin(md({ know_origin: 'hand' })), 'hand', 'the hand road reads as itself');
  for (const bad of ['Hand', 'HAND', 'hand ', ' hand']) assert.equal(readKnowOrigin(md({ know_origin: bad })), 'file', JSON.stringify(bad));
  for (const bad of [undefined, null, 'Owner', 'OWNER', 'owner ', '', 5, true, {}, [], ['owner']]) assert.equal(readKnowOrigin(md({ know_origin: bad })), 'file', JSON.stringify(bad));
  for (const m of [undefined, null, 'x', 5, [], {}, md(undefined), md(null), md('owner'), md([]), md({})]) assert.equal(readKnowOrigin(m), 'file', JSON.stringify(m));
  const inherited = Object.create({ know_origin: 'owner' }) as Record<string, unknown>;
  assert.equal(readKnowOrigin(md(inherited)), 'file', 'a prototype never supplies it');
  assert.equal(readKnowOrigin({ know_origin: 'owner' }), 'file', 'only the share_settings key counts, not a top-level one');
});

test('O2 the writer keeps every other key, and the answer about showing is a different key that it never touches', () => {
  const m = withKnowOrigin(md({ know_choice: 'shown', per_contact_private: false, other: 1 }, { keep: 'me' }), 'owner') as { keep: string; share_settings: Record<string, unknown> };
  assert.equal(m.keep, 'me');
  assert.deepEqual(m.share_settings, { know_choice: 'shown', per_contact_private: false, other: 1, know_origin: 'owner' });
  assert.equal(readKnowChoice(m), 'shown');
  assert.deepEqual(withKnowOrigin(undefined, 'file'), { share_settings: { know_origin: 'file' } });
  assert.deepEqual(withKnowOrigin('junk', 'file'), { share_settings: { know_origin: 'file' } });
  assert.equal(readKnowChoice(withKnowOrigin({}, 'owner')), 'unasked', 'writing the road does not answer anything');
});

test('O3 each road writes its own value, in the same commit as the add, with the default ON, OFF and not chosen', async () => {
  for (const def of [null, 'on', 'off'] as const) {
    lockSession();
    (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
    await initSessionKey('session-pass');
    await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
    await setActiveFingerprint(alice.fingerprint);
    if (def) await writeVisibilityDefault(A(), { v: 1, value: def });
    await addContact(A(), rec(bob)); // the card exchange (hand-typed goes through addContactByHand: O5b)
    await addContactWithin(A(), rec(carol), async () => ({ expects: [], ops: [] })); // the Gate
    await addContactFromFile(A(), rec(dave)); // a file
    assert.deepEqual([await rawOrigin(bob), await rawOrigin(carol), await rawOrigin(dave)], ['owner', 'owner', 'file'], `default ${def}`);
  }
});

test('O4 a file that CLAIMS "owner" ends "file" on every file road: addContactFromFile and the plaintext restore', async () => {
  await writeVisibilityDefault(A(), { v: 1, value: 'on' });
  await addContactFromFile(A(), rec(bob, md({ know_origin: 'owner', know_choice: 'shown', per_contact_private: false })));
  assert.equal(await rawOrigin(bob), 'file');
  const file = [carol, dave].map((p, i) => ({ id: `f${i}`, fingerprint: p.fingerprint, name: `P${i}`, email: '', public_key: p.publicKeyArmored, pq_kem_public_key: p.pqKemPublicKey, pq_sig_public_key: p.pqSigPublicKey,
    trust_level: 'known', added_at: 't', metadata: md({ know_origin: 'owner', know_choice: 'shown', per_contact_private: false }) }));
  await importPlaintextContacts(A(), file as never);
  for (const p of [carol, dave]) assert.equal(await rawOrigin(p), 'file');
});

test('O4b the plaintext-file reader itself drops a claimed road and a claimed answer before anything is added (the add would overwrite them anyway; this is the layer that keeps them from getting there)', () => {
  const claimed = { id: 'x', fingerprint: bob.fingerprint, name: 'N', email: '', public_key: 'pk', trust_level: 'known', added_at: 't', version: 0, metadata: md({ know_origin: 'owner', know_choice: 'shown', per_contact_private: true, keep: 1 }) };
  const out = contactFromPlaintextBackup(claimed as never) as { metadata: { share_settings: Record<string, unknown> } };
  assert.deepEqual(out.metadata.share_settings, { per_contact_private: true, keep: 1 }, 'both claims gone, the rest kept');
});

test('O5 a plain add that carries a claim of its own is still written by the road: "owner" for an owner road, and nothing a caller hands can turn a file road into "owner"', async () => {
  await addContact(A(), rec(bob, md({ know_origin: 'garbage' })));
  assert.equal(await rawOrigin(bob), 'owner');
  await addContactFromFile(A(), rec(carol, md({ know_origin: 'owner' })));
  assert.equal(await rawOrigin(carol), 'file');
});

test('O5b the hand road: hand-add writes "hand" over any carried claim; a plain add that carries "hand" keeps it (it can only hold a person back); the file road still writes "file"', async () => {
  await addContactByHand(A(), rec(bob, md({ know_origin: 'owner' })));
  assert.equal(await rawOrigin(bob), 'hand');
  await addContact(A(), rec(carol, md({ know_origin: 'hand' })));
  assert.equal(await rawOrigin(carol), 'hand');
  await addContactFromFile(A(), rec(dave, md({ know_origin: 'hand' })));
  assert.equal(await rawOrigin(dave), 'file');
});

test('O6 the owner\'s own sealed restore passes the stored value through, and stamps nothing: owner stays owner, file stays file, absent stays absent (reads file)', async () => {
  await addContactFromProvenRestore(A(), rec(bob, md({ know_origin: 'owner' })));
  await addContactFromProvenRestore(A(), rec(carol, md({ know_origin: 'file' })));
  await addContactFromProvenRestore(A(), rec(dave));
  assert.deepEqual([await rawOrigin(bob), await rawOrigin(carol), await rawOrigin(dave)], ['owner', 'file', undefined]);
  assert.equal(await origin(dave), 'file');
});

test('O7 an add that meets somebody already here touches nothing: the held origin stays, whichever road the second add came by', async () => {
  await addContact(A(), rec(bob));
  const before = JSON.stringify(await stored(bob));
  await addContactFromFile(A(), rec(bob, md({ know_origin: 'file' })));
  assert.equal(JSON.stringify(await stored(bob)), before);
  await addContactFromFile(A(), rec(carol));
  await addContact(A(), rec(carol));
  assert.equal(await rawOrigin(carol), 'file', 'the first road stays');
});

test('O8 a later change keeps it: the owner\'s switch, the share-settings save, a name edit and a lock + unlock', async () => {
  await addContact(A(), rec(bob));
  await updateContact((await getContactByFingerprint(A(), bob.fingerprint))!.id, (c) => ({ metadata: applyVisibility(c.metadata, true) }));
  assert.equal(await rawOrigin(bob), 'owner');
  await updateContact((await getContactByFingerprint(A(), bob.fingerprint))!.id, () => ({ name: 'Renamed' }));
  assert.equal(await rawOrigin(bob), 'owner');
  lockSession();
  await initSessionKey('session-pass');
  assert.equal(await rawOrigin(bob), 'owner');
  const held = { know_origin: 'owner', know_choice: 'shown' } as never;
  const seen = defaultShareSettings();
  const out = applyShareSettingsChange(held, seen, { ...seen, share_trusted_circle: true }, true) as unknown as Record<string, unknown>;
  assert.equal(out[KNOW_ORIGIN_KEY], 'owner', 'the settings save carries it from the HELD record');
  assert.equal(out.know_choice, 'shown');
  const none = applyShareSettingsChange({} as never, seen, { ...seen, share_trusted_circle: true }, true) as unknown as Record<string, unknown>;
  assert.equal(Object.prototype.hasOwnProperty.call(none, KNOW_ORIGIN_KEY), false, 'absent stays absent, never invented');
  const fromScreen = applyShareSettingsChange({} as never, seen, { ...seen, know_origin: 'owner' } as never, true) as unknown as Record<string, unknown>;
  assert.equal(Object.prototype.hasOwnProperty.call(fromScreen, KNOW_ORIGIN_KEY), false, 'the screen cannot set it');
});

test('O9 the OTHER person cannot set it: a contact.update may not name it, nor share_settings or metadata, and an allowed field with it beside it changes nothing', () => {
  assert.equal(APPLY_ALLOWED.has('know_origin'), false);
  assert.equal(VERIFY_ALLOWED.has('know_origin'), false);
  const held = { id: 'r', fingerprint: bob.fingerprint, name: 'N', email: '', public_key: 'pk', trust_level: 'known', added_at: 't', version: 0, metadata: md({ know_origin: 'owner', know_choice: 'private', per_contact_private: true }) };
  assert.throws(() => applyVerifiedContactUpdate(held as never, { fingerprint: bob.fingerprint, epoch: 0, version: 1, changed_fields: ['know_origin'], delta: { know_origin: 'file' } }, 't2'),
    (e: unknown) => e instanceof ContactUpdateApplyRejected && (e as { reason?: string }).reason === 'field-not-allowed');
  const { next } = applyVerifiedContactUpdate(held as never, { fingerprint: bob.fingerprint, epoch: 0, version: 1, changed_fields: ['note'], delta: { note: 'hi', know_origin: 'file', share_settings: { know_origin: 'file' }, metadata: md({ know_origin: 'file' }) } }, 't2');
  assert.equal(readKnowOrigin(next.metadata), 'owner');
});

test('O10 it is in no export: the plain book file carries the record without it, and the input is not touched', () => {
  const entry = { name: 'N', fingerprint: bob.fingerprint, metadata: md({ know_choice: 'shown', per_contact_private: false, know_origin: 'owner' }, { notes: 'secret', tags: ['t'] }) };
  const out = exportable([entry], 'book');
  assert.equal(out.records.length, 1);
  const m = (out.records[0] as unknown as { metadata: { share_settings: Record<string, unknown>; tags: string[] } }).metadata;
  assert.equal(Object.prototype.hasOwnProperty.call(m.share_settings, KNOW_ORIGIN_KEY), false);
  assert.equal(m.share_settings.know_choice, 'shown');
  assert.deepEqual(m.tags, ['t']);
  assert.equal((entry.metadata.share_settings as Record<string, unknown>).know_origin, 'owner', 'the input is not mutated');
  const vcf = exportable([entry], 'vcf');
  assert.doesNotMatch(JSON.stringify(vcf), /know_origin/);
});

test('O11 (axis) the key is named in exactly the files that read, write, carry, strip or withhold it; a NEW file that names it fails here until somebody decides which it is', () => {
  const root = join(new URL('../../..', import.meta.url).pathname, 'src');
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      if (n === 'node_modules') continue;
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n) && /know_origin|KNOW_ORIGIN_KEY/.test(readFileSync(p, 'utf8'))) out.push(relative(root, p));
    }
  };
  walk(root);
  assert.deepEqual(out.sort(), [
    'lib/contacts/contact-lane.ts', // carries the HELD value through the share-settings save
    'lib/contacts/contact-visibility.ts', // the key, the reader, the writer
    'lib/contacts/exportable.ts', // withholds it from the plain book file
    'lib/identity/client-store.ts', // writes it with the add (owner / file), strips a claim from a plaintext file
  ]);
});

test('O12 only the reader function is named outside the files above, and only by the one rule (hand-added stays private until linked: the store guard, the card\'s lock, and line visibility)', () => {
  const root = join(new URL('../../..', import.meta.url).pathname, 'src');
  const users: string[] = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      if (n === 'node_modules') continue;
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(ts|tsx)$/.test(n) && !/\.test\.tsx?$/.test(n) && /readKnowOrigin/.test(readFileSync(p, 'utf8'))) users.push(relative(root, p));
    }
  };
  walk(root);
  assert.deepEqual(users.sort(), [
    'lib/contacts/contact-visibility.ts',
    'lib/contacts/set-contact-visibility.ts',
    'lib/identity/client-store.ts',
    'lib/trust/line-visibility/wiring.ts', // line visibility: hand-added stays private until consent (settings.ts effectiveLevelFor, after the linked gate)
  ]);
});
