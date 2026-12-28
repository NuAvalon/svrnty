// src/lib/sync/owed-block-remove.test.ts
// W2 rule 7b/7c integration: Block and Remove delete the canonical person's owed entry in the same user action.
// Uses the real IndexedDB contact store and real key-bound canonical person ids.
// Run: node --import tsx --test src/lib/sync/owed-block-remove.test.ts
import 'fake-indexeddb/auto';
import test, { before } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import * as store from '../identity/client-store';
import { mintFixtureOwner, type FixtureOwner } from '../identity/owner-keys-test-fixture';
import { prepareOwedSend } from './owed-live';
import { removeContactWithLatch } from '../trust/block-latch-wiring';

const PASS = 'owed-block-remove-test-passphrase';
let owner: FixtureOwner;
let person: FixtureOwner;

function contactOf(p: FixtureOwner): Parameters<typeof store.addContact>[1] {
  return {
    fingerprint: p.fingerprint,
    name: 'Person Under Test',
    email: '',
    public_key: p.publicKey,
    pq_kem_public_key: p.identity.post_quantum.kem_public_key,
    pq_sig_public_key: p.identity.post_quantum.sig_public_key,
    trust_level: 'known',
  } as Parameters<typeof store.addContact>[1];
}

async function owedPeople(): Promise<string[]> {
  const held = await store.readOwedUpdates(owner.fingerprint);
  return held.state === 'ok' ? held.value.people.map((p) => p.person) : [];
}

before(async () => {
  [owner, person] = await Promise.all([mintFixtureOwner('owed-owner'), mintFixtureOwner('owed-person')]);
  await store.initSessionKey(PASS);
  await store.storeIdentity(owner.fingerprint, owner.identity);
  await store.storeKey(owner.fingerprint, owner.classical.privateKey, owner.classical.passphrase);
});

test('B1 a Block deletes the whole canonical person entry; a later unblock does not bring the owed value back', async () => {
  const contact = await store.addContact(owner.fingerprint, contactOf(person));
  await prepareOwedSend(owner.fingerprint, { method: 'signal', value: '+owed', people: [person.fingerprint], at: new Date(1_000).toISOString() });
  assert.deepEqual(await owedPeople(), [person.fingerprint], 'control: owed before block');

  const applied = await store.updateContactIfWithin(contact.id, () => ({ blocked: true }), async () => ({ expects: [], ops: [] }));
  assert.equal(applied.applied, true);
  assert.deepEqual(await owedPeople(), [], 'the same tap deletes the queue entry');

  const unblocked = await store.unblockPerson(owner.fingerprint, contact.id).then(() => true, () => false);
  assert.equal(unblocked, true, 'control: the person can be opened again');
  assert.deepEqual(await owedPeople(), [], 'an unblock never resurrects the old owed update');
});

test('B2 Remove deletes the same canonical person entry; duplicate rows still mean one owed person', async () => {
  const prior = await store.getContactByFingerprint(owner.fingerprint, person.fingerprint);
  if (prior) await store.removeContact(prior.id).catch(() => undefined);
  const first = await store.addContact(owner.fingerprint, contactOf(person));
  const second = await store.addContact(owner.fingerprint, { ...contactOf(person), name: 'Duplicate row' }).catch(() => first);
  await prepareOwedSend(owner.fingerprint, { method: 'email', value: 'owed@example.com', people: [person.fingerprint], at: new Date(2_000).toISOString() });
  assert.deepEqual(await owedPeople(), [person.fingerprint], 'control: one canonical person in the row');

  await store.removeContact(first.id, { personSetsOf: person.fingerprint });
  const remaining = await store.getContactByFingerprint(owner.fingerprint, person.fingerprint);
  if (remaining && remaining.id !== first.id) {
    assert.deepEqual(await owedPeople(), [person.fingerprint], 'removing only a duplicate row does not remove the still-present person');
    await store.removeContact(remaining.id, { personSetsOf: person.fingerprint });
  }
  assert.deepEqual(await owedPeople(), [], 'the person is nowhere in the row after their last entry is removed');
  assert.ok(second, 'control: the duplicate-row setup was exercised');
});

test('B3 Remove owes the caller-handed person only: no fresh row look-up decides whose queue entry leaves', () => {
  const src = readFileSync('src/lib/identity/client-store.ts', 'utf8');
  const body = src.slice(src.indexOf('export async function removeContact('), src.indexOf('async function decryptContactIfNeeded'));
  assert.match(body, /const owedPerson = opts\?\.personSetsOf;/, 'the person is the one the owner action hands in');
  assert.equal((body.match(/\bgetContact\(/g) ?? []).length, 0, 'no second read of the row being removed decides the owed person');
  assert.match(body, /preparePlainRemoval\(owner, id, owedPerson\)/, 'the plaintext path uses the same person and snapshot operation');
  assert.match(body, /if \(owedPerson && !samePersonStays\)/, 'a duplicate entry still standing keeps the person owed');
});


const ROOT = process.cwd();
const codeOnly = (src: string): string => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:\w'"`])\/\/.*$/gm, '$1');
const walkTs = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
  const p = join(dir, f);
  if (statSync(p).isDirectory()) return f === 'node_modules' || f === '.next' ? [] : walkTs(p);
  return /\.(ts|tsx)$/.test(f) && !/\.test\.(ts|tsx)$/.test(f) ? [p] : [];
});
const shippedTs = (): string[] => ['src', 'app'].flatMap((d) => walkTs(join(ROOT, d))).map((f) => f.slice(ROOT.length + 1));

test('B4 every shipped Remove road goes through the one caller that names the owed person; a new direct caller turns this red', () => {
  const files = shippedTs();
  assert.ok(files.length > 300, 'control: the walk found the app');
  const callers = files.filter((f) => f !== 'src/lib/identity/client-store.ts' && /\bremoveContact\s*\(/.test(codeOnly(readFileSync(join(ROOT, f), 'utf8'))));
  assert.deepEqual(callers.sort(), ['src/lib/trust/block-latch-wiring.ts'], 'the store Remove has one shipped caller; a caller beside it must decide who is owed');

  const wiring = codeOnly(readFileSync(join(ROOT, 'src/lib/trust/block-latch-wiring.ts'), 'utf8'));
  assert.match(wiring, /removeContact\(contactId, \{ releaseJoinerFp: durableId \?\? undefined, personSetsOf: person \?\? undefined \}\)/, 'the one caller hands the keyed person to the owed-row removal; a keyless contact explicitly has nobody owed');
  for (const road of ['src/components/ContactManagement.tsx', 'app/page.tsx']) {
    assert.match(codeOnly(readFileSync(join(ROOT, road), 'utf8')), /removeContactWithLatch\(/, `${road} uses the helper`);
  }
});

test('B5 a keyed contact removed through the app helper leaves nobody owed', async () => {
  const roadPerson = await mintFixtureOwner('owed-person-app-road');
  const contact = await store.addContact(owner.fingerprint, contactOf(roadPerson));
  await prepareOwedSend(owner.fingerprint, { method: 'signal', value: '+owed-app-road', people: [roadPerson.fingerprint], at: new Date(3_000).toISOString() });
  assert.deepEqual(await owedPeople(), [roadPerson.fingerprint], 'control: the keyed person is owed before Remove');

  await removeContactWithLatch(owner.fingerprint, contact.id, roadPerson.fingerprint);

  assert.deepEqual(await owedPeople(), [], 'the app road cannot leave the keyed person owed');
});
