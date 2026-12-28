// src/lib/trust/person-id-readers.test.ts
// The users of the loose and the strict id rules. There are two ways to clean an id, and each has its own job:
//   - the LOOSE cleaner (normalizeFingerprintHex) keeps only the hex digits. It is for the binding check, for strings that are part of signed bytes, and for the look-up and Block readers, where
//     finding a person by any spelling errs toward blocking.
//   - the STRICT rule (canonicalPersonId) removes separators and ignores case, and refuses anything that is not then a full id. It is for the readers that write or release state kept per person,
//     except three named places in Block and Unblock where a saved spelling must still reach the same person.
// These pins hold that split: each says what a rule does, and goes red when a rule is swapped for the other one or a user joins or leaves a group without being named.
// Run: npx tsx --test src/lib/trust/person-id-readers.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { mintHybridRecipient, type HybridRecipient } from '../sync/hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, addContactFromProvenRestore, getAllContacts, updateContact, recordIssuedGrowCode, recordAcceptedJoiner, loadIssuedCodeMap } from '../identity/client-store';
import { blockPatch } from '../contacts/metadata-patches';
import { setContactBlocked } from './block-latch-wiring';
import { admitPerson, isFrozenPerson, isBlockedPerson, blockedPersonIndex, derivedIdOfStoredRow, unblockRowIds } from './admit-person';
import { recipientGateFromBook } from '../sync/contact-update-gate';

const D = '0123456789abcdef'.repeat(4);
const STRAY_SPOTS = [['inside', D.slice(0, 30) + 'Z' + D.slice(30)], ['in front', '#' + D]] as const;

// ---- (a) admission, the send gate, and who is shown as blocked, follow the person ----
// The stray character sits inside or in front, never at the end: a text that only grows at the end is still caught by the prefix match, so it would not show which cleaner is in use.
for (const [where, text] of STRAY_SPOTS) {
  test(`admission follows the person: a row saved with a stray character ${where} still blocks its person while a clean row of the same person is open`, () => {
    const strayRowAndOpenRow = [{ id: 'r1', fingerprint: text, blocked: true }, { id: 'r2', fingerprint: D }];
    assert.equal(admitPerson(strayRowAndOpenRow, D), false, 'the person is not admitted');
    assert.equal(isFrozenPerson(strayRowAndOpenRow, D), true, 'and is held');
    // controls: both rows clean, and one open row alone
    const bothClean = [{ id: 'r1', fingerprint: D, blocked: true }, { id: 'r2', fingerprint: D }];
    assert.equal(admitPerson(bothClean, D), false);
    assert.equal(isFrozenPerson(bothClean, D), true);
    assert.equal(admitPerson([{ id: 'r2', fingerprint: D }], D), true);
    assert.equal(isFrozenPerson([{ id: 'r2', fingerprint: D }], D), false);
  });
  test(`the send gate follows the person: a row saved with a stray character ${where} still blocks its person while a clean row of the same person is open`, () => {
    const strayRowAndOpenRow = [{ id: 'r1', fingerprint: text, blocked: true }, { id: 'r2', fingerprint: D }];
    assert.equal(recipientGateFromBook(strayRowAndOpenRow)(D), false, 'the gate refuses them');
    assert.equal(recipientGateFromBook([{ id: 'r1', fingerprint: D, blocked: true }, { id: 'r2', fingerprint: D }])(D), false, 'control: both rows clean');
    assert.equal(recipientGateFromBook([{ id: 'r2', fingerprint: D }])(D), true, 'control: one open row alone');
  });
  test(`who is shown as blocked follows the person: a row saved with a stray character ${where} still shows its person as blocked beside a clean open row`, () => {
    const openRow = { id: 'r2', fingerprint: D };
    const strayRowAndOpenRow = [{ id: 'r1', fingerprint: text, blocked: true }, openRow];
    assert.equal(isBlockedPerson(strayRowAndOpenRow, openRow), true, 'the clean row is shown as blocked');
    assert.equal(blockedPersonIndex(strayRowAndOpenRow)(openRow), true, 'and so it is by the index a book render uses');
    assert.equal(isBlockedPerson([openRow], openRow), false, 'control: one open row alone');
  });
}

// ---- (b) the id read from a row whose keys cannot be read ----
test('the id read from a row whose keys cannot be read: case, separators and stray characters are ignored, and only one full id counts', async () => {
  const keysUnreadable = { public_key: 'not a key', pq_kem_public_key: '', pq_sig_public_key: '' };
  const idOf = (fingerprint: string) => derivedIdOfStoredRow({ id: 'x', fingerprint, ...keysUnreadable });
  for (const text of [D, D.toUpperCase(), D.toUpperCase().match(/.{2}/g)!.join(':'), D + 'Z', D.slice(0, 30) + '/' + D.slice(30)]) assert.equal(await idOf(text), D, text);
  for (const text of [D.slice(0, 20), D + 'a', 'id=' + D, '']) assert.equal(await idOf(text), null, text);
  // a row with no key fields at all reads the same way, and so does an edge-shaped row
  assert.equal(await derivedIdOfStoredRow({ id: 'x', fingerprint: D + 'Z' }), D);
  assert.equal(await derivedIdOfStoredRow({ id: 'x', peer_fingerprint: D + 'Z' }), D);
});

// ---- (c) and (c2): Block, on the real stores ----
let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
});
async function fresh(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('pw-person-id-readers');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
}
// An older row keeps the spelling it was saved under. An add of today files a person under the full id, so the row comes in by the owner's own restore, which puts it back as it was.
const addContactSavedAs = (who: HybridRecipient, saved: string) => addContactFromProvenRestore(alice.fingerprint, { name: 'Joiner', email: '', fingerprint: saved, public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey, trust_level: 'known', metadata: {} } as never);
const acceptedOn = async (code: string): Promise<string[]> => ((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]?.[code] as { accepted?: string[] } | undefined)?.accepted ?? [];
const flagWrite = (contactId: string) => async (): Promise<void> => { await updateContact(contactId, (fresh2) => blockPatch(fresh2, true)); };

for (const [from, passed] of [['the saved text', (id: string) => id + 'Z'], ['the id the keys give', (id: string) => id]] as const) {
  test(`Block from either screen: a person saved with a stray character is blocked and is off the link's row (given ${from})`, async () => {
    await fresh();
    await recordIssuedGrowCode(alice.fingerprint, 'PINbxx', 5, 'remote');
    await recordAcceptedJoiner(alice.fingerprint, 'PINbxx', bob.fingerprint);
    const contact = await addContactSavedAs(bob, bob.fingerprint + 'Z');
    assert.equal(contact.fingerprint, bob.fingerprint + 'Z', 'control: the contact is saved as given');
    assert.deepEqual(await acceptedOn('PINbxx'), [bob.fingerprint], 'control: the link row holds the person');
    assert.equal(isFrozenPerson(await getAllContacts(alice.fingerprint), bob.fingerprint), false, 'control: not blocked before');
    const r = await setContactBlocked(alice.fingerprint, passed(bob.fingerprint), true, flagWrite(contact.id));
    assert.equal(r.finished, true, 'the block finished');
    const rows = await getAllContacts(alice.fingerprint);
    assert.equal(isFrozenPerson(rows, bob.fingerprint), true, 'the person is blocked');
    assert.equal(admitPerson(rows, bob.fingerprint), false, 'and not admitted');
    assert.deepEqual(await acceptedOn('PINbxx'), [], 'and is off the link row');
  });
}

test("A Block by the person's id also releases the spelling a link row still holds: the row's saved text goes with the person's id", async () => {
  await fresh();
  await recordIssuedGrowCode(alice.fingerprint, 'PINcxx', 5, 'remote');
  await recordAcceptedJoiner(alice.fingerprint, 'PINcxx', bob.fingerprint + 'Z'); // an older row holds the spelling the contact was saved under
  const contact = await addContactSavedAs(bob, bob.fingerprint + 'Z');
  assert.deepEqual(await acceptedOn('PINcxx'), [bob.fingerprint + 'Z'], 'control: the link row holds the saved spelling');
  const r = await setContactBlocked(alice.fingerprint, bob.fingerprint, true, flagWrite(contact.id));
  assert.equal(r.finished, true, 'the block finished');
  assert.deepEqual(await acceptedOn('PINcxx'), [], 'the saved spelling is released, not left behind');
});

// ---- (c3) Unblock ----
test('Unblock clears the saved rows of one person in any spelling that keeps at least 16 hex of the id, and leaves a row under a short id alone when its keys name somebody else', async () => {
  const ann = await mintHybridRecipient();
  const other = await mintHybridRecipient();
  const id = ann.fingerprint;
  const keysOf = (who: HybridRecipient) => ({ public_key: who.publicKeyArmored, pq_kem_public_key: who.pqKemPublicKey, pq_sig_public_key: who.pqSigPublicKey });
  const stray = id.slice(0, 30) + 'Z' + id.slice(30);
  const rows = [
    { id: 'clicked', fingerprint: id, ...keysOf(ann) },
    { id: 'stray, no keys', fingerprint: stray },
    { id: 'stray, keys of somebody else', fingerprint: stray, ...keysOf(other) },
    { id: 'colons', fingerprint: id.toUpperCase().match(/.{2}/g)!.join(':') },
    { id: 'first 16', fingerprint: id.slice(0, 16) },
    { id: 'first 16, keys of somebody else', fingerprint: id.slice(0, 16), ...keysOf(other) },
    { id: 'first 15', fingerprint: id.slice(0, 15) },
    { id: 'somebody else', fingerprint: other.fingerprint, ...keysOf(other) },
  ];
  assert.deepEqual(await unblockRowIds(rows, rows[0]), ['clicked', 'stray, no keys', 'stray, keys of somebody else', 'colons', 'first 16']);
});

// ---- (d) source pins: who may use which cleaner ----
const ROOT = process.cwd();
const walk = (dir: string): string[] => readdirSync(dir).flatMap((f) => {
  const p = join(dir, f);
  if (statSync(p).isDirectory()) return f === 'node_modules' || f === '.next' ? [] : walk(p);
  return /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) ? [p] : [];
});
const rel = (f: string): string => f.slice(ROOT.length + 1);
const stripComments = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
// An import line is not a use: a file that imports a cleaner and no longer uses it is not one of its callers.
const stripImports = (s: string): string => s.replace(/^\s*import\s+['"][^'"]+['"];?\s*$/gm, '').replace(/^\s*import[\s\S]*?\sfrom\s+['"][^'"]+['"];?\s*$/gm, '');
const nonTest = ['src', 'app'].flatMap((d) => { try { return walk(join(ROOT, d)); } catch { return []; } });
const filesUsing = (word: RegExp): string[] => nonTest.filter((f) => word.test(stripImports(stripComments(readFileSync(f, 'utf8'))))).map(rel).sort();

/** The loose cleaner, by what each file uses it for. A new file has to be added here on purpose, under the job it does. */
const LOOSE_CLEANER_BY_JOB: Record<string, string[]> = {
  'binding a claimed id to a key': ['src/lib/identity/contact-identity.ts', 'src/lib/identity/fingerprint.ts', 'src/lib/identity/key-bind.ts'],
  'strings that are part of signed or authenticated bytes': ['src/lib/crypto/contact-message-group.ts', 'src/lib/crypto/contact-message.ts', 'src/lib/identity/did-peer.ts', 'src/lib/lenses/lens-wire.ts'],
  'look-up and block (a person is found by any spelling; the error is toward blocking). admit-person.ts also holds two places where a stored spelling must still reach the same person: the fallback of derivedIdOfStoredRow (Block) and whoseRow (which rows an Unblock clears)': ['src/lib/contacts/person-lookup.ts', 'src/lib/sync/contact-update-gate.ts', 'src/lib/trust/admit-person.ts'],
  'display, and text the owner types or scans': ['src/components/encrypt-decrypt/encrypt-decrypt-contacts.ts', 'src/components/held/HeldMessagesSection.tsx', 'src/components/held/held-port.ts', 'src/components/notes/NotesInbox.tsx', 'src/components/notes/cant-open-notice.ts', 'src/components/notes/notes-contacts.ts', 'src/components/notes/notes-keys.ts', 'src/components/verify/fingerprint-from-scan.ts'],
  'a test fixture': ['src/lib/sync/roll-frame/roll-frame.fixtures.ts'],
};
test('the loose id cleaner is used by these files and no others, each under the job it does', () => {
  // Compared both ways: a file that starts to use it, and a file that stops (a look-up or block reader made strict), both turn this red. An import line is not a use.
  assert.deepEqual(
    filesUsing(/\bnormalizeFingerprintHex\b/),
    Object.values(LOOSE_CLEANER_BY_JOB).flat().sort(),
    'these are the users of the loose cleaner: a person is found by any spelling and the error is toward blocking. See the comment on normalizeFingerprintHex before adding or removing one.',
  );
});
test('the prefix-and-spelling match is used by the binding check, the look-up that finds a person in the book, and the Block release, and by no other file', () => {
  assert.deepEqual(
    filesUsing(/\bcanonicalClaimMatches\b/),
    ['src/lib/identity/client-store.ts', 'src/lib/identity/fingerprint.ts', 'src/lib/trust/admit-person.ts'],
    'these are the users of the prefix-and-spelling match. See the comment on normalizeFingerprintHex before adding or removing one.',
  );
});

test('releaseAcceptedJoiner is called from one place, inside a Block', () => {
  assert.deepEqual(filesUsing(/\breleaseAcceptedJoiner\b/), ['src/lib/identity/client-store.ts', 'src/lib/trust/block-latch-wiring.ts']);
  const wiring = stripComments(readFileSync(join(ROOT, 'src/lib/trust/block-latch-wiring.ts'), 'utf8'));
  assert.equal((wiring.match(/\breleaseAcceptedJoiner\(/g) ?? []).length, 1, 'one call');
  assert.match(wiring, /if \(blocked && durableId\) \{[^}]*releaseAcceptedJoiner\(/, 'and it is inside the Block branch');
  const store = stripComments(readFileSync(join(ROOT, 'src/lib/identity/client-store.ts'), 'utf8'));
  assert.equal((store.match(/\bentriesOfPerson\(/g) ?? []).length, 2, 'the entries of a person are read in one place (the definition and one call)');
});
