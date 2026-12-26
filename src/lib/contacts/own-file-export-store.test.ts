// src/lib/contacts/own-file-export-store.test.ts
// The whole way round, through the real store (fake-indexeddb, a test double: no browser here), the real import and the real Block: a book with one ordinary contact, one blocked with the flag
// at the top, one blocked only in metadata and one switched off is exported, sealed, opened and imported into an EMPTY book. Whoever was blocked is blocked there too, in every place a Block lives.
// Run: NODE_PATH=<a node_modules that has fake-indexeddb> npx tsx --test src/lib/contacts/own-file-export-store.test.ts

import 'fake-indexeddb/auto';
import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { initSessionKey, addContact, getAllContacts, getContactByFingerprint, getSuppressionRecord, setSuppressionRecord, updateContact } from '@/lib/identity/client-store';
import { admitContact } from '@/lib/trust/admit-contact';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { sealWithPassword } from '@/lib/crypto/password-envelope';
import { contactBookFile, importContactBook } from './book-import';
import { openSealedBook } from './sealed-book-import';
import { importBlocked, splitBlocked } from './own-file-blocks';
import { blockedPortsFor, importBlockedInto } from './own-file-blocks-wiring';
import { ownFileBook } from './own-file-export';

const OLD_DEVICE = 'ab'.repeat(32), NEW_DEVICE = 'cd'.repeat(32), PW = 'contacts-export-pass-77';

async function person(name: string): Promise<Record<string, unknown>> {
  const passphrase = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: `${name}@t.test` }], passphrase, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const unlocked = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { name, email: `${name}@t.test`, fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey), trust_level: 'known' };
}

const NOBODY = { global: false, groups: [], persons: [] };
const importOpen = (owner: string, entries: unknown[]) => importContactBook(entries, async (c) => { await addContact(owner, c as never); return 'added'; });
const fileOf = (book: unknown[]) => ownFileBook(book, { owner: OLD_DEVICE, exportedAt: '2026-01-02T03:04:05.000Z', includePublicKeys: true });

// Keys and the session unlock are the expensive shared setup. Make the four people once for the whole file; every test still uses its own owner and book.
const PEOPLE: Record<string, Record<string, unknown>> = {};
before(async () => {
  const made = await Promise.all(['ann', 'blockedtop', 'blockedmeta', 'switchedoff'].map(person));
  for (const p of made) PEOPLE[String(p.name)] = p;
  await initSessionKey('own-file-round-trip-passphrase');
}, { timeout: 300_000 });

// The file is sealed and opened by the real memory-hard password path; this ceiling is only a hang guard.
test('R1 export, seal, open, import on an empty device: everybody comes back with their keys, the two blocked ones BLOCKED (row, gate and suppression record), nobody trusted', { timeout: 600_000 }, async () => {
  const people = ['ann', 'blockedtop', 'blockedmeta', 'switchedoff'].map((name) => PEOPLE[name]);
  await setSuppressionRecord(NEW_DEVICE, NOBODY);
  const ids: Record<string, string> = {};
  for (const p of people) ids[p.name as string] = (await addContact(OLD_DEVICE, p as never)).id;
  await updateContact(ids.blockedtop, { blocked: true } as never);
  await updateContact(ids.blockedmeta, { metadata: { blocked: true } } as never);
  await updateContact(ids.switchedoff, { metadata: { share_settings: { per_contact_private: true } } } as never);
  const { json, counts } = fileOf(await getAllContacts(OLD_DEVICE));
  assert.deepEqual(counts, { total: 4, blocked: 2, leftOut: 0 });
  const sealed = JSON.stringify({ encrypted: true, ...(await sealWithPassword(new TextEncoder().encode(json), PW)) });
  const { blocked, open } = splitBlocked(contactBookFile(await openSealedBook(sealed, PW)).entries);

  assert.deepEqual(await getAllContacts(NEW_DEVICE), [], 'the new device starts empty');
  const shut = await importBlockedInto(NEW_DEVICE, blocked, blocked.length);
  assert.deepEqual([shut.cameIn, shut.unfinished, shut.leftOpen, shut.notBrought, shut.summary.failed.length], [2, 0, 0, 0, 0]);
  assert.deepEqual((await importOpen(NEW_DEVICE, open)).added, 2);

  const back = await getAllContacts(NEW_DEVICE);
  assert.deepEqual(back.map((c) => [c.name, admitContact(c)]).sort(), [['ann', true], ['blockedmeta', false], ['blockedtop', false], ['switchedoff', true]], 'the gate refuses exactly the two');
  const barred = people.filter((p) => String(p.name).startsWith('blocked')).map((p) => p.fingerprint).sort();
  assert.deepEqual([...(await getSuppressionRecord(NEW_DEVICE))!.persons].sort(), barred, 'and the owner goes dark to exactly the two');
  for (const c of back) {
    const was = people.find((p) => p.fingerprint === c.fingerprint)!;
    assert.deepEqual([c.public_key, c.pq_kem_public_key, c.pq_sig_public_key], [was.public_key, was.pq_kem_public_key, was.pq_sig_public_key], `${c.name}: the keys came through`);
    assert.equal(c.trust_level === 'trusted' || c.trust_level === 'verified' || (c as { trusted?: boolean }).trusted === true, false, `${c.name}: not trusted`);
  }
});

test('R2 somebody who is here stays exactly as they are: a file that marks a friend as blocked does not block them, and one that does not mark a blocked person does not open them', { timeout: 120_000 }, async () => {
  const owner = 'ef'.repeat(32);
  const [friend, enemy] = [PEOPLE.ann, PEOPLE.switchedoff];
  await setSuppressionRecord(owner, NOBODY);
  await addContact(owner, friend as never);
  const e = await addContact(owner, enemy as never);
  await updateContact(e.id, { blocked: true } as never);
  const before = JSON.stringify(await getAllContacts(owner));
  const r = await importBlockedInto(owner, [{ ...friend, blocked: true }], 1);
  assert.deepEqual([r.cameIn, r.leftOpen, r.notBrought, r.summary.existing], [0, 1, 0, 1]);
  await importOpen(owner, [enemy]);
  assert.equal(JSON.stringify(await getAllContacts(owner)), before, 'not one byte of either entry changed');
  assert.deepEqual((await getSuppressionRecord(owner))!.persons, [], 'the friend is not in the suppression record either');
});

test('R3 the Block stops halfway: the person is in the book blocked all the same, never open, and the import says so', { timeout: 120_000 }, async () => {
  const owner = '12'.repeat(32);
  const p = PEOPLE.blockedmeta;
  const ports = blockedPortsFor(owner);
  for (const finishBlock of [async () => { throw new Error('storage'); }, async () => false]) {
    const fresh = await getContactByFingerprint(owner, p.fingerprint as string);
    const r = await importBlocked([{ ...p, blocked: true }], 1, { ...ports, finishBlock });
    if (!fresh) assert.deepEqual([r.cameIn, r.unfinished], [1, 1]);
    assert.equal(admitContact(await getContactByFingerprint(owner, p.fingerprint as string)), false);
  }
});

test('R4 one person twice in a file, once blocked and once not, in either order: one entry, blocked', { timeout: 120_000 }, async () => {
  const p = PEOPLE.blockedtop;
  for (const [owner, file] of [['34'.repeat(32), [p, { ...p, blocked: true }]], ['56'.repeat(32), [{ ...p, blocked: true }, p]]] as const) {
    await setSuppressionRecord(owner, NOBODY);
    const { blocked, open } = splitBlocked([...file]);
    const r = await importBlockedInto(owner, blocked, blocked.length);
    await importOpen(owner, open);
    const held = await getAllContacts(owner);
    assert.deepEqual([r.cameIn, held.length, admitContact(held[0])], [1, 1, false]);
    assert.deepEqual((await getSuppressionRecord(owner))!.persons, [p.fingerprint]);
  }
});
