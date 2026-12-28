// A contact is looked up by the person (the id their own keys give), not by the spelling they were stored under.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { contactsReportLines } from '@/lib/identity/restore-errors';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { readFileSync, readdirSync } from 'node:fs';
import { admitPerson } from '@/lib/trust/admit-person';
import { admitContact } from '@/lib/trust/admit-contact';
import { admitGateArrival } from '@/lib/trust/grow-gate';
import { buildContactStore } from '@/lib/sync/live-book-poll';
import { consumeInboundContactUpdates, type ConsumeDeps } from '@/lib/sync/consume-mailbox';
import { signNoteWire, verifiedNoteSenderId } from '@/lib/messaging/note-auth';
import { NOTE_WIRE_TYPE } from '@/lib/messaging/domains';
import type { NoteWireV0 } from '@/lib/messaging/types';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { restoreVaultContacts } from '@/lib/contacts/restore-report';

const PASS = 'look-up-passphrase';
/** The private halves, kept apart so that no card in a test can carry one. */
const secrets = new Map<string, { armored: string; pass: string }>();
type Keys = { fingerprint: string; public_key: string; pq_kem_public_key: string; pq_sig_public_key: string };
async function keyset(name: string): Promise<Keys> {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'person@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  secrets.set(fingerprint.toLowerCase(), { armored: privateKey, pass });
  return { fingerprint: fingerprint.toLowerCase(), public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}
async function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => { const r = indexedDB.open('svrnty'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function write(s: string, f: (o: IDBObjectStore) => void): Promise<void> {
  const d = await db();
  try { await new Promise<void>((res, rej) => { const t = d.transaction(s, 'readwrite'); f(t.objectStore(s)); t.oncomplete = () => res(); t.onabort = () => rej(t.error); }); } finally { d.close(); }
}
const rawPut = (v: unknown) => write('contacts', (o) => { o.put(v); });
type Raw = Record<string, unknown> & { id: string };
/** The row as it is, only without its index value. */
const noIndex = (r: Raw): Raw => { const bare = { ...r }; delete bare.fingerprint; return bare; };
const raws = async (): Promise<Raw[]> => { const d = await db(); try { return await new Promise((res, rej) => { const q = d.transaction('contacts', 'readonly').objectStore('contacts').getAll(); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); } finally { d.close(); } };
const rawOf = async (id: string): Promise<Raw> => { const r = (await raws()).find((x) => x.id === id); assert.ok(r, `no row ${id}`); return r; };

const O = 'ee'.repeat(32);
const O2 = 'dd'.repeat(32);
const typed = (fp: string) => fp.toUpperCase().match(/.{2}/g)!.join(':');
const prefix = (fp: string) => fp.slice(0, 20);
const card = (name: string, k: object) => ({ name, email: '', ...k, trust_level: 'known', metadata: {} }) as never;
const oldRow = (id: string, name: string, k: object) => ({ id, owner_fingerprint: O, name, email: '', ...k, trust_level: 'known', metadata: {}, added_at: '2026-01-01T00:00:00Z' });
/** Keys that give no id: one of the post-quantum halves is gone. */
const unreadable = (k: Keys, fingerprint = k.fingerprint) => ({ fingerprint, public_key: k.public_key, pq_kem_public_key: 'AAAA', pq_sig_public_key: k.pq_sig_public_key });

async function relock() { store.lockSession(); await store.initSessionKey(PASS); await new Promise((r) => setTimeout(r, 200)); }
async function fresh(owners: string[] = [O]) {
  store.lockSession();
  for (const s of ['contacts', 'settings', 'keys', 'identities']) { const d = await db().catch(() => null); const has = d?.objectStoreNames.contains(s); d?.close(); if (has) await write(s, (o) => { o.clear(); }); }
  await store.initSessionKey(PASS);
  for (const o of owners) { await store.storeIdentity(o, { name: 'owner' }); await store.storeKey(o, 'private-key-material', 'p'); }
  await relock();
}
/** A book as an older build left it: rows no add of today would store (unreadable keys, two spellings of one person), sealed by the unlock like any old book. */
async function book(...rows: object[]) { await fresh(); store.lockSession(); for (const r of rows) await rawPut(r); await relock(); assert.ok((await raws()).every((r) => typeof r.ciphertext === 'string'), 'CONTROL: the old book was not sealed'); }
const ask = async (fp: string) => { const c = await store.getContactByFingerprint(O, fp); return c && { id: c.id, blocked: c.blocked === true, name: c.name }; };
const unblock = (id: string) => store.unblockPerson(O, id);
const keys = Promise.all(['ann', 'bob', 'cleo'].map(keyset));
const T = { timeout: 120_000 };

// ── T36: every spelling finds the person, and adding them again makes no second row ──
for (const [label, spell] of [['capitals and colons', typed], ['a 20-character prefix', prefix]] as const) {
  test(`stored under ${label}: found by the plain id and by that spelling, and an add makes no second row`, T, async () => {
    const [ann, bob] = await keys; await fresh();
    // an add files a new person under the full id; a row from before that comes in by the owner's own restore, which keeps its spelling
    const a = await store.addContactFromProvenRestore(O, card('Ann', { ...ann, fingerprint: spell(ann.fingerprint) })) as { id: string }; await store.addContact(O, card('Bob', bob));
    for (const when of ['in the session', 'after an unlock']) {
      assert.equal((await ask(ann.fingerprint))?.id, a.id, `${when}: not found by the plain id`);
      assert.equal((await ask(spell(ann.fingerprint)))?.id, a.id, `${when}: not found by the stored spelling`);
      const again = await store.addContact(O, card('Ann again', ann)) as { id: string };
      assert.equal(again.id, a.id, `${when}: the add made a second row`); assert.equal((await raws()).length, 2);
      await relock();
    }
    assert.equal(await store.getContactBookIntegrity(O), 'ok');
  });
}
test('a bare prefix that is not the stored spelling finds nobody', T, async () => {
  const [ann] = await keys; await fresh(); await store.addContact(O, card('Ann', ann));
  assert.equal(await ask(prefix(ann.fingerprint)), null); assert.equal(await ask(ann.fingerprint.slice(0, 40)), null); assert.equal(await ask(''), null); assert.equal(await ask('::'), null);
  assert.ok(await ask(ann.fingerprint), 'CONTROL');
});

// ── T37: two rows of one person ──
test('two rows of one person, one of them blocked: the answer is blocked by either spelling, with and without an index', T, async () => {
  const [ann, bob] = await keys; await book(oldRow('1-open', 'Ann', ann), { ...oldRow('2-blocked', 'Ann typed', { ...ann, fingerprint: typed(ann.fingerprint) }), blocked: true }, oldRow('3', 'Bob', bob));
  const check = async (when: string) => {
    for (const s of [ann.fingerprint, typed(ann.fingerprint)]) assert.deepEqual(await ask(s), { id: '2-blocked', blocked: true, name: 'Ann typed' }, `${when}: ${s.slice(0, 6)}`);
    assert.equal((await ask(bob.fingerprint))?.blocked, false, `${when}: Bob`);
  };
  await check('as stored'); const bytes = await raws();
  for (const id of ['1-open', '2-blocked']) { await rawPut(noIndex(bytes.find((r) => r.id === id)!)); await check(`${id} without an index`); await rawPut(bytes.find((r) => r.id === id)!); }
});
test('a blocked answer is the whole Block: no trust, not open to them', T, async () => {
  const [ann] = await keys; const open = { trust_level: 'known', trusted: true, metadata: { share_settings: { open_visibility: true } } };
  await book({ ...oldRow('1-answers', 'Ann', ann), ...open }, { ...oldRow('2', 'Ann typed', unreadable(ann)), id: '2', fingerprint: typed(ann.fingerprint), blocked: true });
  const c = await store.getContactByFingerprint(O, ann.fingerprint) as unknown as { id: string; blocked: boolean; trusted: boolean; trust_level: string; metadata: { blocked: boolean; share_settings: { open_visibility: boolean } } };
  assert.equal(c.id, '1-answers'); assert.deepEqual([c.blocked, c.metadata.blocked, c.trusted, c.trust_level, c.metadata.share_settings.open_visibility], [true, true, false, 'unverified', false]);
});
test('both blocked, the one with unreadable keys has the lower id: the one whose keys bind answers, and an Unblock opens the same one', T, async () => {
  const [ann] = await keys; await book({ ...oldRow('1-unreadable', 'old Ann', { ...unreadable(ann), fingerprint: typed(ann.fingerprint) }), blocked: true }, { ...oldRow('2-binds', 'Ann', ann), blocked: true });
  assert.deepEqual(await ask(ann.fingerprint), { id: '2-binds', blocked: true, name: 'Ann' });
  await unblock('2-binds');
  for (const when of ['at once', 'after an unlock']) { assert.deepEqual(await ask(ann.fingerprint), { id: '2-binds', blocked: false, name: 'Ann' }, when); await relock(); }
});
test('only a row with unreadable keys: it answers by its stored spelling', T, async () => {
  const [ann, bob] = await keys; await book(oldRow('1', 'old Ann', unreadable(ann)), oldRow('2', 'Bob', bob));
  assert.equal((await ask(ann.fingerprint))?.id, '1'); assert.equal((await ask(typed(ann.fingerprint)))?.id, '1');
});

// ── T39: a row whose keys give no id is not "have them already" ──
for (const blocked of [true, false]) test(`adding somebody whose old row has unreadable keys stores their keys in a row of its own${blocked ? ', blocked like the old one' : ''}`, T, async () => {
  const [ann, bob] = await keys; await book({ ...oldRow('0-old', 'old Ann', unreadable(ann)), blocked }, oldRow('1', 'Bob', bob));
  const now = await store.addContact(O, card('Ann', ann)) as { id: string };
  assert.notEqual(now.id, '0-old'); assert.equal((await raws()).length, 3);
  const check = async (want: boolean, when: string) => { assert.deepEqual(await ask(ann.fingerprint), { id: now.id, blocked: want, name: 'Ann' }, when); assert.equal((await store.getContact(now.id, O))?.public_key, ann.public_key); assert.equal((await ask(bob.fingerprint))?.id, '1'); };
  await check(blocked, 'after the add'); await relock(); await check(blocked, 'after an unlock');
  assert.equal((await store.addContact(O, card('Ann', ann)) as { id: string }).id, now.id, 'a second add made a third row');
  if (blocked) { await unblock(now.id); await check(false, 'after the Unblock'); await relock(); await check(false, 'Unblock, then an unlock'); }
  assert.equal(await store.getContactBookIntegrity(O), 'ok');
});

// ── The index never stops a write, and never decides who somebody is ──
test('a blocked row with unreadable keys under the same odd spelling as her own row: she is blocked, asked by her plain id too', T, async () => {
  const [ann, bob] = await keys; const odd = prefix(ann.fingerprint); // neither row carries her full id, so only the shared spelling ties the second one to her; typed differently, because the store's index takes one value once
  await book(oldRow('1', 'Ann', { ...ann, fingerprint: odd }), { ...oldRow('2', 'old Ann', unreadable(ann, typed(odd))), blocked: true }, oldRow('3', 'Bob', bob));
  for (const when of ['at once', 'after an unlock']) { for (const s of [ann.fingerprint, odd, typed(odd)]) assert.deepEqual(await ask(s), { id: '1', blocked: true, name: 'Ann' }, `${when}: ${s.slice(0, 24)}`); await relock(); }
  assert.equal((await ask(bob.fingerprint))?.blocked, false);
});
test('adding somebody whose old unreadable row is blocked: the NEW row itself says blocked, not only the look-up', T, async () => {
  const [ann, bob] = await keys; await book({ ...oldRow('0-old', 'old Ann', unreadable(ann)), blocked: true }, oldRow('1', 'Bob', bob));
  const now = await store.addContact(O, card('Ann', ann)) as { id: string }; assert.notEqual(now.id, '0-old');
  for (const when of ['at once', 'after an unlock']) { // by its id and from the list: neither asks who else stands for her
    assert.equal((await store.getContact(now.id, O))?.blocked, true, `${when}: by its id`); assert.equal((await store.getAllContacts(O)).find((c) => c.id === now.id)?.blocked, true, `${when}: in the list`); await relock();
  }
});
test('a lock in the middle of a look-up: it ends as an error, and the ids it was still working out are in no memory afterwards', T, async () => {
  const [ann, bob] = await keys; await book(oldRow('1', 'Ann', ann), oldRow('2', 'Bob', bob)); assert.equal(store.rememberedPeopleForTests(), 0, 'CONTROL: nothing is remembered yet');
  const subtle = globalThis.crypto.subtle, real = subtle.decrypt.bind(subtle); let locks = 0;
  // the first row has just been opened when the lock comes: its id is worked out after the lock, and the second row doesn't open any more
  Object.defineProperty(subtle, 'decrypt', { configurable: true, value: async (...a: Parameters<typeof real>) => { const out = await real(...a); if (locks++ === 0) store.lockSession(); return out; } });
  try { await assert.rejects(store.getContactByFingerprint(O, bob.fingerprint)); } finally { delete (subtle as { decrypt?: unknown }).decrypt; }
  assert.ok(locks > 0, 'CONTROL: the lock came in the middle'); assert.equal(store.rememberedPeopleForTests(), 0, 'an id of the book was remembered after the lock');
  await store.initSessionKey(PASS); assert.deepEqual(await ask(bob.fingerprint), { id: '2', blocked: false, name: 'Bob' });
});
test('two rows with swapped indexes: every look-up is right, and the next add puts both back', T, async () => {
  const [ann, bob, cleo] = await keys; await fresh(); const a = await store.addContact(O, card('Ann', ann)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  const [ra, rb] = [await rawOf(a.id), await rawOf(b.id)];
  await write('contacts', (o) => { o.put(noIndex(ra)); o.put({ ...rb, fingerprint: ra.fingerprint }); o.put({ ...ra, fingerprint: rb.fingerprint }); });
  assert.equal((await ask(ann.fingerprint))?.id, a.id); assert.equal((await ask(bob.fingerprint))?.id, b.id);
  await store.updateContact(a.id, { blocked: true } as never); assert.equal((await ask(ann.fingerprint))?.blocked, true, 'the Block did not land'); assert.equal((await ask(bob.fingerprint))?.blocked, false);
  assert.equal((await rawOf(a.id)).fingerprint, ra.fingerprint, 'Ann has her own index again'); assert.equal((await rawOf(b.id)).fingerprint, rb.fingerprint, 'Bob has his own index again');
  const c = await store.addContact(O, card('Cleo', cleo)) as { id: string };
  await relock(); for (const [k, id] of [[ann, a.id], [bob, b.id], [cleo, c.id]] as const) assert.equal((await ask(k.fingerprint))?.id, id);
  assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
test('somebody else\'s row moved onto a contact\'s index: the Block lands, an add lands, and that row keeps its bytes', T, async () => {
  const [ann, bob, cleo] = await keys; await fresh([O, O2]); const a = await store.addContact(O, card('Ann', ann)) as { id: string };
  const other = await store.addContact(O2, card('Bob', bob)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)).catch(() => null) as { id: string } | null;
  const slot = (await rawOf(a.id)).fingerprint; const bare = noIndex(await rawOf(a.id)); const moved = { ...(await rawOf(other.id)), fingerprint: slot };
  await write('contacts', (o) => { o.put(bare); o.put(moved); });
  await store.updateContact(a.id, { blocked: true } as never); assert.equal((await ask(ann.fingerprint))?.blocked, true);
  assert.ok(b, 'one device, two identities with the same contact: the second add was refused');
  await store.removeContact(a.id); const again = await store.addContact(O, card('Ann', ann)) as { id: string }; assert.equal((await ask(ann.fingerprint))?.id, again.id);
  const c = await store.addContact(O, card('Cleo', cleo)) as { id: string }; assert.equal((await ask(cleo.fingerprint))?.id, c.id);
  assert.deepEqual(await rawOf(other.id), moved, 'the row of the other identity was changed'); await relock(); assert.equal((await ask(ann.fingerprint))?.id, again.id); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
test('an unprotected row on a contact\'s index: the Block lands', T, async () => {
  const [ann, bob, cleo] = await keys; await fresh(); const a = await store.addContact(O, card('Ann', ann)) as { id: string }; await store.addContact(O, card('Bob', bob));
  const { fingerprint: slot, ...bare } = await rawOf(a.id); await write('contacts', (o) => { o.put(bare); o.put({ ...oldRow('planted', 'Ann', cleo), fingerprint: slot }); });
  await store.updateContact(a.id, { blocked: true } as never); assert.deepEqual(await ask(ann.fingerprint), { id: a.id, blocked: true, name: 'Ann' });
  await relock(); assert.equal((await ask(ann.fingerprint))?.blocked, true); assert.equal((await ask(bob.fingerprint))?.blocked, false);
});
test('an unprotected row under another spelling of somebody: adding them takes it along, and its Block stays', T, async () => {
  const [ann, bob] = await keys; await fresh(); await store.addContact(O, card('Bob', bob)); store.lockSession();
  await rawPut({ ...oldRow('planted', 'Ann', { ...ann, fingerprint: prefix(ann.fingerprint) }), blocked: true }); await relock(); assert.equal(await store.hasUnprotectedContactRows(O), true, 'CONTROL');
  const a = await store.addContact(O, card('Ann', ann)) as { id: string }; assert.deepEqual(await ask(ann.fingerprint), { id: a.id, blocked: true, name: 'Ann' }); assert.equal(await store.hasUnprotectedContactRows(O), false);
});
test('two adds of one person at the same moment: one row, and both callers get it', T, async () => {
  const [ann] = await keys; await fresh();
  const [x, y] = await Promise.all([store.addContact(O, card('Ann', ann)), store.addContact(O, card('Ann', { ...ann, fingerprint: typed(ann.fingerprint) }))]) as Array<{ id: string }>;
  assert.equal(x.id, y.id); assert.equal((await raws()).length, 1); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});

// ── A miss is only ever "not a contact" ──
test('a person whose own row will not open is an error, never "not a contact"; a stranger is still nobody, and the others are found', T, async () => {
  const [ann, bob, cleo] = await keys; await fresh(); const a = await store.addContact(O, card('Ann', ann)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  await rawPut({ ...(await rawOf(a.id)), ciphertext: (await rawOf(b.id)).ciphertext });
  await assert.rejects(store.getContactByFingerprint(O, ann.fingerprint)); assert.equal(await ask(cleo.fingerprint), null); assert.equal((await ask(bob.fingerprint))?.id, b.id);
});
test('locked: a look-up in a sealed book is refused, never answered "not a contact"; in an empty one there is nobody', T, async () => {
  const [ann] = await keys; await fresh(); store.lockSession(); assert.equal(await store.getContactByFingerprint(O, ann.fingerprint), null);
  await store.initSessionKey(PASS); await store.addContact(O, card('Ann', ann)); assert.ok(await ask(ann.fingerprint)); store.lockSession();
  await assert.rejects(store.getContactByFingerprint(O, ann.fingerprint), /locked/i);
});

// ── T40: what is remembered is gone at lock, and another identity starts with nothing ──
test('the remembered ids are gone at lock and when another identity becomes the active one, also when a look-up is still running', T, async () => {
  const [ann, bob] = await keys; await fresh([O, O2]); await store.addContact(O, card('Ann', ann)); await store.addContact(O, card('Bob', { ...bob, fingerprint: typed(bob.fingerprint) }));
  await ask(ann.fingerprint); assert.equal(store.rememberedPeopleForTests(), 2, 'CONTROL: something is remembered');
  await store.setActiveFingerprint(O2); assert.equal(store.rememberedPeopleForTests(), 0, 'after the switch'); await store.setActiveFingerprint(O);
  await ask(ann.fingerprint); assert.equal(store.rememberedPeopleForTests(), 2); store.lockSession(); assert.equal(store.rememberedPeopleForTests(), 0, 'after the lock');
  await store.initSessionKey(PASS); store.setLookupBetweenForTests(async () => { store.lockSession(); });
  try { await assert.rejects(store.getContactByFingerprint(O, ann.fingerprint), /locked/i); } finally { store.setLookupBetweenForTests(null); }
  assert.equal(store.rememberedPeopleForTests(), 0, 'a look-up that a lock crossed left something behind');
});
test('a row changed at rest is asked again, not answered from memory; a removed contact is forgotten', T, async () => {
  const [ann, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Ann', ann)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  const before = await rawOf(a.id); assert.equal((await ask(ann.fingerprint))?.blocked, false);
  await store.updateContact(a.id, { blocked: true } as never); assert.equal((await ask(ann.fingerprint))?.blocked, true);
  await rawPut(before); assert.equal((await ask(ann.fingerprint))?.blocked, false, 'CONTROL: the older row is what the book holds now');
  await store.removeContact(b.id); assert.equal(await ask(bob.fingerprint), null); assert.equal(store.rememberedPeopleForTests(), 1);
});

// ── The owner's Unblock: every row of the person in one commit, and only through its own entry ──
const note = (k: Keys, from = k.fingerprint) => signNoteWire({ type: NOTE_WIRE_TYPE, note_id: 'n1', thread_id: 't1', from_fingerprint: from, sent_at: '2026-12-12T00:00:00.000Z', body: 'hi', participant_kind: 'human' } as NoteWireV0,
  k.public_key, secrets.get(k.fingerprint)!.armored, secrets.get(k.fingerprint)!.pass, k.pq_kem_public_key, k.pq_sig_public_key);
/** The two questions the mail poll asks of a note: who signed it, and is that person let in. */
const getsIn = async (w: NoteWireV0) => { const id = await verifiedNoteSenderId(w); return id !== null && admitPerson(await store.getAllContacts(O), id); };
const blockedRows = async () => (await store.getAllContacts(O)).filter((c) => !admitContact(c)).map((c) => c.id).sort();
const shown = async (id: string) => { const c = await store.getContact(id, O) as unknown as { trusted?: boolean; trust_level: string; public_key: string; metadata: { share_settings?: { open_visibility?: boolean } } }; return { trusted: c.trusted === true, level: c.trust_level, open: c.metadata.share_settings?.open_visibility === true, key: c.public_key }; };
/** Filed under Ann's full id (in capitals), but with Bob's keys, and blocked. */
const planted = (ann: Keys, bob: Keys) => ({ ...oldRow('2-planted', 'Ann', { ...bob, fingerprint: typed(ann.fingerprint) }), blocked: true });

for (const click of ['1-ann', '2-planted']) test(`Unblock on ${click}: a row with somebody else's keys is cleared too, its keys open nothing, only the real signer gets in, trust and visibility stay off`, T, async () => {
  const [ann, bob, cleo] = await keys; await book({ ...oldRow('1-ann', 'Ann', ann), blocked: true }, planted(ann, bob), { ...oldRow('3-cleo', 'Cleo', cleo), blocked: true });
  assert.deepEqual(await blockedRows(), ['1-ann', '2-planted', '3-cleo']); assert.equal(await getsIn(await note(ann)), false, 'CONTROL: blocked');
  const slots = (await raws()).map((r) => [r.id, r.fingerprint]);
  await store.unblockPerson(O, click);
  for (const when of ['at once', 'after an unlock']) {
    assert.deepEqual(await blockedRows(), ['3-cleo'], when); assert.deepEqual(await shown('2-planted'), { trusted: false, level: 'unverified', open: false, key: bob.public_key }, when);
    assert.equal(await getsIn(await note(ann)), true, `${when}: Ann's own note`); assert.equal(await getsIn(await note(bob)), false, `${when}: a note by the foreign keys`);
    assert.equal(await getsIn(await note(bob, ann.fingerprint)), false, `${when}: the foreign keys under Ann's id`); assert.equal(await getsIn(await note(cleo)), false, `${when}: Cleo`);
    assert.equal((await ask(ann.fingerprint))?.blocked, false, when); assert.equal((await ask(cleo.fingerprint))?.blocked, true, when);
    assert.deepEqual((await raws()).map((r) => [r.id, r.fingerprint]), slots, `${when}: an index value changed`); assert.equal(await store.getContactBookIntegrity(O), 'ok'); await relock();
  }
});

test('Unblock gives no trust back, also when the row still says trusted and open under its flag', T, async () => {
  const [ann] = await keys; await fresh(); const a = await store.addContact(O, card('Ann', ann)) as { id: string };
  await store.ownerVerifyContact(a.id, 'in_person', ann.fingerprint); await store.updateContact(a.id, (c) => ({ trusted: true, trust_level: 'trusted', metadata: { ...c.metadata, share_settings: { open_visibility: true } } }) as never);
  await store.updateContact(a.id, { blocked: true } as never); assert.deepEqual(await shown(a.id), { trusted: true, level: 'trusted', open: true, key: ann.public_key }, 'CONTROL: only the flag was set');
  await store.unblockPerson(O, a.id); assert.deepEqual(await blockedRows(), []); assert.deepEqual(await shown(a.id), { trusted: false, level: 'unverified', open: false, key: ann.public_key });
});

/** Runs `between` before a row is sealed, so after the Unblock has read the book and before it commits; `times` at most. */
async function beforeSealing(times: number, between: (n: number) => Promise<void>, run: () => Promise<void>): Promise<number> {
  const real = crypto.subtle.encrypt; let n = 0;
  Object.defineProperty(crypto.subtle, 'encrypt', { configurable: true, value: async (...a: Parameters<SubtleCrypto['encrypt']>) => { if (n < times) await between(n++); return real.apply(crypto.subtle, a); } });
  try { await run(); } finally { delete (crypto.subtle as { encrypt?: unknown }).encrypt; }
  return n;
}
test('Unblock: a row that changed between the read and the write is decided again, and when that never ends nothing is written', T, async () => {
  const [ann] = await keys; await book(oldRow('1', 'Ann', ann), { ...oldRow('2', 'Ann typed', { ...ann, fingerprint: typed(ann.fingerprint) }), blocked: true });
  const [open1, old2] = [await rawOf('1'), await rawOf('2')];
  await store.updateContact('2', { name: 'Ann newer' }); const new2 = await rawOf('2'); await store.updateContact('1', (c) => blockPatch(c, true)); const shut1 = await rawOf('1');
  const start = async () => { await rawPut(open1); await rawPut(old2); assert.deepEqual(await blockedRows(), ['2'], 'CONTROL'); };
  await start(); assert.equal(await beforeSealing(1, () => rawPut(new2), () => store.unblockPerson(O, '1')), 1);
  assert.deepEqual(await blockedRows(), []); assert.equal((await store.getContact('2', O))?.name, 'Ann newer', 'the other tab\'s change was written over');
  await start(); assert.equal(await beforeSealing(1, () => rawPut(shut1), () => store.unblockPerson(O, '2')), 1); assert.deepEqual(await blockedRows(), [], 'a row blocked meanwhile was left out');
  await start(); await beforeSealing(99, (n) => rawPut(n % 2 ? old2 : new2), () => assert.rejects(store.unblockPerson(O, '1'), { name: 'ContactConflictError' }));
  assert.deepEqual(await blockedRows(), ['2']); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
test('Unblock: a fault after the first row was written leaves every row as it was, and the next tap opens them all', T, async () => {
  const [ann, bob] = await keys; await book({ ...oldRow('1-ann', 'Ann', ann), blocked: true }, planted(ann, bob)); const before = await raws();
  const real = IDBObjectStore.prototype.put; let puts = 0;
  IDBObjectStore.prototype.put = function (this: IDBObjectStore, ...a: [unknown]) { const r = real.apply(this, a); if (this.name === 'contacts' && ++puts === 2) this.transaction.abort(); return r; } as typeof real;
  try { await assert.rejects(store.unblockPerson(O, '1-ann')); } finally { IDBObjectStore.prototype.put = real; }
  assert.equal(puts, 2, 'CONTROL: the fault came in the middle'); assert.deepEqual(await raws(), before); assert.equal((await ask(ann.fingerprint))?.blocked, true);
  await store.unblockPerson(O, '1-ann'); assert.deepEqual(await blockedRows(), []);
});
test('NEG: the same change by any other road lifts no Block: an update, an add, a restore, an import', T, async () => {
  const [ann, bob] = await keys; await book({ ...oldRow('1-ann', 'Ann', ann), blocked: true }, planted(ann, bob)); const before = await raws();
  await assert.rejects(store.updateContact('2-planted', (c) => blockPatch(c, false)), /binding/); await assert.rejects(store.updateContactIf('2-planted', (c) => blockPatch(c, false)), /binding/);
  const open = { ...card('Ann', ann) as object, blocked: false, metadata: { blocked: false } };
  await store.addContact(O, { ...open } as never); await store.addContactFromProvenRestore(O, { ...open } as never);
  assert.equal((await store.importPlaintextContacts(O, [{ ...open, id: '1-ann', owner_fingerprint: O, added_at: '2026-01-01T00:00:00Z' } as never])).alreadyPresent, 1);
  assert.deepEqual(await raws(), before); assert.deepEqual(await blockedRows(), ['1-ann', '2-planted']);
});
test('Unblock in an old book that is not sealed yet: the whole book is sealed first, nobody is lost, and every row of the person is open', T, async () => {
  const [ann, bob] = await keys; await fresh(); await rawPut({ ...oldRow('1', 'Ann', ann), blocked: true }); await rawPut({ ...oldRow('2', 'Ann typed', { ...ann, fingerprint: typed(ann.fingerprint) }), blocked: true }); await rawPut(oldRow('3', 'Bob', bob));
  await store.unblockPerson(O, '1'); assert.ok((await raws()).every((r) => typeof r.ciphertext === 'string')); assert.deepEqual(await blockedRows(), []);
  await relock(); assert.deepEqual((await store.getAllContacts(O)).map((c) => c.id).sort(), ['1', '2', '3']); assert.equal((await ask(ann.fingerprint))?.blocked, false); assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
test('Unblock: locked, an unknown id and another identity\'s contact are refused; an open contact is not written', T, async () => {
  const [ann, bob] = await keys; await fresh([O, O2]); const a = await store.addContact(O, card('Ann', ann)) as { id: string }; const other = await store.addContact(O2, card('Bob', bob)) as { id: string };
  await store.updateContact(other.id, (c) => blockPatch(c, true)); const before = await raws();
  await store.unblockPerson(O, a.id); for (const id of ['nobody', other.id]) await assert.rejects(store.unblockPerson(O, id), /not found/i);
  store.lockSession(); await assert.rejects(store.unblockPerson(O, a.id), /locked/i); assert.deepEqual(await raws(), before);
});
test('WIRING: the Unblock entry has three callers, the two Unblock taps and the Unblock beside a refused add, and nothing else in the app writes an Unblock', () => {
  const files = ['src', 'app'].flatMap((d) => (readdirSync(d, { recursive: true }) as string[]).map((f) => `${d}/${f}`)).filter((f) => /\.tsx?$/.test(f) && !/\.(test|spec)\./.test(f));
  const count = (re: RegExp) => Object.fromEntries(files.map((f) => [f, [...readFileSync(f, 'utf8').matchAll(re)].length] as const).filter(([, n]) => n > 0));
  assert.deepEqual(count(/\bunblockPerson\(/g), { 'app/page.tsx': 1, 'src/components/ContactManagement.tsx': 1, 'src/lib/identity/client-store.ts': 1, 'src/lib/trust/block-latch-wiring.ts': 1 });
  assert.deepEqual(count(/\bblockPatch\([^(),]*,(?!\s*true\))[^():]*\)/g), { 'src/lib/identity/client-store.ts': 1 });
});

// ── What the callers do when the book can't answer ──
test('a contact update that arrives while the book is locked stays on the relay; unlocked, the same one is decided and acknowledged', T, async () => {
  const [ann, bob] = await keys; await fresh(); await store.addContact(O, card('Ann', ann));
  const poll = async () => {
    const acks: string[][] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      if (String(url).includes('/queue')) return new Response(JSON.stringify([{ envelope_id: 'e1', blob: 'UPDATE' }]), { status: 200, headers: { 'content-type': 'application/json' } });
      if (String(url).includes('/ack')) acks.push(JSON.parse(String(init?.body ?? '{}')).envelope_ids);
      return new Response(JSON.stringify({ deleted: 1 }), { status: 200 });
    }) as unknown as typeof fetch;
    const s = await consumeInboundContactUpdates({ owner: { fingerprint: bob.fingerprint, publicKeyArmored: bob.public_key, privateKeyArmored: secrets.get(bob.fingerprint)!.armored, passphrase: secrets.get(bob.fingerprint)!.pass },
      decrypt: async () => ({ envelope: { fingerprint: ann.fingerprint } }), store: buildContactStore(O), relayBase: 'http://relay.test/api/relay', now: () => '2026-12-12T00:00:00.000Z', fetchImpl } as unknown as ConsumeDeps);
    return { polled: s.polled, acked: s.acked, acks };
  };
  store.lockSession(); assert.deepEqual(await poll(), { polled: 1, acked: 0, acks: [] });
  await store.initSessionKey(PASS); assert.deepEqual(await poll(), { polled: 1, acked: 1, acks: [['e1']] });
});
test('somebody at the Gate whose own contact row will not open: the Admit is an error and makes no second row', T, async () => {
  const [ann, bob] = await keys; await fresh(); const a = await store.addContact(O, card('Ann', ann)) as { id: string }; const b = await store.addContact(O, card('Bob', bob)) as { id: string };
  await rawPut({ ...(await rawOf(a.id)), ciphertext: (await rawOf(b.id)).ciphertext }); const before = await raws();
  await assert.rejects(admitGateArrival(O, { ...ann, name: 'Ann' } as never)); assert.deepEqual(await raws(), before);
});

// ---- A Block in the owner's own backup is never lost, however often the backup holds the person. ----
const inBackup = (name: string, k: object, blocked: boolean) => { const c = { name, email: '', ...k, trust_level: 'known', metadata: {} }; return blocked ? { ...c, ...blockPatch(c as never, true) } : c; };
const sealedReport = (list: object[]) => restoreVaultContacts(list, (c, known, tightened) => store.addContactFromProvenRestore(O, c, known, tightened));
const sealedRestore = async (list: object[]) => { assert.deepEqual((await sealedReport(list)).skipped, []); };
const plainImport = (list: object[]) => store.importPlaintextContacts(O, list as never);
const roads: Array<[string, (list: object[]) => Promise<unknown>]> = [['sealed restore', sealedRestore], ['unprotected import', plainImport]];
const refusedAndShown = async (fp: string, why: string, people = 1) => {
  const all = await store.getAllContacts(O);
  assert.equal(admitPerson(all, fp), false, `${why}: mail must be refused`);
  assert.equal((await ask(fp))?.blocked, true, `${why}: the look-up must say blocked`);
  assert.equal(all.length, people, `${why}: one entry per person`);
};
for (const [road, restore] of roads) {
  test(`${road}: a backup that holds one person twice, once blocked, brings them back blocked in either order`, T, async () => {
    const [ann] = await keys; const twin = { ...ann, fingerprint: typed(ann.fingerprint) };
    for (const [order, list] of [['open first', [inBackup('Ann', ann, false), inBackup('Ann typed', twin, true)]], ['blocked first', [inBackup('Ann typed', twin, true), inBackup('Ann', ann, false)]], ['the same spelling twice', [inBackup('Ann', ann, false), inBackup('Ann', ann, true)]]] as const) {
      await fresh(); await restore([...list]); await refusedAndShown(ann.fingerprint, order);
    }
    await fresh(); await restore([inBackup('Ann', ann, false), inBackup('Ann typed', twin, false)]);
    assert.equal((await ask(ann.fingerprint))?.blocked, false, 'CONTROL: nobody is blocked when no entry says so');
  });
  test(`${road}: somebody open on this device and blocked in the backup is blocked, whatever the spelling; a Block here stays`, T, async () => {
    const [ann] = await keys;
    for (const k of [ann, { ...ann, fingerprint: typed(ann.fingerprint) }]) {
      await fresh(); await store.addContact(O, card('Ann', ann)); assert.equal((await ask(ann.fingerprint))?.blocked, false, 'CONTROL: open before');
      await restore([inBackup('Ann old', k, true)]); await refusedAndShown(ann.fingerprint, k.fingerprint);
      assert.equal((await ask(ann.fingerprint))?.name, 'Ann', 'their entry keeps its name');
      await restore([inBackup('Ann old', k, false)]); await refusedAndShown(ann.fingerprint, 'an open entry in a backup opens nobody');
    }
  });
}
test('the unprotected import counts a person it already holds as present, under any spelling, and the Block it took over', T, async () => {
  const [ann, bob] = await keys; await fresh(); await store.addContact(O, card('Ann', ann));
  const r = await plainImport([inBackup('Ann typed', { ...ann, fingerprint: typed(ann.fingerprint) }, true), inBackup('Bob', bob, false)]);
  assert.deepEqual(r, { kept: 1, skipped: 0, alreadyPresent: 1, blockTightened: 1, blockTightenedHere: 1, hiddenAgainHere: 0 });
});
for (const [blocked, inFile] of [[false, false], [true, false], [false, true]] as const) test(`the unprotected import brings working keys back for somebody whose entry here has unreadable ones, under another spelling${blocked ? '; blocked like that entry' : inFile ? '; blocked as the file says' : ''}`, T, async () => {
  const [ann, bob] = await keys; await book({ ...oldRow('0-old', 'old Ann', unreadable(ann)), blocked }, oldRow('1', 'Bob', bob));
  const r = await plainImport([inBackup('Ann', { ...ann, fingerprint: typed(ann.fingerprint) }, inFile)]);
  assert.deepEqual(r, { kept: 1, skipped: 0, alreadyPresent: 0, blockTightened: 0, blockTightenedHere: 0, hiddenAgainHere: 0 });
  const got = await store.getContactByFingerprint(O, ann.fingerprint);
  assert.notEqual(got?.id, '0-old'); assert.equal(got?.pq_kem_public_key, ann.pq_kem_public_key, 'their working keys are here'); assert.equal((await raws()).length, 3);
  assert.equal((await ask(ann.fingerprint))?.blocked, blocked || inFile); assert.equal(admitPerson(await store.getAllContacts(O), ann.fingerprint), !(blocked || inFile));
});
test('the unprotected import: a Block on somebody the file itself brought is not said to have changed somebody who was here', T, async () => {
  const [ann, bob] = await keys; await fresh(); await store.addContact(O, card('Ann', ann));
  const r = await plainImport([inBackup('Ann', ann, false), inBackup('Bob', bob, false), inBackup('Bob again', { ...bob, fingerprint: typed(bob.fingerprint) }, true)]);
  assert.deepEqual(r, { kept: 1, skipped: 0, alreadyPresent: 1, blockTightened: 1, blockTightenedHere: 0, hiddenAgainHere: 0 });
  assert.deepEqual(contactsReportLines(r as never), ['1 contact was already on this device and was kept as it is.', '1 contact blocked in your backup is now blocked on this device too.']);
  await refusedAndShown(bob.fingerprint, 'Bob, twice in the file', 2); assert.equal((await ask(ann.fingerprint))?.blocked, false, 'Ann is as she was');
});
test('the unprotected import counts one person once, however often the file holds them, and says "already here" only about somebody who was', T, async () => {
  const [ann] = await keys; const twin = { ...ann, fingerprint: typed(ann.fingerprint) };
  for (const second of [ann, twin]) {
    await fresh(); await store.addContact(O, card('Ann', ann));
    const here = await plainImport([inBackup('Ann', ann, true), inBackup('Ann again', second, true)]);
    assert.deepEqual([here.alreadyPresent, here.blockTightened, here.blockTightenedHere], [1, 1, 1], 'two rows of the file, one person, one new Block');
    await fresh(); const r = await plainImport([inBackup('Ann', ann, false), inBackup('Ann again', second, true)]);
    assert.deepEqual(r, { kept: 1, skipped: 0, alreadyPresent: 0, blockTightened: 1, blockTightenedHere: 0, hiddenAgainHere: 0 }, 'a new device: one person came back, nobody was here before');
    await refusedAndShown(ann.fingerprint, 'new device');
  }
});
test('the sealed restore says how many people it blocked who were here and open, and only those', T, async () => {
  const [ann, bob, cleo] = await keys; const twin = { ...ann, fingerprint: typed(ann.fingerprint) };
  await fresh(); await store.addContact(O, card('Ann', ann)); await store.addContact(O, card('Cleo', cleo));
  const list = [inBackup('Ann typed', twin, true), inBackup('Bob', bob, true), inBackup('Cleo', cleo, false)];
  const first = await sealedReport(list); assert.deepEqual([first.restored, first.blockTightened, first.skipped], [3, 1, []], 'Ann; Bob was not here, Cleo is open in both');
  assert.equal((await sealedReport(list)).blockTightened, 0, 'the same backup again changes nobody');
});
test('the general add never blocks somebody who is here already: a Block in a file from somebody else does nothing', T, async () => {
  const [ann] = await keys;
  for (const k of [ann, { ...ann, fingerprint: typed(ann.fingerprint) }]) {
    await fresh(); await store.addContact(O, card('Ann', ann)); await store.addContact(O, inBackup('Ann from a file', k, true) as never);
    assert.equal((await ask(ann.fingerprint))?.blocked, false); assert.equal((await store.getAllContacts(O)).length, 1);
  }
});
test('an entry removed at the very moment the backup blocks it: the backup brings them back, blocked, and reports them', T, async () => {
  const [ann] = await keys; await fresh(); const here = await store.addContact(O, card('Ann', ann)) as { id: string };
  let left = -1; let report: Awaited<ReturnType<typeof sealedReport>> | undefined;
  // Held: the first seal of this restore is the Block on the entry that was found. The entry goes before that seal is made.
  const held = await beforeSealing(1, async () => { await store.removeContact(here.id); left = (await raws()).length; }, async () => { report = await sealedReport([inBackup('Ann old', ann, true)]); });
  assert.deepEqual([held, left], [1, 0], 'CONTROL: the entry was gone before its Block was written');
  assert.deepEqual([report?.restored, report?.blockTightened, report?.skipped], [1, 0, []]);
  await refusedAndShown(ann.fingerprint, 'removed in between'); assert.notEqual((await raws())[0].id, here.id, 'a new entry, from the backup');
  assert.equal(await store.getContactBookIntegrity(O), 'ok');
});
/**
 * Runs `run` with `row` written into the book right before the first commit that touches contacts: after every look at the book, and the manifest stays as it was read. Only the unique
 * index can notice it. Returns the name of every error those commits met.
 */
async function slipIn(row: Raw, run: () => Promise<void>): Promise<string[]> {
  const real = IDBDatabase.prototype.transaction; const errors: string[] = []; let slipped = false;
  IDBDatabase.prototype.transaction = function (this: IDBDatabase, ...a: Parameters<IDBDatabase['transaction']>) {
    const write = a[1] === 'readwrite' && [a[0]].flat().includes('contacts');
    if (write && !slipped) { slipped = true; real.call(this, ['contacts'], 'readwrite').objectStore('contacts').put(row); }
    const t = real.apply(this, a);
    if (write) t.addEventListener('error', (e) => { errors.push(String((e.target as IDBRequest).error?.name)); });
    return t;
  } as typeof real;
  try { await run(); } finally { IDBDatabase.prototype.transaction = real; }
  assert.equal(slipped, true, 'CONTROL: nothing was written'); return errors;
}
const lostRaces: Array<[string, boolean, (list: object[]) => Promise<unknown>]> = [
  ['sealed restore', true, async (list) => { const r = await sealedReport(list); return [r.restored, r.blockTightened, r.skipped.length]; }],
  ['unprotected import', true, async (list) => { const r = await plainImport(list); assert.equal(r.alreadyPresent, 0); return [r.kept, r.blockTightened, r.skipped]; }],
  ['general add', false, async (list) => ((await store.addContact(O, list[0] as never)) as { id: string }).id],
];
for (const [road, ownBackup, run] of lostRaces) {
  const verdict = async (answer: unknown, id: string, why: string) => {
    const [ann] = await keys; assert.deepEqual((await raws()).map((r) => r.id), [id], `${why}: one entry, the other tab's`);
    if (ownBackup) { assert.deepEqual(answer, [1, 1, 0], `${why}: came back, one Block reported, nobody refused`); await refusedAndShown(ann.fingerprint, why); }
    else { assert.equal(answer, id); assert.equal((await ask(ann.fingerprint))?.blocked, false, `${why}: a Block in somebody else's file reached her`); }
    assert.equal(await store.getContactBookIntegrity(O), 'ok');
  };
  test(`${road}: another tab adds the person between the last look and the commit: only the Block of the owner's own backup lands`, T, async () => {
    const [ann] = await keys; await fresh(); const other = await store.addContact(O, card('Ann', ann)) as { id: string }; const row = await rawOf(other.id);
    await write('contacts', (o) => { o.delete(other.id); }); await relock(); assert.equal((await raws()).length, 0, 'CONTROL: nobody is here when the look-up runs');
    let answer: unknown; const errors = await slipIn(row, async () => { answer = await run([inBackup('Ann old', ann, true)]); });
    assert.equal(errors[0], 'ConstraintError', 'CONTROL: the commit met the other tab\'s entry'); await verdict(answer, other.id, 'before the commit');
    if (!ownBackup) assert.deepEqual(await raws(), [row], 'the entry was written over');
  });
  test(`${road}: another tab adds the person while the new entry is being sealed: only the Block of the owner's own backup lands`, T, async () => {
    const [ann] = await keys; await fresh(); let other: { id: string } | undefined; let answer: unknown;
    const held = await beforeSealing(1, async () => { assert.equal((await raws()).length, 0, 'CONTROL: nobody was here'); other = await store.addContact(O, card('Ann', ann)) as { id: string }; },
      async () => { answer = await run([inBackup('Ann old', ann, true)]); });
    assert.equal(held, 1, 'CONTROL'); assert.ok(other); await verdict(answer, other.id, 'while sealing');
  });
}
