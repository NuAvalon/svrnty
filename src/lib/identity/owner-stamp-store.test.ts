// The owner's verify stamp enters the store through ONE named entry. Every other way a stamp (or the other owner-made state: the trust grant,
// the mutual fields, distress) reaches a stored row is either refused (an in-app caller) or dropped (hostile input, the unlock heal).
// Runs the real client-store against fake-indexeddb (a test double; real-browser behaviour is the e2e specs' job).
//   NODE_PATH=<a fake-indexeddb 6.2.5 copy> npx tsx --test src/lib/identity/owner-stamp-store.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { ownerHasVerified, currentFingerprintOf } from '@/lib/trust/trust-recipe';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';

// New names are read off the namespace so a missing one fails ITS test, not the whole file.
const S = store as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;

// What a test reads off a stored row: only the fields it asserts on.
type Row = {
  name?: string; fingerprint?: string; trust_level?: string; trusted?: unknown; owner_verify?: unknown; distress_inbound?: unknown; they_trust?: unknown;
  mutual?: { reciprocal?: unknown; they_trust_me?: unknown };
  metadata?: { owner_verify?: unknown; distress_inbound?: unknown; they_trust?: unknown; notes?: string; share_settings?: unknown; tags?: unknown; connection_method?: string };
  enc_version?: unknown;
};

const PASS = 'owner-stamp-store-passphrase';
const OWNER = 'cc'.repeat(32);

async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'stamp@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}

const STAMP = (fp: string) => ({ owner_verified_at: '2026-12-01T00:00:00.000Z', method: 'in_person', fingerprint: fp });
const rowOf = async (id: string) => (await store.getAllContacts(OWNER)).find((c) => c.id === id);
const plainAdd = (k: Awaited<ReturnType<typeof keyset>>, extra: Record<string, unknown> = {}) =>
  store.addContact(OWNER, { name: 'Plain', email: '', ...k, trust_level: 'known', metadata: { connection_method: 'manual' }, ...extra } as never);
const reasonOf = async (p: Promise<unknown>) => { try { await p; return 'ALLOWED'; } catch (e) { return (e as { reason?: string }).reason ?? `ERR ${(e as Error).message.slice(0, 60)}`; } };

let A: Awaited<ReturnType<typeof keyset>>;
let B: Awaited<ReturnType<typeof keyset>>;
before(async () => {
  await store.initSessionKey(PASS);
  A = await keyset('Stamp A');
  B = await keyset('Stamp B');
});

// ---------- create sink (addContact) ----------
test('CONTROL: a plain add with no stamp lands, unverified', async () => {
  const c = await plainAdd(A);
  const r = await rowOf(c.id);
  assert.ok(r);
  assert.equal(ownerHasVerified(contactRecordToEdge(r)), false);
});

test('an in-app caller handing addContact a stamp (top level or in metadata) is REFUSED loudly, nothing stored', async () => {
  const before = (await store.getAllContacts(OWNER)).length;
  assert.equal(await reasonOf(plainAdd(B, { owner_verify: STAMP(B.fingerprint) })), 'owner-stamp');
  assert.equal(await reasonOf(plainAdd(B, { metadata: { owner_verify: STAMP(B.fingerprint) } })), 'owner-stamp');
  assert.equal((await store.getAllContacts(OWNER)).length, before, 'a refused add stores nothing');
});

test('the proven-restore entry keeps a stamp (the owner\'s own vault carries them by design)', async () => {
  const k = await keyset('Stamp Restore');
  assert.equal(typeof S.addContactFromProvenRestore, 'function', 'the restore entry exists');
  const c = (await S.addContactFromProvenRestore(OWNER, { name: 'Restored', email: '', ...k, trust_level: 'trusted', trusted: true, owner_verify: STAMP(k.fingerprint), metadata: {} })) as { id: string };
  const r = await rowOf(c.id);
  assert.ok(r && ownerHasVerified(contactRecordToEdge(r)), 'the restored stamp counts for its own key');
});

// ---------- update sink (updateContact / updateContactIf) ----------
test('an update that SETS a stamp is REFUSED loudly (object form, function form, metadata form, updateContactIf)', async () => {
  const k = await keyset('Stamp Upd');
  const c = await plainAdd(k);
  assert.equal(await reasonOf(store.updateContact(c.id, { owner_verify: STAMP(k.fingerprint) } as never)), 'owner-stamp');
  assert.equal(await reasonOf(store.updateContact(c.id, ((f: Row) => ({ metadata: { ...f.metadata, owner_verify: STAMP(k.fingerprint) } })) as never)), 'owner-stamp');
  assert.equal(await reasonOf(store.updateContactIf(c.id, () => ({ owner_verify: STAMP(k.fingerprint) }) as never)), 'owner-stamp');
  assert.equal(ownerHasVerified(contactRecordToEdge((await rowOf(c.id))!)), false, 'still unverified');
});

test('CONTROL: editing a verified contact (stamp byte-equal) still works, and the stamp survives', async () => {
  const k = await keyset('Stamp Keep');
  const c = await plainAdd(k);
  assert.equal(typeof S.ownerVerifyContact, 'function', 'the named entry exists');
  await S.ownerVerifyContact(c.id, 'in_person', currentFingerprintOf(c));
  await store.updateContact(c.id, { name: 'Renamed' } as never);
  const r = (await rowOf(c.id))!;
  assert.equal(r.name, 'Renamed');
  assert.equal(ownerHasVerified(contactRecordToEdge(r)), true);
});

// ---------- the named entry ----------
test('ownerVerifyContact(id, method) takes NO stamp: it writes one for the HELD record\'s own fingerprint', async () => {
  const k = await keyset('Stamp Entry');
  const c = await plainAdd(k);
  await S.ownerVerifyContact(c.id, 'other_channel', currentFingerprintOf(c));
  const r = (await rowOf(c.id))! as Row;
  const stamp = (r.owner_verify ?? r.metadata?.owner_verify) as { fingerprint?: string; method?: string } | undefined;
  assert.equal(stamp?.fingerprint, currentFingerprintOf(r).toLowerCase());
  assert.equal(stamp?.method, 'other_channel');
  assert.equal(ownerHasVerified(contactRecordToEdge(r)), true);
});

test('ownerVerifyContact on an id the store does not hold writes nothing and throws no stamp onto another row', async () => {
  const k = await keyset('Stamp Other');
  const other = await plainAdd(k);
  await reasonOf(S.ownerVerifyContact('no-such-id', 'in_person', ''));
  assert.equal(ownerHasVerified(contactRecordToEdge((await rowOf(other.id))!)), false);
});

test('a keyless row cannot be verified (no key to check), and nothing is stamped', async () => {
  const c = await store.addContact(OWNER, { name: 'Keyless', email: '', trust_level: 'known', metadata: {} } as never);
  const reason = await reasonOf(S.ownerVerifyContact(c.id, 'in_person', currentFingerprintOf(c)));
  assert.match(reason, /fingerprint/);
  const r = (await rowOf(c.id)) as Row;
  assert.ok(r && !r.owner_verify && !r.metadata?.owner_verify);
});

test('verifying keeps every other metadata key the held record carries', async () => {
  const k = await keyset('Stamp Meta');
  const c = await plainAdd(k, { metadata: { connection_method: 'manual', share_settings: { per_contact_private: true }, tags: ['t1'] } });
  await S.ownerVerifyContact(c.id, 'in_person', currentFingerprintOf(c));
  const r = (await rowOf(c.id)) as Row;
  assert.deepEqual(r.metadata?.share_settings, { per_contact_private: true, know_choice: 'pending', know_origin: 'owner' }, 'the held flag is kept; the start rule adds the choice and the road');
  assert.deepEqual(r.metadata?.tags, ['t1']);
  assert.equal(r.metadata?.connection_method, 'manual');
  assert.ok(r.metadata?.owner_verify, 'and the stamp is in the metadata too');
});

// ---------- hostile input: a card that says trusted + stamp + mutual lands KNOWN ----------
test('NEG: a hostile file row {trusted + stamp + mutual + distress} lands KNOWN, no stamp, the rest intact', async () => {
  const k = await keyset('Stamp Hostile');
  const hostile = {
    name: 'Hostile', email: 'h@x.test', ...k, tags: ['keep-me'],
    trust_level: 'trusted', trusted: true, trusted_since: '2026-01-01T00:00:00Z', verified_at: '2026-01-01T00:00:00Z',
    owner_verify: STAMP(k.fingerprint), distress_inbound: true,
    mutual: { they_trust_me: true, last_sync: '2026-01-01T00:00:00Z', reciprocal: true }, they_trust: true,
    metadata: { owner_verify: STAMP(k.fingerprint), distress_inbound: true, they_trust: true, notes: 'keep-notes' },
  };
  const c = await store.addContact(OWNER, store.contactFromPlaintextBackup(hostile as never) as never);
  const r = (await rowOf(c.id))! as Row;
  assert.equal(r.trust_level, 'known');
  assert.equal(ownerHasVerified(contactRecordToEdge(r)), false);
  assert.equal(r.owner_verify, undefined);
  assert.equal(r.metadata?.owner_verify, undefined);
  assert.equal(r.trusted, undefined);
  assert.equal(r.mutual?.reciprocal === true || r.mutual?.they_trust_me === true, false, 'no planted mutual');
  assert.ok(!r.they_trust && !r.metadata?.they_trust, 'no planted they_trust');
  assert.ok(!r.distress_inbound && !r.metadata?.distress_inbound, 'no planted distress');
  assert.equal(r.name, 'Hostile');
  assert.equal(r.metadata?.notes, 'keep-notes', 'the rest of the row is intact');
});

// ---------- the unlock heal ----------
test('NEG: the unlock heal seals a plaintext row WITHOUT stamp, trust grant, mutual, distress; the rest is intact', async () => {
  const OLD_BOOK = 'd1'.repeat(32); // an owner whose contacts were never sealed: the only book in which a plaintext row counts
  const k = await keyset('Stamp Heal');
  await store.storeKey(OLD_BOOK, 'armored-private-key-placeholder', PASS); // makes this owner verifiable at the next unlock
  const id = 'plaintext-heal-row-1';
  const raw = {
    id, owner_fingerprint: OLD_BOOK, added_at: '2026-08-01T00:00:00.000Z', version: 0,
    name: 'Heal Me', email: 'heal@x.test', ...k, tags: ['keep-me'],
    trust_level: 'trusted', trusted: true, trusted_since: '2026-08-02T00:00:00Z', owner_verify: STAMP(k.fingerprint), distress_inbound: true,
    mutual: { they_trust_me: true, last_sync: null, reciprocal: true },
    metadata: { owner_verify: STAMP(k.fingerprint), distress_inbound: true, notes: 'keep-notes' },
  };
  await new Promise<void>((res, rej) => {
    const open = indexedDB.open('svrnty', 5);
    open.onerror = () => rej(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction('contacts', 'readwrite');
      tx.objectStore('contacts').put(raw);
      tx.oncomplete = () => { db.close(); res(); };
      tx.onerror = () => rej(tx.error);
    };
  });
  store.lockSession();
  await store.initSessionKey(PASS); // the heal runs here
  const sealed = await new Promise<Row>((res, rej) => {
    const open = indexedDB.open('svrnty', 5);
    open.onerror = () => rej(open.error);
    open.onsuccess = () => { const g = open.result.transaction('contacts').objectStore('contacts').get(id); g.onsuccess = () => { open.result.close(); res(g.result); }; g.onerror = () => rej(g.error); };
  });
  assert.ok(sealed?.enc_version, 'the heal sealed the row');
  // Counted, not shown. The count is for a test or a log line; no screen reads it.
  // 8 = owner_verify, trusted, trusted_since, mutual, distress_inbound (top level) + the grant (trust_level) + owner_verify, distress_inbound (metadata).
  assert.deepEqual(store.getUnlockHealReport(), { rowsStripped: 1, fieldsStripped: 8 });
  const r = (await store.getAllContacts(OLD_BOOK)).find((c) => c.id === id) as Row;
  assert.ok(r, 'the healed row opens');
  assert.equal(ownerHasVerified(contactRecordToEdge(r)), false, 'no stamp survived');
  assert.equal(r.owner_verify, undefined);
  assert.equal(r.metadata?.owner_verify, undefined);
  assert.ok(r.trust_level !== 'trusted' && r.trust_level !== 'verified' && !r.trusted, 'no trust grant survived');
  assert.ok(!r.distress_inbound && !r.metadata?.distress_inbound, 'no distress survived');
  assert.ok(!(r.mutual?.reciprocal || r.mutual?.they_trust_me), 'no mutual survived');
  assert.equal(r.name, 'Heal Me');
  assert.equal(r.fingerprint, k.fingerprint);
  assert.equal(r.metadata?.notes, 'keep-notes', 'the rest of the row is intact');
});
