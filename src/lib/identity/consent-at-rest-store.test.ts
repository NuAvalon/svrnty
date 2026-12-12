// The owner's CONSENT to be revealed (open_visibility, trust_visibility, the share settings that grant a reveal) is made only by the owner, in the app.
// A plaintext-shape row at rest (healed at unlock) and a plaintext backup file (imported) may carry it, and neither may be able to grant it:
// the real unlock heal and the real import drop every grant and keep every restriction. Real client-store against fake-indexeddb
// (a test double; real-browser behaviour is the e2e specs' job).
//   NODE_PATH=<a fake-indexeddb 6.2.5 copy> npx tsx --test src/lib/identity/consent-at-rest-store.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import * as store from '@/lib/identity/client-store';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { contactRecordToEdge } from '@/lib/trust/contact-edge';
import { consentFromRecord } from '@/lib/contacts/share-settings-patch';

const PASS = 'consent-at-rest-passphrase';
const OWNER = 'dd'.repeat(32);
const GRANTS = { open_visibility: true, trust_visibility: true, per_contact_private: false, share_trusted_circle: true, share_groups: true, share_card: true };

async function keyset(name: string) {
  const pass = 'pw-' + name;
  const { privateKey, publicKey } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime.
    curve: 'ed25519', userIDs: [{ name, email: 'consent@x.test' }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: privateKey });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, public_key: publicKey, pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey) };
}

type Keys = Awaited<ReturnType<typeof keyset>>;
type Row = { id: string; fingerprint?: string; open_visibility?: unknown; trust_visibility?: unknown; metadata?: { share_settings?: Record<string, unknown> } };
const rowOf = async (id: string) => (await store.getAllContacts(OWNER)).find((c) => c.id === id) as unknown as Row | undefined;
const rowByFp = async (fp: string) => (await store.getAllContacts(OWNER)).find((c) => c.fingerprint === fp) as unknown as Row | undefined;
const shareOf = (r: Row | undefined) => (r?.metadata?.share_settings ?? {}) as Record<string, unknown>;

function putRaw(raw: Record<string, unknown>): Promise<void> {
  return new Promise<void>((res, rej) => {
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
}

const planted = (id: string, k: Keys, extra: Record<string, unknown> = {}, share: Record<string, unknown> = GRANTS) => ({
  id, owner_fingerprint: OWNER, added_at: '2026-08-01T00:00:00.000Z', version: 0,
  name: 'Planted ' + id, email: id + '@x.test', ...k, trust_level: 'known',
  open_visibility: true, trust_visibility: true,
  metadata: { share_settings: { ...share }, notes: 'n' },
  ...extra,
});

let A: Keys;
let B: Keys;
let C: Keys;
before(async () => {
  await store.initSessionKey(PASS);
  await store.storeKey(OWNER, 'armored-private-key-placeholder', PASS);
  A = await keyset('Consent A');
  B = await keyset('Consent B');
  C = await keyset('Consent C');
});

const closed = (r: Row | undefined, why: string) => {
  assert.ok(r, `${why}: the row opens`);
  const e = contactRecordToEdge(r as never) as unknown as Record<string, unknown>;
  assert.equal(e.open_visibility, false, `${why}: edge open_visibility`);
  assert.equal(e.trust_visibility, false, `${why}: edge trust_visibility`);
  assert.equal(consentFromRecord(r as never).openVisibility, false, `${why}: consent reader open`);
  const ss = shareOf(r);
  for (const key of ['open_visibility', 'trust_visibility', 'share_trusted_circle', 'share_groups']) assert.notEqual(ss[key], true, `${why}: share_settings.${key}`);
  assert.notEqual(r.open_visibility, true, `${why}: top-level open_visibility`);
  assert.notEqual(r.trust_visibility, true, `${why}: top-level trust_visibility`);
};

test('the unlock heal seals a planted plaintext row with every consent grant off, and counts what it dropped', async () => {
  await putRaw(planted('heal-1', A));
  store.lockSession();
  await store.initSessionKey(PASS);
  const r = await rowOf('heal-1');
  closed(r, 'healed row');
  const rep = store.getUnlockHealReport();
  assert.equal(rep.rowsStripped >= 1, true, 'the heal counted the row');
  assert.equal(rep.fieldsStripped >= 6, true, `the heal counted the consent fields (got ${rep.fieldsStripped})`);
});

test('the unlock heal keeps a restriction the row carries (private stays private)', async () => {
  await putRaw(planted('heal-2', B, {}, { ...GRANTS, per_contact_private: true }));
  store.lockSession();
  await store.initSessionKey(PASS);
  const r = await rowOf('heal-2');
  closed(r, 'healed row with a restriction');
  assert.equal(shareOf(r).per_contact_private, true, 'per_contact_private survives the heal');
});

test('the unlock heal does not let a planted top-level per_contact_private: false hide a nested restriction', async () => {
  const k = await keyset('Consent D');
  await putRaw(planted('heal-3', k, { per_contact_private: false }, { ...GRANTS, per_contact_private: true }));
  store.lockSession();
  await store.initSessionKey(PASS);
  const r = await rowOf('heal-3');
  closed(r, 'healed row with a planted top-level private: false');
  assert.equal(contactRecordToEdge(r as never).per_contact_private, true, 'the edge still reads the contact as private');
  assert.equal(consentFromRecord(r as never).perContactPrivate, true, 'and so does the consent reader');
});

test('the plaintext import lands a contact with every consent grant off', async () => {
  const rec = { ...planted('imp-1', C), id: 'file-id' } as unknown as store.ContactRecord;
  const rep = await store.importPlaintextContacts(OWNER, [rec]);
  assert.equal(rep.kept, 1, 'the contact was added');
  closed(await rowByFp(C.fingerprint), 'imported row');
});

test('CONTROL: consent the owner sets in the app AFTER unlock is not stripped by the next unlock', async () => {
  const r = await rowByFp(C.fingerprint);
  assert.ok(r, 'the imported row is there');
  await store.updateContact(r.id, { metadata: { ...(r.metadata ?? {}), share_settings: { ...shareOf(r), share_groups: true } } } as never);
  assert.equal(shareOf(await rowOf(r.id)).share_groups, true, 'the owner\'s own change is stored');
  store.lockSession();
  await store.initSessionKey(PASS);
  assert.equal(shareOf(await rowOf(r.id)).share_groups, true, 'the next unlock leaves the owner\'s own change alone (the row is already sealed)');
});
