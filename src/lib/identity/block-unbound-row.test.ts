// src/lib/identity/block-unbound-row.test.ts
// A contact row stored by an older build can hold a fingerprint that no longer binds to its key. The store refuses every update of such a row, so a Block click could not even set
// the blocked flag. The one exception: an update that is EXACTLY the Block patch applied to the row the write read. Everything else on such a row stays refused (a rename, a key change,
// trust up, an Unblock, a nested change riding along). The real store gates (assertFingerprintUnchanged, the binding check, verify-before-trust) run in finalizeContactUpdate.
// Run: npx tsx --test src/lib/identity/block-unbound-row.test.ts
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { mintCanonicalFingerprint } from '@/lib/identity/fingerprint';
import { generatePQKeypairBundle, uint8ToBase64 } from '@/lib/crypto/pq';
import { finalizeContactUpdate, mergeContactUpdate, type ContactRecord } from '@/lib/identity/client-store';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { admitContact } from '@/lib/trust/admit-contact';
import { blockWithLatch } from '@/lib/trust/block-latch';
import { applyBlockSuppression, type SuppressionStoreSeam } from '@/lib/trust/block-suppression';
import { makeUpdate } from '@/lib/trust/suppression-restore';
import { emptySuppression, type SuppressionRecord } from '@/lib/trust/suppression';

const OWNER = 'f'.repeat(64);

async function identity(name: string): Promise<ContactRecord> {
  const passphrase = `pw-${name}`;
  const { privateKey, publicKey } = await generateKey({ type: 'ecc', curve: 'ed25519Legacy', userIDs: [{ name, email: `${name}@t.test` }], passphrase, format: 'armored' });
  const decrypted = await decryptKey({ privateKey: await readPrivateKey({ armoredKey: privateKey }), passphrase });
  const pq = generatePQKeypairBundle();
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: decrypted, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return {
    id: `c-${name}`, owner_fingerprint: OWNER, fingerprint, name, email: `${name}@t.test`, public_key: publicKey, trust_level: 'unverified', added_at: '2026-01-01T00:00:00Z',
    pq_kem_public_key: uint8ToBase64(pq.kem.publicKey), pq_sig_public_key: uint8ToBase64(pq.signing.publicKey),
    metadata: { notes: 'kept', share_settings: { open_visibility: true, other: 1 } },
  } as unknown as ContactRecord;
}

let ann: ContactRecord; // a bound row
let mallory: ContactRecord;
let unbound64: ContactRecord; // keyed, its 64-hex fingerprint is another identity's: does not bind to its key
let unbound40: ContactRecord; // keyed, an old 40-hex fingerprint: does not bind
before(async () => {
  [ann, mallory] = [await identity('ann'), await identity('mallory')];
  unbound64 = { ...ann, id: 'c-u64', fingerprint: mallory.fingerprint };
  unbound40 = { ...ann, id: 'c-u40', fingerprint: 'ab'.repeat(20) };
});

const merged = (row: ContactRecord, patch: Partial<ContactRecord>): ContactRecord => mergeContactUpdate(row, patch);
const refusedBinding = async (row: ContactRecord, next: ContactRecord): Promise<void> => {
  await assert.rejects(() => finalizeContactUpdate(row, next), (e: unknown) => (e as { code?: string; reason?: string }).code === 'contact-update-refused' && (e as { reason?: string }).reason === 'binding');
};

test('U1 Block on an unbound 64-hex row is saved: the flag is set in both places and the inbound gate refuses the row', async () => {
  const out = await finalizeContactUpdate(unbound64, merged(unbound64, blockPatch(unbound64, true)));
  assert.equal((out as { blocked?: boolean }).blocked, true);
  assert.equal((out.metadata as { blocked?: boolean }).blocked, true);
  assert.equal(admitContact(out), false);
  assert.equal(out.trust_level, 'unverified');
  assert.equal((out.metadata as { share_settings: { open_visibility: boolean } }).share_settings.open_visibility, false);
});

test('U2 Block on an unbound 40-hex row is saved the same way', async () => {
  const out = await finalizeContactUpdate(unbound40, merged(unbound40, blockPatch(unbound40, true)));
  assert.equal(admitContact(out), false);
  assert.equal((out as { blocked?: boolean }).blocked, true);
});

test('U3 NEG: the Block patch plus ONE other change is still refused (a rename, an email, a key, the fingerprint is not touched)', async () => {
  for (const extra of [{ name: 'Renamed' }, { email: 'x@y.test' }, { public_key: mallory.public_key }, { pq_kem_public_key: mallory.pq_kem_public_key }, { notes: 'n' } as unknown as Partial<ContactRecord>]) {
    await refusedBinding(unbound64, merged(unbound64, { ...blockPatch(unbound64, true), ...extra }));
  }
});

test('U4 NEG: a change that rides inside the nested metadata is refused (the comparison is deep, not shallow)', async () => {
  const p = blockPatch(unbound64, true) as { metadata: Record<string, unknown> };
  await refusedBinding(unbound64, merged(unbound64, { metadata: { ...p.metadata, notes: 'changed' } } as unknown as Partial<ContactRecord>));
  await refusedBinding(unbound64, merged(unbound64, { ...blockPatch(unbound64, true), metadata: { ...p.metadata, share_settings: { open_visibility: false, other: 2 } } } as unknown as Partial<ContactRecord>));
});

test('U5 NEG: trust up on an unbound row is refused, with or without the flag', async () => {
  await refusedBinding(unbound64, merged(unbound64, { trust_level: 'trusted', trusted: true } as unknown as Partial<ContactRecord>));
  await refusedBinding(unbound64, merged(unbound64, { ...blockPatch(unbound64, true), trust_level: 'trusted' } as unknown as Partial<ContactRecord>));
});

test('U6 NEG: an Unblock of an unbound blocked row stays refused, and so does a demotion alone', async () => {
  const blockedRow = await finalizeContactUpdate(unbound64, merged(unbound64, blockPatch(unbound64, true)));
  await refusedBinding(blockedRow, merged(blockedRow, blockPatch(blockedRow, false)));
  await refusedBinding(unbound64, merged(unbound64, { trust_level: 'unverified', trusted: false, trusted_since: null } as unknown as Partial<ContactRecord>));
});

test('U7 NEG: the comparison is against the row the write READ, not a record the caller hands in', async () => {
  // existing = what the store read; a caller-built "next" computed from a DIFFERENT (older, flagged-looking) copy does not equal blockPatch of the stored row
  const callerCopy = { ...unbound64, name: 'A different copy' } as ContactRecord;
  await refusedBinding(unbound64, merged(callerCopy, blockPatch(callerCopy, true)));
});

test('U8 CONTROL: a bound row is unchanged by this: a rename passes, a Block passes', async () => {
  const renamed = await finalizeContactUpdate(ann, merged(ann, { name: 'Ann Two' }));
  assert.equal(renamed.name, 'Ann Two');
  const blocked = await finalizeContactUpdate(ann, merged(ann, blockPatch(ann, true)));
  assert.equal(admitContact(blocked), false);
});

test('U9 CONTROL: a bound row whose key is replaced is still refused (the binding check itself is not weakened)', async () => {
  await refusedBinding(ann, merged(ann, { public_key: mallory.public_key, pq_kem_public_key: mallory.pq_kem_public_key, pq_sig_public_key: mallory.pq_sig_public_key } as Partial<ContactRecord>));
});

// ---- the real Block path, composed from its real parts with in-memory ports (no store to plant an unbound row into) ----
function recordStore(): { store: SuppressionStoreSeam; current: () => SuppressionRecord } {
  let value: SuppressionRecord = emptySuppression();
  let writes = 0;
  return {
    store: { updateSuppression: () => makeUpdate<SuppressionRecord>({ read: async () => ({ token: writes, held: { state: 'ok', value } }), commit: async (_t, v) => { value = v; writes += 1; return true; } }) },
    current: () => value,
  };
}

async function blockOnScreen(row: ContactRecord): Promise<{ saved: ContactRecord | null; latched: string[]; record: SuppressionRecord; finished: boolean }> {
  const latched: string[] = [];
  const m = recordStore();
  let saved: ContactRecord | null = null;
  const r = await blockWithLatch({
    peerDurableId: row.fingerprint,
    pairIdFor: async (id) => `pair:${id}`,
    latch: { setLatched: async (pair: string) => { latched.push(pair); } } as never,
    writeBlockFlag: async () => { saved = await finalizeContactUpdate(row, mergeContactUpdate(row, blockPatch(row, true))); },
    applySuppression: () => applyBlockSuppression(OWNER, row.fingerprint, true, m.store),
    dropOutbound: async () => undefined,
  });
  return { saved, latched, record: m.current(), finished: r.finished };
}

test('U10 the Block path on an unbound 64-hex row ends with the flag set, the latch, the record entry, and the inbound gate refusing', async () => {
  const r = await blockOnScreen(unbound64);
  assert.ok(r.saved);
  assert.equal(admitContact(r.saved), false);
  assert.deepEqual(r.latched, [`pair:${mallory.fingerprint}`]);
  assert.deepEqual(r.record.persons, [mallory.fingerprint]);
  assert.equal(r.finished, true);
});

test('U11 the Block path on an unbound 40-hex row ends with the flag alone: no latch, no record entry, the inbound gate refusing', async () => {
  const r = await blockOnScreen(unbound40);
  assert.ok(r.saved);
  assert.equal(admitContact(r.saved), false);
  assert.deepEqual(r.latched, []);
  assert.deepEqual(r.record.persons, []);
  assert.equal(r.finished, true);
});

// A check that THROWS: a truthy non-string fingerprint makes fingerprintMatchesKey throw (normalizeFingerprintHex calls toLowerCase on it) before its own try block. The old behaviour (the thrown error reaches
// the caller as it is) stays for every write except the exact Block.
const throwing = (row: ContactRecord): ContactRecord => ({ ...row, fingerprint: 12345 as unknown as string } as ContactRecord);
const notARefusal = (e: unknown): boolean => (e as { code?: string }).code !== 'contact-update-refused' && !(e instanceof Error && e.name === 'ContactUpdateRefused');

test('U12 a binding check that THROWS does not stop the exact Block: it is saved and the inbound gate refuses the row', async () => {
  const row = throwing(unbound64);
  await assert.rejects(() => finalizeContactUpdate(row, merged(row, { name: 'x' })), notARefusal, 'precondition: the check really throws on this row');
  const out = await finalizeContactUpdate(row, merged(row, blockPatch(row, true)));
  assert.equal(admitContact(out), false);
});

test('U13 NEG: a throwing check keeps its OWN error for every other write (a rename, trust up, Block plus a change): never the binding refusal text', async () => {
  const row = throwing(unbound64);
  for (const patch of [{ name: 'Renamed' }, { trust_level: 'trusted', trusted: true }, { ...blockPatch(row, true), name: 'Renamed' }] as Array<Partial<ContactRecord>>) {
    await assert.rejects(() => finalizeContactUpdate(row, merged(row, patch)), notARefusal);
  }
});
