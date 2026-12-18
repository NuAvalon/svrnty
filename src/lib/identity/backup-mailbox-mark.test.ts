// Run: npx tsx --test src/lib/identity/backup-mailbox-mark.test.ts
// A plain backup file carries no signature, so it can't say that a contact's mailbox block came from a signed card. The real store, in memory.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import type { ContactRecord } from './client-store';
import { mailboxPublicOf, peerDeviceMailbox, type DeviceMailboxPublic } from './device-mailbox';
import { knownCardBackfill } from '../contacts/known-card-backfill';
import { generateMailboxKeypair, toPublicKeys } from '../crypto/mailbox-keys';
import { mintFixtureOwner } from './owner-keys-test-fixture';

const block = (): DeviceMailboxPublic => mailboxPublicOf(toPublicKeys(generateMailboxKeypair()));
const marked = (b: DeviceMailboxPublic) => ({ ...b, sealed: true as const });

async function owner(): Promise<string> {
  const o = await mintFixtureOwner('Owner');
  store.lockSession();
  await store.initSessionKey('a passphrase for this test');
  await store.storeIdentity(o.fingerprint, o.identity);
  await store.storeKey(o.fingerprint, o.classical.privateKey, o.classical.passphrase);
  return o.fingerprint;
}

async function row(label: string, device_mailbox?: unknown): Promise<ContactRecord> {
  const p = await mintFixtureOwner(label);
  const id = p.identity as { identity: { public_key: string }; post_quantum?: { kem_public_key?: string; sig_public_key?: string } };
  const rec: Record<string, unknown> = {
    name: label, email: '', fingerprint: p.fingerprint, public_key: id.identity.public_key, trust_level: 'known',
    pq_kem_public_key: id.post_quantum?.kem_public_key, pq_sig_public_key: id.post_quantum?.sig_public_key,
  };
  if (device_mailbox !== undefined) rec.device_mailbox = device_mailbox;
  return rec as unknown as ContactRecord;
}

const held = async (me: string, fp: string): Promise<ContactRecord> => {
  const c = await store.getContactByFingerprint(me, fp);
  assert.ok(c, 'the contact is in the book');
  return c;
};

test('BM1 a marked block in a plain backup is kept without the mark: nothing is sealed to it, and the real marked card takes its place', async () => {
  const me = await owner();
  const planted = block();
  const real = block();
  const c = await row('Planted', marked(planted));
  assert.equal((await store.importPlaintextContacts(me, [c])).kept, 1);
  const before = await held(me, c.fingerprint);
  assert.deepEqual(before.device_mailbox, planted, 'the block without the mark');
  assert.equal(peerDeviceMailbox(before), null, 'no place to seal to');
  await store.updateContact(before.id, (h) => knownCardBackfill(h, { pq: null, deviceMailbox: marked(real), authorityPin: null }) ?? {});
  assert.equal(peerDeviceMailbox(await held(me, c.fingerprint))?.fp, real.mailbox_fp, 'the card won');
});

test('BM2 a value that only looks like a mark goes too, and so does anything else inside the block', async () => {
  const me = await owner();
  for (const odd of ['true', 1, {}, [true]]) {
    const b = block();
    const c = await row('Odd', { ...b, sealed: odd, note: 'x' });
    await store.importPlaintextContacts(me, [c]);
    assert.deepEqual((await held(me, c.fingerprint)).device_mailbox, b, JSON.stringify(odd));
  }
});

test('BM3 CONTROL: an unmarked block in the file stays as it is', async () => {
  const me = await owner();
  const b = block();
  const c = await row('Plain', b);
  await store.importPlaintextContacts(me, [c]);
  assert.deepEqual((await held(me, c.fingerprint)).device_mailbox, b);
});

test('BM4 a block that does not match itself is left out, and the person is still kept', async () => {
  const me = await owner();
  const a = block();
  const b = block();
  for (const bad of [{ ...a, mailbox_fp: b.mailbox_fp, sealed: true }, { ...a, mailbox_x25519_pk: b.mailbox_x25519_pk }, {}, 'text', 7, null]) {
    const c = await row('Broken', bad);
    assert.equal((await store.importPlaintextContacts(me, [c])).kept, 1, JSON.stringify(bad)?.slice(0, 40));
    assert.equal('device_mailbox' in (await held(me, c.fingerprint)), false);
  }
});

test('BM5 somebody already in the book keeps the marked block they have', async () => {
  const me = await owner();
  const real = block();
  const c = await row('Known', marked(real));
  await store.addContact(me, c);
  await store.importPlaintextContacts(me, [{ ...c, device_mailbox: marked(block()) } as ContactRecord]);
  assert.equal(peerDeviceMailbox(await held(me, c.fingerprint))?.fp, real.mailbox_fp);
});
