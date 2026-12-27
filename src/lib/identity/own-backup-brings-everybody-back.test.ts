// src/lib/identity/own-backup-brings-everybody-back.test.ts: the owner's own sealed backup leaves nobody out because of a verify mark. The people are made with the app's own
// steps, exported, sealed to a file, opened, and restored on an empty device through the real restore. Marks from before they named a key are written the way the app wrote them
// then: { owner_verified_at, method }, at the top and in the metadata. Real client-store, real sealing; the database is fake-indexeddb (a test double).
// Run: npx tsx --test src/lib/identity/own-backup-brings-everybody-back.test.ts
import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import * as store from './client-store';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
import { createVaultContents, packVault, unpackVault } from '@/lib/sync/vault';
import { restoreIdentityFromVaultReport } from '@/components/recovery/vaultPassphraseRestore';
import { blockPatch } from '@/lib/contacts/metadata-patches';
import { formatVaultRestoreReport } from '@/lib/contacts/restore-report';
import { ownerHasVerified } from '@/lib/trust/trust-recipe';

const DEVICE = 'everybody-device-passphrase', FILE = 'everybody-file-passphrase';
const OLD = { owner_verified_at: '2026-10-01T09:00:00.000Z', method: 'in_person' };
type Person = Record<string, unknown> & { id: string; name: string; fingerprint: string; trust_level: string; trusted?: boolean; blocked?: boolean; owner_verify?: object; verification?: object; metadata: Record<string, unknown> & { owner_verify?: object; blocked?: boolean; share_settings?: { open_visibility?: boolean } } };
type Report = Awaited<ReturnType<typeof restoreIdentityFromVaultReport>>;

const NAMES = ['Added', 'Verified', 'NewMark', 'OldMark', 'OldestMark', 'OtherKey', 'NoMark', 'BlockedInApp', 'BlockedOldMark', 'BlockedNewMark', 'BlockedInMetadata', 'BlockedAtTop'] as const;
let owner: FixtureOwner;
let people: Person[];     // as they sit in the backup
let file: ArrayBuffer;
let report: Report;
let after: Map<string, Person>;

const bookOf = async () => new Map(((await store.getAllContacts(owner.fingerprint)) as unknown as Person[]).map((c) => [c.name, c]));
const isTrusted = (c: Person) => c.trusted === true || c.trust_level === 'trusted' || c.trust_level === 'verified';
const isBlocked = (c: Person) => c.blocked === true || c.metadata?.blocked === true;
const seal = (contacts: unknown[]) => packVault(createVaultContents(
  owner.identity as never, { classical: owner.classical, pq: owner.pq } as never, { edges: [], contacts } as never,
), FILE);
async function emptyDevice() { store.lockSession(); await store.clearAll('I understand this deletes all keys'); }
async function restore(from: ArrayBuffer): Promise<Report> { return restoreIdentityFromVaultReport((await unpackVault(from, FILE)).contents, FILE); }

before(async () => {
  owner = await mintFixtureOwner('everybody');
  await store.initSessionKey(DEVICE);
  await store.storeIdentity(owner.fingerprint, owner.identity);
  await store.storeKey(owner.fingerprint, owner.classical.privateKey, owner.classical.passphrase);
  await store.storePQKeys(owner.fingerprint, owner.pq);
  for (const name of NAMES) {
    const k = await mintFixtureOwner(name);
    const c = await store.addContact(owner.fingerprint, {
      name, email: '', fingerprint: k.fingerprint, public_key: k.publicKey, pq_kem_public_key: k.identity.post_quantum.kem_public_key, pq_sig_public_key: k.identity.post_quantum.sig_public_key,
      trust_level: 'unverified', metadata: { notes: `about ${name}`, share_settings: { open_visibility: true } },
    } as never);
    if (name === 'Added') continue;
    await store.ownerVerifyContact(c.id, 'in_person', c.fingerprint);
    if (name === 'Verified') continue;
    await store.updateContact(c.id, { trust_level: 'trusted', trusted: true, trusted_since: OLD.owner_verified_at } as never);
    if (name === 'BlockedInApp') await store.updateContact(c.id, ((f: never) => blockPatch(f, true)) as never);
  }
  people = (await store.exportAll(owner.fingerprint, false)).contacts as unknown as Person[];
  const bare = (p: Person) => { delete p.owner_verify; delete p.metadata.owner_verify; delete p.verification; };
  const oldMark = (p: Person) => { bare(p); p.owner_verify = { ...OLD }; p.metadata.owner_verify = { ...OLD }; };
  for (const p of people) {
    if (p.name === 'OldMark' || p.name === 'BlockedOldMark') oldMark(p);
    if (p.name === 'OldestMark') { bare(p); p.verification = { method: 'in_person', verified_at: OLD.owner_verified_at }; }
    if (p.name === 'OtherKey') { oldMark(p); p.metadata.owner_verify = { ...OLD, fingerprint: 'ab'.repeat(32) }; }
    if (p.name === 'NoMark') bare(p);
    if (p.name === 'BlockedOldMark' || p.name === 'BlockedNewMark') { p.blocked = true; p.metadata.blocked = true; } // blocked AND trusted: an unsealed backup leaves this
    if (p.name === 'BlockedInMetadata') p.metadata.blocked = true; // the two flags can disagree in an old row: either one means blocked
    if (p.name === 'BlockedAtTop') p.blocked = true;
  }
  file = await seal(people);
  await emptyDevice();
  report = await restore(file);
  after = await bookOf();
});

test('CONTROL: in the backup these people are what their names say', () => {
  const by = new Map(people.map((p) => [p.name, p]));
  assert.deepEqual([...by.keys()].sort(), [...NAMES].sort());
  for (const n of ['NewMark', 'OldMark', 'OldestMark', 'OtherKey', 'NoMark', 'BlockedOldMark', 'BlockedNewMark', 'BlockedInMetadata', 'BlockedAtTop']) assert.ok(isTrusted(by.get(n)!), `${n} is trusted in the file`);
  for (const n of ['BlockedInApp', 'BlockedOldMark', 'BlockedNewMark', 'BlockedInMetadata', 'BlockedAtTop']) assert.ok(isBlocked(by.get(n)!), `${n} is blocked in the file`);
  assert.equal(isTrusted(by.get('BlockedInApp')!), false, "the app's own Block already took the trust");
  assert.ok(ownerHasVerified(by.get('NewMark') as never) && !ownerHasVerified(by.get('OldMark') as never) && !ownerHasVerified(by.get('OtherKey') as never));
});

test('nobody is left out: everybody in the file is on the new device', () => {
  assert.deepEqual(report.contacts.skipped, []);
  assert.deepEqual([report.contacts.total, report.contacts.restored], [NAMES.length, NAMES.length]);
  assert.deepEqual([...after.keys()].sort(), [...NAMES].sort());
});

test('trusted comes back trusted: with a mark for the key, with an old mark, and with the oldest form; each mark exactly as it was', () => {
  for (const n of ['NewMark', 'OldMark', 'OldestMark']) {
    const was = people.find((p) => p.name === n)!, now = after.get(n)!;
    assert.ok(isTrusted(now) && !isBlocked(now), `${n} is trusted`);
    assert.deepEqual([now.owner_verify, now.metadata.owner_verify, now.verification], [was.owner_verify, was.metadata.owner_verify, was.verification], `${n}: the mark is untouched`);
  }
  assert.deepEqual(after.get('OldMark')!.owner_verify, OLD, 'no key was written into an old mark');
});

test('trust without a mark for this key comes back as known: no trust, no mark, everything else intact; and the owner is told who', () => {
  for (const n of ['OtherKey', 'NoMark']) {
    const now = after.get(n)!;
    assert.deepEqual([now.trust_level, isTrusted(now), now.owner_verify, now.metadata.owner_verify], ['known', false, undefined, undefined], n);
    assert.equal(now.metadata.notes, `about ${n}`, 'the rest of the person is there');
    assert.equal(now.metadata.share_settings?.open_visibility, false, `${n} is not open to them`);
    assert.equal(now.fingerprint, people.find((p) => p.name === n)!.fingerprint);
  }
  assert.deepEqual([...report.contacts.backAsKnown].sort(), ['NoMark', 'OtherKey'], 'exactly these two, nobody else');
  assert.match(formatVaultRestoreReport(report.contacts)!, /^Back as known, not trusted: \w+; \w+\. Your backup doesn't show that you verified the keys you have for them\./);
});

test('a blocked person never comes back trusted or open to them, whatever the mark says, and is not named', () => {
  for (const n of ['BlockedInApp', 'BlockedOldMark', 'BlockedNewMark', 'BlockedInMetadata', 'BlockedAtTop']) {
    const now = after.get(n)!;
    assert.deepEqual([isBlocked(now), now.blocked, now.metadata.blocked], [true, true, true], `${n} is blocked, in both places`);
    assert.equal(isTrusted(now), false, `${n} is not trusted`);
    assert.equal(now.metadata.share_settings?.open_visibility, false, `${n} is not open`);
  }
});

test('people who were not trusted come back as they were, and not open to them even if the file says so', () => {
  for (const n of ['Added', 'Verified']) {
    const was = people.find((p) => p.name === n)!, now = after.get(n)!;
    assert.deepEqual([now.trust_level, isTrusted(now), now.owner_verify], [was.trust_level, false, was.owner_verify], n);
    assert.equal(was.metadata.share_settings?.open_visibility, true, `CONTROL: ${n} is open in the file`);
    assert.equal(now.metadata.share_settings?.open_visibility, false, `${n} is not open to them`);
  }
});

test('somebody trusted keeps the choice the owner made: open stays open', () => {
  for (const n of ['NewMark', 'OldMark', 'OldestMark']) assert.equal(after.get(n)!.metadata.share_settings?.open_visibility, true, n);
});

test('an old mark that came back still does not count for a NEW Trust tap; one Verify tap makes it count', async () => {
  const c = (await bookOf()).get('OldMark')!;
  await store.updateContact(c.id, { trust_level: 'known', trusted: false, trusted_since: null } as never);
  await assert.rejects(store.updateContact(c.id, { trust_level: 'trusted', trusted: true } as never), /verify-before-trust/);
  await store.ownerVerifyContact(c.id, 'in_person', c.fingerprint);
  await store.updateContact(c.id, { trust_level: 'trusted', trusted: true } as never);
  assert.ok(isTrusted((await bookOf()).get('OldMark')!));
});

test('the same file once more on this device: the device\'s own entry wins, so trust taken back stays taken back and nobody is named; somebody missing comes back', async () => {
  const book = await bookOf();
  await store.updateContact(book.get('NewMark')!.id, { trust_level: 'known', trusted: false, trusted_since: null } as never);
  await store.removeContact(book.get('OldestMark')!.id);
  const again = await restore(file);
  const now = await bookOf();
  assert.equal(isTrusted(now.get('NewMark')!), false, 'a backup does not raise trust on the device');
  assert.ok(isTrusted(now.get('OldestMark')!), 'the missing one is back, trusted');
  assert.equal(now.size, NAMES.length, 'nobody twice');
  assert.deepEqual([again.contacts.skipped, again.contacts.backAsKnown], [[], []], 'NoMark and OtherKey were already here as known: not "back", so not named');
});

test('NEG: a mark never helps a key that does not match its fingerprint; that person is refused and named, the rest restore', async () => {
  const good = people.find((p) => p.name === 'OldMark')!, other = people.find((p) => p.name === 'NoMark')!;
  const forged = { ...structuredClone(good), name: 'Forged', public_key: (other as unknown as { public_key: string }).public_key };
  await emptyDevice();
  const r = await restore(await seal([forged, other]));
  assert.deepEqual(r.contacts.skipped, [{ label: 'Forged', reason: 'its key does not match its fingerprint' }]);
  assert.deepEqual([...(await bookOf()).keys()], ['NoMark']);
});

test('NEG: every other road is as strict as before: an ordinary add and a contacts file bring no trust, whatever marks the people carry', async () => {
  await emptyDevice();
  await store.initSessionKey(DEVICE);
  await store.storeIdentity(owner.fingerprint, owner.identity);
  const strip = (p: Person) => { const rest = structuredClone(p) as Record<string, unknown>; for (const k of ['id', 'added_at', 'owner_fingerprint']) delete rest[k]; return rest; };
  const reason = async (p: unknown) => store.addContact(owner.fingerprint, p as never).then(() => 'ALLOWED', (e: { reason?: string }) => e.reason);
  assert.equal(await reason(strip(people.find((p) => p.name === 'OldMark')!)), 'owner-stamp', 'an old mark handed to an ordinary add');
  assert.equal(await reason(strip(people.find((p) => p.name === 'OldestMark')!)), 'verify-before-trust', 'the oldest form on an ordinary add');
  assert.equal(await reason(strip(people.find((p) => p.name === 'NoMark')!)), 'verify-before-trust', 'no mark on an ordinary add');
  assert.equal((await bookOf()).size, 0, 'nothing was stored');
  await store.importPlaintextContacts(owner.fingerprint, people as never);
  const now = await bookOf();
  assert.equal(now.size, NAMES.length, 'a contacts file leaves nobody out either');
  for (const c of now.values()) assert.ok(!isTrusted(c) && !c.owner_verify && !c.metadata.owner_verify, `${c.name}: no trust and no mark from a file`);
});
