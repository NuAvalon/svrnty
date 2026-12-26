import 'fake-indexeddb/auto';
import '../trust/piece2-genesis-register';
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { readFileSync } from 'node:fs';
import { BrowserIdentity } from './browser-identity';
import { mintFixtureOwner, type FixtureOwner } from './owner-keys-test-fixture';
import * as store from './client-store';
import { blockContactWithSets, removeContactWithLatch, setContactBlocked } from '../trust/block-latch-wiring';
import { applyBlockSuppression } from '../trust/block-suppression';
import { admitContact } from '../trust/admit-contact';
import { rowBlocksPerson } from '../trust/admit-person';
import { emptySuppression, isPartySuppressed, type SuppressionRecord } from '../trust/suppression';
import { createVaultContents, packVault, unpackVault } from '../sync/vault';
import { restoreIdentityFromVaultReport } from '@/components/recovery/vaultPassphraseRestore';

const pass = 'local test device passphrase';
let owner: string, first: FixtureOwner, second: FixtureOwner;
const key = () => 'suppression:' + owner;
const manifest = () => 'contact_manifest:' + owner;
const list = () => store.getSuppressionRecord(owner);
const card = (p: FixtureOwner) => ({
  fingerprint: p.fingerprint, name: 'contact', email: '', public_key: p.publicKey, trust_level: 'known',
  pq_kem_public_key: p.identity.post_quantum.kem_public_key, pq_sig_public_key: p.identity.post_quantum.sig_public_key,
});
const add = (p: FixtureOwner, blocked = false) => store.addContact(owner, { ...card(p), metadata: { blocked } });
const block = (row: store.ContactRecord) => setContactBlocked(owner, row.fingerprint, true,
  () => blockContactWithSets(owner, row.id, row.fingerprint));
const unblock = (row: store.ContactRecord) => setContactBlocked(owner, row.fingerprint, false,
  () => store.unblockPerson(owner, row.id));
const contains = (r: SuppressionRecord | null, p: FixtureOwner) => r?.persons.includes(p.fingerprint) === true;

async function signup() {
  const app = new BrowserIdentity();
  const p = await app.prepareIdentity({ name: 'owner', email: '' });
  const words = p.seedPhrase.split(' ');
  owner = p.fingerprint;
  await app.commitIdentity(p, p.positions.map(index => ({ index, word: words[index] })), pass);
}

function request<T>(r: IDBRequest<T>) {
  return new Promise<T>((resolve, reject) => {
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}
async function write(name: string, change: (s: IDBObjectStore) => void) {
  const db = await request(indexedDB.open('svrnty'));
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(name, 'readwrite');
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error);
      change(tx.objectStore(name));
    });
  } finally { db.close(); }
}
async function raw(k = key(), name = 'settings'): Promise<Record<string, unknown> | undefined> {
  const db = await request(indexedDB.open('svrnty'));
  try { return await request(db.transaction(name).objectStore(name).get(k)); }
  finally { db.close(); }
}
async function reset(state: 'absent' | 'ok' | 'broken' = 'absent') {
  await write('contacts', s => s.clear());
  await write('settings', s => {
    s.delete(manifest());
    s.delete(key());
    if (state === 'broken') s.put({ key: key(), value: { iv: 'AAAAAAAAAAAAAAAA', ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA' } });
  });
  if (state === 'ok') await store.setSuppressionRecord(owner, emptySuppression());
}
const legacy = (id: string, fingerprint: string, blocked: boolean) =>
  ({ ...card(first), owner_fingerprint: owner, added_at: new Date().toISOString(), id, fingerprint, blocked });

// The first writer has read the flags and formed its candidate. Finish a real second
// operation while the first still awaits encryption, before it can open its transaction.
async function interleave(run: () => Promise<unknown>, other: (candidate: SuppressionRecord) => Promise<void>) {
  const original = crypto.subtle.encrypt;
  const order: string[] = [];
  crypto.subtle.encrypt = async function (algorithm, secret, data) {
    const sealed = await original.call(this, algorithm, secret, data);
    if (!order.length && typeof algorithm === 'object' && 'additionalData' in algorithm &&
        new TextDecoder().decode(algorithm.additionalData).includes('piece2:suppression')) {
      order.push('read');
      await other(JSON.parse(new TextDecoder().decode(data)));
      order.push('second committed');
    }
    return sealed;
  };
  try { await run(); order.push('first returned'); }
  finally { crypto.subtle.encrypt = original; }
  assert.deepEqual(order, ['read', 'second committed', 'first returned']);
}

async function failPut(run: () => Promise<unknown>, plaintext = false, failList = true) {
  const original = IDBObjectStore.prototype.put;
  let failed = 0;
  IDBObjectStore.prototype.put = function (value: unknown, k?: IDBValidKey) {
    if (plaintext && this.name === 'contacts') throw new Error('seal failed');
    if (failList && this.name === 'settings' && (value as { key?: string }).key === key()) {
      failed++;
      throw new Error('setting write failed');
    }
    return original.call(this, value, k);
  };
  try { await run(); } finally { IDBObjectStore.prototype.put = original; }
  assert.equal(failed, failList ? 1 : 0);
}

before(async () => {
  [first, second] = await Promise.all([mintFixtureOwner(), mintFixtureOwner()]);
  await signup();
});
test('the client entry point loads the genesis registration', () => {
  assert.ok(/^import ['"]@\/lib\/trust\/piece2-genesis-register['"];/m.test(readFileSync('app/page.tsx', 'utf8')));
});
test('sign-up saves a readable empty list', async () => {
  assert.deepEqual(await list(), emptySuppression());
  assert.equal(await store.readOwnerGlobalVisibility(owner), 'visible');
});
test('a block is durable before and after removing the contact', async () => {
  const row = await add(first);
  assert.ok((await block(row)).finished);
  assert.ok(contains(await list(), first));
  await removeContactWithLatch(owner, row.id, row.fingerprint);
  assert.ok(contains(await list(), first));
  assert.ok(!await raw(row.id, 'contacts'));
});
test('creating a list carries earlier flags and keeps strangers suppressed', async () => {
  await reset();
  await add(first, true);
  const row = await add(second);
  const stranger = { durableId: 'f'.repeat(64) };
  assert.ok(isPartySuppressed(await list(), stranger));
  assert.ok((await block(row)).finished);
  const r = await list();
  assert.ok(isPartySuppressed(r, stranger));
  assert.ok(r?.global && contains(r, first) && contains(r, second));
  assert.equal(r.persons.length, 2);
  assert.deepEqual(r.groups, []);
});
test('a damaged list survives both decisions byte for byte', async () => {
  await reset('broken');
  const bytes = JSON.stringify(await raw());
  for (const blocked of [true, false]) {
    assert.deepEqual(await applyBlockSuppression(owner, first.fingerprint, blocked), { wrote: false, outcome: 'skipped-fail-closed' });
    assert.ok(JSON.stringify(await raw()) === bytes);
  }
});
test('two first blocks merge after the other tab creates the list', async () => {
  await reset();
  const a = await add(first), b = await add(second);
  await interleave(() => block(a), async candidate => {
    assert.ok(contains(candidate, first) && !contains(candidate, second));
    assert.ok(!await raw());
    assert.ok((await block(b)).finished);
    assert.ok(contains(await list(), second));
  });
  const r = await list();
  assert.ok(contains(r, first) && contains(r, second));
});
test('an unblock with an unchanged manifest invalidates the flag snapshot', async () => {
  await reset();
  const a = await add(first, true), b = await add(second);
  await interleave(() => block(b), async candidate => {
    assert.ok(contains(candidate, first));
    const before = JSON.stringify(await raw(manifest()));
    await unblock(a);
    assert.ok(admitContact(await store.getContact(a.id, owner)));
    assert.ok(before === JSON.stringify(await raw(manifest())));
  });
  const r = await list();
  assert.ok(contains(r, second) && !contains(r, first));
});
test('a concurrent flagged addition invalidates the manifest', async () => {
  await reset();
  const b = await add(second);
  await interleave(() => block(b), async candidate => {
    assert.ok(!contains(candidate, first));
    const before = JSON.stringify(await raw(manifest()));
    await add(first, true);
    assert.ok(before !== JSON.stringify(await raw(manifest())));
  });
  const r = await list();
  assert.ok(contains(r, first) && contains(r, second));
});
test('a flagged prefix names only the person whose keys are on that row', async () => {
  await reset();
  const prefix = first.fingerprint.slice(0, 20);
  const other = prefix + 'a'.repeat(44);
  await write('contacts', s => {
    s.put(legacy('short', prefix, true));
    s.put({ id: 'long', owner_fingerprint: owner, fingerprint: other });
    s.put({ id: 'unknown', owner_fingerprint: owner, fingerprint: 'b'.repeat(20), blocked: true });
  });
  await applyBlockSuppression(owner, second.fingerprint, true);
  const r = await list();
  assert.ok(contains(r, first) && contains(r, second));
  assert.ok(r && !r.persons.includes(other) && r.persons.length === 2);
});
test('a contact that cannot open leaves creation unfinished', async () => {
  await reset();
  const a = await add(first), b = await add(second);
  const row = await raw(a.id, 'contacts');
  const result = await setContactBlocked(owner, b.fingerprint, true, async () => {
    await blockContactWithSets(owner, b.id, b.fingerprint);
    await write('contacts', s => s.put({ ...row, ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA' }));
  });
  assert.equal(result.finished, false);
  assert.equal((await applyBlockSuppression(owner, b.fingerprint, true)).outcome, 'skipped-error');
  assert.ok(!await raw());
});
test('unblock and unlock repair leave a missing list absent', async () => {
  await reset();
  const row = await add(first, true);
  await unblock(row);
  assert.ok(!await raw());
  await add(second, true);
  store.lockSession();
  await store.initSessionKey(pass);
  assert.ok(!await raw());
});
test('removing an open contact never reads or writes the list', async () => {
  await reset('ok');
  const row = await add(first);
  const bytes = JSON.stringify(await raw());
  const original = IDBObjectStore.prototype.get;
  let reads = 0;
  IDBObjectStore.prototype.get = function (k) {
    if (this.name === 'settings' && k === key()) reads++;
    return original.call(this, k);
  };
  try { await store.removeContact(row.id); }
  finally { IDBObjectStore.prototype.get = original; }
  assert.equal(reads, 0);
  assert.ok(bytes === JSON.stringify(await raw()));
  assert.ok(!contains(await list(), first));
});
for (const state of ['absent', 'ok'] as const) {
  test('removing a flagged contact preserves the block with a list initially ' + state, async () => {
    await reset(state);
    const a = await add(first, true);
    await store.removeContact(a.id);
    const r = await list();
    assert.ok(contains(r, first));
    assert.equal(r?.global, state === 'absent');
    assert.ok((await block(await add(second))).finished);
    assert.ok(contains(await list(), first));
  });
}
test('removal retries list creation after a different flagged contact is unblocked', async () => {
  await reset();
  const a = await add(first, true), b = await add(second, true);
  await interleave(() => store.removeContact(a.id), async candidate => {
    assert.ok(contains(candidate, first) && contains(candidate, second));
    await unblock(b);
    assert.ok(admitContact(await store.getContact(b.id, owner)));
    assert.ok(await raw(a.id, 'contacts'));
  });
  const r = await list();
  assert.ok(r?.global && contains(r, first) && !contains(r, second));
  assert.ok(!await raw(a.id, 'contacts'));
});
test('a contact without a person id can be removed even with a damaged list', async () => {
  await reset('broken');
  const bytes = JSON.stringify(await raw());
  const row = await store.addContact(owner, { name: 'contact', email: '', public_key: '', fingerprint: '', trust_level: 'known', metadata: { blocked: true } });
  await store.removeContact(row.id);
  assert.ok(!await raw(row.id, 'contacts'));
  assert.ok(bytes === JSON.stringify(await raw()));
});
test('a failed list put rolls back the delete and manifest', async () => {
  await reset('ok');
  const row = await add(first, true);
  const bytes = JSON.stringify(await raw(manifest()));
  await failPut(() => assert.rejects(store.removeContact(row.id), /setting write failed/));
  assert.ok(bytes === JSON.stringify(await raw(manifest())));
  const held = await store.getContact(row.id, owner);
  assert.ok(held && !admitContact(held));
});
test('an unreadable list refuses removal with a specific error and preserves both rows', async () => {
  await reset('broken');
  const row = await add(first, true);
  const bytes = JSON.stringify(await raw());
  const contact = JSON.stringify(await raw(row.id, 'contacts'));
  await assert.rejects(store.removeContact(row.id), (e: unknown) =>
    e instanceof store.BlockListUnreadableError && e.code === 'block-list-unreadable');
  assert.ok(bytes === JSON.stringify(await raw()));
  assert.ok(contact === JSON.stringify(await raw(row.id, 'contacts')));
});
test('a contact row without an owner can still be removed', async () => {
  await write('contacts', s => s.put({ id: 'ownerless', name: 'x', fingerprint: 'c'.repeat(64) }));
  await store.removeContact('ownerless');
  assert.ok(!await raw('ownerless', 'contacts'));
});
for (const flagged of [false, true]) test('an edit of another contact in every attempt does not stop a Remove, flagged ' + flagged, async () => {
  await reset('ok');
  const a = await add(first, flagged);
  const b = await add(second);
  const original = crypto.subtle.sign; let n = 0, busy = false;
  crypto.subtle.sign = async function (this: SubtleCrypto, ...x: Parameters<SubtleCrypto['sign']>) {
    const out = await original.apply(crypto.subtle, x);
    if (!busy) { busy = true; try { n += 1; await store.updateContact(b.id, { metadata: { ...(b.metadata as object), notes: 'edit ' + n } } as never); } finally { busy = false; } }
    return out;
  } as SubtleCrypto['sign'];
  try { await store.removeContact(a.id); } finally { crypto.subtle.sign = original; }
  assert.ok(n >= 1, 'the edit really landed inside the attempt');
  assert.equal(await store.getContact(a.id, owner), null);
  assert.equal(contains(await list(), first), flagged);
});
test('a flag on an entry without keys, filed under the start of the id, counts for that person', async () => {
  assert.ok(await rowBlocksPerson({ fingerprint: first.fingerprint.slice(0, 20), blocked: true }, first.fingerprint));
  assert.ok(!await rowBlocksPerson({ fingerprint: first.fingerprint.slice(0, 20) }, first.fingerprint));
  assert.ok(!await rowBlocksPerson({ fingerprint: first.fingerprint.slice(0, 12), blocked: true }, first.fingerprint));
  assert.ok(await rowBlocksPerson({ ...card(first), fingerprint: 'd'.repeat(20), blocked: true }, first.fingerprint));
  assert.ok(!await rowBlocksPerson({ ...card(first), blocked: true }, second.fingerprint));
});
test('new identity: Block, then Remove = gone and listed', async () => {
  await clearDevice();
  await signup();
  const row = await add(first);
  assert.ok((await block(row)).finished);
  await store.removeContact(row.id);
  assert.ok(!await raw(row.id, 'contacts'));
  assert.deepEqual(await list(), { global: false, groups: [], persons: [first.fingerprint] });
});
for (const state of ['absent', 'ok'] as const) test('a blocked row whose keys and filed id name two people: a Remove lists both, list initially ' + state, async () => {
  await reset(state);
  await write('contacts', s => s.put(legacy('two', second.fingerprint, true)));
  const held = await store.getContact('two', owner);
  assert.ok(await rowBlocksPerson(held, first.fingerprint) && await rowBlocksPerson(held, second.fingerprint), 'control: it blocks both while it is here');
  await store.removeContact('two');
  assert.ok(!await raw('two', 'contacts'));
  const r = await list();
  assert.ok(contains(r, first) && contains(r, second));
});
test('a new list names a staying row by its keys only, so its Unblock takes the entry off again', async () => {
  await reset();
  await write('contacts', s => s.put(legacy('two', second.fingerprint, true)));
  const other = await mintFixtureOwner();
  await block(await add(other));
  const r = await list();
  assert.ok(contains(r, first) && !contains(r, second) && contains(r, other));
});
for (const state of ['absent', 'ok'] as const) test('a blocked row with only the start of an id and no keys refuses a Remove, list initially ' + state, async () => {
  await reset(state);
  const bytes = JSON.stringify(await raw());
  await write('contacts', s => s.put({ ...legacy('part', first.fingerprint.slice(0, 20), true), public_key: '', pq_kem_public_key: undefined, pq_sig_public_key: undefined }));
  await assert.rejects(store.removeContact('part'), (e: unknown) => e instanceof store.BlockNotListableError && e.code === 'block-not-listable');
  const held = await store.getContact('part', owner);
  assert.ok(held && !admitContact(held));
  assert.ok(JSON.stringify(await raw()) === bytes);
  await store.unblockPerson(owner, 'part');
  await store.removeContact('part');
  assert.ok(!await raw('part', 'contacts'), 'after an Unblock it can go');
});
test('a plaintext row put beside sealed ones is not in use: removing it never puts anybody on the list', async () => {
  await reset('ok');
  await add(second);
  const bytes = JSON.stringify(await raw());
  await write('contacts', s => s.put(legacy('planted', first.fingerprint, true)));
  await store.removeContact('planted');
  assert.ok(!await raw('planted', 'contacts'));
  assert.ok(JSON.stringify(await raw()) === bytes);
});
test('a Block of somebody else during a Remove stays on the list', async () => {
  await reset('ok');
  const a = await add(first, true), b = await add(second);
  await interleave(() => store.removeContact(a.id), async candidate => {
    assert.ok(contains(candidate, first) && !contains(candidate, second));
    assert.ok((await block(b)).finished);
  });
  const r = await list();
  assert.ok(contains(r, first) && contains(r, second));
  assert.ok(!await raw(a.id, 'contacts'));
});
async function twins() {
  await reset('ok');
  await write('contacts', s => {
    s.put(legacy('flagged', first.fingerprint, true));
    s.put(legacy('open', first.fingerprint.slice(0, 20), false));
  });
  await add(second);
  assert.ok((await raw('flagged', 'contacts'))?.ciphertext);
}
for (const id of ['flagged', 'open']) {
  test('a block survives removing the ' + id + ' twin', async () => {
    await twins();
    await store.removeContact(id);
    assert.ok(!await raw(id, 'contacts'));
    assert.ok(contains(await list(), first));
  });
}
for (const twin of [false, true]) {
  test('an unblock during removal wins on the ' + (twin ? 'staying twin' : 'removed row'), async () => {
    if (twin) await twins();
    else await reset('ok');
    const row = twin ? await store.getContact('flagged', owner) : await add(first, true);
    assert.ok(row);
    const id = twin ? 'open' : row.id;
    await interleave(() => store.removeContact(id), async candidate => {
      assert.ok(contains(candidate, first));
      await unblock(row);
      assert.ok(admitContact(await store.getContact(row.id, owner)));
      assert.ok(await raw(id, 'contacts'));
    });
    assert.ok(!await raw(id, 'contacts'));
    assert.ok(!contains(await list(), first));
  });
}
test('a plaintext delete waits for the list and keeps the row if the list write fails', async () => {
  await reset();
  await write('contacts', s => s.put(legacy('old', first.fingerprint, true)));
  await failPut(() => assert.rejects(store.removeContact('old'), /setting write failed/), true);
  assert.ok(await raw('old', 'contacts'));
  assert.ok(!await raw());
  await failPut(() => interleave(() => store.removeContact('old'), async () => {
    assert.ok(await raw('old', 'contacts'));
  }), true, false);
  assert.ok(!await raw('old', 'contacts'));
  assert.ok(contains(await list(), first));
});
async function clearDevice() {
  store.lockSession();
  await store.clearAll('I understand this deletes all keys');
}
test('a failed genesis write leaves the setting absent', async () => {
  await clearDevice();
  // Re-evaluate just the registration module. The failed put must be attempted exactly once.
  const registration = require.resolve('../trust/piece2-genesis-register');
  delete require.cache[registration];
  require(registration);
  await failPut(signup);
  assert.ok(!await raw());
  assert.equal(await store.readOwnerGlobalVisibility(owner), 'absent');
});
test('a new account backup restores privately and a later block extends it', async () => {
  await clearDevice();
  await signup();
  assert.ok((await block(await add(first))).finished);
  const suppression = await store.exportSuppressionCarry(owner);
  assert.ok(suppression && !suppression.global);
  const contents = createVaultContents(await store.loadIdentity(owner),
    { classical: await store.loadKey(owner), pq: await store.loadPQKeys(owner) } as Parameters<typeof createVaultContents>[1],
    { edges: [], contacts: await store.getAllContacts(owner), suppression } as unknown as Parameters<typeof createVaultContents>[2]);
  const file = await packVault(contents, pass);
  await clearDevice();
  assert.ok(!await raw());
  await restoreIdentityFromVaultReport((await unpackVault(file, pass)).contents, pass);
  assert.equal(await store.readOwnerGlobalVisibility(owner), 'hidden');
  assert.ok(contains(await list(), first));
  assert.ok((await block(await add(second))).finished);
  const r = await list();
  assert.ok(r?.global && contains(r, first) && contains(r, second));
  await store.confirmGlobalOffAfterRestore(owner);
  assert.equal(await store.readOwnerGlobalVisibility(owner), 'visible');
});
for (const shape of ['null', 'omitted']) {
  test('a setting with its value ' + shape + ' refuses block and removal but still accepts restore', async () => {
    await reset();
    const a = await add(first, true);
    await write('settings', s => s.put(shape === 'null' ? { key: key(), value: null } : { key: key() }));
    const bytes = JSON.stringify(await raw());
    for (const blocked of [true, false]) {
      const result = await applyBlockSuppression(owner, second.fingerprint, blocked);
      assert.deepEqual(result, { wrote: false, outcome: 'skipped-fail-closed' });
      assert.ok(JSON.stringify(await raw()) === bytes);
    }
    await assert.rejects(store.removeContact(a.id), (e: unknown) =>
      e instanceof store.BlockListUnreadableError && e.code === 'block-list-unreadable');
    assert.ok(await raw(a.id, 'contacts'));
    assert.ok(JSON.stringify(await raw()) === bytes);
    await store.restoreCarriedSuppression(owner, {
      v: 1, global: true, groups: [], persons: [second.fingerprint], removed: [],
    }, new Date().toISOString());
    assert.ok(contains(await list(), second));
  });
}
