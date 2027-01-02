import { test } from 'node:test';
import assert from 'node:assert/strict';
import { blindFingerprint, computeManifestMAC, decryptContactRecord, deriveContactCryptoKeys, deriveOwnerIndexKey, encryptContactRecord, verifyManifestMAC } from './contact-crypto';
import { resealBook, type BookKeys } from './reseal-book';

const OWNER = 'aa'.repeat(32);
type Row = Record<string, unknown>;
const keysFor = async (password: string): Promise<BookKeys> => {
  const k = await deriveContactCryptoKeys(password, new Uint8Array(32).fill(7), 1000);
  return { session: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']), index: await deriveOwnerIndexKey(k, OWNER), manifest: k.manifestKey };
};
const keys = Promise.all([keysFor('old one'), keysFor('new one')]);
const PEOPLE = ['11', '22', '33'].map((h, i) => ({ id: `id-${i}`, name: `P${i}`, fingerprint: h.repeat(32), version: i + 1 }));

async function book() {
  const [old, fresh] = await keys;
  const rows: Row[] = [];
  for (const p of PEOPLE) rows.push({ id: p.id, owner_fingerprint: OWNER, fingerprint: await blindFingerprint(old.index, p.fingerprint), ...(await encryptContactRecord(old.session, p.id, OWNER, p)) });
  const entries = PEOPLE.map((p) => ({ id: p.id, version: p.version }));
  return { old, fresh, rows, entries, check: await computeManifestMAC(old.manifest, entries, entries.length) };
}
async function sealed(...args: Parameters<typeof resealBook>) { const r = await resealBook(...args); assert.ok(r.ok); return r; }
const spoiled = (r: Row): Row => ({ ...r, ciphertext: 'AAAA' + String(r.ciphertext).slice(4) });

test('B1 a sound book: each row opens under the new key only, is found by its new index, and the new check value fits', async () => {
  const b = await book();
  const r = await sealed(OWNER, b.rows, b.check, b.old, b.fresh);
  assert.deepEqual([r.book, r.kept, r.neverSealed, r.rows.length], ['sound', 0, 0, 3]);
  for (const [i, row] of r.rows.entries()) {
    const payload = row as unknown as { iv: string; ciphertext: string; enc_version: number };
    assert.deepEqual(await decryptContactRecord(b.fresh.session, PEOPLE[i].id, OWNER, payload), PEOPLE[i]);
    await assert.rejects(decryptContactRecord(b.old.session, PEOPLE[i].id, OWNER, payload));
    assert.equal(row.fingerprint, await blindFingerprint(b.fresh.index, PEOPLE[i].fingerprint));
    assert.equal(row.owner_fingerprint, OWNER);
  }
  assert.ok(await verifyManifestMAC(b.fresh.manifest, b.entries, 3, r.check!));
  assert.deepEqual(r.opened, PEOPLE);
});

test('B2 a damaged book goes on and is marked; neither the old check value nor one that fits what is left is written', async () => {
  const b = await book();
  const cases: Array<[string, Row[], unknown, number]> = [
    ['a row is gone', b.rows.slice(1), b.check, 0],
    ['a row doesn\'t open', [spoiled(b.rows[0]), ...b.rows.slice(1)], b.check, 1],
    ['the check value is missing', b.rows, undefined, 0],
    ['a row the check value never knew, and it doesn\'t open', [...b.rows, { ...spoiled(b.rows[0]), id: 'extra' }], b.check, 1],
    ['the check value is no base64', b.rows, '%%', 0],
    ['every row is gone', [], b.check, 0],
  ];
  for (const [how, rows, check, kept] of cases) {
    const r = await sealed(OWNER, rows, check, b.old, b.fresh);
    assert.deepEqual([r.book, r.kept, r.rows.length], ['damaged', kept, rows.length - kept], how);
    assert.notEqual(r.check, check, how);
    assert.equal(atob(r.check!).length, 32, how);
    const left = r.opened.map((p) => ({ id: p.id as string, version: p.version as number }));
    assert.equal(await verifyManifestMAC(b.fresh.manifest, left, left.length, r.check!), false, how);
  }
  const twice = await Promise.all([1, 2].map(() => sealed(OWNER, b.rows, undefined, b.old, b.fresh)));
  assert.notEqual(twice[0].check, twice[1].check, 'drawn anew each time');
});

test('B3 a row in a newer form refuses the change', async () => {
  const b = await book();
  assert.deepEqual(await resealBook(OWNER, [{ ...b.rows[0], enc_version: 2 }, ...b.rows.slice(1)], b.check, b.old, b.fresh), { ok: false, refusedBy: 'contacts' });
});

test('B4 a row that was never sealed is left and counted, and doesn\'t touch the judgement; an empty book has no check value', async () => {
  const b = await book();
  const planted = { id: 'x', owner_fingerprint: OWNER, fingerprint: '99'.repeat(32), name: 'Planted', email: '', public_key: '' };
  const r = await sealed(OWNER, [...b.rows, planted], b.check, b.old, b.fresh);
  assert.deepEqual([r.book, r.neverSealed, r.rows.length], ['sound', 1, 3]);
  assert.ok(!r.rows.some((x) => x.id === 'x') && !r.opened.some((x) => x.name === 'Planted'));
  const none = await sealed(OWNER, [], undefined, b.old, b.fresh);
  assert.deepEqual([none.book, none.check], ['none', null]);
});

test('B5 a fault that says nothing about the row stops the change', async () => {
  const b = await book();
  const broken = { ...b.old, session: null as unknown as CryptoKey };
  await assert.rejects(resealBook(OWNER, b.rows, b.check, broken, b.fresh), TypeError);
});
