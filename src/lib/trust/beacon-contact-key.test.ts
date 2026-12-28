/* eslint-disable @typescript-eslint/no-explicit-any -- test doubles and deliberately wrong inputs */
// src/lib/trust/beacon-contact-key.test.ts — #822 (a) S2a: what the intake does with the beacon key a contact's signed card carries.
// Run: npx tsx --test src/lib/trust/beacon-contact-key.test.ts
// The decisions are run against the REAL classifier's dispositions (a signed card, classifyImportedCard), not only against hand-made ones.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { generateKey, readPrivateKey, decryptKey } from 'openpgp';
import { decideBeaconIntake, ownBeaconFrom, knownBeaconOf, keyReplacePatch, signerBackfillPatch, keyBackfillPatch, updateLineAfterBackfill, type CardBeacon, type OwnBeacon } from './beacon-contact-key';
import { signIdentityCard, classifyImportedCard } from '../identity/identity-card-sign';
import type { IdentityCard } from '../format/envelope';
import { generatePQKeypairBundle, uint8ToBase64 } from '../crypto/pq';
import { mintCanonicalFingerprint } from '../identity/fingerprint';
import { beaconPublicKey } from '../crypto/beacon-key';
import { GENERATION_FLOOR } from '../crypto/beacon-generation';
import { toSafeExportContact, toContactBookJson } from '../contacts/book-export';
import { beaconKeyConflictMessage } from '../identity/beacon-key-copy';
import { contactFromPlaintextBackup, type ContactRecord } from '../identity/client-store';

const G = (n: number) => GENERATION_FLOOR + n;

interface CanonId { fingerprint: string; publicKey: string; privateKey: string; passphrase: string; kemB64: string; sigB64: string }
async function makeCanonicalId(name: string): Promise<CanonId> {
  const pass = 'pw-' + name;
  const { privateKey: priv, publicKey: pub } = await generateKey({
    type: 'ecc',
    // @ts-expect-error openpgp v6 curve-type wart: 'ed25519' is valid at runtime (same keygen as core.ts).
    curve: 'ed25519',
    userIDs: [{ name, email: `${name}@x.test` }], passphrase: pass, format: 'armored',
  });
  const pq = generatePQKeypairBundle();
  const locked = await readPrivateKey({ armoredKey: priv });
  const unlocked = locked.isDecrypted() ? locked : await decryptKey({ privateKey: locked, passphrase: pass });
  const { fingerprint } = await mintCanonicalFingerprint({ decryptedIdentityKey: unlocked, kemPublicKey: pq.kem.publicKey, sigPublicKey: pq.signing.publicKey });
  return { fingerprint, publicKey: pub, privateKey: priv, passphrase: pass, kemB64: uint8ToBase64(pq.kem.publicKey), sigB64: uint8ToBase64(pq.signing.publicKey) };
}
const card = (id: CanonId, over: Record<string, unknown> = {}): IdentityCard => ({
  version: '1.1', type: 'identity-exchange', created_at: '2026-11-09T00:00:00.000Z',
  identity: {
    fingerprint: id.fingerprint, display_name: 'Alice', public_key: id.publicKey, email: 'alice@example.test',
    pq_sig_public_key: id.sigB64, pq_kem_public_key: id.kemB64, next_authority_commitment: '', ...over,
  },
} as IdentityCard);

let alice: CanonId, KEY_A: string, KEY_B: string, KEY_OWN: string;
before(async () => {
  alice = await makeCanonicalId('alice');
  KEY_A = await beaconPublicKey(BigInt('111111'));
  KEY_B = await beaconPublicKey(BigInt('222222'));
  KEY_OWN = await beaconPublicKey(BigInt('333333'));
});
const signed = (over: Record<string, unknown>) => signIdentityCard(card(alice, over), alice.privateKey, alice.passphrase);
const READABLE: OwnBeacon = { state: 'readable', publicKey: undefined };
/** the real classifier's disposition for a card carrying (key, gen), given what the contact already holds */
async function dispositionFor(key: string, gen: number, held?: { beacon_public_key?: string; beacon_key_generation?: number }, own?: string): Promise<CardBeacon> {
  const d = await classifyImportedCard(await signed({ beacon_public_key: key, beacon_key_generation: gen }), { knownBeacon: knownBeaconOf(held), ownBeaconPublicKey: own });
  return { beaconKey: d.beaconKey, beaconKeyDropped: d.beaconKeyDropped, beaconKeySigner: d.beaconKeySigner };
}

// ---------- the decision ----------
test('K1 a new contact: the card key is ADDED; a known contact with no key: BACKFILLED; both carry the key and its generation', async () => {
  const d = await dispositionFor(KEY_A, G(3));
  assert.deepEqual(decideBeaconIntake(undefined, d, READABLE, alice.fingerprint), { verdict: 'add', fields: { beacon_public_key: KEY_A, beacon_key_generation: G(3), beacon_key_signer: alice.fingerprint } });
  assert.deepEqual(decideBeaconIntake({}, d, READABLE, alice.fingerprint), { verdict: 'backfill', fields: {}, keyBackfill: { publicKey: KEY_A, keyGeneration: G(3), signer: alice.fingerprint } });
});

test('K2 TRUST-BLIND: a trusted and an untrusted contact both get the key (the decision never looks at trust)', async () => {
  const d = await dispositionFor(KEY_A, G(3));
  for (const trust of ['trusted', 'unverified', 'blocked']) {
    const out = decideBeaconIntake({ trust_level: trust } as any, d, READABLE, alice.fingerprint);
    assert.equal(out.verdict, 'backfill', `trust_level ${trust}`);
    assert.equal(out.keyBackfill?.publicKey, KEY_A, `trust_level ${trust}`);
  }
});

test('K3 the same key at the same generation again, the signer already held: KEEP, nothing to write', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: alice.fingerprint };
  const out = decideBeaconIntake(held, await dispositionFor(KEY_A, G(5), held), READABLE, alice.fingerprint);
  assert.deepEqual(out, { verdict: 'keep', fields: {} });
});

test('K4 CONFLICT (real classifier: same generation, another key): LOUD, nothing is written, counted', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const out = decideBeaconIntake(held, await dispositionFor(KEY_B, G(5), held), READABLE, alice.fingerprint);
  assert.deepEqual(out, { verdict: 'loud', fields: {}, counted: 'conflict' });
});

test('K5 ROLLBACK (real classifier: a lower generation): KEEP, nothing is written, counted', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const out = decideBeaconIntake(held, await dispositionFor(KEY_B, G(4), held), READABLE, alice.fingerprint);
  assert.deepEqual(out, { verdict: 'keep', fields: {}, counted: 'rollback' });
});

test('K6 a held key is NEVER written by the decision: a valid HIGHER generation is a REPLACE verdict that carries the newer key APART from `fields`, which stays empty', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const d = await dispositionFor(KEY_B, G(6), held);
  assert.ok(d.beaconKey, 'the classifier accepts it: a valid higher generation');
  const out = decideBeaconIntake(held, d, READABLE, alice.fingerprint);
  assert.deepEqual(out, { verdict: 'replace', fields: {}, replace: { publicKey: KEY_B, keyGeneration: G(6), signer: alice.fingerprint } });
});

test('K7 my own key reflected back on a card: dropped by the classifier, nothing stored, counted', async () => {
  const d = await dispositionFor(KEY_OWN, G(3), undefined, KEY_OWN);
  assert.equal(d.beaconKey, null);
  assert.deepEqual(decideBeaconIntake(undefined, d, { state: 'readable', publicKey: KEY_OWN }, alice.fingerprint), { verdict: 'none', fields: {}, counted: 'own-key' });
});

test('K8 a card with no beacon key at all: nothing to do and nothing counted', async () => {
  const d = await classifyImportedCard(await signed({}), {});
  assert.deepEqual(decideBeaconIntake(undefined, { beaconKey: d.beaconKey, beaconKeyDropped: d.beaconKeyDropped, beaconKeySigner: d.beaconKeySigner }, READABLE, alice.fingerprint), { verdict: 'none', fields: {} });
});

test('K15 DEFENSIVE: if the classifier ever let a lower generation or a different key at the same generation through, the decision still refuses to write', () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  assert.deepEqual(decideBeaconIntake(held, { beaconKey: { publicKey: KEY_B, keyGeneration: G(4) }, beaconKeySigner: alice.fingerprint }, READABLE, alice.fingerprint), { verdict: 'keep', fields: {}, counted: 'rollback' });
  assert.deepEqual(decideBeaconIntake(held, { beaconKey: { publicKey: KEY_B, keyGeneration: G(5) }, beaconKeySigner: alice.fingerprint }, READABLE, alice.fingerprint), { verdict: 'loud', fields: {}, counted: 'conflict' });
});

test('K27 a row id that is not 64 lowercase hex binds nothing: with the card signer equal to it ("ABC", the upper-case form, one char short), no branch writes a key or a signer and each is counted as unbound', () => {
  const oddIds = ['ABC', 'A'.repeat(64), 'a'.repeat(63)];
  for (const odd of oddIds) {
    const card = { beaconKey: { publicKey: KEY_B, keyGeneration: G(5) }, beaconKeySigner: odd };
    const sameKeyCard = { beaconKey: { publicKey: KEY_A, keyGeneration: G(5) }, beaconKeySigner: odd };
    const cases: [string, ReturnType<typeof decideBeaconIntake>][] = [
      ['add (a contact not stored yet)', decideBeaconIntake(undefined, card, READABLE, odd)],
      ['key backfill (an existing row with no key)', decideBeaconIntake({}, card, READABLE, odd)],
      ['replace (a newer generation than the held one)', decideBeaconIntake({ beacon_public_key: KEY_A, beacon_key_generation: G(3) }, card, READABLE, odd)],
      ['signer backfill (the held key again, no signer yet)', decideBeaconIntake({ beacon_public_key: KEY_A, beacon_key_generation: G(5) }, sameKeyCard, READABLE, odd)],
    ];
    for (const [name, out] of cases) {
      const where = `${name}, row id ${JSON.stringify(odd)}`;
      assert.equal(out.counted, 'signer-unbound', where);
      assert.deepEqual(out.fields, {}, `${where}: nothing to write on the row`);
      assert.ok(!out.keyBackfill && !out.signerBackfill && !out.replace, `${where}: no backfill and no replace`);
      assert.ok(!JSON.stringify(out).includes(odd), `${where}: the odd id appears nowhere in the result`);
    }
  }
});

test('K22 a contact that holds a key but a missing or garbled generation STILL holds it: a valid card never overwrites it (kept, counted held-malformed); a card with no beacon key just does nothing', async () => {
  const valid = await dispositionFor(KEY_B, G(4));
  assert.ok(valid.beaconKey, 'the card carries a valid key');
  for (const gen of ['x', undefined, NaN, null, 1.5 as number | undefined, '3'] as unknown[]) {
    const held = { beacon_public_key: KEY_A, beacon_key_generation: gen } as any;
    const out = decideBeaconIntake(held, valid, READABLE, alice.fingerprint);
    assert.deepEqual(out, { verdict: 'keep', fields: {}, counted: 'held-malformed' }, `generation ${String(gen)}`);
  }
  assert.deepEqual(decideBeaconIntake({ beacon_public_key: 123 as any, beacon_key_generation: 3 }, valid, READABLE, alice.fingerprint), { verdict: 'keep', fields: {}, counted: 'held-malformed' }, 'a non-string key is still a held key');
  assert.deepEqual(decideBeaconIntake({ beacon_public_key: KEY_A, beacon_key_generation: 'x' as any }, { beaconKey: null }, READABLE, alice.fingerprint), { verdict: 'none', fields: {} }, 'no beacon key on the card: nothing to count');
  assert.equal(decideBeaconIntake({ beacon_key_generation: 3 }, valid, READABLE, alice.fingerprint).verdict, 'backfill', 'CONTROL: a record with NO key still back-fills');
});

// ---------- the signer (G2): the key and the identity that signed it travel together ----------
// rowId = the FULL id the contact row's own stored keys hash to (derived by the caller, never a stored spelling). The signer is the full id the card's VERIFYING key hashes to.
const NOTHING = { verdict: 'none', fields: {}, counted: 'signer-mismatch' };
const LOUD_MISMATCH = { verdict: 'loud', fields: {}, counted: 'signer-mismatch' };
// the ROW binds to no id (its keys are incomplete: a contact stored without post-quantum keys): not a conflict, just no key stored; the rest of the card applies as before
const UNBOUND = { verdict: 'none', fields: {}, counted: 'signer-unbound' };

test('KS1 ADD writes the key, the generation AND the signer together (fields); BACKFILL onto an existing row carries them APART in keyBackfill with EMPTY fields; the signer is the id the card was verified under (byte for byte)', async () => {
  const d = await dispositionFor(KEY_A, G(3));
  assert.equal(d.beaconKeySigner, alice.fingerprint, 'CONTROL: the real classifier names the signer');
  const add = decideBeaconIntake(undefined, d, READABLE, alice.fingerprint);
  assert.deepEqual(Object.keys(add.fields).sort(), ['beacon_key_generation', 'beacon_key_signer', 'beacon_public_key']);
  assert.equal(add.fields.beacon_key_signer, alice.fingerprint);
  assert.equal(add.keyBackfill, undefined);
  for (const held of [{}, { trust_level: 'trusted' } as any]) {
    const out = decideBeaconIntake(held, d, READABLE, alice.fingerprint);
    assert.equal(out.verdict, 'backfill');
    assert.deepEqual(out.fields, {}, 'no generic write can carry the key onto an existing row');
    assert.deepEqual(out.keyBackfill, { publicKey: KEY_A, keyGeneration: G(3), signer: alice.fingerprint });
  }
});

test('KS2 a signer that is not the row\'s own derived id stores NOTHING (no key, no signer), counted: another identity\'s valid card never puts a key on this row; a row that derives to no id stores nothing either', async () => {
  const bob = await makeCanonicalId('bob');
  const dBob = await classifyImportedCard(await signIdentityCard(card(bob, { beacon_public_key: KEY_A, beacon_key_generation: G(3) }), bob.privateKey, bob.passphrase), {});
  assert.equal(dBob.beaconKeySigner, bob.fingerprint, 'CONTROL: the card IS valid, signed by bob');
  const asCard: CardBeacon = { beaconKey: dBob.beaconKey, beaconKeyDropped: dBob.beaconKeyDropped, beaconKeySigner: dBob.beaconKeySigner };
  // an EXISTING row: LOUD (the callers apply NOTHING from the card, not even its pq / mailbox / pin); a contact not stored yet: nothing is stored
  assert.deepEqual(decideBeaconIntake({}, asCard, READABLE, alice.fingerprint), LOUD_MISMATCH, 'row = alice, card signed by bob');
  assert.deepEqual(decideBeaconIntake({}, asCard, READABLE, null), UNBOUND, 'the row derives to no id: no key, but NOT a conflict');
  assert.deepEqual(decideBeaconIntake(undefined, asCard, READABLE, alice.fingerprint), NOTHING);
  assert.deepEqual(decideBeaconIntake(undefined, asCard, READABLE, null), UNBOUND);
  // never a key without its signer, whatever the classifier hands over
  const noSigner: CardBeacon = { beaconKey: { publicKey: KEY_A, keyGeneration: G(3) } };
  assert.deepEqual(decideBeaconIntake(undefined, noSigner, READABLE, alice.fingerprint), NOTHING);
  assert.deepEqual(decideBeaconIntake({}, noSigner, READABLE, alice.fingerprint), LOUD_MISMATCH);
  assert.deepEqual(decideBeaconIntake(undefined, { ...noSigner, beaconKeySigner: null }, READABLE, alice.fingerprint), NOTHING);
  for (const bad of [alice.fingerprint.toUpperCase(), alice.fingerprint.slice(0, 16), ' ' + alice.fingerprint, alice.fingerprint + '\n', 'ab:' + alice.fingerprint.slice(2)]) {
    assert.deepEqual(decideBeaconIntake({}, { ...noSigner, beaconKeySigner: bad }, READABLE, alice.fingerprint), LOUD_MISMATCH, `signer ${JSON.stringify(bad).slice(0, 24)} is a spelling, not the id`);
    assert.deepEqual(decideBeaconIntake({}, { ...noSigner, beaconKeySigner: alice.fingerprint }, READABLE, bad), UNBOUND, `rowId ${JSON.stringify(bad).slice(0, 24)} is a spelling, not an id: the row binds to none`);
  }
});

test('KS3 REPLACE carries the new key AND its signer, still with EMPTY fields; a signer that is not the row\'s id is LOUD and carries no replace (the rotation case that is not designed fails closed)', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: alice.fingerprint };
  const d = await dispositionFor(KEY_B, G(6), held);
  assert.deepEqual(decideBeaconIntake(held, d, READABLE, alice.fingerprint), { verdict: 'replace', fields: {}, replace: { publicKey: KEY_B, keyGeneration: G(6), signer: alice.fingerprint } });
  const other = await makeCanonicalId('bob');
  const dOther = await classifyImportedCard(await signIdentityCard(card(other, { beacon_public_key: KEY_B, beacon_key_generation: G(6) }), other.privateKey, other.passphrase), { knownBeacon: knownBeaconOf(held) });
  assert.ok(dOther.beaconKey, 'CONTROL: the classifier accepts the higher generation from bob');
  assert.deepEqual(decideBeaconIntake(held, { beaconKey: dOther.beaconKey, beaconKeySigner: dOther.beaconKeySigner }, READABLE, alice.fingerprint), { verdict: 'loud', fields: {}, counted: 'signer-mismatch' });
  // a held key with NO signer is still replaced only for the row's own signer
  const heldNoSigner = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  assert.equal(decideBeaconIntake(heldNoSigner, d, READABLE, alice.fingerprint).verdict, 'replace');
  assert.equal(decideBeaconIntake(heldNoSigner, d, READABLE, other.fingerprint).verdict, 'loud');
});

test('KS4 BACKFILL OF THE SIGNER: a held key with no signer, the same key at the same generation, signed by the row\'s own id: its own verdict, with EMPTY fields (no generic write can carry it) and the signer apart, naming the key it is for', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const d = await dispositionFor(KEY_A, G(5), held);
  assert.deepEqual(decideBeaconIntake(held, d, READABLE, alice.fingerprint), { verdict: 'backfill-signer', fields: {}, signerBackfill: { publicKey: KEY_A, keyGeneration: G(5), signer: alice.fingerprint } });
});

test('KS5 a row that ALREADY has a signer is never written by a keep, even with the same value; a card signed by another identity at the same key is LOUD and applies nothing', async () => {
  const same = { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: alice.fingerprint };
  assert.deepEqual(decideBeaconIntake(same, await dispositionFor(KEY_A, G(5), same), READABLE, alice.fingerprint), { verdict: 'keep', fields: {} });
  const garbled = { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: 'whatever' };
  assert.deepEqual(decideBeaconIntake(garbled, await dispositionFor(KEY_A, G(5), garbled), READABLE, alice.fingerprint), { verdict: 'keep', fields: {} }, 'a present signer of any spelling is not overwritten here');
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const bob = await makeCanonicalId('bob');
  const dBob = await classifyImportedCard(await signIdentityCard(card(bob, { beacon_public_key: KEY_A, beacon_key_generation: G(5) }), bob.privateKey, bob.passphrase), { knownBeacon: knownBeaconOf(held) });
  assert.ok(dBob.beaconKey, 'CONTROL: bob\'s valid card carries the very same key and generation');
  assert.deepEqual(decideBeaconIntake(held, { beaconKey: dBob.beaconKey, beaconKeySigner: dBob.beaconKeySigner }, READABLE, alice.fingerprint), LOUD_MISMATCH);
});

test('KS6 an INVALID or UNSIGNED card at the same key never gives a signer: the classifier hands over no key, so the decision writes nothing', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const unsigned = await classifyImportedCard(card(alice, { beacon_public_key: KEY_A, beacon_key_generation: G(5) }), { knownBeacon: knownBeaconOf(held) });
  const tampered = await signed({ beacon_public_key: KEY_A, beacon_key_generation: G(5) });
  (tampered.identity as any).display_name = 'Mallory';
  const bad = await classifyImportedCard(tampered, { knownBeacon: knownBeaconOf(held) });
  for (const d of [unsigned, bad]) {
    assert.equal(d.beaconKeySigner, null);
    assert.equal(decideBeaconIntake(held, { beaconKey: d.beaconKey, beaconKeyDropped: d.beaconKeyDropped, beaconKeySigner: d.beaconKeySigner }, READABLE, alice.fingerprint).fields.beacon_key_signer, undefined);
  }
});

test('KS7 across every input: a write of the key always carries the signer, the signer written is ALWAYS the row\'s id, and a signer alone travels ONLY in signerBackfill (never in fields) on a backfill-signer verdict', async () => {
  const sigs: Array<string | null | undefined> = [alice.fingerprint, alice.fingerprint.toUpperCase(), null, undefined, 'x'.repeat(64)];
  const rows: Array<string | null> = [alice.fingerprint, null, 'x'.repeat(64)];
  const helds = [undefined, {}, { beacon_public_key: KEY_A, beacon_key_generation: G(5) }, { beacon_public_key: KEY_A, beacon_key_generation: G(5), beacon_key_signer: alice.fingerprint }];
  const keys = [{ publicKey: KEY_A, keyGeneration: G(5) }, { publicKey: KEY_B, keyGeneration: G(6) }];
  let writes = 0, signerOnly = 0;
  for (const h of helds) for (const k of keys) for (const sg of sigs) for (const r of rows) {
    const out = decideBeaconIntake(h, { beaconKey: k, beaconKeySigner: sg as any }, READABLE, r);
    const f = out.fields as Record<string, unknown>;
    assert.equal(out.signerBackfill !== undefined, out.verdict === 'backfill-signer', '`signerBackfill` is present exactly on a backfill-signer verdict');
    assert.equal(out.keyBackfill !== undefined, out.verdict === 'backfill', '`keyBackfill` is present exactly on a backfill verdict');
    const carried = out.signerBackfill ?? out.keyBackfill;
    if (carried) {
      signerOnly++;
      assert.deepEqual(out.fields, {}, 'a backfill never writes through fields');
      assert.equal(carried.signer, r);
      assert.equal(sg, r);
      assert.match(String(r), /^[0-9a-f]{64}$/);
      continue;
    }
    if (Object.keys(f).length === 0) continue;
    writes++;
    assert.equal(out.verdict, 'add', 'fields are written ONLY by an add (a contact not stored yet)');
    assert.match(String(r), /^[0-9a-f]{64}$/, 'only a durable id (64 lowercase hex) is ever written');
    assert.equal(f.beacon_key_signer, r, 'the signer written is the row id');
    assert.equal(sg, r, 'and it was the card\'s signer too');
    assert.ok('beacon_public_key' in f && 'beacon_key_generation' in f, 'a signer never travels in fields without its key and generation');
  }
  assert.ok(writes > 0 && signerOnly > 0, 'CONTROL: the matrix produced key writes and signer backfills');
});

test('KS13 A CONTACT STORED WITHOUT POST-QUANTUM KEYS (its row binds to no id) re-sharing a valid card with a beacon key: NOT loud, no key and no signer written, the card\'s other material is left to apply as before; the key can land in a LATER exchange once the row holds its keys', async () => {
  const d = await dispositionFor(KEY_A, G(3));
  assert.deepEqual(decideBeaconIntake({}, d, READABLE, null), UNBOUND, 'a row with no key held');
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  assert.deepEqual(decideBeaconIntake(held, await dispositionFor(KEY_B, G(6), held), READABLE, null), { verdict: 'keep', fields: {}, counted: 'signer-unbound' }, 'a held key on such a row is not replaced');
  assert.deepEqual(decideBeaconIntake(held, await dispositionFor(KEY_A, G(5), held), READABLE, null), { verdict: 'keep', fields: {}, counted: 'signer-unbound' }, 'and gets no signer');
  for (const out of [decideBeaconIntake({}, d, READABLE, null), decideBeaconIntake(held, await dispositionFor(KEY_B, G(6), held), READABLE, null)]) {
    assert.notEqual(out.verdict, 'loud', 'no conflict sentence for an event that never happened');
    assert.equal(out.replace, undefined); assert.equal(out.keyBackfill, undefined); assert.equal(out.signerBackfill, undefined);
  }
  assert.equal(decideBeaconIntake({}, d, READABLE, alice.fingerprint).verdict, 'backfill', 'CONTROL: the same card, once the row derives to its id, lands the key');
});

// ---------- the two compare-and-set patches: decided on the FRESH row, bound to the keys the id was derived from ----------
const PK = { public_key: 'PK', pq_kem_public_key: 'KEM', pq_sig_public_key: 'SIG' };
const SID = 'c'.repeat(64);
const curRow = (over: Record<string, unknown> = {}) => ({ ...PK, beacon_public_key: KEY_A, beacon_key_generation: G(5), ...over }) as any;

test('KP1 signerBackfillPatch: the signer alone, and only while the FRESH row still holds that key at that generation, has NO signer, and has the SAME keys the id was derived from', () => {
  const t = { publicKey: KEY_A, keyGeneration: G(5), signer: SID, rowKeys: PK };
  assert.deepEqual(signerBackfillPatch(curRow(), t), { beacon_key_signer: SID });
  assert.equal(signerBackfillPatch(curRow({ beacon_public_key: KEY_B }), t), null, 'the key moved');
  assert.equal(signerBackfillPatch(curRow({ beacon_key_generation: G(6) }), t), null, 'the generation moved');
  assert.equal(signerBackfillPatch(curRow({ beacon_key_signer: SID }), t), null, 'a signer arrived meanwhile (even the same value): no write');
  assert.equal(signerBackfillPatch(curRow({ beacon_key_signer: 'whatever' }), t), null, 'a signer of any spelling is never overwritten');
  for (const f of ['public_key', 'pq_kem_public_key', 'pq_sig_public_key']) assert.equal(signerBackfillPatch(curRow({ [f]: 'changed' }), t), null, `the row's ${f} changed between the read and the write: refused`);
  assert.equal(signerBackfillPatch(curRow(), { ...t, rowKeys: undefined as any }), null, 'no keys to bind to: refused');
  for (const bad of [undefined, '', SID.toUpperCase(), SID.slice(0, 16), SID + '\n']) assert.equal(signerBackfillPatch(curRow(), { ...t, signer: bad as any }), null, `signer ${JSON.stringify(bad)}`);
});

test('KP2 keyReplacePatch: key, generation and signer in ONE patch, only while the fresh row still holds the old key, generation and signer and the same keys the id was derived from', () => {
  const expected = { publicKey: KEY_A, generation: G(5), signer: SID };
  const next = { publicKey: KEY_B, generation: G(6), signer: SID, rowKeys: PK };
  assert.deepEqual(keyReplacePatch(curRow({ beacon_key_signer: SID }), expected, next), { beacon_public_key: KEY_B, beacon_key_generation: G(6), beacon_key_signer: SID });
  assert.deepEqual(keyReplacePatch(curRow(), { ...expected, signer: undefined }, next), { beacon_public_key: KEY_B, beacon_key_generation: G(6), beacon_key_signer: SID }, 'a row with no signer yet takes the new key WITH its signer');
  assert.equal(keyReplacePatch(curRow({ beacon_key_signer: SID, beacon_public_key: KEY_OWN }), expected, next), null, 'the key moved');
  assert.equal(keyReplacePatch(curRow({ beacon_key_signer: SID, beacon_key_generation: G(9) }), expected, next), null, 'the generation moved');
  assert.equal(keyReplacePatch(curRow({ beacon_key_signer: 'd'.repeat(64) }), expected, next), null, 'the signer moved');
  assert.equal(keyReplacePatch(curRow(), expected, next), null, 'a signer that was held is gone: moved');
  for (const f of ['public_key', 'pq_kem_public_key', 'pq_sig_public_key']) assert.equal(keyReplacePatch(curRow({ beacon_key_signer: SID, [f]: 'changed' }), expected, next), null, `the row's ${f} changed between the read and the write: refused`);
  assert.equal(keyReplacePatch(curRow({ beacon_key_signer: SID }), expected, { ...next, rowKeys: undefined }), null, 'no keys to bind to');
  for (const bad of [undefined, '', SID.toUpperCase(), SID.slice(0, 16)]) assert.equal(keyReplacePatch(curRow({ beacon_key_signer: SID }), expected, { ...next, signer: bad as any }), null, `new signer ${JSON.stringify(bad)}`);
});

test('KB1 the Contacts line after a key backfill: "already have" ONLY when the key backfill was refused AND no generic write ran (nothing was stored: the contact is unchanged); "updated" otherwise (the key landed, or a post-quantum / mailbox / pin write did)', () => {
  assert.equal(updateLineAfterBackfill(true, false), 'already-have', 'the compare-and-set answered false and nothing else was written');
  assert.equal(updateLineAfterBackfill(true, true), 'updated', 'refused, but the generic write stored something: "Updated" is still true');
  assert.equal(updateLineAfterBackfill(false, false), 'updated', 'the key landed');
  assert.equal(updateLineAfterBackfill(false, true), 'updated');
});

test('KP3 keyBackfillPatch: key, generation and signer in ONE patch, only while the FRESH row still holds NO key, no generation and no signer, and the SAME keys the id was derived from', () => {
  const t = { publicKey: KEY_A, keyGeneration: G(3), signer: SID, rowKeys: PK };
  const bare = (over: Record<string, unknown> = {}) => ({ ...PK, ...over }) as any;
  assert.deepEqual(keyBackfillPatch(bare(), t), { beacon_public_key: KEY_A, beacon_key_generation: G(3), beacon_key_signer: SID });
  assert.equal(keyBackfillPatch(bare({ beacon_public_key: KEY_B }), t), null, 'a key arrived meanwhile');
  assert.equal(keyBackfillPatch(bare({ beacon_key_generation: G(1) }), t), null, 'a generation arrived meanwhile');
  assert.equal(keyBackfillPatch(bare({ beacon_key_signer: SID }), t), null, 'a signer arrived meanwhile');
  for (const f of ['public_key', 'pq_kem_public_key', 'pq_sig_public_key']) assert.equal(keyBackfillPatch(bare({ [f]: 'changed' }), t), null, `the row's ${f} changed between the read and the write: no key, no signer`);
  assert.equal(keyBackfillPatch(bare(), { ...t, rowKeys: undefined as any }), null, 'no keys to bind to');
  for (const bad of [undefined, '', SID.toUpperCase(), SID.slice(0, 16), SID + '\n']) assert.equal(keyBackfillPatch(bare(), { ...t, signer: bad as any }), null, `signer ${JSON.stringify(bad)}`);
});

// ---------- the own key (fail closed) ----------
test('K9 my own key UNREADABLE: the card key is dropped (the reflection check cannot run), the contact is still handled, nothing "pending" is stored, and it is counted', async () => {
  const d = await dispositionFor(KEY_A, G(3));
  assert.deepEqual(decideBeaconIntake(undefined, d, { state: 'unreadable' }, alice.fingerprint), { verdict: 'none', fields: {}, counted: 'own-key-unreadable' });
  assert.deepEqual(decideBeaconIntake({}, d, { state: 'unreadable' }, alice.fingerprint), { verdict: 'none', fields: {}, counted: 'own-key-unreadable' });
});

test('K10 ownBeaconFrom: no key held = readable with nothing to reflect; held = its public key; unreadable, a throwing read and a throwing derivation = UNREADABLE', async () => {
  const rec = { secret: 's', key_generation: 1, jitter_secret: 'j' } as any;
  assert.deepEqual(await ownBeaconFrom(async () => ({ state: 'none' }), async () => 'x'), { state: 'readable', publicKey: undefined });
  assert.deepEqual(await ownBeaconFrom(async () => ({ state: 'held', record: rec }), async () => 'PUB'), { state: 'readable', publicKey: 'PUB' });
  assert.deepEqual(await ownBeaconFrom(async () => ({ state: 'unreadable' }), async () => 'x'), { state: 'unreadable' });
  assert.deepEqual(await ownBeaconFrom(async () => { throw new Error('boom'); }, async () => 'x'), { state: 'unreadable' });
  assert.deepEqual(await ownBeaconFrom(async () => ({ state: 'held', record: rec }), async () => { throw new Error('boom'); }), { state: 'unreadable' });
});

test('K11 knownBeaconOf: both fields present and typed, or nothing', () => {
  assert.deepEqual(knownBeaconOf({ beacon_public_key: 'k', beacon_key_generation: 3 }), { publicKey: 'k', keyGeneration: 3 });
  assert.equal(knownBeaconOf(undefined), undefined);
  assert.equal(knownBeaconOf({ beacon_public_key: 'k' }), undefined);
  assert.equal(knownBeaconOf({ beacon_key_generation: 3 }), undefined);
  assert.equal(knownBeaconOf({ beacon_public_key: 'k', beacon_key_generation: '3' as any }), undefined);
  assert.equal(knownBeaconOf({ beacon_public_key: 'k', beacon_key_generation: NaN }), undefined);
  assert.equal(knownBeaconOf({ beacon_public_key: 'k', beacon_key_generation: 1.5 }), undefined);
  assert.equal(knownBeaconOf({ beacon_public_key: 'k', beacon_key_generation: Infinity }), undefined);
});

// ---------- the key goes nowhere a contact book goes ----------
test('K12 the plain contact-book export carries NO beacon field: the projection is an allowlist, pinned by behaviour', () => {
  const rec = {
    id: 'c1', owner_fingerprint: 'o', name: 'A', email: 'a@x.test', fingerprint: 'f'.repeat(64), public_key: 'pk', trust_level: 'trusted', added_at: '2026-01-01T00:00:00.000Z',
    beacon_public_key: KEY_A, beacon_key_generation: G(3), beacon_key_signer: alice.fingerprint,
  } as ContactRecord;
  const safe = JSON.stringify(toSafeExportContact(rec));
  assert.doesNotMatch(safe, /beacon/i);
  assert.doesNotMatch(toContactBookJson([rec], '2026-01-01T00:00:00.000Z'), /beacon/i);
  assert.ok(safe.includes('"name":"A"'), 'CONTROL: the same record DID export its allowlisted fields');
});

test('KS8 an UNTRUSTED plaintext backup never carries a signer: a crafted file cannot plant a key together with the signer that would make it look like it came from a signed card (the key may stay, signerless)', () => {
  const rec = {
    id: 'c1', owner_fingerprint: 'o', name: 'A', email: 'a@x.test', fingerprint: 'f'.repeat(64), public_key: 'pk', trust_level: 'trusted', added_at: '2026-01-01T00:00:00.000Z',
    beacon_public_key: KEY_A, beacon_key_generation: G(3), beacon_key_signer: alice.fingerprint,
  } as ContactRecord;
  const out = contactFromPlaintextBackup(rec) as Record<string, unknown>;
  assert.equal(out.beacon_key_signer, undefined, 'no signer from a file');
  assert.equal(out.beacon_public_key, KEY_A, 'CONTROL: the rest of the record came through, so the projection really ran');
  assert.equal(out.name, 'A');
});

// ---------- static pins ----------
function walk(dir: string, out: { path: string; text: string }[] = []) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) { if (name !== 'node_modules' && name !== '.next') walk(p, out); continue; }
    if (!/\.(ts|tsx)$/.test(name) || /\.test\.(ts|tsx)$/.test(name)) continue;
    out.push({ path: p, text: readFileSync(p, 'utf8') });
  }
  return out;
}
const SRC = walk(join(process.cwd(), 'src'));
const codeOnly = (t: string) => t.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).map((l) => l.replace(/\/\/.*$/, '')).join('\n');
const rel = (p: string) => p.replace(/\\/g, '/').split('/src/').pop();
const namersOf = (files: { path: string; text: string }[], re: RegExp) => files.filter((f) => re.test(codeOnly(f.text))).map((f) => rel(f.path)).sort();

test('K13 only the card format, the card signer, the store type, the decision module, the confirm rule, the composer of the key replacement (it hands the write the signer the row holds now; the compare-and-set decisions themselves live in the decision module), and the real-ports file of the confirm glue name the contact\'s beacon fields in non-test source: a new consumer fails here until it is reviewed (the guard FIRES on a synthetic one, CONTROL)', () => {
  const RE = /beacon_public_key|beacon_key_generation|beacon_key_signer/;
  assert.deepEqual(namersOf([{ path: '/x/src/lib/new-consumer.ts', text: 'const k = contact.beacon_public_key;' }, { path: '/x/src/lib/new-signer-reader.ts', text: 'const s = contact.beacon_key_signer;' }, { path: '/x/src/lib/c.ts', text: '// beacon_public_key is the card field' }], RE), ['lib/new-consumer.ts', 'lib/new-signer-reader.ts']);
  assert.deepEqual(namersOf(SRC, RE), ['lib/format/envelope.ts', 'lib/identity/client-store.ts', 'lib/identity/identity-card-sign.ts', 'lib/trust/beacon-confirm-wiring.ts', 'lib/trust/beacon-confirmed.ts', 'lib/trust/beacon-contact-key.ts', 'lib/trust/beacon-key-intake.ts', 'lib/trust/beacon-pair-gate.ts']);
});

test('K14 the decision never lets a replace write through `fields`: the replace verdict carries the key in `replace` with EMPTY fields, and across every input only add and backfill ever return fields', async () => {
  const mod = SRC.find((f) => rel(f.path) === 'lib/trust/beacon-contact-key.ts')!;
  assert.match(codeOnly(mod.text), /k\.keyGeneration\s*>\s*held\.keyGeneration\)\s*\{\s*if\s*\(!bound\)\s*return\s*\{\s*verdict:\s*'keep',\s*fields:\s*\{\},\s*counted:\s*'signer-unbound'\s*\};\s*if\s*\(!signer\)\s*return\s*\{\s*verdict:\s*'loud',\s*fields:\s*\{\},\s*counted:\s*'signer-mismatch'\s*\};\s*return\s*\{\s*verdict:\s*'replace',\s*fields:\s*\{\},\s*replace:/);
  // behavioural: a matrix of held x card x own-key states; any non-empty `fields` must come from add or backfill, and `replace` is present only on a replace
  const helds = [undefined, {}, { beacon_public_key: KEY_A, beacon_key_generation: G(5) }, { beacon_public_key: KEY_A, beacon_key_generation: 'x' as unknown as number }];
  const SG = { beaconKeySigner: alice.fingerprint };
  const cards = [{ beaconKey: null }, { beaconKey: { publicKey: KEY_A, keyGeneration: G(5) }, ...SG }, { beaconKey: { publicKey: KEY_B, keyGeneration: G(6) }, ...SG }, { beaconKey: { publicKey: KEY_B, keyGeneration: G(4) }, ...SG }, { beaconKey: { publicKey: KEY_B, keyGeneration: G(5) }, ...SG }, { beaconKey: null, beaconKeyDropped: 'conflict' }];
  const owns: OwnBeacon[] = [READABLE, { state: 'unreadable' }];
  let replaces = 0;
  for (const h of helds) for (const c of cards) for (const o of owns) {
    const out = decideBeaconIntake(h, c as CardBeacon, o, alice.fingerprint);
    if (Object.keys(out.fields).length > 0) assert.ok(out.verdict === 'add', `fields only on add (got ${out.verdict})`);
    assert.equal(out.keyBackfill !== undefined, out.verdict === 'backfill', '`keyBackfill` is present exactly on a backfill verdict');
    assert.equal(out.replace !== undefined, out.verdict === 'replace', '`replace` is present exactly on a replace verdict');
    assert.equal(out.signerBackfill !== undefined, out.verdict === 'backfill-signer', '`signerBackfill` is present exactly on a backfill-signer verdict');
    if (out.verdict === 'replace') { replaces++; assert.deepEqual(out.fields, {}); }
  }
  assert.ok(replaces > 0, 'CONTROL: the matrix really produces a replace, so the property above is not vacuous');
});

test('KV1 no other file can fabricate a replace verdict: only the decision module names it in non-test source (a new producer fails here until it is reviewed; the guard FIRES on a synthetic one)', () => {
  const RE = /verdict:\s*'replace'/;
  assert.deepEqual(namersOf([{ path: '/x/src/lib/new-producer.ts', text: "return { verdict: 'replace', fields: {} };" }], RE), ['lib/new-producer.ts']);
  assert.deepEqual(namersOf(SRC, RE), ['lib/trust/beacon-contact-key.ts']);
});

// Every caller of classifyImportedCard that CONSUMES the beacon key must give it my own key and the key the contact holds, or the own-key and rollback rules
// cannot run. A call that does not use the beacon key must SAY so on its line: that is reviewable, and the next pin stops it being misused.
/** comments replaced by spaces of the same length, so every position (and line number) still matches the raw text */
const mask = (t: string) => t.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' ')).replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
function callsOf(raw: string, name = 'classifyImportedCard'): { args: string; line: string }[] {
  const out: { args: string; line: string }[] = [];
  const code = mask(raw);
  const lines = raw.split('\n');
  let from = 0;
  for (;;) {
    const i = code.indexOf(name + '(', from);
    if (i < 0) break;
    from = i + 1;
    if (/function\s*$/.test(code.slice(Math.max(0, i - 24), i))) continue; // the definition
    let depth = 0, j = i + name.length;
    for (; j < code.length; j++) { if (code[j] === '(') depth++; else if (code[j] === ')') { depth--; if (depth === 0) break; } }
    out.push({ args: code.slice(i, j + 1), line: lines[code.slice(0, i).split('\n').length - 1] ?? '' }); // the call's OWN raw line
  }
  return out;
}
const badCallers = (files: { path: string; text: string }[]) => files.flatMap((f) => callsOf(f.text)
  .filter((c) => !(/\bownBeaconPublicKey\b/.test(c.args) && /\bknownBeacon\b/.test(c.args)) && !/beacon-key: unused here/.test(c.line))
  .map(() => rel(f.path)));

test('K16 every classifyImportedCard call passes BOTH ownBeaconPublicKey and knownBeacon, or says on its own line that it does not use the beacon key (the guard FIRES on a synthetic caller that does neither, CONTROL)', () => {
  assert.deepEqual(badCallers([
    { path: '/x/src/a.ts', text: 'const d = await classifyImportedCard(card);' },
    { path: '/x/src/b.ts', text: 'const d = await classifyImportedCard(card, { ownBeaconPublicKey: o });' },
    { path: '/x/src/c.ts', text: 'const d = await classifyImportedCard(card, { ownBeaconPublicKey: o, knownBeacon: k });' },
    { path: '/x/src/d.ts', text: 'const d = await classifyImportedCard(card); // beacon-key: unused here (why)' },
    { path: '/x/src/e.ts', text: 'export async function classifyImportedCard(card: any, opts = {}) {}' },
    // a marked call must NOT exempt a LATER unmarked call in the same file (the scanner once matched the wrong line)
    { path: '/x/src/f.ts', text: '// note\n// note\nconst a = await classifyImportedCard(x); // beacon-key: unused here (why)\nconst b = await classifyImportedCard(y, { knownBeacon: k });' },
  ]), ['a.ts', 'b.ts', 'f.ts']);
  assert.deepEqual(badCallers(SRC), [], 'no real caller consumes the beacon key without both inputs');
  const real = SRC.flatMap((f) => callsOf(f.text).map(() => rel(f.path))).sort();
  assert.deepEqual(real, ['components/ContactManagement.tsx', 'components/JoinerCeremony.tsx', 'components/JoinerCeremony.tsx', 'lib/trust/card-document-intake.ts'], 'the four real call sites (a fifth must be reviewed)');
});

test('K16b the same for classifyDetachedCard, the format of a card from a meeting: the two callers that use the beacon key pass BOTH inputs, the other two only hand their own options on', () => {
  const both = (args: string) => /\bownBeaconPublicKey\b/.test(args) && /\bknownBeacon\b/.test(args);
  assert.deepEqual(callsOf('const d = await classifyDetachedCard(c, p, { knownBeacon: k });', 'classifyDetachedCard').map((c) => both(c.args)), [false], 'CONTROL: the guard fires');
  const real = SRC.flatMap((f) => callsOf(f.text, 'classifyDetachedCard').map((c) => `${rel(f.path)} ${both(c.args) ? 'both' : c.args}`)).sort();
  assert.deepEqual(real, [
    'components/JoinerCeremony.tsx both',
    'lib/identity/identity-card-sign.ts classifyDetachedCard(card.card, card, opts)',
    'lib/invite/meeting.ts classifyDetachedCard(pkg.card, pkg, options)',
    'lib/trust/card-document-intake.ts both',
  ], 'the four real call sites (a fifth must be reviewed)');
});

test('K17 nothing outside the decision module and the confirm rule reads a disposition\'s .beaconKey: a call marked "unused here" cannot be misused', () => {
  assert.deepEqual(namersOf([{ path: '/x/src/lib/x.ts', text: 'const k = d.beaconKey;' }], /\.beaconKey\b/), ['lib/x.ts'], 'CONTROL: the guard fires');
  assert.deepEqual(namersOf(SRC, /\.beaconKey\b/), ['lib/trust/beacon-confirmed.ts', 'lib/trust/beacon-contact-key.ts']);
});

test('K18 the conflict sentence is the reviewed one, names only the contact, and carries no key, generation or alarming word', () => {
  const m = beaconKeyConflictMessage('Zed');
  assert.equal(m, 'A card for "Zed" doesn\'t match a key you already have for them, so it wasn\'t applied. Your existing contact is unchanged. Their identity may be in use somewhere else. Check with them another way before relying on this card.');
  assert.doesNotMatch(m, /beacon|generation|rotation|fingerprint|hacked|compromised|stolen/i);
  assert.doesNotMatch(beaconKeyConflictMessage('Zed'), /[A-Za-z0-9+/]{40,}/, 'no key-like string');
});

test('K19 both callers name the EXISTING contact in the conflict sentence, never the name the card carries (the guard FIRES on a card-name caller, CONTROL)', () => {
  const bad = (text: string) => /beaconKeyConflictMessage\(\s*(displayName|peer\.name|contactIdentity\.[a-z_]+)\s*\)/.test(codeOnly(text));
  assert.equal(bad('setError(beaconKeyConflictMessage(peer.name));'), true);
  assert.equal(bad('x(beaconKeyConflictMessage(displayName))'), true);
  assert.equal(bad('x(beaconKeyConflictMessage(existing.name))'), false);
  for (const f of ['components/ContactManagement.tsx', 'components/JoinerCeremony.tsx']) {
    const file = SRC.find((x) => rel(x.path) === f)!;
    assert.equal(bad(file.text), false, f);
    assert.match(codeOnly(file.text), /beaconKeyConflictMessage\(existing\.name\)/, f);
  }
});

// ---------- restore: the key comes back on a fresh device, and a held key is never overwritten ----------
test('K20 a restore KEEPS the contact\'s beacon key and generation (the encrypted backup carries them back onto a fresh device), with a control that other local-only fields ARE stripped', () => {
  const raw = {
    id: 'c1', owner_fingerprint: 'o', name: 'A', email: 'a@x.test', fingerprint: 'f'.repeat(64), public_key: 'pk', trust_level: 'trusted', added_at: '2026-01-01T00:00:00.000Z',
    beacon_public_key: KEY_A, beacon_key_generation: G(3), trusted: true, verified_at: 'x',
  } as unknown as ContactRecord;
  const out = contactFromPlaintextBackup(raw) as unknown as Record<string, unknown>;
  assert.equal(out.beacon_public_key, KEY_A);
  assert.equal(out.beacon_key_generation, G(3));
  assert.equal('verified_at' in out, false, 'CONTROL: a local-only field IS stripped, so this mapping really runs');
  assert.equal('id' in out, false);
});

test('K21 the plaintext-backup contact restore writes ONLY through an add (addContactFromFile, a thin wrapper over the one add body; idempotent by fingerprint: a duplicate returns the held record and writes nothing), never an update: so a vault key cannot overwrite a held one', () => {
  const store = SRC.find((f) => rel(f.path) === 'lib/identity/client-store.ts')!;
  const code = codeOnly(store.text);
  const a = code.indexOf('export async function importPlaintextContacts(');
  const body = code.slice(a, code.indexOf('export async function importAll('));
  assert.ok(body.length > 100, 'found the function');
  assert.match(body, /\baddContact(?:FromFile)?\(/);
  assert.doesNotMatch(body, /\bupdateContact\(|\bmergeContactUpdate\(|\bputContact\(/);
  // the file road is an add too: it hands the record to the same add body, so a duplicate still returns the held record
  assert.match(code, /export async function addContactFromFile\([^)]*\)[^{]*\{\s*return addContactChecked\(/);
  const add = code.slice(code.indexOf('export async function addContact('), code.indexOf('An update to a contact'));
  assert.match(code, /ConstraintError[\s\S]{0,400}if \(existing\) return existing;/, 'a duplicate fingerprint returns the held record');
  assert.ok(add.length > 0);
});

test('KV2 an UNSIGNED card, a card whose signature does not match what it now says, a card signed by a DIFFERENT identity, and a card whose fingerprint does not belong to its key never yield a replace (CONTROL: the same newer key on a valid card does)', async () => {
  const held = { beacon_public_key: KEY_A, beacon_key_generation: G(5) };
  const verdictOf = async (c: IdentityCard) => {
    const d = await classifyImportedCard(c, { knownBeacon: knownBeaconOf(held) });
    return decideBeaconIntake(held, { beaconKey: d.beaconKey, beaconKeyDropped: d.beaconKeyDropped, beaconKeySigner: d.beaconKeySigner }, READABLE, alice.fingerprint).verdict;
  };
  const newer = { beacon_public_key: KEY_B, beacon_key_generation: G(6) };
  assert.equal(await verdictOf(await signed(newer)), 'replace', 'CONTROL: a valid signed card with a newer key');
  assert.notEqual(await verdictOf(card(alice, newer)), 'replace', 'unsigned');
  const tampered = JSON.parse(JSON.stringify(await signed({ beacon_public_key: KEY_A, beacon_key_generation: G(6) }))) as IdentityCard;
  (tampered.identity as any).beacon_public_key = KEY_B; (tampered.identity as any).beacon_key_generation = G(7);   // changed after it was signed
  assert.notEqual(await verdictOf(tampered), 'replace', 'altered after signing');
  const bob = await makeCanonicalId('bob');
  assert.notEqual(await verdictOf(await signIdentityCard(card(alice, newer), bob.privateKey, bob.passphrase)), 'replace', 'signed by a different identity');
  assert.notEqual(await verdictOf(await signed({ ...newer, public_key: bob.publicKey })), 'replace', 'the fingerprint does not belong to the key the card carries');
});
