// src/lib/trust/beacon-pair-gate.test.ts: the pair gate. One function answers "may the beacon wire send for this pair?" and hands back the key it checked.
// Every NEG is "false = no request can leave"; the mutants in the ledger drop one check each, so each NEG must go red on the mutant that drops its check.
// Run: npx tsx --test src/lib/trust/beacon-pair-gate.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPairGate, type GateContact, type PairGateDeps } from './beacon-pair-gate';
import { stampMatchesKey, type OwnerLocalVerify } from './trust-recipe';

const FP_A = 'a'.repeat(64);
const FP_B = 'b'.repeat(64);
const KEY = 'beacon-public-key-b64';
const NOW = '2026-12-12T20:00:00.000Z';

/** The test row: the gate's own fields plus the ones the injected readers look at. */
interface Row extends GateContact {
  public_key?: string;
  pq_kem_public_key?: string;
  pq_sig_public_key?: string;
  trusted?: unknown;
  trust_level?: string;
  owner_verify?: OwnerLocalVerify;
}

/** A contact that passes every check; each NEG changes ONE thing about it. */
function good(over: Partial<Row> = {}): Row {
  return {
    fingerprint: FP_A,
    public_key: 'pk-a',
    pq_kem_public_key: 'kem-a',
    pq_sig_public_key: 'sig-a',
    trusted: true,
    owner_verify: { owner_verified_at: NOW, method: 'in_person', fingerprint: FP_A },
    beacon_public_key: KEY,
    beacon_key_generation: 3,
    beacon_key_signer: FP_A,
    ...over,
  };
}

/** The pair id is a plain function of the fingerprint here; the real one is beaconPairId over the index key. A non-64-hex fingerprint has no pair, like the real one. */
const pairOf = async (fp: string) => {
  if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error('no pair for a non-durable id');
  return 'pair:' + fp;
};
/** The FULL 64-hex id the keys on a row derive (the real reader hashes the keys); a forged or unknown key derives none. */
const KEY_IDS: Record<string, string> = { 'pk-a': FP_A, 'pk-b': FP_B };
const derive = async (c: Row): Promise<string | null> => (c.public_key === 'forged' ? null : KEY_IDS[c.public_key ?? ''] ?? null);
/** The readers a binding supplies; these mirror the real ones: the stamp comparison of trust-recipe.ts, and the transition's own boolean flag (never trust_level). */
const stampOk = (c: Row, fp: string) => stampMatchesKey(c.owner_verify, fp);
const flagTrusted = (c: Row) => c.trusted as boolean;

function deps(rows: Row[], over: Partial<PairGateDeps<Row>> = {}): PairGateDeps<Row> {
  return { contacts: async () => rows, pairIdOf: pairOf, deriveId: derive, stampMatches: stampOk, trustAnswer: flagTrusted, ...over };
}
const ask = (rows: Row[], over: Partial<PairGateDeps<Row>> = {}, pair = 'pair:' + FP_A) => createPairGate(deps(rows, over)).check(pair);

test('POSITIVE: a trusted, verified, signed contact opens the gate and hands back THE key and generation it checked', async () => {
  assert.deepEqual(await ask([good()]), { ok: true, key: KEY, generation: 3 });
});

test('the key handed back is the matched row\'s, never another row\'s', async () => {
  const other = good({ public_key: 'pk-b', fingerprint: FP_B, owner_verify: { owner_verified_at: NOW, method: 'in_person', fingerprint: FP_B }, beacon_public_key: 'other-key', beacon_key_signer: FP_B });
  assert.deepEqual(await ask([other, good()]), { ok: true, key: KEY, generation: 3 });
  assert.deepEqual(await ask([good(), other], {}, 'pair:' + FP_B), { ok: true, key: 'other-key', generation: 3 });
});

test('NEG 1: a signer that is not this contact\'s derived id closes the gate', async () => {
  assert.deepEqual(await ask([good({ beacon_key_signer: FP_B })]), { ok: false });
});

test('NEG 2: an old row with no signer closes the gate (fail closed until a signed re-share)', async () => {
  const c = good();
  delete (c as { beacon_key_signer?: unknown }).beacon_key_signer;
  assert.deepEqual(await ask([c]), { ok: false });
  assert.deepEqual(await ask([good({ beacon_key_signer: '' })]), { ok: false });
  assert.deepEqual(await ask([good({ beacon_key_signer: 42 })]), { ok: false });
});

test('NEG 4: a contact the owner never verified closes the gate', async () => {
  const c = good();
  delete (c as { owner_verify?: unknown }).owner_verify;
  assert.deepEqual(await ask([c]), { ok: false });
  assert.deepEqual(await ask([good({ owner_verify: { method: 'in_person', fingerprint: FP_A } as never })]), { ok: false }); // no owner_verified_at
});

test('NEG 5: a Verify made on an OLD key (the stamp names another fingerprint) closes the gate', async () => {
  assert.deepEqual(await ask([good({ owner_verify: { owner_verified_at: NOW, method: 'in_person', fingerprint: FP_B } })]), { ok: false });
  assert.deepEqual(await ask([good({ owner_verify: { owner_verified_at: NOW, method: 'in_person' } })]), { ok: false }); // a legacy stamp names no key
});

test('NEG 6: two rows that map to one pair id close the gate (never the first match)', async () => {
  assert.deepEqual(await ask([good(), good()]), { ok: false });
  assert.deepEqual(await ask([good(), good({ beacon_public_key: 'a-second-key' })]), { ok: false });
});

test('NEG 7: when the trust reader says no the gate is closed, and the gate itself never looks at trust_level (a row carrying "trusted" there stays closed on a no)', async () => {
  assert.deepEqual(await ask([good({ trusted: undefined, trust_level: 'trusted' })]), { ok: false }); // the binding's reading is the flag: no flag = no
  assert.deepEqual(await ask([good({ trusted: false, trust_level: 'verified' })]), { ok: false });
  assert.deepEqual(await ask([good({ trust_level: 'trusted' })], { trustAnswer: () => false }), { ok: false });
  assert.deepEqual(await ask([good({ trust_level: 'unverified' })], { trustAnswer: () => true }), { ok: true, key: KEY, generation: 3 }); // trust_level is not the gate's business
  assert.deepEqual(await ask([good()], { trustAnswer: () => 'yes' as never }), { ok: false }); // only a real boolean true counts
  assert.deepEqual(await ask([good()], { trustAnswer: async () => { throw new Error('mirror not loaded'); } }), { ok: false });
});

test('a stamp reader that answers a non-boolean, or throws, closes the gate (as the trust reader does)', async () => {
  assert.deepEqual(await ask([good()], { stampMatches: () => 'yes' as never }), { ok: false });
  assert.deepEqual(await ask([good()], { stampMatches: async () => { throw new Error('store locked'); } }), { ok: false });
});

test('the keys on the row must DERIVE its fingerprint: a forged key, a key that derives nothing, or another person\'s id closes the gate', async () => {
  assert.deepEqual(await ask([good({ public_key: 'forged' })]), { ok: false });
  assert.deepEqual(await ask([good()], { deriveId: async () => null }), { ok: false });
  assert.deepEqual(await ask([good({ public_key: 'pk-b' })]), { ok: false }); // the stored fingerprint is A but the keys name B
  assert.deepEqual(await ask([good()], { deriveId: async () => 'not-an-id' as never }), { ok: false });
  assert.deepEqual(await ask([good()], { deriveId: async () => 42 as never }), { ok: false });
});

test('a held key that is not well-formed closes the gate', async () => {
  assert.deepEqual(await ask([good({ beacon_public_key: undefined })]), { ok: false });
  assert.deepEqual(await ask([good({ beacon_key_generation: 'three' as never })]), { ok: false });
  assert.deepEqual(await ask([good({ beacon_key_generation: 1.5 })]), { ok: false });
});

test('a pair id that matches no contact, and a contact with a non-durable id, close the gate', async () => {
  assert.deepEqual(await ask([good()], {}, 'pair:' + FP_B), { ok: false });
  assert.deepEqual(await ask([good({ fingerprint: 'abc:def' })], {}, 'pair:abc:def'), { ok: false });
});

test('a contact with a non-durable id next to the good one does not close the gate (it has no pair, it is skipped)', async () => {
  assert.deepEqual(await ask([good({ fingerprint: 'abc:def' }), good()]), { ok: true, key: KEY, generation: 3 });
});

test('any throw (a locked session, an unreadable store, a failing derive) closes the gate, it never rejects', async () => {
  const boom = async () => { throw new Error('locked'); };
  assert.deepEqual(await ask([good()], { contacts: boom }), { ok: false });
  assert.deepEqual(await ask([good()], { deriveId: boom }), { ok: false });
  assert.deepEqual(await ask([good()], { pairIdOf: boom }), { ok: false });
});

// The gate guarantees "derived" itself; it must not lean on the pair-id port to keep other spellings out. These rows are made to REACH the gate (the port maps every spelling to the pair).
const anyPair = async () => 'pair:' + FP_A;
test('a row stored as a SHORT PREFIX, an upper-case or a colon/spaced spelling of the right key is no: the stored string must equal the derived id byte for byte', async () => {
  for (const spelling of [FP_A.slice(0, 16), FP_A.toUpperCase(), FP_A.slice(0, 32) + ':' + FP_A.slice(32), ' ' + FP_A, FP_A + ' ']) {
    const row = good({ fingerprint: spelling });
    assert.deepEqual(await ask([row], { pairIdOf: anyPair }), { ok: false }, `stored as ${JSON.stringify(spelling.slice(0, 20))}`);
  }
  assert.deepEqual(await ask([good()], { pairIdOf: anyPair }), { ok: true, key: KEY, generation: 3 }); // control: the exact spelling passes through the same port
});

test('the signer must equal the derived id byte for byte: a prefix, an upper-case or a padded signer is no', async () => {
  for (const signer of [FP_A.slice(0, 16), FP_A.toUpperCase(), ' ' + FP_A, FP_A + ' ', FP_B]) assert.deepEqual(await ask([good({ beacon_key_signer: signer })]), { ok: false }, JSON.stringify(signer.slice(0, 20)));
});

test('the trust reader is handed the DERIVED id too', async () => {
  const seen: string[] = [];
  await ask([good()], { trustAnswer: (c, id) => { seen.push(id); return flagTrusted(c); } });
  assert.deepEqual(seen, [FP_A]);
});

test('the stamp reader is handed the DERIVED id, never the stored string', async () => {
  const seen: string[] = [];
  await ask([good()], { stampMatches: (c, id) => { seen.push(id); return stampOk(c, id); } });
  assert.deepEqual(seen, [FP_A]);
});

test('a deriveId that returns a short id equal to a short stored fingerprint is still no (the derived id must be the full 64-hex)', async () => {
  const short = FP_A.slice(0, 16);
  assert.deepEqual(await ask([good({ fingerprint: short, beacon_key_signer: short })], { pairIdOf: anyPair, deriveId: async () => short as never, stampMatches: () => true }), { ok: false });
});
