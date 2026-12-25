// src/lib/sync/joiner-proto-keys.test.ts
// A stranger who holds the giver's card can send a joiner reply whose invite_nonce is "__proto__". The oracle read codes[ownFp]["__proto__"] (Object.prototype, truthy) and answered 'spent'; the tally then wrote Object.prototype.spent = 1 for every object in the page.
// Every lookup of an issued code by a key that came from OUTSIDE (a reply's nonce) must see only OWN keys, and the tally must not be a plain object keyed by that string.
// Run: npx tsx --test src/lib/sync/joiner-proto-keys.test.ts

import 'fake-indexeddb/auto';
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { mintHybridRecipient, pqBundleOf, type HybridRecipient } from './hybrid-test-fixture';
import { initSessionKey, lockSession, storeKey, storePQKeys, recordIssuedGrowCode, loadIssuedCodeMap, recordJoinerReplays, isCodeOutstanding, codeUnderCap, alreadyAccepted, issuedCodeChannel, issuedCodeSpent, markAcceptedInMap, pruneIssuedCodes, type IssuedCodeMap } from '@/lib/identity/client-store';
import { pollLiveBookOnce, buildJoinerSeam } from './live-book-poll';
import { buildJoinerResponse, encryptJoinerResponseTo } from '@/lib/trust/joiner-response';
import { listDeadLetters } from '@/lib/messaging/dead-letter-store';
import { encryptJoinerResponseClassicalFixture } from '@/lib/messaging/seal-classical-fixture';

const KEYS = ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf'] as const;
const FIELDS = ['spent', 'forged', 'failed', 'replaySpent', 'replayForged', 'replayFailed', 'accepted', 'consumed'] as const;

let alice: HybridRecipient;
let bob: HybridRecipient;
before(async () => {
  alice = await mintHybridRecipient();
  bob = await mintHybridRecipient();
});

/** Every name an attacker-chosen key could have planted on the shared prototypes. */
function polluted(): string[] {
  const out: string[] = [];
  for (const f of FIELDS) {
    if (Object.prototype.hasOwnProperty.call(Object.prototype, f)) out.push(`Object.prototype.${f}`);
    if (Object.prototype.hasOwnProperty.call(Object, f)) out.push(`Object.${f}`);
    if (Object.prototype.hasOwnProperty.call(Function.prototype, f)) out.push(`Function.prototype.${f}`);
    if ((({}) as Record<string, unknown>)[f] !== undefined && f !== 'accepted' && f !== 'consumed') out.push(`({}).${f}`);
  }
  return out;
}
function cleanUp(): void {
  for (const f of FIELDS) {
    delete (Object.prototype as unknown as Record<string, unknown>)[f];
    delete (Object as unknown as Record<string, unknown>)[f];
    delete (Function.prototype as unknown as Record<string, unknown>)[f];
  }
}

async function resetWorld(): Promise<void> {
  lockSession();
  (globalThis as unknown as { indexedDB: unknown }).indexedDB = new (indexedDB.constructor as new () => IDBFactory)();
  await initSessionKey('session-pass-proto');
  await storeKey(alice.fingerprint, alice.privateKeyArmored, alice.passphrase);
  await storePQKeys(alice.fingerprint, pqBundleOf(alice));
}
const identity = () => ({ identity: { fingerprint: alice.fingerprint, public_key: alice.publicKeyArmored }, post_quantum: { kem_public_key: alice.pqKemPublicKey, sig_public_key: alice.pqSigPublicKey } });
async function replyFromBob(code: string): Promise<string> {
  const signed = await buildJoinerResponse(
    { joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: bob.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: code, ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: bob.pqKemPublicKey, joinerPqSigPublicKey: bob.pqSigPublicKey },
    bob.privateKeyArmored,
    bob.passphrase,
  );
  return encryptJoinerResponseTo(signed, alice.publicKeyArmored, alice.pqKemPublicKey);
}
function relay(id: string, blob: string) {
  const acks: string[][] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    const u = String(url);
    if (u.includes('/queue')) return new Response(JSON.stringify([{ envelope_id: id, blob }]), { status: 200, headers: { 'content-type': 'application/json' } });
    if (u.includes('/ack')) { acks.push(JSON.parse(String(init?.body ?? '{}')).envelope_ids); return new Response('{"deleted":1}', { status: 200 }); }
    return new Response('nf', { status: 404 });
  }) as unknown as typeof fetch;
  return { fetchImpl, acks };
}

for (const key of KEYS) {
  test(`Q1 on the REAL poll, a reply whose invite_nonce is "${key}" (the owner HAS other code rows): no shared prototype is touched, the reply is UNKNOWN (the old generic path), and the real row does not change`, async () => {
    cleanUp();
    try {
      await resetWorld();
      await recordIssuedGrowCode(alice.fingerprint, 'RPL-Q1', 1, 'remote');
      const before = JSON.stringify((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]);
      const r = relay('env-q1', await replyFromBob(key));
      await pollLiveBookOnce(identity(), { fetchImpl: r.fetchImpl });
      await pollLiveBookOnce(identity(), { fetchImpl: r.fetchImpl });
      assert.deepEqual(polluted(), [], `a stranger's "${key}" planted names on a shared prototype`);
      const rows = await listDeadLetters();
      assert.ok(rows.length >= 1 && rows.every((x) => x.reason === 'decrypt-failed'), 'UNKNOWN keeps the generic dead-letter path, exactly as for a code never issued');
      assert.equal(JSON.stringify((await loadIssuedCodeMap(alice.fingerprint))[alice.fingerprint]), before, 'the real code row is untouched');
    } finally {
      cleanUp();
    }
  });
}

test('Q2 the pure lookups by an outside key see only OWN keys: "__proto__", "constructor", ... are not codes (false / remote / unchanged), whatever the map holds', () => {
  const own = alice.fingerprint;
  for (const key of KEYS) {
    const map: IssuedCodeMap = { [own]: { REAL: { acceptUntil: Date.now() + 1e9, cap: 1, accepted: [], channel: 'remote' } as never } };
    const snapshot = JSON.stringify(map);
    assert.equal(isCodeOutstanding(map, own, key, Date.now()), false, `${key}: not outstanding`);
    assert.equal(codeUnderCap(map, own, key), false, `${key}: no cap`);
    assert.equal(alreadyAccepted(map, own, key, bob.fingerprint), false, `${key}: nobody accepted`);
    assert.equal(issuedCodeChannel(map, own, key), 'remote', `${key}: remote`);
    assert.equal(issuedCodeSpent(map, own, key), false, `${key}: not spent`);
    markAcceptedInMap(map, own, key, bob.fingerprint);
    assert.equal(JSON.stringify(map), snapshot, `${key}: markAccepted changes nothing`);
    assert.deepEqual(polluted(), [], `${key}: no prototype touched by the pure lookups`);
  }
  cleanUp();
});

test('Q3 recordJoinerReplays with a prototype key writes nothing and touches no prototype (a code with no OWN row is not a row)', async () => {
  cleanUp();
  try {
    await resetWorld();
    await recordIssuedGrowCode(alice.fingerprint, 'RPL-Q3', 1, 'remote');
    const before = JSON.stringify(await loadIssuedCodeMap(alice.fingerprint));
    for (const key of KEYS) {
      const counts = Object.create(null) as Record<string, { spent?: number }>;
      counts[key] = { spent: 3 };
      await recordJoinerReplays(alice.fingerprint, counts);
    }
    assert.deepEqual(polluted(), [], 'no prototype touched');
    assert.equal(JSON.stringify(await loadIssuedCodeMap(alice.fingerprint)), before, 'nothing written');
  } finally {
    cleanUp();
  }
});

test('Q4 the consume loop\'s staging and its per-chunk counts are not plain objects keyed by the outside string: a Map for the staged replies and a null-prototype object for the counts, so a "__proto__" code cannot plant or leak a count', () => {
  const consume = readFileSync(join(process.cwd(), 'src/lib/sync/consume-mailbox.ts'), 'utf8');
  const poll = readFileSync(join(process.cwd(), 'src/lib/sync/live-book-poll.ts'), 'utf8');
  assert.ok(/const stagedReplays = new Map</.test(consume), 'the staged replies are kept by envelope id in a Map');
  assert.ok(/const counts: Record<string, JoinerReplayCounts> = Object\.create\(null\);/.test(consume), 'the counts of a chunk have no prototype');
  assert.ok(!/const counts: Record<string, JoinerReplayCounts> = \{\}/.test(consume), 'and are no {} literal');
  assert.ok(!/const tally/.test(poll), 'the seam keeps no tally of its own any more: it counts nothing');
  void buildJoinerSeam;
});

test('Q5 a "__proto__" nonce is stopped by the SHAPE check before the oracle even when the owner holds a row whose OWN key is "__proto__" (a JSON-built map has one): the reply is null, nothing is counted, no prototype is touched', async () => {
  cleanUp();
  try {
    const codes = JSON.parse(`{"${alice.fingerprint}":{"__proto__":{"acceptUntil":1,"cap":1,"accepted":[],"channel":"remote"}}}`) as IssuedCodeMap;
    assert.ok(Object.hasOwn(codes[alice.fingerprint], '__proto__'), 'control: the row is an OWN key, not a prototype');
    const pruned = pruneIssuedCodes(codes, 0);
    assert.ok(Object.hasOwn(pruned[alice.fingerprint], '__proto__'), 'a prototype-named OWN row is never dropped by pruning');
    const signed = await buildJoinerResponse(
      { joinerFp: bob.fingerprint, joinerEpoch: 0, joinerPubKeyArmored: bob.publicKeyArmored, joinerName: 'Bob', giverFp: alice.fingerprint, inviteNonce: '__proto__', ts: '2026-12-01T00:00:00Z', joinerPqKemPublicKey: bob.pqKemPublicKey, joinerPqSigPublicKey: bob.pqSigPublicKey },
      bob.privateKeyArmored,
      bob.passphrase,
    );
    const blob = await encryptJoinerResponseClassicalFixture(signed, alice.publicKeyArmored);
    const seam = buildJoinerSeam({ fingerprint: alice.fingerprint, publicKeyArmored: alice.publicKeyArmored, privateKeyArmored: alice.privateKeyArmored, passphrase: alice.passphrase } as never, codes);
    assert.equal(await seam.verify(blob), null, 'not the shape of a minted code: not a joiner reply at all');
    assert.deepEqual(polluted(), [], 'no prototype touched');
    assert.equal('takeReplayCounts' in seam, false, 'the seam holds no tally to leak from: counting is done by the consume loop, after the shape check');
  } finally {
    cleanUp();
  }
});

test('Q6 even if a shared prototype already CARRIES row-shaped fields (the state a planted count leaves behind), a prototype key is still not a row: not outstanding, no cap, nobody accepted, remote, not spent', () => {
  const own = alice.fingerprint;
  const planted = { acceptUntil: Date.now() + 1e9, cap: 0, accepted: [bob.fingerprint], channel: 'in_person' };
  const clean = () => { for (const k of Object.keys(planted)) { delete (Object.prototype as unknown as Record<string, unknown>)[k]; delete (Object as unknown as Record<string, unknown>)[k]; } };
  try {
    for (const k of Object.keys(planted)) {
      (Object.prototype as unknown as Record<string, unknown>)[k] = (planted as Record<string, unknown>)[k];
    }
    const map: IssuedCodeMap = { [own]: { REAL: { acceptUntil: Date.now() + 1e9, cap: 5, accepted: [], channel: 'remote' } as never } };
    for (const key of ['__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf']) {
      assert.equal(isCodeOutstanding(map, own, key, Date.now()), false, `${key}: not outstanding`);
      assert.equal(codeUnderCap(map, own, key), false, `${key}: no cap`);
      assert.equal(alreadyAccepted(map, own, key, bob.fingerprint), false, `${key}: nobody accepted`);
      assert.equal(issuedCodeChannel(map, own, key), 'remote', `${key}: remote`);
      assert.equal(issuedCodeSpent(map, own, key), false, `${key}: not spent`);
    }
  } finally {
    clean();
  }
});
