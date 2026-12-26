// src/lib/carrier/carrier-keys.test.ts — the carrier's key provider over injected readers: which set is current, which other sets
// count, and that nothing unreadable or ambiguous is ever read as "no key". The same readers over the real store: identity/carrier-key-ports.test.ts.
// Run: npx tsx --test src/lib/carrier/carrier-keys.test.ts
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex } from '@noble/hashes/utils.js';
import { CarrierKeysAmbiguousError, createCarrierKeys, type CarrierKeyDeps } from './carrier-keys';

const PEER = 'b2'.repeat(32);
const K = '11'.repeat(32);
const K2 = '22'.repeat(32);
const P1 = 'aa'.repeat(16);
const P2 = 'bb'.repeat(16);
const P3 = 'cc'.repeat(16);

function deps(o: { k?: string | null; second?: Awaited<ReturnType<CarrierKeyDeps['second']>>; issued?: string[] }): CarrierKeyDeps {
  return {
    pairKey: async () => o.k ?? null,
    second: async () => o.second ?? [],
    issuedPassIds: async () => o.issued ?? [],
  };
}
const hex = (s: { key: Uint8Array } | null | undefined) => (s ? bytesToHex(s.key) : null);

test('K1 K held and one pass in the book: that is the current set; no other set', async () => {
  const ks = await createCarrierKeys(deps({ k: K, issued: [P1] }))(PEER);
  assert.equal(hex(ks!.current), K);
  assert.equal(ks!.current!.passId, P1);
  assert.deepEqual(ks!.others, []);
});

test('K2 a WAITING set (my Accept, not yet proved) and no K: current is null, the other set is waiting with its own pass id', async () => {
  const ks = await createCarrierKeys(deps({ second: [{ passId: P1, key: K2, state: 'waiting' }], issued: [P1] }))(PEER);
  assert.equal(ks!.current, null);
  assert.deepEqual(ks!.others.map((o) => [hex(o), o.state, o.passId]), [[K2, 'waiting', P1]]);
});

test('K3 a LEAVING set beside the current one: current takes the OTHER pass, never the leaving set\'s', async () => {
  const ks = await createCarrierKeys(deps({ k: K, second: [{ passId: P1, key: K2, state: 'leaving' }], issued: [P1, P2] }))(PEER);
  assert.equal(ks!.current!.passId, P2);
  assert.equal(hex(ks!.current), K);
  assert.deepEqual(ks!.others.map((o) => [hex(o), o.state]), [[K2, 'leaving']]);
});

test('K4 a set whose pass is gone from the book (a Block took the passes) is never used', async () => {
  assert.equal(await createCarrierKeys(deps({ second: [{ passId: P1, key: K2, state: 'waiting' }], issued: [] }))(PEER), null);
  const ks = await createCarrierKeys(deps({ k: K, second: [{ passId: P3, key: K2, state: 'leaving' }], issued: [P1] }))(PEER);
  assert.deepEqual(ks!.others, []);
  assert.equal(ks!.current!.passId, P1);
});

test('K4b several sets beside the current one (plan v10): none of them is taken for the current one; EVERY live one is handed on, newest first', async () => {
  const at = (...second: Awaited<ReturnType<CarrierKeyDeps['second']>>) => createCarrierKeys(deps({ k: K, second, issued: [P1, P2, P3] }))(PEER);
  const [w, l] = (['waiting', 'leaving'] as const).map((state) => (passId: string, key: string) => ({ passId, key, state }));
  for (const sets of [[l(P1, K), l(P2, K2)], [l(P1, K2), w(P2, K)], [w(P1, K), w(P2, K2)]]) {
    const ks = await at(...sets);
    assert.equal(ks!.current!.passId, P3);
    assert.deepEqual(ks!.others.map((o) => [o.passId, hex(o), o.state]), [...sets].reverse().map((s) => [s.passId, s.key, s.state]));
  }
});

test('K4c four leaving and four waiting sets, one of them dead: the seven live ones, newest first, the dead one left out', async () => {
  const pass = (i: number) => i.toString(16).padStart(2, '0').repeat(16);
  const key = (i: number) => (i + 0x30).toString(16).padStart(2, '0').repeat(32);
  const sets = Array.from({ length: 8 }, (_, i) => ({ passId: pass(i), key: key(i), state: i < 4 ? 'leaving' as const : 'waiting' as const }));
  const issued = [P1, ...sets.map((s) => s.passId).filter((id) => id !== pass(2))];
  const ks = await createCarrierKeys(deps({ k: K, second: sets, issued }))(PEER);
  assert.equal(ks!.current!.passId, P1);
  assert.deepEqual(ks!.others.map((o) => o.passId), [7, 6, 5, 4, 3, 1, 0].map(pass));
});

test('K5 two current-looking passes: THROWS, never a guess (the error names no key)', async () => {
  await assert.rejects(createCarrierKeys(deps({ k: K, issued: [P1, P2] }))(PEER), (e: Error) => e instanceof CarrierKeysAmbiguousError && !e.message.includes(K));
  await assert.rejects(createCarrierKeys(deps({ k: K, second: [{ passId: P3, key: K2, state: 'leaving' }], issued: [P1, P2, P3] }))(PEER), CarrierKeysAmbiguousError);
});

test('K6 K held but no pass for the person: no current set (nothing to name it by); with nothing at all: null', async () => {
  assert.equal(await createCarrierKeys(deps({ k: K, issued: [] }))(PEER), null);
  assert.equal(await createCarrierKeys(deps({}))(PEER), null);
  assert.equal(await createCarrierKeys(deps({ issued: [P1] }))(PEER), null, 'a pass but no K: no set');
});

test('K7 any reader that throws (locked, unreadable) makes the provider throw: never "no key"', async () => {
  const boom = async () => { throw new Error('unreadable'); };
  for (const bad of ['pairKey', 'second', 'issuedPassIds'] as const) {
    const d = { ...deps({ k: K, issued: [P1] }), [bad]: boom } as CarrierKeyDeps;
    await assert.rejects(createCarrierKeys(d)(PEER), /unreadable/, bad);
  }
});
