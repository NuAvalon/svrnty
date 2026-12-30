// The either-side latch read Know relies on (isPeerLatchedAnySource) must THROW when a latch can't be read, never answer "latched":
// one failed read would otherwise end that viewer's run, delete their row, and leave the hide it was for unsent, with nobody told.
// The send gate (isPeerLatched, local only) keeps today's "removed" answer for a doubt; that is the safe side for a send.
import 'fake-indexeddb/auto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { AtRestLockedError, isPeerLatchedAnySource, LatchUnreadableError, linkedOrThrow } from '@/lib/identity/client-store';
import { createBeaconLatch, type BeaconKV } from './beacon-ports';

const ME = 'ab'.repeat(32), V = '10'.repeat(32), PAIR = 'cd'.repeat(32);
const sealer = {
  async seal(_aad: string, value: unknown) { return JSON.stringify(value); },
  async open(_aad: string, blob: string) { return JSON.parse(blob) as unknown; },
};
// Both readers of ONE real latch over a store whose read is given: the loose one (every doubt is 'removed') and the exact one.
function latchOver(get: (key: string) => Promise<string | undefined>) {
  const kv = { get, async swap() { return true; }, async keys() { return []; } } as unknown as BeaconKV;
  const latch = createBeaconLatch(kv, sealer as never, ME, () => {});
  return {
    pairIdFor: async () => PAIR,
    kindOf: (pairId: string, source?: 'local' | 'remote') => latch.kindOf(pairId, source),
    exactKindOf: (pairId: string, source: 'local' | 'remote') => latch.exactKindOf(pairId, source),
  };
}

test('LX0 CONTROL: no latch row reads as not latched, a real one as latched', async () => {
  assert.equal(await isPeerLatchedAnySource(ME, V, latchOver(async () => undefined)), false);
  assert.equal(await isPeerLatchedAnySource(ME, V, latchOver(async () => JSON.stringify({ v: 1, kind: 'removed' }))), true);
  assert.equal(await isPeerLatchedAnySource(ME, V, latchOver(async () => JSON.stringify({ v: 1, kind: 'frozen' }))), true);
});

test('LX1 a storage fault while the latch is read THROWS, it is not "latched"', async () => {
  await assert.rejects(isPeerLatchedAnySource(ME, V, latchOver(async () => { throw new Error('the store failed'); })), /the store failed/);
});

test('LX2 a latch row that does not open THROWS, it is not "latched"', async () => {
  await assert.rejects(isPeerLatchedAnySource(ME, V, latchOver(async () => 'not json'), () => true), /cannot be read/);
});

test('LX3 so "linked" is not decided on a latch that failed to read', async () => {
  const ports = latchOver(async () => { throw new Error('the store failed'); });
  await assert.rejects(linkedOrThrow(ME, V, {
    latched: (peer) => isPeerLatchedAnySource(ME, peer, ports), relink: async () => false, hasOutbound: async () => true, issuedPeers: async () => [V],
  }), /the store failed/);
});

test('LX4 the "they removed me" side is read too: a remote row alone is a latch, and a remote row that does not open THROWS', async () => {
  const sideOf = (key: string) => (key.includes(':remote:') ? 'remote' : 'local');
  const over = (rows: { local?: string; remote?: string }) => latchOver(async (key) => rows[sideOf(key)]);
  assert.equal(await isPeerLatchedAnySource(ME, V, over({ remote: JSON.stringify({ v: 1, kind: 'removed' }) })), true, 'a remote row alone is a latch');
  assert.equal(await isPeerLatchedAnySource(ME, V, over({ local: JSON.stringify({ v: 1, kind: 'frozen' }) })), true, 'control: a local row alone is a latch');
  await assert.rejects(isPeerLatchedAnySource(ME, V, over({ remote: 'not json' }), () => true), /cannot be read/, 'a remote row that does not open throws');
});

test('LX5 a row that does not open is damage only while the session is unlocked: locked, it is the lock that throws', async () => {
  const sideOf = (key: string) => (key.includes(':remote:') ? 'remote' : 'local');
  const over = (rows: { local?: string; remote?: string }) => latchOver(async (key) => rows[sideOf(key)]);
  await assert.rejects(isPeerLatchedAnySource(ME, V, over({ local: 'not json' }), () => true), LatchUnreadableError, 'unlocked: this row is damaged');
  await assert.rejects(isPeerLatchedAnySource(ME, V, over({ local: 'not json' }), () => false), AtRestLockedError, 'locked: the lock, not damage');
  await assert.rejects(isPeerLatchedAnySource(ME, V, latchOver(async () => { throw new Error('the store failed'); }), () => true), /the store failed/, 'a store fault is neither');
});

test('LX6 one CERTAIN latch settles it: a latched side is a latch even when the other side does not open', async () => {
  const sideOf = (key: string) => (key.includes(':remote:') ? 'remote' : 'local');
  const over = (rows: { local?: string; remote?: string }) => latchOver(async (key) => rows[sideOf(key)]);
  assert.equal(await isPeerLatchedAnySource(ME, V, over({ local: JSON.stringify({ v: 1, kind: 'removed' }), remote: 'not json' }), () => true), true, 'my Block stands');
  assert.equal(await isPeerLatchedAnySource(ME, V, over({ local: 'not json', remote: JSON.stringify({ v: 1, kind: 'removed' }) }), () => true), true, 'their removal stands');
  await assert.rejects(isPeerLatchedAnySource(ME, V, over({ local: 'not json', remote: 'not json' }), () => true), LatchUnreadableError, 'no certain side: it throws');
});
