// src/components/notes/read-if-still-owner.test.ts
// A read the inbox starts for one identity can land after the identity switched or the notes store locked (the switch fires the session-lock hooks, and the inbox stays mounted). The result of such a read must never reach the
// screen: it is dropped (null), and the caller shows nothing. One helper serves BOTH loaders (the cant-open rows and the failed-check notice). Run: npx tsx --test src/components/notes/read-if-still-owner.test.ts

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readIfStillOwner } from './read-if-still-owner';

const A = 'aa'.repeat(20);
const B = 'bb'.repeat(20);
const deferred = <T>() => { let resolve!: (v: T) => void; let reject!: (e: unknown) => void; const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; }); return { promise, resolve, reject }; };

test('G1 the store is still open for the same owner when the read lands: the value comes back', async () => {
  assert.deepEqual(await readIfStillOwner(A, async () => ['A rows'], () => A), ['A rows']);
});

test('G2 the identity switched to B while the read for A was in flight: nothing of A comes back', async () => {
  let owner: string | null = A;
  const d = deferred<string[]>();
  const p = readIfStillOwner(A, () => d.promise, () => owner);
  owner = B; // setActiveFingerprint: the store is opened again for B
  d.resolve(['A private line']);
  assert.equal(await p, null);
});

test('G3 the store locked while the read was in flight (the owner reads as null): nothing comes back', async () => {
  let owner: string | null = A;
  const d = deferred<string[]>();
  const p = readIfStillOwner(A, () => d.promise, () => owner);
  owner = null;
  d.resolve(['A line']);
  assert.equal(await p, null);
});

test('G4 locked, switched or ownerless BEFORE the read: the read is never started', async () => {
  let reads = 0;
  const read = async () => { reads++; return 1; };
  assert.equal(await readIfStillOwner(A, read, () => null), null, 'locked');
  assert.equal(await readIfStillOwner(A, read, () => B), null, 'another identity');
  assert.equal(await readIfStillOwner('', read, () => ''), null, 'no owner, even if the store claims an empty one');
  assert.equal(reads, 0);
});

test('G5 an A read that lands late does not disturb B: B gets its own value, A gets null, in either landing order', async () => {
  for (const aLandsFirst of [true, false]) {
    let owner: string | null = A;
    const da = deferred<string>();
    const db = deferred<string>();
    const pa = readIfStillOwner(A, () => da.promise, () => owner);
    owner = B;
    const pb = readIfStillOwner(B, () => db.promise, () => owner);
    if (aLandsFirst) { da.resolve('A'); db.resolve('B'); } else { db.resolve('B'); da.resolve('A'); }
    assert.deepEqual([await pa, await pb], [null, 'B'], `A first: ${aLandsFirst}`);
  }
});

test('G6 a failing read fails the caller (it shows nothing there), never a value', async () => {
  await assert.rejects(readIfStillOwner(A, async () => { throw new Error('store locked mid-read'); }, () => A), /store locked mid-read/);
});
