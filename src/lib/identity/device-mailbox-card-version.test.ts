// Run: npx tsx --test src/lib/identity/device-mailbox-card-version.test.ts
// The unlock-time mailbox cache rewrites the whole identity row. Its load+store pair must hold the same card-version lock as a send.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cacheDeviceMailboxPublicBlock } from './client-store';
import { withCardVersionLock } from './card-version-lock';

const PUB = {
  mailbox_fp: 'a'.repeat(64),
  mailbox_x25519_pk: 'b'.repeat(64),
  mailbox_mlkem1024_pk: 'c'.repeat(3136),
};

test('a version bump between the mailbox cache load and store cannot be put back, so the next send takes a fresh number', async () => {
  type Id = { identity: { fingerprint: string; email: string }; card_version: number; device_mailbox?: unknown };
  let stored: Id = { identity: { fingerprint: 'F', email: 'owner@x.example' }, card_version: 5 };
  const taken: number[] = [];
  let tellStoreStarted!: () => void;
  let releaseStore!: () => void;
  const storeStarted = new Promise<void>((resolve) => { tellStoreStarted = resolve; });
  const storeMayFinish = new Promise<void>((resolve) => { releaseStore = resolve; });

  const cache = cacheDeviceMailboxPublicBlock('F', PUB, {
    load: async () => structuredClone(stored),
    store: async (_fp, next) => {
      tellStoreStarted();
      await storeMayFinish;
      stored = structuredClone(next);
    },
  });
  await storeStarted;

  const takeVersion = () => withCardVersionLock('F', async () => {
    stored = { ...stored, card_version: stored.card_version + 1 };
    taken.push(stored.card_version);
  });
  const retryBump = takeVersion(); // without the lock this lands inside the store gap and is overwritten back to 5
  await new Promise((resolve) => setTimeout(resolve, 10));
  releaseStore();
  assert.equal(await cache, true);
  await retryBump;
  await takeVersion(); // the next send's number

  assert.deepEqual(taken, [6, 7], 'no send may take the same version twice');
  assert.equal(stored.card_version, 7);
  assert.deepEqual(stored.device_mailbox, PUB);
});

test('the mailbox cache writes nothing when no identity row is stored', async () => {
  let writes = 0;
  assert.equal(await cacheDeviceMailboxPublicBlock('F-none', PUB, {
    load: async () => null,
    store: async () => { writes += 1; },
  }), false);
  assert.equal(writes, 0);
});
